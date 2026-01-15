import subprocess
import os


# 用于使用codeql去创建ql数据库
def ql_database_create(codeql_path, database_path, java_project_path):
    """
    创建 CodeQL 数据库
    
    Args:
        codeql_path: codeql 可执行文件路径
        database_path: 数据库保存路径
        java_project_path: Java 项目源码路径
    
    Returns:
        bool: 是否创建成功
    """
    print(f"正在为项目创建CodeQL数据库: {java_project_path}")
    
    # 检查项目路径是否存在
    if not os.path.exists(java_project_path):
        print(f"错误：项目路径不存在: {java_project_path}")
        return False
    
    # 检查是否有 pom.xml (Maven 项目) 或 build.gradle (Gradle 项目)
    pom_path = os.path.join(java_project_path, 'pom.xml')
    gradle_path = os.path.join(java_project_path, 'build.gradle')
    
    # 日志文件路径（保存在项目同级目录方便查看）
    log_file_path = os.path.join(os.path.dirname(database_path), 
                                  f"{os.path.basename(java_project_path)}_database_create.log")
    
    try:
        # 打开日志文件
        with open(log_file_path, 'w') as log_file:
            
            # 根据项目类型选择构建命令
            if os.path.exists(pom_path):
                # Maven 项目
                build_command = 'mvn clean compile -DskipTests -q'
                print(f"  检测到 Maven 项目，使用命令: {build_command}")
                
                result = subprocess.run(
                    [codeql_path, 'database', 'create', database_path, 
                     '--language=java',
                     f'--command={build_command}',
                     '--source-root', java_project_path,
                     '--overwrite'],
                    cwd=java_project_path,  # 在项目目录下执行
                    stdout=log_file,
                    stderr=subprocess.STDOUT,
                    check=True
                )
            elif os.path.exists(gradle_path):
                # Gradle 项目
                build_command = './gradlew compileJava -q'
                print(f"  检测到 Gradle 项目，使用命令: {build_command}")
                
                result = subprocess.run(
                    [codeql_path, 'database', 'create', database_path,
                     '--language=java',
                     f'--command={build_command}',
                     '--source-root', java_project_path,
                     '--overwrite'],
                    cwd=java_project_path,
                    stdout=log_file,
                    stderr=subprocess.STDOUT,
                    check=True
                )
            else:
                # 无构建文件，尝试使用 CodeQL 自动检测（仅分析源码）
                print("  未检测到构建文件，使用自动扫描模式...")
                
                result = subprocess.run(
                    [codeql_path, 'database', 'create', database_path,
                     '--language=java',
                     '--source-root', java_project_path,
                     '--overwrite'],
                    cwd=java_project_path,
                    stdout=log_file,
                    stderr=subprocess.STDOUT,
                    check=True
                )
        
        print(f"  ✓ 数据库创建成功: {database_path}")
        return True
        
    except subprocess.CalledProcessError as e:
        print(f"  ✗ CodeQL数据库创建失败！返回码: {e.returncode}")
        print(f"  详细日志请查看: {log_file_path}")
        
        # 尝试打印日志文件的最后几行帮助调试
        try:
            with open(log_file_path, 'r') as f:
                lines = f.readlines()
                if lines:
                    print("  日志最后10行:")
                    for line in lines[-10:]:
                        print(f"    {line.rstrip()}")
        except:
            pass
        
        return False
        
    except Exception as e:
        print(f"  ✗ 发生未知错误: {str(e)}")
        return False


if __name__ == '__main__':
    ql_database_create("./codeql/codeql.exe", "../ql-databases/micro_service_seclab", "../example-project/micro_service_seclab")