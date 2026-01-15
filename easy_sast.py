
from ast import parse
import csv


from tools.before_ai import before_ai
from tools.codeql_query import codeql_query
from tools.delombok import delombok
from tools.ql_database_create import ql_database_create
from tools.result_extracting import extract_vul

bannerText = """
███████╗ █████╗ ███████╗██╗   ██╗███████╗██████╗  █████╗ ███████╗████████╗
██╔════╝██╔══██╗██╔════╝╚██╗ ██╔╝██╔════╝██╔══██╗██╔══██╗██╔════╝╚══██╔══╝
█████╗  ███████║███████╗ ╚████╔╝ █████╗  ██████╔╝███████║███████╗   ██║   
██╔══╝  ██╔══██║╚════██║  ╚██╔╝  ██╔══╝  ██╔══██╗██╔══██║╚════██║   ██║   
███████╗██║  ██║███████║   ██║   ███████╗██║  ██║██║  ██║███████║   ██║   
╚══════╝╚═╝  ╚═╝╚══════╝   ╚═╝   ╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝   ╚═╝   

design by 6pc1
    """


if __name__ == '__main__':

    print(bannerText)

    # 使用硬编码的参数
    codeql_path = "/Users/6pc1/My_study/CodeQL/codeql-cli/codeql"  # codeql可执行文件的路径
    input_project_path = "/Users/6pc1/Desktop/江南大学/毕设/Easy-SAST-master/project/" # 输入项目的路径, 可以多个项目
    database_path = "/Users/6pc1/Desktop/江南大学/毕设/Easy-SAST-master/ql-databases/"  # 生成的AST数据库文件保存的路径
    query_base_path = "/Users/6pc1/Desktop/江南大学/毕设/Easy-SAST-master/codeql-repo/java/ql/src/Security/CWE/" # 查询规则的基础路径，后续需要拼接对应的后缀

    # 进行delombok
    # delombok(input_project_path)
    # 构建codeql数据库
    # ql_database_create(codeql_path, database_path, input_project_path)
    # ToDo: 暂时不用delombok, 默认项目都是不需要的
    
    # 1. 规则路径 2. 漏洞名称
    ql_files = []

    # 这边需要从csv文件里获取规则名字，路径等。
    # TODO: 先临时从HighRisk的csv文件里获取规则名字，路径等。后续自己改
    # with open('CWE_QL_Core_Web_HighRisk_Rules.csv', 'r') as file:
    with open('CWE_QL_Core_Web_HighRisk_Rules.csv', 'r') as file:
        reader = csv.reader(file)

        # 跳过表头
        header = next(reader)
        for row in reader:
            # ['CWE-074', 'JndiInjection.ql', 'JNDI注入', '9.8', '检测用户输入用于JNDI lookup的名称参数。@kind=path-problem，精度high。', '可导致远程代码执行(RCE)，如Log4Shell漏洞CVE-2021-44228，攻击者可完全控制服务器。']
            ql_name = row[2]
            ql_path = query_base_path + row[0] + "/" + row[1]
            ql_files.append((ql_name, ql_path))

    # 首先遍历项目，然后再遍历规则进行扫描
    import os

    # 获取 /project 目录下的所有项目（文件夹）
    project_folders = [f for f in os.listdir(input_project_path) 
                       if os.path.isdir(os.path.join(input_project_path, f))]
    
    print(f"发现 {len(project_folders)} 个待扫描项目")
    
    for project_name in project_folders:
        print(f"\n{'='*60}")
        print(f"正在处理项目: {project_name}")
        print(f"{'='*60}")
        
        # 项目的完整路径
        project_full_path = os.path.join(input_project_path, project_name)
        # 该项目的数据库路径
        project_database_path = os.path.join(database_path, project_name)
        # 该项目的扫描结果保存路径
        result_base_path = f"/Users/6pc1/Desktop/江南大学/毕设/Easy-SAST-master/result/{project_name}/"
        
        # 确保结果目录存在
        os.makedirs(result_base_path, exist_ok=True)
        
        # 1. 为该项目创建 CodeQL 数据库
        print(f"[Step 1] 为项目 {project_name} 创建 CodeQL 数据库...")
        db_created = ql_database_create(codeql_path, project_database_path, project_full_path)
        
        # 如果数据库创建失败，跳过该项目
        if not db_created:
            print(f"  ⚠️ 跳过项目 {project_name}，数据库创建失败")
            continue
        
        # 2. 遍历规则列表，对每个规则进行扫描
        print(f"[Step 2] 开始对项目 {project_name} 进行规则扫描...")
        for ql_name, ql_path in ql_files:
            print(f"  -> 正在扫描规则: {ql_name}")
            
            # 生成结果文件名（使用规则名称）
            result_file_path = os.path.join(result_base_path, f"{ql_name}.sarif")
            
            try:
                # 执行 CodeQL 查询
                codeql_query(codeql_path, project_database_path, result_file_path, ql_path)
                
                # 提取漏洞结果
                if os.path.exists(result_file_path):
                    last_result = extract_vul(result_file_path, project_full_path)
                    before_ai(last_result['vul_contents'], last_result['vul_flows'], project_name, ql_name)
                    # print(last_result['vul_contents'])
                    # print(last_result['vul_flows'])
                    print(f"     ✓ 规则 {ql_name} 扫描完成")
            except Exception as e:
                print(f"     ✗ 规则 {ql_name} 扫描失败: {str(e)}")
        
        print(f"\n项目 {project_name} 扫描完成！结果保存在: {result_base_path}")
    
    print(f"\n{'='*60}")
    print("所有项目扫描完成！")
    print(f"{'='*60}")

