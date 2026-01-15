import os
import subprocess

# 测试用的
vul_contents = [{'漏洞类型': 'java/sql-injection', '代码起点': {'相关文件': 'src/main/java/com/best/hello/controller/SQLI.java', '传播参数': 'id : String', '代码行数': 46, '代码片段': 'String id)'}, '代码终点': {'相关文件': 'src/main/java/com/best/hello/controller/SQLI.java', '传播参数': 'sql', '代码行': 58, '代码片段': '            ResultSet rs = stmt.executeQuery(sql);\n'}}, {'漏洞类型': 'java/sql-injection', '代码起点': {'相关文件': 'src/main/java/com/best/hello/controller/SQLI.java', '传播参数': 'id : String', '代码行数': 121, '代码片段': 'String id)'}, '代码终点': {'相关文件': 'src/main/java/com/best/hello/controller/SQLI.java', '传播参数': 'sql', '代码行': 131, '代码片段': '            PreparedStatement st = conn.prepareStatement(sql);\n'}}]
vul_flows = [[{'相关文件': 'src/main/java/com/best/hello/controller/SQLI.java', '传播参数': 'id : String', '代码行数': 46, '代码片段': '    public String jdbcVul(String id) {\n'}, {'相关文件': 'src/main/java/com/best/hello/controller/SQLI.java', '传播参数': 'sql', '代码行数': 58, '代码片段': '            ResultSet rs = stmt.executeQuery(sql);\n'}], [{'相关文件': 'src/main/java/com/best/hello/controller/SQLI.java', '传播参数': 'id : String', '代码行数': 121, '代码片段': '    public String preSafe(String id) {\n'}, {'相关文件': 'src/main/java/com/best/hello/controller/SQLI.java', '传播参数': 'sql', '代码行数': 131, '代码片段': '            PreparedStatement st = conn.prepareStatement(sql);\n'}]]

def write_ai_result(vul_content, vul_flow, output_file_path):
    """
    将处理后的漏洞信息写入文件
    
    Args:
        vul_content: 漏洞内容（包含漏洞类型、代码起点、代码终点）
        vul_flow: 污点传播流（处理后的，包含完整函数代码）
        output_file_path: 输出文件路径
    """
    with open(output_file_path, 'w', encoding='utf-8') as file:
        # 写入漏洞类型
        file.write("漏洞类型:" + vul_content['漏洞类型'])
        file.write("\n\n")
        
        # 写入完整链路（只包含相关文件、传播参数、完整代码，不包含代码行数和代码片段）
        file.write("完整链路:\n\n")
        for location in vul_flow:
            # 写入相关文件
            file.write(f"相关文件: {location['相关文件']}\n")
            # 写入传播参数
            file.write(f"传播参数: {location['传播参数']}\n")
            # 写入完整代码（如果存在，否则使用代码片段）
            if '完整代码' in location and location['完整代码']:
                file.write(f"污点代码片段: {location['代码片段']}")
                file.write(f"完整代码: {location['完整代码']}\n")
            else:
                # 如果没有完整代码，使用代码片段
                file.write(f"完整代码: {location['代码片段']}\n")
            file.write("\n\n")


def before_ai(vul_contents, vul_flows, project_name, rule_name=None):
    """
    处理污点传播流，使用 JavaMethodExtractor 获取完整函数代码并替换代码片段，然后写入ai-result文件夹
    
    Args:
        vul_contents: 漏洞内容列表
        vul_flows: 污点传播流列表
        project_name: 项目名称
        rule_name: 规则名称（用于文件命名，可选）
    
    Returns:
        处理后的 vul_flows
    """
    # 获取项目根目录（当前文件所在目录的父目录）
    current_dir = os.path.dirname(os.path.abspath(__file__))
    project_root = os.path.dirname(current_dir)
    
    # 构建 JavaMethodExtractor-1.0.jar 的完整路径
    jar_path = os.path.join(project_root, "JavaMethodExtractor-1.0.jar")
    
    # 构建项目路径
    project_path = os.path.join(project_root, "project", project_name)
    
    # 构建 ai-result 输出路径
    ai_result_path = os.path.join(project_root, "ai-result", project_name)
    os.makedirs(ai_result_path, exist_ok=True)
    
    # 检查 jar 文件是否存在
    if not os.path.exists(jar_path):
        print(f"警告: 未找到 JavaMethodExtractor-1.0.jar 文件: {jar_path}")
        return vul_flows
    
    # 处理每个污点传播流
    processed_flows = []
    for idx, (vul_content, flow) in enumerate(zip(vul_contents, vul_flows), 1):
        processed_flow = []
        for location in flow:
            # 复制位置信息（保留原始代码片段）
            new_location = location.copy()
            
            # 获取文件路径和代码行数
            file_path = location['相关文件']
            line_number = location['代码行数']
            
            # 构建完整的文件路径
            full_file_path = os.path.join(project_path, file_path)
            
            # 检查文件是否存在
            if not os.path.exists(full_file_path):
                print(f"警告: 文件不存在: {full_file_path}")
                # 如果没有完整代码，使用代码片段作为完整代码
                new_location['完整代码'] = new_location.get('代码片段', '')
                processed_flow.append(new_location)
                continue
            
            try:
                # 调用 JavaMethodExtractor 获取完整函数代码
                # 命令格式: java -jar JavaMethodExtractor-1.0.jar 文件路径 代码行数
                cmd = ["java", "-jar", jar_path, full_file_path, str(line_number)]
                result = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=30  # 设置超时时间为30秒
                )
                
                if result.returncode == 0:
                    # 获取完整函数代码
                    full_method_code = result.stdout.strip()
                    if full_method_code:
                        # 将完整函数代码存储到"完整代码"字段，保留原始代码片段
                        new_location['完整代码'] = full_method_code
                    else:
                        print(f"警告: 未获取到函数代码，文件: {full_file_path}, 行号: {line_number}")
                        # 如果没有完整代码，使用代码片段作为完整代码
                        new_location['完整代码'] = new_location.get('代码片段', '')
                else:
                    print(f"警告: JavaMethodExtractor 执行失败，文件: {full_file_path}, 行号: {line_number}")
                    print(f"错误信息: {result.stderr}")
                    # 如果没有完整代码，使用代码片段作为完整代码
                    new_location['完整代码'] = new_location.get('代码片段', '')
            
            except subprocess.TimeoutExpired:
                print(f"警告: JavaMethodExtractor 执行超时，文件: {full_file_path}, 行号: {line_number}")
                # 如果没有完整代码，使用代码片段作为完整代码
                new_location['完整代码'] = new_location.get('代码片段', '')
            except Exception as e:
                print(f"警告: 处理文件时发生错误，文件: {full_file_path}, 行号: {line_number}, 错误: {str(e)}")
                # 如果没有完整代码，使用代码片段作为完整代码
                new_location['完整代码'] = new_location.get('代码片段', '')
            
            processed_flow.append(new_location)
        
        processed_flows.append(processed_flow)
        
        # 写入文件
        # 生成文件名：如果提供了规则名称，使用规则名称+序号，否则使用漏洞类型+序号
        if rule_name:
            file_name = f"{rule_name}{idx}.txt"
        else:
            # 从漏洞类型中提取名称（例如：java/sql-injection -> sql-injection）
            vul_type_name = vul_content['漏洞类型'].split('/')[-1] if '/' in vul_content['漏洞类型'] else vul_content['漏洞类型']
            file_name = f"{vul_type_name}{idx}.txt"
        
        output_file_path = os.path.join(ai_result_path, file_name)
        write_ai_result(vul_content, processed_flow, output_file_path)
        print(f"已保存处理结果至: {output_file_path}")
    
    return processed_flows




if __name__ == "__main__":
    result = before_ai(vul_contents, vul_flows, "Hello-Java-Sec-master", "sql-injection")
    print("\n处理完成！")
    print(f"共处理 {len(result)} 个污点传播流")
