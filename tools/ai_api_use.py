import os
from zai import ZhipuAiClient

# Initialize client
client = ZhipuAiClient(api_key="debcd3bcefa547f8a1513709a5c48bde.gs5jBhPK04eLAb1h")

def process_ai_result_files():
    """
    从 ai-result 文件夹中获取所有文件，进行 AI 处理，并将结果保存到 ai-last-result 文件夹
    """
    # 获取当前脚本所在目录的父目录（项目根目录）
    current_dir = os.path.dirname(os.path.abspath(__file__))
    project_root = os.path.dirname(current_dir)
    
    # 定义输入和输出文件夹路径
    ai_result_path = os.path.join(project_root, "ai-result")
    ai_last_result_path = os.path.join(project_root, "ai-last-result")
    
    # 检查输入文件夹是否存在
    if not os.path.exists(ai_result_path):
        print(f"错误: ai-result 文件夹不存在: {ai_result_path}")
        return
    
    # 创建输出文件夹
    os.makedirs(ai_last_result_path, exist_ok=True)
    
    # 遍历 ai-result 文件夹下的所有项目文件夹
    project_folders = [f for f in os.listdir(ai_result_path) 
                       if os.path.isdir(os.path.join(ai_result_path, f))]
    
    print(f"发现 {len(project_folders)} 个项目文件夹")
    
    total_files = 0
    processed_files = 0
    
    for project_name in project_folders:
        print(f"\n{'='*60}")
        print(f"正在处理项目: {project_name}")
        print(f"{'='*60}")
        
        # 项目文件夹路径
        project_input_path = os.path.join(ai_result_path, project_name)
        project_output_path = os.path.join(ai_last_result_path, project_name)
        
        # 创建项目输出文件夹
        os.makedirs(project_output_path, exist_ok=True)
        
        # 获取项目文件夹下的所有 .txt 文件
        txt_files = [f for f in os.listdir(project_input_path) 
                     if f.endswith('.txt') and os.path.isfile(os.path.join(project_input_path, f))]
        
        print(f"  发现 {len(txt_files)} 个文件需要处理")
        
        for txt_file in txt_files:
            total_files += 1
            input_file_path = os.path.join(project_input_path, txt_file)
            output_file_path = os.path.join(project_output_path, txt_file)
            
            # 如果输出文件已存在，跳过（可选：可以删除这个检查以重新处理所有文件）
            if os.path.exists(output_file_path):
                print(f"  ⏭️  跳过已处理文件: {txt_file}")
                processed_files += 1
                continue
            
            try:
                # 读取文件内容
                print(f"  📖 正在读取: {txt_file}")
                with open(input_file_path, 'r', encoding='utf-8') as f:
                    data_flow = f.read()
                
                # 调用 AI API 进行分析
                print(f"  🤖 正在调用 AI 分析: {txt_file}")
                response = client.chat.completions.create(
                    model="glm-4.7",
                    messages=[
                        {"role": "user", "content": "请通过以下数据流，分析并按顺序给出以下几个答案：1. 是否存在对应漏洞类型的安全漏洞，给出存在或者不存在即可。2. 详细分析一下为什么存在/不存在对应的漏洞。3. 如果判断存在对应的漏洞，给出对应的修复方案（修复代码实例）。以下是数据流：" + data_flow}
                    ]
                )
                
                # 获取 AI 返回的结果
                ai_result = response.choices[0].message.content
                
                # 保存结果到输出文件
                with open(output_file_path, 'w', encoding='utf-8') as f:
                    f.write(ai_result)
                
                processed_files += 1
                print(f"  ✅ 已保存结果: {txt_file}")
                
            except Exception as e:
                print(f"  ❌ 处理文件 {txt_file} 时发生错误: {str(e)}")
                # 可以选择继续处理下一个文件，或者记录错误信息
                continue
    
    print(f"\n{'='*60}")
    print(f"处理完成！")
    print(f"总共处理: {processed_files}/{total_files} 个文件")
    print(f"结果保存在: {ai_last_result_path}")
    print(f"{'='*60}")


if __name__ == "__main__":
    process_ai_result_files()