from flask import Flask, render_template, request, jsonify, send_from_directory
from flask_sqlalchemy import SQLAlchemy
from datetime import datetime
import os
import sys
import threading
import zipfile
import shutil
import subprocess

# 添加项目根目录到路径
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tools.before_ai import before_ai
from tools.codeql_query import codeql_query
from tools.ql_database_create import ql_database_create
from tools.result_extracting import extract_vul

app = Flask(__name__)
# 使用绝对路径确保数据库文件位置正确
db_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'instance', 'vulnerabilities.db')
os.makedirs(os.path.dirname(db_path), exist_ok=True)
app.config['SQLALCHEMY_DATABASE_URI'] = f'sqlite:///{db_path}'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER'] = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'project')
app.config['MAX_CONTENT_LENGTH'] = 500 * 1024 * 1024  # 500MB max file size

db = SQLAlchemy(app)

# 数据库模型
class ScanTask(db.Model):
    __tablename__ = 'scan_tasks'
    
    id = db.Column(db.Integer, primary_key=True)
    project_name = db.Column(db.String(200), nullable=False, unique=True)
    scan_type = db.Column(db.String(20))  # 'git' 或 'upload'
    source = db.Column(db.String(500))  # Git URL 或文件路径
    status = db.Column(db.String(20), default='running')  # running, completed, failed
    progress = db.Column(db.Text, default='初始化中...')
    start_time = db.Column(db.DateTime, default=datetime.now, nullable=False)
    end_time = db.Column(db.DateTime)
    total_rules = db.Column(db.Integer, default=0)
    completed_rules = db.Column(db.Integer, default=0)
    total_vulnerabilities = db.Column(db.Integer, default=0)
    
    def to_dict(self):
        return {
            'id': self.id,
            'project_name': self.project_name,
            'scan_type': self.scan_type,
            'source': self.source,
            'status': self.status,
            'progress': self.progress,
            'start_time': self.start_time.strftime('%Y-%m-%d %H:%M:%S') if self.start_time else '',
            'end_time': self.end_time.strftime('%Y-%m-%d %H:%M:%S') if self.end_time else '',
            'total_rules': self.total_rules,
            'completed_rules': self.completed_rules,
            'total_vulnerabilities': self.total_vulnerabilities
        }

class Vulnerability(db.Model):
    __tablename__ = 'vulnerabilities'
    
    id = db.Column(db.Integer, primary_key=True)
    project_name = db.Column(db.String(200), nullable=False)
    vul_type = db.Column(db.String(100), nullable=False)
    scan_time = db.Column(db.DateTime, default=datetime.now, nullable=False)
    call_chain = db.Column(db.Text, nullable=False)  # JSON 格式存储调用链信息
    ai_analysis = db.Column(db.Text)  # AI 分析结果
    ai_is_vulnerable = db.Column(db.String(20))  # AI判断：是/否/未知
    manual_is_vulnerable = db.Column(db.String(20))  # 人工判断：是/否/待定
    notes = db.Column(db.Text)  # 备注
    file_path = db.Column(db.String(500))  # 相关文件路径
    line_number = db.Column(db.Integer)  # 代码行号
    
    def to_dict(self):
        return {
            'id': self.id,
            'project_name': self.project_name,
            'vul_type': self.vul_type,
            'scan_time': self.scan_time.strftime('%Y-%m-%d %H:%M:%S'),
            'call_chain': self.call_chain,
            'ai_analysis': self.ai_analysis,
            'ai_is_vulnerable': self.ai_is_vulnerable,
            'manual_is_vulnerable': self.manual_is_vulnerable,
            'notes': self.notes,
            'file_path': self.file_path,
            'line_number': self.line_number
        }

# 配置路径
CODEQL_PATH = "/Users/6pc1/My_study/CodeQL/codeql-cli/codeql"
PROJECT_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'project')
DATABASE_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'ql-databases')
QUERY_BASE_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'codeql-repo/java/ql/src/Security/CWE')
CSV_RULES_FILE = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'CWE_QL_Core_Web_HighRisk_Rules.csv')

# 扫描任务状态（内存中的实时状态，用于正在运行的任务）
scan_status = {}

def load_rules():
    """加载扫描规则"""
    import csv
    ql_files = []
    if os.path.exists(CSV_RULES_FILE):
        with open(CSV_RULES_FILE, 'r', encoding='utf-8') as file:
            reader = csv.reader(file)
            header = next(reader)
            for row in reader:
                if len(row) >= 3:
                    ql_name = row[2]
                    ql_path = os.path.join(QUERY_BASE_PATH, row[0], row[1])
                    if os.path.exists(ql_path):
                        ql_files.append((ql_name, ql_path))
    return ql_files

def scan_project(project_name, project_path, scan_type=None, source=None):
    """扫描项目的后台任务"""
    # 在后台线程中需要使用应用上下文
    with app.app_context():
        try:
            # 创建或更新扫描任务记录
            task = ScanTask.query.filter_by(project_name=project_name).first()
            if not task:
                task = ScanTask(
                    project_name=project_name,
                    scan_type=scan_type,
                    source=source,
                    status='running',
                    progress='初始化中...'
                )
                db.session.add(task)
            else:
                task.status = 'running'
                task.progress = '初始化中...'
                task.end_time = None
            db.session.commit()
            
            scan_status[project_name] = {'status': 'running', 'progress': '初始化中...'}
            
            # 1. 创建 CodeQL 数据库
            scan_status[project_name]['progress'] = '正在创建 CodeQL 数据库...'
            task.progress = '正在创建 CodeQL 数据库...'
            db.session.commit()
            
            project_database_path = os.path.join(DATABASE_PATH, project_name)
            os.makedirs(project_database_path, exist_ok=True)
            
            db_created = ql_database_create(CODEQL_PATH, project_database_path, project_path)
            if not db_created:
                scan_status[project_name] = {'status': 'failed', 'progress': '数据库创建失败'}
                task.status = 'failed'
                task.progress = '数据库创建失败'
                task.end_time = datetime.now()
                db.session.commit()
                return
            
            # 2. 加载规则
            scan_status[project_name]['progress'] = '正在加载扫描规则...'
            task.progress = '正在加载扫描规则...'
            ql_files = load_rules()
            task.total_rules = len(ql_files)
            task.completed_rules = 0
            db.session.commit()
            
            # 3. 执行扫描
            result_base_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'result', project_name)
            os.makedirs(result_base_path, exist_ok=True)
            
            total_rules = len(ql_files)
            total_vulnerabilities = 0
            for idx, (ql_name, ql_path) in enumerate(ql_files, 1):
                progress_text = f'正在扫描规则 {idx}/{total_rules}: {ql_name}'
                scan_status[project_name]['progress'] = progress_text
                task.progress = progress_text
                task.completed_rules = idx - 1
                db.session.commit()
                
                result_file_path = os.path.join(result_base_path, f"{ql_name}.sarif")
                
                try:
                    # 执行 CodeQL 查询
                    codeql_query(CODEQL_PATH, project_database_path, result_file_path, ql_path)
                    
                    # 提取漏洞结果
                    if os.path.exists(result_file_path):
                        last_result = extract_vul(result_file_path, project_path)
                        
                        # 处理并保存到 AI 结果
                        before_ai(last_result['vul_contents'], last_result['vul_flows'], project_name, ql_name)
                        
                        # 调用 AI 分析
                        ai_result_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'ai-last-result', project_name)
                        os.makedirs(ai_result_path, exist_ok=True)
                        
                        # 保存到数据库
                        vul_count = len(last_result['vul_contents'])
                        total_vulnerabilities += vul_count
                        
                        for idx, (vul_content, vul_flow) in enumerate(zip(last_result['vul_contents'], last_result['vul_flows']), 1):
                            # 读取 AI 结果文件内容
                            ai_result_file = os.path.join(
                                os.path.dirname(os.path.dirname(__file__)),
                                'ai-result', project_name, f"{ql_name}{idx}.txt"
                            )
                            
                            ai_analysis = ""
                            ai_is_vulnerable = "未知"
                            
                            # 如果 AI 结果文件存在，调用 AI 分析
                            if os.path.exists(ai_result_file):
                                with open(ai_result_file, 'r', encoding='utf-8') as f:
                                    data_flow = f.read()
                                
                                try:
                                    # 调用 AI API
                                    from zai import ZhipuAiClient
                                    ai_client = ZhipuAiClient(api_key="debcd3bcefa547f8a1513709a5c48bde.gs5jBhPK04eLAb1h")
                                    response = ai_client.chat.completions.create(
                                        model="glm-4.7",
                                        messages=[
                                            {"role": "user", "content": "请通过以下数据流，分析并按顺序给出以下几个答案：1. 是否存在对应漏洞类型的安全漏洞，给出存在或者不存在即可。2. 详细分析一下为什么存在/不存在对应的漏洞。3. 如果判断存在对应的漏洞，给出对应的修复方案（修复代码实例）。以下是数据流：" + data_flow}
                                        ]
                                    )
                                    ai_analysis = response.choices[0].message.content
                                    
                                    # 保存 AI 分析结果
                                    ai_last_result_file = os.path.join(ai_result_path, f"{ql_name}{idx}.txt")
                                    with open(ai_last_result_file, 'w', encoding='utf-8') as f:
                                        f.write(ai_analysis)
                                    
                                    # 更准确地判断 AI 分析结果（基于新的 prompt 格式）
                                    ai_analysis_lower = ai_analysis.lower()
                                    
                                    # 优先从结论部分提取（新 prompt 格式：1. 是否存在...）
                                    # 查找结论关键词
                                    conclusion_patterns = [
                                        r'1[\.。]\s*是否存在[^：:]*[：:]\s*(存在|不存在)',
                                        r'结论[：:]\s*(存在|不存在)',
                                        r'判断[：:]\s*(存在|不存在)',
                                        r'结果[：:]\s*(存在|不存在)',
                                    ]
                                    
                                    ai_is_vulnerable = "未知"
                                    import re
                                    
                                    for pattern in conclusion_patterns:
                                        match = re.search(pattern, ai_analysis, re.IGNORECASE)
                                        if match:
                                            result = match.group(1).lower()
                                            if '不存在' in result or '否' in result:
                                                ai_is_vulnerable = "否"
                                                break
                                            elif '存在' in result or '是' in result:
                                                ai_is_vulnerable = "是"
                                                break
                                    
                                    # 如果没有从结论中提取到，使用关键词匹配
                                    if ai_is_vulnerable == "未知":
                                        # 优先判断"不存在"的情况
                                        if '不存在' in ai_analysis or '不存在真实' in ai_analysis or '不存在安全漏洞' in ai_analysis or '不存在漏洞' in ai_analysis:
                                            ai_is_vulnerable = "否"
                                        elif '误报' in ai_analysis or '不是真实漏洞' in ai_analysis or '不是漏洞' in ai_analysis:
                                            ai_is_vulnerable = "否"
                                        elif '存在真实' in ai_analysis or '存在安全漏洞' in ai_analysis or ('存在' in ai_analysis and '漏洞' in ai_analysis and '不存在' not in ai_analysis):
                                            ai_is_vulnerable = "是"
                                except Exception as e:
                                    print(f"AI 分析失败: {str(e)}")
                                    ai_analysis = f"AI 分析失败: {str(e)}"
                            
                            # 保存调用链信息（JSON 格式）
                            import json
                            call_chain_data = {
                                'vul_content': vul_content,
                                'vul_flow': vul_flow
                            }
                            
                            vul = Vulnerability(
                                project_name=project_name,
                                vul_type=ql_name,
                                call_chain=json.dumps(call_chain_data, ensure_ascii=False),
                                ai_analysis=ai_analysis,
                                ai_is_vulnerable=ai_is_vulnerable,
                                manual_is_vulnerable="待定",
                                file_path=vul_content['代码起点']['相关文件'],
                                line_number=vul_content['代码起点']['代码行数']
                            )
                            db.session.add(vul)
                        
                        db.session.commit()
                        
                except Exception as e:
                    print(f"规则 {ql_name} 扫描失败: {str(e)}")
                    continue
            
            scan_status[project_name] = {'status': 'completed', 'progress': '扫描完成'}
            task.status = 'completed'
            task.progress = '扫描完成'
            task.completed_rules = total_rules
            task.total_vulnerabilities = total_vulnerabilities
            task.end_time = datetime.now()
            db.session.commit()
            
        except Exception as e:
            scan_status[project_name] = {'status': 'failed', 'progress': f'扫描失败: {str(e)}'}
            task.status = 'failed'
            task.progress = f'扫描失败: {str(e)}'
            task.end_time = datetime.now()
            db.session.commit()

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/dashboard/stats')
def api_dashboard_stats():
    """获取大盘统计数据"""
    from sqlalchemy import func, and_
    from datetime import datetime, timedelta
    
    # 总漏洞数
    total_vul_count = Vulnerability.query.count()
    
    # AI判断统计
    ai_yes_count = Vulnerability.query.filter_by(ai_is_vulnerable='是').count()
    ai_no_count = Vulnerability.query.filter_by(ai_is_vulnerable='否').count()
    ai_unknown_count = Vulnerability.query.filter_by(ai_is_vulnerable='未知').count() or \
                       Vulnerability.query.filter(Vulnerability.ai_is_vulnerable.is_(None)).count()
    
    # 人工判断统计
    manual_yes_count = Vulnerability.query.filter_by(manual_is_vulnerable='是').count()
    manual_no_count = Vulnerability.query.filter_by(manual_is_vulnerable='否').count()
    manual_pending_count = Vulnerability.query.filter_by(manual_is_vulnerable='待定').count() or \
                          Vulnerability.query.filter(Vulnerability.manual_is_vulnerable.is_(None)).count()
    
    # 扫描项目数
    project_count = db.session.query(func.count(func.distinct(Vulnerability.project_name))).scalar() or 0
    
    # 扫描任务统计
    total_tasks = ScanTask.query.count()
    completed_tasks = ScanTask.query.filter_by(status='completed').count()
    running_tasks = ScanTask.query.filter_by(status='running').count()
    failed_tasks = ScanTask.query.filter_by(status='failed').count()
    
    # 漏洞类型统计（前10）
    vul_type_stats = db.session.query(
        Vulnerability.vul_type,
        func.count(Vulnerability.id).label('count')
    ).group_by(Vulnerability.vul_type).order_by(func.count(Vulnerability.id).desc()).limit(10).all()
    
    vul_type_data = [{'type': row[0], 'count': row[1]} for row in vul_type_stats]
    
    # 最近30天的漏洞趋势
    thirty_days_ago = datetime.now() - timedelta(days=30)
    # SQLite 使用 date() 函数
    trend_data = db.session.query(
        func.date(Vulnerability.scan_time).label('date'),
        func.count(Vulnerability.id).label('count')
    ).filter(Vulnerability.scan_time >= thirty_days_ago).group_by(
        func.date(Vulnerability.scan_time)
    ).order_by(func.date(Vulnerability.scan_time)).all()
    
    trend_labels = []
    trend_counts = []
    for row in trend_data:
        # row[0] 可能是字符串（SQLite）或 date 对象
        if isinstance(row[0], str):
            trend_labels.append(row[0])
        else:
            trend_labels.append(row[0].strftime('%Y-%m-%d'))
        trend_counts.append(row[1])
    
    # 最近扫描的项目（前5个）
    recent_projects = db.session.query(
        Vulnerability.project_name,
        func.max(Vulnerability.scan_time).label('last_scan'),
        func.count(Vulnerability.id).label('vul_count')
    ).group_by(Vulnerability.project_name).order_by(
        func.max(Vulnerability.scan_time).desc()
    ).limit(5).all()
    
    recent_projects_data = []
    for row in recent_projects:
        recent_projects_data.append({
            'project_name': row[0],
            'last_scan': row[1].strftime('%Y-%m-%d %H:%M:%S') if row[1] else '',
            'vul_count': row[2]
        })
    
    return jsonify({
        'success': True,
        'stats': {
            'total_vul_count': total_vul_count,
            'ai_stats': {
                'yes': ai_yes_count,
                'no': ai_no_count,
                'unknown': ai_unknown_count
            },
            'manual_stats': {
                'yes': manual_yes_count,
                'no': manual_no_count,
                'pending': manual_pending_count
            },
            'project_count': project_count,
            'task_stats': {
                'total': total_tasks,
                'completed': completed_tasks,
                'running': running_tasks,
                'failed': failed_tasks
            },
            'vul_type_data': vul_type_data,
            'trend': {
                'labels': trend_labels,
                'counts': trend_counts
            },
            'recent_projects': recent_projects_data
        }
    })

@app.route('/scan')
def scan_page():
    return render_template('scan.html')

@app.route('/vulnerabilities')
def vulnerabilities_page():
    return render_template('vulnerabilities.html')

@app.route('/tasks')
def tasks_page():
    return render_template('tasks.html')

@app.route('/tasks/<project_name>')
def task_detail_page(project_name):
    return render_template('task_detail.html', project_name=project_name)

@app.route('/api/scan', methods=['POST'])
def api_scan():
    """开始扫描项目"""
    # 判断请求类型：FormData 或 JSON
    if request.content_type and 'multipart/form-data' in request.content_type:
        # FormData 请求（文件上传）
        scan_type = request.form.get('type')  # 'git' 或 'upload'
        project_name = request.form.get('project_name', '')
    else:
        # JSON 请求
        if not request.is_json:
            return jsonify({'success': False, 'message': '请求格式错误'}), 400
        data = request.json
        scan_type = data.get('type')
        project_name = data.get('project_name', '')
    
    if not project_name:
        return jsonify({'success': False, 'message': '请输入项目名称'}), 400
    
    if scan_type == 'git':
        # 获取 Git URL
        if request.content_type and 'multipart/form-data' in request.content_type:
            git_url = request.form.get('git_url', '')
        else:
            git_url = data.get('git_url', '')
        
        if not git_url:
            return jsonify({'success': False, 'message': '请输入 Git 仓库地址'}), 400
        
        # 克隆仓库
        project_path = os.path.join(PROJECT_PATH, project_name)
        if os.path.exists(project_path):
            return jsonify({'success': False, 'message': '项目已存在'}), 400
        
        try:
            subprocess.run(['git', 'clone', git_url, project_path], check=True, timeout=300)
        except Exception as e:
            return jsonify({'success': False, 'message': f'克隆失败: {str(e)}'}), 400
    
    elif scan_type == 'upload':
        if 'file' not in request.files:
            return jsonify({'success': False, 'message': '请上传文件'}), 400
        
        file = request.files['file']
        if file.filename == '':
            return jsonify({'success': False, 'message': '请选择文件'}), 400
        
        # 保存并解压文件
        project_path = os.path.join(PROJECT_PATH, project_name)
        if os.path.exists(project_path):
            return jsonify({'success': False, 'message': '项目已存在'}), 400
        
        os.makedirs(project_path, exist_ok=True)
        zip_path = os.path.join(PROJECT_PATH, file.filename)
        file.save(zip_path)
        
        try:
            with zipfile.ZipFile(zip_path, 'r') as zip_ref:
                zip_ref.extractall(project_path)
            os.remove(zip_path)
        except Exception as e:
            return jsonify({'success': False, 'message': f'解压失败: {str(e)}'}), 400
    
    else:
        return jsonify({'success': False, 'message': '无效的扫描类型'}), 400
    
    # 获取源信息
    source = ''
    if scan_type == 'git':
        if request.content_type and 'multipart/form-data' in request.content_type:
            source = request.form.get('git_url', '')
        else:
            source = data.get('git_url', '')
    elif scan_type == 'upload':
        source = file.filename if 'file' in locals() else 'uploaded_file'
    
    # 启动后台扫描任务
    thread = threading.Thread(target=scan_project, args=(project_name, project_path, scan_type, source))
    thread.daemon = True
    thread.start()
    
    scan_status[project_name] = {'status': 'running', 'progress': '已启动扫描任务'}
    
    return jsonify({'success': True, 'message': '扫描任务已启动', 'project_name': project_name})

@app.route('/api/scan/status/<project_name>')
def api_scan_status(project_name):
    """获取扫描状态"""
    if project_name in scan_status:
        return jsonify(scan_status[project_name])
    return jsonify({'status': 'not_found', 'progress': '未找到扫描任务'})

@app.route('/api/tasks', methods=['GET'])
def api_tasks():
    """获取所有扫描任务状态（从数据库和内存中合并）"""
    # 从数据库获取所有任务
    db_tasks = ScanTask.query.order_by(ScanTask.start_time.desc()).all()
    tasks_dict = {task.project_name: task.to_dict() for task in db_tasks}
    
    # 更新正在运行的任务状态（从内存中）
    for project_name, status in scan_status.items():
        if project_name in tasks_dict:
            tasks_dict[project_name]['status'] = status.get('status', tasks_dict[project_name]['status'])
            tasks_dict[project_name]['progress'] = status.get('progress', tasks_dict[project_name]['progress'])
        else:
            # 如果任务在内存中但不在数据库中，添加到列表
            task = ScanTask.query.filter_by(project_name=project_name).first()
            if task:
                tasks_dict[project_name] = task.to_dict()
                tasks_dict[project_name]['status'] = status.get('status', task.status)
                tasks_dict[project_name]['progress'] = status.get('progress', task.progress)
            else:
                tasks_dict[project_name] = {
                    'project_name': project_name,
                    'status': status.get('status', 'unknown'),
                    'progress': status.get('progress', ''),
                    'start_time': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                    'total_rules': 0,
                    'completed_rules': 0,
                    'total_vulnerabilities': 0
                }
    
    return jsonify(list(tasks_dict.values()))

@app.route('/api/tasks/<project_name>', methods=['GET'])
def api_task_detail(project_name):
    """获取扫描任务详情"""
    task = ScanTask.query.filter_by(project_name=project_name).first()
    if not task:
        return jsonify({'success': False, 'message': '任务不存在'}), 404
    
    # 获取该任务扫描出的所有漏洞
    vulnerabilities = Vulnerability.query.filter_by(project_name=project_name).all()
    
    # 按漏洞类型统计
    vul_type_stats = {}
    for vul in vulnerabilities:
        if vul.vul_type not in vul_type_stats:
            vul_type_stats[vul.vul_type] = 0
        vul_type_stats[vul.vul_type] += 1
    
    return jsonify({
        'success': True,
        'task': task.to_dict(),
        'vulnerabilities': [v.to_dict() for v in vulnerabilities],
        'vul_type_stats': vul_type_stats,
        'total_vulnerabilities': len(vulnerabilities)
    })

@app.route('/api/vulnerabilities', methods=['GET'])
def api_vulnerabilities():
    """获取漏洞列表"""
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 20, type=int)
    project_name = request.args.get('project_name', '')
    vul_type = request.args.get('vul_type', '')
    manual_status = request.args.get('manual_status', '')
    ai_status = request.args.get('ai_status', '')
    
    query = Vulnerability.query
    
    if project_name:
        query = query.filter(Vulnerability.project_name.like(f'%{project_name}%'))
    if vul_type:
        query = query.filter(Vulnerability.vul_type.like(f'%{vul_type}%'))
    if manual_status:
        query = query.filter(Vulnerability.manual_is_vulnerable == manual_status)
    if ai_status:
        query = query.filter(Vulnerability.ai_is_vulnerable == ai_status)
    
    pagination = query.order_by(Vulnerability.scan_time.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    
    return jsonify({
        'vulnerabilities': [v.to_dict() for v in pagination.items],
        'total': pagination.total,
        'pages': pagination.pages,
        'current_page': page
    })

@app.route('/api/vulnerabilities/<int:vul_id>', methods=['GET'])
def api_vulnerability_detail(vul_id):
    """获取漏洞详情"""
    vul = Vulnerability.query.get_or_404(vul_id)
    return jsonify(vul.to_dict())

@app.route('/api/vulnerabilities/<int:vul_id>', methods=['PUT'])
def api_update_vulnerability(vul_id):
    """更新漏洞信息"""
    vul = Vulnerability.query.get_or_404(vul_id)
    data = request.json
    
    if 'manual_is_vulnerable' in data:
        vul.manual_is_vulnerable = data['manual_is_vulnerable']
    if 'notes' in data:
        vul.notes = data['notes']
    
    db.session.commit()
    return jsonify({'success': True, 'message': '更新成功'})

@app.route('/api/projects', methods=['GET'])
def api_projects():
    """获取所有项目列表"""
    projects = db.session.query(Vulnerability.project_name).distinct().all()
    return jsonify([p[0] for p in projects])

@app.route('/api/vul_types', methods=['GET'])
def api_vul_types():
    """获取所有漏洞类型列表"""
    types = db.session.query(Vulnerability.vul_type).distinct().all()
    return jsonify([t[0] for t in types])

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
        
    app.run(debug=True, host='0.0.0.0', port=4455)

