# Easy-SAST Web UI

基于 Flask 的漏洞扫描 Web 平台。

## 功能特性

1. **漏洞扫描**
   - 支持 Git 仓库链接扫描
   - 支持上传压缩包扫描
   - 实时显示扫描进度

2. **漏洞列表**
   - 展示所有扫描结果
   - 支持多条件筛选
   - 分页显示

3. **漏洞详情**
   - 查看完整的调用链信息
   - AI 分析结果展示
   - 人工判断和备注功能

4. **数据持久化**
   - 使用 SQLite 数据库存储
   - 支持人工判断和备注的更新

## 安装和运行

1. 安装依赖：
```bash
pip install -r requirements.txt
```

2. 运行应用：
```bash
python app.py
```

3. 访问应用：
打开浏览器访问 http://localhost:5000

## 配置说明

在 `app.py` 中需要配置以下路径：
- `CODEQL_PATH`: CodeQL 可执行文件路径
- `PROJECT_PATH`: 项目存储路径
- `DATABASE_PATH`: CodeQL 数据库路径
- `QUERY_BASE_PATH`: 查询规则基础路径
- `CSV_RULES_FILE`: 规则 CSV 文件路径

## 注意事项

- 确保 CodeQL 已正确安装和配置
- 确保有足够的磁盘空间存储扫描结果
- 扫描大型项目可能需要较长时间

