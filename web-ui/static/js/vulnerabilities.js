let currentPage = 1;
let currentFilters = {};

$(document).ready(function() {
    // 加载漏洞类型列表
    loadVulTypes();
    
    // 检查 URL 参数，如果有 vul_id，直接打开详情
    const urlParams = new URLSearchParams(window.location.search);
    const vulId = urlParams.get('vul_id');
    if (vulId) {
        setTimeout(function() {
            loadVulnerabilityDetail(parseInt(vulId));
        }, 500);
    }
    
    // 加载漏洞列表
    loadVulnerabilities();

    // 筛选按钮
    $('#filterBtn').click(function() {
        currentPage = 1;
        currentFilters = {
            project_name: $('#filterProject').val(),
            vul_type: $('#filterVulType').val(),
            manual_status: $('#filterManualStatus').val(),
            ai_status: $('#filterAiStatus').val()
        };
        loadVulnerabilities();
    });

    // 查看详情
    $(document).on('click', '.view-detail-btn', function() {
        const vulId = $(this).data('id');
        loadVulnerabilityDetail(vulId);
    });
});

function loadVulTypes() {
    $.ajax({
        url: '/api/vul_types',
        type: 'GET',
        success: function(types) {
            const select = $('#filterVulType');
            types.forEach(function(type) {
                select.append($('<option></option>').val(type).text(type));
            });
        }
    });
}

function loadVulnerabilities(page = 1) {
    const params = {
        page: page,
        per_page: 20,
        ...currentFilters
    };

    $.ajax({
        url: '/api/vulnerabilities',
        type: 'GET',
        data: params,
        success: function(response) {
            renderTable(response.vulnerabilities);
            renderPagination(response);
            $('#totalCount').text(`共 ${response.total} 条`);
            currentPage = page;
        },
        error: function() {
            $('#vulTableBody').html('<tr><td colspan="7" class="text-center text-danger">加载失败</td></tr>');
        }
    });
}

function renderTable(vulnerabilities) {
    const tbody = $('#vulTableBody');
    
    if (vulnerabilities.length === 0) {
        tbody.html('<tr><td colspan="7" class="text-center">暂无数据</td></tr>');
        return;
    }

    let html = '';
    vulnerabilities.forEach(function(vul) {
        const aiBadge = getBadgeClass(vul.ai_is_vulnerable);
        const manualBadge = getBadgeClass(vul.manual_is_vulnerable);
        
        html += `
            <tr>
                <td>${vul.id}</td>
                <td>${escapeHtml(vul.project_name)}</td>
                <td>${escapeHtml(vul.vul_type)}</td>
                <td>${vul.scan_time}</td>
                <td><span class="badge ${aiBadge}">${vul.ai_is_vulnerable || '未知'}</span></td>
                <td><span class="badge ${manualBadge}">${vul.manual_is_vulnerable || '待定'}</span></td>
                <td>
                    <button class="btn btn-sm btn-primary view-detail-btn" data-id="${vul.id}">
                        <i class="bi bi-eye"></i> 查看详情
                    </button>
                </td>
            </tr>
        `;
    });
    
    tbody.html(html);
}

function renderPagination(response) {
    const pagination = $('#pagination');
    pagination.empty();

    if (response.pages <= 1) {
        return;
    }

    // 上一页
    const prevDisabled = currentPage === 1 ? 'disabled' : '';
    pagination.append(`
        <li class="page-item ${prevDisabled}">
            <a class="page-link" href="#" onclick="loadVulnerabilities(${currentPage - 1}); return false;">上一页</a>
        </li>
    `);

    // 页码
    for (let i = 1; i <= response.pages; i++) {
        if (i === 1 || i === response.pages || (i >= currentPage - 2 && i <= currentPage + 2)) {
            const active = i === currentPage ? 'active' : '';
            pagination.append(`
                <li class="page-item ${active}">
                    <a class="page-link" href="#" onclick="loadVulnerabilities(${i}); return false;">${i}</a>
                </li>
            `);
        } else if (i === currentPage - 3 || i === currentPage + 3) {
            pagination.append('<li class="page-item disabled"><span class="page-link">...</span></li>');
        }
    }

    // 下一页
    const nextDisabled = currentPage === response.pages ? 'disabled' : '';
    pagination.append(`
        <li class="page-item ${nextDisabled}">
            <a class="page-link" href="#" onclick="loadVulnerabilities(${currentPage + 1}); return false;">下一页</a>
        </li>
    `);
}

function loadVulnerabilityDetail(vulId) {
    const modal = new bootstrap.Modal(document.getElementById('vulDetailModal'));
    modal.show();

    $('#vulDetailContent').html('<div class="text-center"><div class="spinner-border" role="status"></div></div>');

    $.ajax({
        url: '/api/vulnerabilities/' + vulId,
        type: 'GET',
        success: function(vul) {
            renderVulnerabilityDetail(vul);
        },
        error: function() {
            $('#vulDetailContent').html('<div class="alert alert-danger">加载失败</div>');
        }
    });
}

function renderVulnerabilityDetail(vul) {
    let callChain = '';
    try {
        const callChainData = JSON.parse(vul.call_chain);
        callChain = renderCallChain(callChainData);
    } catch (e) {
        callChain = '<pre>' + escapeHtml(vul.call_chain) + '</pre>';
    }

    const html = `
        <form id="vulDetailForm">
            <input type="hidden" id="vulId" value="${vul.id}">
            
            <div class="vul-detail-section">
                <h6><i class="bi bi-info-circle"></i> 基本信息</h6>
                <p><strong>项目名称：</strong>${escapeHtml(vul.project_name)}</p>
                <p><strong>漏洞类型：</strong>${escapeHtml(vul.vul_type)}</p>
                <p><strong>扫描时间：</strong>${vul.scan_time}</p>
                <p><strong>文件路径：</strong>${escapeHtml(vul.file_path || 'N/A')}</p>
                <p><strong>代码行号：</strong>${vul.line_number || 'N/A'}</p>
            </div>

            ${callChain}

            <div class="vul-detail-section">
                <h6><i class="bi bi-robot"></i> AI 分析结果</h6>
                ${parseAIAnalysis(vul.ai_analysis, vul.ai_is_vulnerable)}
            </div>

            <div class="vul-detail-section">
                <h6><i class="bi bi-person-check"></i> 人工判断</h6>
                <div class="mb-3">
                    <label class="form-label">是否真实漏洞：</label>
                    <select class="form-select" id="manualIsVulnerable">
                        <option value="待定" ${vul.manual_is_vulnerable === '待定' ? 'selected' : ''}>待定</option>
                        <option value="是" ${vul.manual_is_vulnerable === '是' ? 'selected' : ''}>是</option>
                        <option value="否" ${vul.manual_is_vulnerable === '否' ? 'selected' : ''}>否</option>
                    </select>
                </div>
                <div class="mb-3">
                    <label class="form-label">备注：</label>
                    <textarea class="form-control" id="notes" rows="4">${escapeHtml(vul.notes || '')}</textarea>
                </div>
            </div>
        </form>
    `;

    $('#vulDetailContent').html(html);
    
    // 高亮代码（延迟执行，确保 DOM 已更新）
    setTimeout(function() {
        if (typeof Prism !== 'undefined') {
            Prism.highlightAll();
        }
    }, 100);
}

function renderCallChain(callChainData) {
    let html = '<div class="vul-detail-section">';
    html += '<h6><i class="bi bi-diagram-3"></i> 完整链路</h6>';
    
    if (callChainData.vul_flow && Array.isArray(callChainData.vul_flow)) {
        callChainData.vul_flow.forEach(function(location, index) {
            html += '<div class="call-chain-item mb-3">';
            html += '<div class="mb-2">';
            html += '<strong>相关文件：</strong>' + escapeHtml(location.相关文件) + '<br>';
            html += '<strong>传播参数：</strong>' + escapeHtml(location.传播参数 || 'N/A') + '<br>';
            if (location.代码行数) {
                html += '<strong>代码行数：</strong>' + location.代码行数 + '<br>';
            }
            html += '</div>';
            
            if (location.完整代码) {
                html += '<div class="code-block-wrapper">';
                html += '<pre><code class="language-java">' + escapeHtml(location.完整代码) + '</code></pre>';
                html += '</div>';
            } else if (location.代码片段) {
                html += '<div class="code-block-wrapper">';
                html += '<pre><code class="language-java">' + escapeHtml(location.代码片段) + '</code></pre>';
                html += '</div>';
            }
            html += '</div>';
        });
    } else {
        html += '<p class="text-muted">暂无调用链信息</p>';
    }
    
    html += '</div>';
    return html;
}

// 保存漏洞信息（只在漏洞列表页面使用）
$(document).on('click', '#saveVulBtn', function(e) {
    // 检查是否在任务详情页面，如果是则让 task_detail.js 处理
    if (window.location.pathname.startsWith('/tasks/')) {
        return; // 让 task_detail.js 处理
    }
    
    e.stopPropagation(); // 阻止事件冒泡
    
    const vulId = $('#vulId').val();
    const manualIsVulnerable = $('#manualIsVulnerable').val();
    const notes = $('#notes').val();

    if (!vulId) {
        alert('无效的漏洞ID');
        return;
    }

    $.ajax({
        url: '/api/vulnerabilities/' + vulId,
        type: 'PUT',
        contentType: 'application/json',
        data: JSON.stringify({
            manual_is_vulnerable: manualIsVulnerable,
            notes: notes
        }),
        success: function(response) {
            if (response.success) {
                alert('保存成功');
                const modal = bootstrap.Modal.getInstance(document.getElementById('vulDetailModal'));
                if (modal) {
                    modal.hide();
                }
                loadVulnerabilities(currentPage);
            } else {
                alert('保存失败: ' + response.message);
            }
        },
        error: function() {
            alert('保存失败');
        }
    });
});

function getBadgeClass(status) {
    if (status === '是') return 'bg-danger';
    if (status === '否') return 'bg-success';
    return 'bg-secondary';
}

function parseAIAnalysis(aiAnalysis, aiIsVulnerable) {
    if (!aiAnalysis) {
        return `
            <div class="alert alert-info">
                <i class="bi bi-info-circle"></i> 暂无 AI 分析结果
            </div>
        `;
    }
    
    // 解析 AI 返回结果，提取三个部分
    const analysis = aiAnalysis.trim();
    
    // 1. 提取判断结果（存在/不存在）
    let conclusion = '';
    let conclusionType = aiIsVulnerable || '未知';
    
    // 尝试从文本中提取结论
    const conclusionMatch = analysis.match(/(?:结论|判断|结果)[：:]\s*(存在|不存在|是|否)/i);
    if (conclusionMatch) {
        const matchText = conclusionMatch[1];
        if (matchText.includes('存在') || matchText === '是') {
            conclusionType = '是';
            conclusion = '存在真实的安全漏洞';
        } else if (matchText.includes('不存在') || matchText === '否') {
            conclusionType = '否';
            conclusion = '不存在真实的安全漏洞';
        }
    }
    
    // 如果没有匹配到，使用已有的判断
    if (!conclusion) {
        if (conclusionType === '是') {
            conclusion = '存在真实的安全漏洞';
        } else if (conclusionType === '否') {
            conclusion = '不存在真实的安全漏洞';
        } else {
            conclusion = '未知';
        }
    }
    
    // 2. 提取详细分析部分（去除结论和修复方案）
    let detailedAnalysis = analysis;
    let fixSolution = '';
    
    // 尝试分离修复方案部分
    const fixKeywords = ['修复建议', '修复方案', '修复方法', '解决方案', '建议', '修复'];
    let fixIndex = -1;
    for (const keyword of fixKeywords) {
        const index = analysis.indexOf(keyword);
        if (index !== -1 && (fixIndex === -1 || index < fixIndex)) {
            fixIndex = index;
        }
    }
    
    if (fixIndex !== -1) {
        detailedAnalysis = analysis.substring(0, fixIndex).trim();
        fixSolution = analysis.substring(fixIndex).trim();
    }
    
    // 去除开头的结论部分
    const conclusionPattern = /^(?:结论|判断|结果)[：:]\s*(存在|不存在)[^。]*[。\n]/i;
    detailedAnalysis = detailedAnalysis.replace(conclusionPattern, '').trim();
    
    // 构建 HTML
    const badgeClass = conclusionType === '是' ? 'bg-danger' : (conclusionType === '否' ? 'bg-success' : 'bg-secondary');
    const badgeText = conclusionType === '是' ? '存在漏洞' : (conclusionType === '否' ? '不存在漏洞' : '未知');
    
    let html = `
        <div class="mb-4">
            <div class="d-flex align-items-center mb-3">
                <label class="form-label me-3 mb-0"><strong>AI 判断：</strong></label>
                <span class="badge ${badgeClass} fs-6">${badgeText}</span>
            </div>
            ${conclusion ? `<div class="alert alert-${conclusionType === '是' ? 'danger' : (conclusionType === '否' ? 'success' : 'info')} mb-3">
                <strong>结论：</strong>${escapeHtml(conclusion)}
            </div>` : ''}
        </div>
        
        <div class="mb-4">
            <h6 class="mb-3"><i class="bi bi-file-text"></i> 详细分析</h6>
            <div class="analysis-content">${formatAnalysisText(detailedAnalysis)}</div>
        </div>
    `;
    
    // 如果有修复方案，添加修复方案部分
    if (fixSolution) {
        html += `
            <div class="mb-4">
                <h6 class="mb-3"><i class="bi bi-tools"></i> 修复方案</h6>
                <div class="fix-solution-content">${formatAnalysisText(fixSolution)}</div>
            </div>
        `;
    }
    
    return html;
}

function formatAnalysisText(text) {
    if (!text) return '<p class="text-muted">暂无内容</p>';
    
    let formatted = text;
    
    // 1. 先处理代码块（保留原样，稍后转义）
    const codeBlocks = [];
    formatted = formatted.replace(/```java\n([\s\S]*?)```/g, function(match, code) {
        const id = 'CODE_BLOCK_' + codeBlocks.length;
        codeBlocks.push({id: id, code: code.trim()});
        return id;
    });
    
    // 2. 处理行内代码（保留原样）
    const inlineCodes = [];
    formatted = formatted.replace(/`([^`\n]+)`/g, function(match, code) {
        const id = 'INLINE_CODE_' + inlineCodes.length;
        inlineCodes.push({id: id, code: code});
        return id;
    });
    
    // 3. 转义 HTML 特殊字符
    formatted = escapeHtml(formatted);
    
    // 4. 恢复代码块
    codeBlocks.forEach(function(item) {
        formatted = formatted.replace(item.id, '<pre><code class="language-java">' + escapeHtml(item.code) + '</code></pre>');
    });
    
    // 5. 恢复行内代码
    inlineCodes.forEach(function(item) {
        formatted = formatted.replace(item.id, '<code class="language-java">' + escapeHtml(item.code) + '</code>');
    });
    
    // 6. 处理加粗文本（**text**）
    formatted = formatted.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
    
    // 7. 处理标题（### title）
    formatted = formatted.replace(/###\s*(.+?)(?:\n|$)/g, '<h6 class="mt-3 mb-2">$1</h6>');
    
    // 8. 处理列表项（以 * 或 - 开头，且不在代码块中）
    const lines = formatted.split('\n');
    let inList = false;
    let listItems = [];
    let result = [];
    
    lines.forEach(function(line, index) {
        const listMatch = line.match(/^\s*[-*]\s+(.+)$/);
        if (listMatch) {
            if (!inList) {
                inList = true;
            }
            listItems.push('<li>' + listMatch[1] + '</li>');
        } else {
            if (inList && listItems.length > 0) {
                result.push('<ul class="mb-3">' + listItems.join('') + '</ul>');
                listItems = [];
                inList = false;
            }
            if (line.trim()) {
                result.push(line);
            }
        }
    });
    
    if (inList && listItems.length > 0) {
        result.push('<ul class="mb-3">' + listItems.join('') + '</ul>');
    }
    
    formatted = result.join('\n');
    
    // 9. 处理段落（空行分隔）
    const paragraphs = formatted.split(/\n\s*\n/);
    formatted = paragraphs.map(function(p) {
        p = p.trim();
        if (!p) return '';
        // 如果已经是 HTML 标签，直接返回
        if (p.startsWith('<')) return p;
        return '<p class="mb-2">' + p + '</p>';
    }).filter(function(p) { return p; }).join('');
    
    return formatted;
}

function escapeHtml(text) {
    if (!text) return '';
    const map = {
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#039;'
    };
    return text.toString().replace(/[&<>"']/g, m => map[m]);
}

