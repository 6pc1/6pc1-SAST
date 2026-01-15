const projectName = window.location.pathname.split('/').pop();
let refreshInterval = null;
let isModalOpen = false; // 标记模态框是否打开
let isRefreshing = false; // 标记是否正在刷新，防止重复刷新

$(document).ready(function() {
    // 页面加载时先清理可能残留的状态
    cleanupModal();
    
    loadTaskDetail();
    
    // 如果任务正在运行，每3秒自动刷新一次
    startAutoRefresh();
    
    // 监听模态框的打开和关闭事件
    const modalElement = document.getElementById('vulDetailModal');
    
    if (modalElement) {
        modalElement.addEventListener('show.bs.modal', function() {
            isModalOpen = true;
            stopAutoRefresh(); // 模态框打开时停止自动刷新
        });
        
        modalElement.addEventListener('shown.bs.modal', function() {
            // 模态框完全显示后，确保可以交互
            $(modalElement).css('pointer-events', 'auto');
        });
        
        modalElement.addEventListener('hide.bs.modal', function() {
            // 模态框开始关闭时，准备清理
        });
        
        modalElement.addEventListener('hidden.bs.modal', function() {
            isModalOpen = false;
            
            // 立即清理，确保页面可以正常使用
            cleanupModal();
            
            // 延迟再次清理，确保所有状态都被清理
            setTimeout(function() {
                cleanupModal();
                
                // 清空模态框内容，避免下次打开时显示旧内容
                $('#vulDetailContent').html('<div class="text-center"><div class="spinner-border" role="status"></div></div>');
            }, 50);
            
            // 恢复自动刷新
            setTimeout(function() {
                startAutoRefresh();
            }, 100);
        });
    }
    
    // 监听点击事件，如果点击时页面被遮挡，强制清理
    $(document).on('click', function(e) {
        // 如果点击的不是模态框内部，且页面被遮挡，清理状态
        if (!$(e.target).closest('.modal').length && $('body').hasClass('modal-open') && !$('.modal.show').length) {
            cleanupModal();
        }
    });
});

// 页面卸载时清除定时器
$(window).on('beforeunload', function() {
    stopAutoRefresh();
    cleanupModal();
});

// 页面可见性变化时检查并清理
document.addEventListener('visibilitychange', function() {
    if (!document.hidden) {
        // 页面变为可见时，检查是否有残留状态
        setTimeout(function() {
            if (!isModalOpen && $('body').hasClass('modal-open')) {
                cleanupModal();
            }
        }, 100);
    }
});

function startAutoRefresh() {
    if (refreshInterval) {
        clearInterval(refreshInterval);
    }
    refreshInterval = setInterval(function() {
        if (!isModalOpen && !isRefreshing) {
            loadTaskDetail();
        }
    }, 3000);
}

function stopAutoRefresh() {
    if (refreshInterval) {
        clearInterval(refreshInterval);
        refreshInterval = null;
    }
}

// 清理模态框相关状态（强制清理所有残留状态）
function cleanupModal() {
    // 检查是否还有其他模态框正在显示
    const hasOpenModal = document.querySelector('.modal.show');
    
    // 如果没有打开的模态框，强制清理所有状态
    if (!hasOpenModal) {
        // 强制移除所有 backdrop（无论状态如何）
        $('.modal-backdrop').remove();
        
        // 恢复 body 样式
        const body = document.body;
        body.classList.remove('modal-open');
        body.style.overflow = '';
        body.style.paddingRight = '';
        
        // 确保我们的模态框元素也恢复
        const modalElement = document.getElementById('vulDetailModal');
        if (modalElement) {
            modalElement.classList.remove('show');
            modalElement.style.display = 'none';
            modalElement.setAttribute('aria-hidden', 'true');
            modalElement.removeAttribute('aria-modal');
            modalElement.removeAttribute('role');
        }
    } else {
        // 如果有打开的模态框，只清理不属于当前模态框的 backdrop
        // 但这种情况不应该发生，因为一次只应该有一个模态框
        const modalElement = document.getElementById('vulDetailModal');
        if (modalElement && !modalElement.classList.contains('show')) {
            // 如果我们的模态框没有显示，但 body 有 modal-open，可能是残留状态
            const body = document.body;
            if (body.classList.contains('modal-open') && !document.querySelector('.modal.show')) {
                $('.modal-backdrop').remove();
                body.classList.remove('modal-open');
                body.style.overflow = '';
                body.style.paddingRight = '';
            }
        }
    }
}

function loadTaskDetail() {
    if (isRefreshing) {
        return; // 如果正在刷新，跳过本次刷新
    }
    
    isRefreshing = true;
    
    $.ajax({
        url: '/api/tasks/' + projectName,
        type: 'GET',
        success: function(response) {
            isRefreshing = false;
            
            if (response.success) {
                // 只在模态框未打开时更新页面内容
                if (!isModalOpen) {
                    renderTaskInfo(response.task);
                    renderVulTypeStats(response.vul_type_stats);
                    renderVulnerabilities(response.vulnerabilities);
                    updateStats(response);
                }
                
                // 如果任务已完成或失败，停止自动刷新
                if (response.task.status === 'completed' || response.task.status === 'failed') {
                    stopAutoRefresh();
                }
            } else {
                if (!isModalOpen) {
                    $('#taskInfo').html('<div class="alert alert-danger">加载失败: ' + response.message + '</div>');
                }
            }
        },
        error: function() {
            isRefreshing = false;
            if (!isModalOpen) {
                $('#taskInfo').html('<div class="alert alert-danger">加载失败</div>');
            }
        }
    });
}

function renderTaskInfo(task) {
    const statusBadge = getStatusBadge(task.status);
    const duration = calculateDuration(task.start_time, task.end_time);
    
    // 计算进度百分比
    let progressPercent = 0;
    let progressBarClass = 'bg-primary';
    if (task.status === 'completed') {
        progressPercent = 100;
        progressBarClass = 'bg-success';
    } else if (task.status === 'failed') {
        progressPercent = 0;
        progressBarClass = 'bg-danger';
    } else if (task.total_rules && task.total_rules > 0) {
        progressPercent = Math.round((task.completed_rules / task.total_rules) * 100);
    }
    
    const html = `
        <div class="row">
            <div class="col-md-6">
                <p><strong>项目名称：</strong>${escapeHtml(task.project_name)}</p>
                <p><strong>扫描方式：</strong>${task.scan_type === 'git' ? '<i class="bi bi-git"></i> Git 仓库' : '<i class="bi bi-upload"></i> 文件上传'}</p>
                <p><strong>来源：</strong>${escapeHtml(task.source || 'N/A')}</p>
                <p><strong>状态：</strong>${statusBadge}</p>
            </div>
            <div class="col-md-6">
                <p><strong>开始时间：</strong>${task.start_time}</p>
                <p><strong>结束时间：</strong>${task.end_time || '进行中...'}</p>
                <p><strong>持续时间：</strong>${duration}</p>
                <p><strong>进度：</strong>${escapeHtml(task.progress)}</p>
            </div>
        </div>
        <div class="row mt-3">
            <div class="col-12">
                <label class="form-label"><strong>扫描进度：</strong></label>
                <div class="progress" style="height: 30px;">
                    <div class="progress-bar ${progressBarClass} ${task.status === 'running' ? 'progress-bar-striped progress-bar-animated' : ''}" 
                         role="progressbar" 
                         style="width: ${progressPercent}%" 
                         aria-valuenow="${progressPercent}" 
                         aria-valuemin="0" 
                         aria-valuemax="100">
                        ${progressPercent}% (${task.completed_rules || 0}/${task.total_rules || 0})
                    </div>
                </div>
            </div>
        </div>
    `;
    
    $('#taskInfo').html(html);
}

function renderVulTypeStats(stats) {
    if (!stats || Object.keys(stats).length === 0) {
        $('#vulTypeStats').html('<p class="text-muted">暂无漏洞类型统计</p>');
        return;
    }
    
    let html = '<div class="row">';
    for (const [vulType, count] of Object.entries(stats)) {
        html += `
            <div class="col-md-3 mb-3">
                <div class="card">
                    <div class="card-body text-center">
                        <h4 class="text-primary">${count}</h4>
                        <p class="text-muted mb-0">${escapeHtml(vulType)}</p>
                    </div>
                </div>
            </div>
        `;
    }
    html += '</div>';
    
    $('#vulTypeStats').html(html);
}

function renderVulnerabilities(vulnerabilities) {
    const tbody = $('#vulTableBody');
    
    if (!vulnerabilities || vulnerabilities.length === 0) {
        tbody.html('<tr><td colspan="6" class="text-center">该任务未发现漏洞</td></tr>');
        return;
    }

    let html = '';
    vulnerabilities.forEach(function(vul) {
        // 确保所有字段都有值，避免显示 undefined 或 null
        const vulId = vul.id || '';
        const vulType = vul.vul_type || '未知类型';
        const scanTime = vul.scan_time || 'N/A';
        const aiStatus = vul.ai_is_vulnerable || '未知';
        const manualStatus = vul.manual_is_vulnerable || '待定';
        
        const aiBadge = getBadgeClass(aiStatus);
        const manualBadge = getBadgeClass(manualStatus);
        
        html += `
            <tr>
                <td>${vulId}</td>
                <td>${escapeHtml(vulType)}</td>
                <td>${scanTime}</td>
                <td><span class="badge ${aiBadge}">${aiStatus}</span></td>
                <td><span class="badge ${manualBadge}">${manualStatus}</span></td>
                <td>
                    <button class="btn btn-sm btn-primary view-detail-btn" data-id="${vulId}">
                        <i class="bi bi-eye"></i> 查看详情
                    </button>
                </td>
            </tr>
        `;
    });
    
    tbody.html(html);
}

// 查看漏洞详情（在当前页面显示模态框）
$(document).on('click', '.view-detail-btn', function() {
    const vulId = $(this).data('id');
    loadVulnerabilityDetailInModal(vulId);
});

// 在当前页面加载漏洞详情到模态框
function loadVulnerabilityDetailInModal(vulId) {
    // 停止自动刷新
    stopAutoRefresh();
    
    // 直接打开模态框（openVulDetailModal 会处理已打开的情况）
    openVulDetailModal(vulId);
}

function openVulDetailModal(vulId) {
    const modalElement = document.getElementById('vulDetailModal');
    
    // 如果模态框正在显示，先关闭它
    if (modalElement.classList.contains('show')) {
        const existingModal = bootstrap.Modal.getInstance(modalElement);
        if (existingModal) {
            existingModal.hide();
            // 等待关闭后再打开新的
            $(modalElement).one('hidden.bs.modal', function() {
                openVulDetailModal(vulId);
            });
            return;
        }
    }
    
    // 获取或创建模态框实例
    let modal = bootstrap.Modal.getInstance(modalElement);
    if (!modal) {
        // 创建新的模态框实例，确保 backdrop 启用
        modal = new bootstrap.Modal(modalElement, {
            backdrop: true,  // 启用背景遮罩
            keyboard: true,  // 允许 ESC 键关闭
            focus: true      // 自动聚焦
        });
    } else {
        // 如果已有实例，确保配置正确
        // Bootstrap 5 的 Modal 实例创建后无法修改配置，所以如果需要修改，需要重新创建
    }
    
    // 重置内容
    $('#vulDetailContent').html('<div class="text-center"><div class="spinner-border" role="status"></div></div>');
    $('#saveVulBtn').prop('disabled', false).text('保存'); // 重置保存按钮
    
    // 显示模态框（这会自动创建 backdrop）
    try {
        modal.show();
    } catch (e) {
        console.error('打开模态框失败:', e);
        // 如果失败，尝试重新创建实例
        if (modal && typeof modal.dispose === 'function') {
            modal.dispose();
        }
        modal = new bootstrap.Modal(modalElement, {
            backdrop: true,
            keyboard: true,
            focus: true
        });
        modal.show();
    }

    // 加载漏洞详情
    $.ajax({
        url: '/api/vulnerabilities/' + vulId,
        type: 'GET',
        success: function(vul) {
            // 使用 vulnerabilities.js 中的函数来渲染详情
            if (typeof renderVulnerabilityDetail === 'function') {
                renderVulnerabilityDetail(vul);
            } else {
                // 如果函数不存在，直接显示简单信息
                $('#vulDetailContent').html('<div class="alert alert-danger">无法加载详情</div>');
            }
        },
        error: function() {
            $('#vulDetailContent').html('<div class="alert alert-danger">加载失败</div>');
        }
    });
}

// 保存漏洞信息（与漏洞列表页面保持同步）
// 使用 off 先解绑，再绑定，避免重复绑定
$(document).off('click', '#saveVulBtn.task-detail-save').on('click', '#saveVulBtn.task-detail-save', function(e) {
    e.stopPropagation(); // 阻止事件冒泡
    e.preventDefault(); // 阻止默认行为
    
    const vulId = $('#vulId').val();
    const manualIsVulnerable = $('#manualIsVulnerable').val();
    const notes = $('#notes').val();

    if (!vulId) {
        alert('无效的漏洞ID');
        return false;
    }

    // 禁用按钮，防止重复提交
    const $btn = $(this);
    $btn.prop('disabled', true).text('保存中...');

    $.ajax({
        url: '/api/vulnerabilities/' + vulId,
        type: 'PUT',
        contentType: 'application/json',
        data: JSON.stringify({
            manual_is_vulnerable: manualIsVulnerable,
            notes: notes
        }),
        success: function(response) {
            $btn.prop('disabled', false).text('保存');
            
            if (response.success) {
                alert('保存成功');
                
                // 关闭模态框
                const modalElement = document.getElementById('vulDetailModal');
                const modal = bootstrap.Modal.getInstance(modalElement);
                if (modal) {
                    modal.hide();
                }
                
                // 立即清理状态
                cleanupModal();
                
                // 等待模态框完全关闭后再清理和刷新
                setTimeout(function() {
                    cleanupModal();
                    // 刷新页面
                    loadTaskDetail();
                }, 300);
            } else {
                alert('保存失败: ' + response.message);
            }
        },
        error: function() {
            $btn.prop('disabled', false).text('保存');
            alert('保存失败');
        }
    });
    
    return false;
});

function updateStats(response) {
    $('#totalVulCount').text(response.total_vulnerabilities);
    $('#totalRules').text(response.task.total_rules);
    $('#completedRules').text(response.task.completed_rules);
}

function calculateDuration(startTime, endTime) {
    if (!startTime) return 'N/A';
    
    const start = new Date(startTime);
    const end = endTime ? new Date(endTime) : new Date();
    const diff = Math.floor((end - start) / 1000); // 秒
    
    if (diff < 60) {
        return diff + ' 秒';
    } else if (diff < 3600) {
        return Math.floor(diff / 60) + ' 分钟';
    } else {
        const hours = Math.floor(diff / 3600);
        const minutes = Math.floor((diff % 3600) / 60);
        return hours + ' 小时 ' + minutes + ' 分钟';
    }
}

function getStatusBadge(status) {
    if (status === 'completed') {
        return '<span class="badge bg-success">已完成</span>';
    } else if (status === 'running') {
        return '<span class="badge bg-primary">运行中</span>';
    } else if (status === 'failed') {
        return '<span class="badge bg-danger">失败</span>';
    } else {
        return '<span class="badge bg-secondary">未知</span>';
    }
}

function getBadgeClass(status) {
    if (status === '是') return 'bg-danger';
    if (status === '否') return 'bg-success';
    return 'bg-secondary';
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
