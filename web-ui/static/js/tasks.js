$(document).ready(function() {
    loadTasks();
    
    // 刷新按钮
    $('#refreshBtn').click(function() {
        loadTasks();
    });
    
    // 自动刷新（每5秒）
    setInterval(function() {
        loadTasks();
    }, 5000);
});

function loadTasks() {
    $.ajax({
        url: '/api/tasks',
        type: 'GET',
        success: function(tasks) {
            renderTasks(tasks);
        },
        error: function() {
            $('#tasksTableBody').html('<tr><td colspan="4" class="text-center text-danger">加载失败</td></tr>');
        }
    });
}

function renderTasks(tasks) {
    const tbody = $('#tasksTableBody');
    
    if (tasks.length === 0) {
        tbody.html('<tr><td colspan="6" class="text-center">暂无扫描任务</td></tr>');
        return;
    }

    let html = '';
    tasks.forEach(function(task) {
        const statusBadge = getStatusBadge(task.status);
        const startTime = task.start_time || 'N/A';
        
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
        
        html += `
            <tr>
                <td>${escapeHtml(task.project_name)}</td>
                <td>${statusBadge}</td>
                <td>${escapeHtml(task.progress)}</td>
                <td>
                    <div class="progress" style="height: 25px;">
                        <div class="progress-bar ${progressBarClass} ${task.status === 'running' ? 'progress-bar-striped progress-bar-animated' : ''}" 
                             role="progressbar" 
                             style="width: ${progressPercent}%" 
                             aria-valuenow="${progressPercent}" 
                             aria-valuemin="0" 
                             aria-valuemax="100">
                            ${progressPercent}%
                        </div>
                    </div>
                </td>
                <td>${startTime}</td>
                <td>
                    <a href="/tasks/${encodeURIComponent(task.project_name)}" 
                       class="btn btn-sm btn-info me-1">
                        <i class="bi bi-info-circle"></i> 查看详情
                    </a>
                    <a href="/vulnerabilities?project_name=${encodeURIComponent(task.project_name)}" 
                       class="btn btn-sm btn-primary ${task.status === 'completed' ? '' : 'disabled'}">
                        <i class="bi bi-list-ul"></i> 漏洞列表
                    </a>
                </td>
            </tr>
        `;
    });
    
    tbody.html(html);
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

