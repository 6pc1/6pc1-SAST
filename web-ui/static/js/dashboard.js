let trendChart = null;
let typeChart = null;
let taskChart = null;

$(document).ready(function() {
    loadDashboardData();
    
    // 每30秒自动刷新一次
    setInterval(function() {
        loadDashboardData();
    }, 30000);
});

function loadDashboardData() {
    $.ajax({
        url: '/api/dashboard/stats',
        type: 'GET',
        success: function(response) {
            if (response.success) {
                renderStats(response.stats);
                renderTrendChart(response.stats.trend);
                renderTypeChart(response.stats.vul_type_data);
                renderTaskChart(response.stats.task_stats);
                renderRecentProjects(response.stats.recent_projects);
            } else {
                console.error('加载数据失败');
            }
        },
        error: function() {
            console.error('加载数据失败');
        }
    });
}

function renderStats(stats) {
    $('#totalVulCount').text(stats.total_vul_count || 0);
    $('#aiYesCount').text(stats.ai_stats.yes || 0);
    $('#aiNoCount').text(stats.ai_stats.no || 0);
    $('#manualYesCount').text(stats.manual_stats.yes || 0);
    $('#manualNoCount').text(stats.manual_stats.no || 0);
    $('#manualPendingCount').text(stats.manual_stats.pending || 0);
    $('#projectCount').text(stats.project_count || 0);
    $('#totalTasks').text(stats.task_stats.total || 0);
}

function renderTrendChart(trendData) {
    const ctx = document.getElementById('trendChart');
    if (!ctx) return;
    
    if (trendChart) {
        trendChart.destroy();
    }
    
    trendChart = new Chart(ctx, {
        type: 'line',
        data: {
            labels: trendData.labels || [],
            datasets: [{
                label: '漏洞数量',
                data: trendData.counts || [],
                borderColor: 'rgb(75, 192, 192)',
                backgroundColor: 'rgba(75, 192, 192, 0.2)',
                tension: 0.1,
                fill: true
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: true,
            plugins: {
                legend: {
                    display: true,
                    position: 'top'
                }
            },
            scales: {
                y: {
                    beginAtZero: true,
                    ticks: {
                        stepSize: 1
                    }
                }
            }
        }
    });
}

function renderTypeChart(typeData) {
    const ctx = document.getElementById('typeChart');
    if (!ctx) return;
    
    if (typeChart) {
        typeChart.destroy();
    }
    
    const labels = typeData.map(item => item.type);
    const counts = typeData.map(item => item.count);
    
    // 生成颜色
    const colors = [
        'rgba(255, 99, 132, 0.8)',
        'rgba(54, 162, 235, 0.8)',
        'rgba(255, 206, 86, 0.8)',
        'rgba(75, 192, 192, 0.8)',
        'rgba(153, 102, 255, 0.8)',
        'rgba(255, 159, 64, 0.8)',
        'rgba(199, 199, 199, 0.8)',
        'rgba(83, 102, 255, 0.8)',
        'rgba(255, 99, 255, 0.8)',
        'rgba(99, 255, 132, 0.8)'
    ];
    
    typeChart = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: labels,
            datasets: [{
                data: counts,
                backgroundColor: colors.slice(0, labels.length),
                borderWidth: 2,
                borderColor: '#fff'
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: true,
            plugins: {
                legend: {
                    display: true,
                    position: 'right'
                }
            }
        }
    });
}

function renderTaskChart(taskStats) {
    const ctx = document.getElementById('taskChart');
    if (!ctx) return;
    
    if (taskChart) {
        taskChart.destroy();
    }
    
    taskChart = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: ['已完成', '运行中', '失败'],
            datasets: [{
                label: '任务数量',
                data: [
                    taskStats.completed || 0,
                    taskStats.running || 0,
                    taskStats.failed || 0
                ],
                backgroundColor: [
                    'rgba(40, 167, 69, 0.8)',
                    'rgba(0, 123, 255, 0.8)',
                    'rgba(220, 53, 69, 0.8)'
                ],
                borderColor: [
                    'rgba(40, 167, 69, 1)',
                    'rgba(0, 123, 255, 1)',
                    'rgba(220, 53, 69, 1)'
                ],
                borderWidth: 1
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: true,
            plugins: {
                legend: {
                    display: false
                }
            },
            scales: {
                y: {
                    beginAtZero: true,
                    ticks: {
                        stepSize: 1
                    }
                }
            }
        }
    });
}

function renderRecentProjects(projects) {
    const container = $('#recentProjects');
    
    if (!projects || projects.length === 0) {
        container.html('<p class="text-muted text-center">暂无扫描项目</p>');
        return;
    }
    
    let html = '<div class="list-group">';
    projects.forEach(function(project) {
        html += `
            <div class="list-group-item">
                <div class="d-flex w-100 justify-content-between align-items-center">
                    <div>
                        <h6 class="mb-1">${escapeHtml(project.project_name)}</h6>
                        <small class="text-muted">最后扫描: ${project.last_scan}</small>
                    </div>
                    <span class="badge bg-primary rounded-pill">${project.vul_count} 个漏洞</span>
                </div>
            </div>
        `;
    });
    html += '</div>';
    
    container.html(html);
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
