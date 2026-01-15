$(document).ready(function() {
    // 切换扫描方式
    $('input[name="scanType"]').change(function() {
        if ($(this).val() === 'git') {
            $('#gitConfig').show();
            $('#uploadConfig').hide();
            $('#gitUrl').prop('required', true);
            $('#uploadFile').prop('required', false);
        } else {
            $('#gitConfig').hide();
            $('#uploadConfig').show();
            $('#gitUrl').prop('required', false);
            $('#uploadFile').prop('required', true);
        }
    });

    // 提交扫描表单
    $('#scanForm').submit(function(e) {
        e.preventDefault();
        
        const projectName = $('#projectName').val();
        const scanType = $('input[name="scanType"]:checked').val();
        
        if (!projectName) {
            alert('请输入项目名称');
            return;
        }

        const formData = new FormData();
        formData.append('type', scanType);
        formData.append('project_name', projectName);

        if (scanType === 'git') {
            const gitUrl = $('#gitUrl').val();
            if (!gitUrl) {
                alert('请输入 Git 仓库地址');
                return;
            }
            formData.append('git_url', gitUrl);
        } else {
            const file = $('#uploadFile')[0].files[0];
            if (!file) {
                alert('请选择要上传的文件');
                return;
            }
            formData.append('file', file);
        }

        // 显示加载状态
        $('#scanBtn').prop('disabled', true).html('<span class="spinner-border spinner-border-sm"></span> 提交中...');

        // 发送请求
        $.ajax({
            url: '/api/scan',
            type: 'POST',
            data: formData,
            processData: false,
            contentType: false,
            success: function(response) {
                if (response.success) {
                    $('#scanStatusCard').show();
                    $('#statusProjectName').text(response.project_name);
                    $('#scanBtn').prop('disabled', false).html('<i class="bi bi-play-circle"></i> 开始扫描');
                    
                    // 开始轮询扫描状态
                    pollScanStatus(response.project_name);
                } else {
                    alert('扫描启动失败: ' + response.message);
                    $('#scanBtn').prop('disabled', false).html('<i class="bi bi-play-circle"></i> 开始扫描');
                }
            },
            error: function(xhr) {
                const errorMsg = xhr.responseJSON ? xhr.responseJSON.message : '请求失败';
                alert('扫描启动失败: ' + errorMsg);
                $('#scanBtn').prop('disabled', false).html('<i class="bi bi-play-circle"></i> 开始扫描');
            }
        });
    });

    // 轮询扫描状态
    function pollScanStatus(projectName) {
        const statusInterval = setInterval(function() {
            $.ajax({
                url: '/api/scan/status/' + projectName,
                type: 'GET',
                success: function(response) {
                    $('#progressText').text(response.progress);
                    
                    if (response.status === 'completed') {
                        clearInterval(statusInterval);
                        $('#statusBadge').removeClass('bg-primary').addClass('bg-success').text('已完成');
                        $('#viewResultsBtn').show();
                        $('#progressBar').removeClass('progress-bar-animated');
                    } else if (response.status === 'failed') {
                        clearInterval(statusInterval);
                        $('#statusBadge').removeClass('bg-primary').addClass('bg-danger').text('失败');
                        $('#progressBar').removeClass('progress-bar-animated');
                    } else {
                        $('#statusBadge').text('运行中');
                    }
                },
                error: function() {
                    clearInterval(statusInterval);
                    $('#statusBadge').removeClass('bg-primary').addClass('bg-danger').text('状态获取失败');
                }
            });
        }, 3000); // 每3秒查询一次
    }
});

