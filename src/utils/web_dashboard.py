# src/utils/web_dashboard.py
from flask import Flask, render_template_string, jsonify, request
from src.core.main import APISecuritySystem  # 导入主系统类
import threading
import time

# 全局变量：安全系统实例 & 访问记录
security_system = None
access_logs = []  # 存储访问记录（演示用）


def create_web_app():
    global security_system
    security_system = APISecuritySystem()  # 初始化安全系统

    app = Flask(__name__, template_folder="templates")  # 模板文件夹（可选）

    # ---------- 页面路由 ----------
    @app.route("/")
    def index():
        """展示首页：系统统计 + 测试表单 + 访问记录"""
        # 获取系统统计
        stats = security_system.get_system_stats()
        # 渲染HTML（内嵌模板，也可单独写HTML文件）
        return render_template_string(INDEX_HTML, stats=stats, logs=access_logs)

    # ---------- API路由：处理测试请求 ----------
    @app.route("/api/test", methods=["POST"])
    def test_request():
        """接收前端测试请求，调用安全系统处理"""
        data = request.json
        user_id = data.get("user_id")
        resource_path = data.get("resource_path")
        input_data = data.get("input_data")

        # 调用安全系统处理请求
        result = security_system.process_request(user_id, resource_path, input_data)

        # 记录访问日志（演示用）
        log_entry = {
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "user_id": user_id,
            "resource_path": resource_path,
            "allowed": result["allowed"],
            "reason": result["reason"]
        }
        access_logs.append(log_entry)
        if len(access_logs) > 20:  # 只保留最近20条
            access_logs.pop(0)

        return jsonify(result)

    # ---------- API路由：获取系统统计 ----------
    @app.route("/api/stats")
    def get_stats():
        """获取系统统计数据"""
        stats = security_system.get_system_stats()
        return jsonify(stats)

    return app


# ---------- 内嵌HTML模板（极简版） ----------
INDEX_HTML = """
<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <title>ABAC安全系统 - 展示界面</title>
    <style>
        body { font-family: Arial; margin: 20px; }
        .card { border: 1px solid #ddd; padding: 15px; margin: 10px 0; border-radius: 5px; }
        .btn { background: #4CAF50; color: white; padding: 8px 16px; border: none; cursor: pointer; }
        .log-item { border-bottom: 1px dashed #eee; padding: 5px 0; }
        .allowed { color: green; }
        .denied { color: red; }
    </style>
</head>
<body>
    <h1>ABAC API安全系统 - 展示界面</h1>

    <!-- 系统统计卡片 -->
    <div class="card">
        <h3>系统统计</h3>
        <div>用户数量: {{ stats.total_users }}</div>
        <div>资源数量: {{ stats.total_resources }}</div>
        <div>ABAC策略数: {{ stats.abac_policies }}</div>
        <div>SQL检测规则数: {{ stats.sql_patterns.total_patterns }}</div>
    </div>

    <!-- 测试表单 -->
    <div class="card">
        <h3>测试API请求</h3>
        <form id="testForm">
            <label>用户ID: </label><input type="text" name="user_id" required>
            <label>资源路径: </label><input type="text" name="resource_path" required>
            <label>输入数据: </label><textarea name="input_data" rows="3" required></textarea>
            <button type="submit" class="btn">提交测试</button>
        </form>
        <div id="testResult" style="margin-top: 10px;"></div>
    </div>

    <!-- 访问记录 -->
    <div class="card">
        <h3>最近访问记录</h3>
        {% for log in logs %}
        <div class="log-item">
            <span>{{ log.timestamp }}</span> - 
            <span>用户: {{ log.user_id }}</span> - 
            <span>资源: {{ log.resource_path }}</span> - 
            <span class="{{ 'allowed' if log.allowed else 'denied' }}">
                {{ '✅ 允许' if log.allowed else '❌ 拒绝' }}
            </span> - 
            <span>原因: {{ log.reason }}</span>
        </div>
        {% endfor %}
    </div>

    <script>
        // 表单提交：调用后端API
        document.getElementById("testForm").addEventListener("submit", async (e) => {
            e.preventDefault();
            const formData = new FormaDat(e.target);
            const data = {
                user_id: formData.get("user_id"),
                resource_path: formData.get("resource_path"),         
       input_data: formData.get("input_data")
            };

            const response = await fetch("/api/test", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(data)
            });
            const result = await response.json();

            // 展示结果
            const resultDiv = document.getElementById("testResult");
            resultDiv.innerHTML = `
                <h4>测试结果：</h4>
                允许访问？<strong>${result.allowed ? '✅ 是' : '❌ 否'}</strong>
                原因：${result.reason}
                详细检查：${JSON.stringify(result.checks, null, 2)}
            `;
        });
    </script>
</body>
</html>
"""


def run_web_app():
    """启动Web服务（在独立线程中运行，避免阻塞主程序）"""
    app = create_web_app()
    app.run(host="127.0.0.1", port=5000, debug=False, use_reloader=False)