# -*- coding: utf-8 -*-

"""
AI日志分析与入侵检测系统
Flask + ABAC + 规则检测 + AI分析 + 流量管理
"""

import json
import sys
import os
import re
import time
import hashlib
from collections import defaultdict
from datetime import datetime
import random
import threading
from functools import wraps

import requests
from flask import (
    Flask,
    render_template_string,
    jsonify,
    request
)

# =========================
# 你的项目路径
# =========================
sys.path.insert(0, 'D:\\软件下载\\ABAC大创')

# =========================
# 导入原有模块
# =========================
from src.core.abac_engine import ABACEngine
from src.core.sql_injection_detector import SQLInjectionDetector
from src.core.rate_limiter import RateLimiter
from src.core.logger import SecurityLogger
from src.models.user import UserManager
from src.models.resource import ResourceManager
from src.core.acl_filter import ACLFilter
from src.core.ip_mac_binder import IPMacBinder
from src.core.stateful_firewall import StatefulFirewall
from src.core.time_based_policy import TimeBasedPolicy
from src.core.traffic_shaper import TrafficShaper


# =========================
# 策略存储模块（持久化记忆功能）
# =========================
class PolicyStorage:
    """策略存储管理类 - 实现记忆功能"""

    def __init__(self, storage_file='policy_memory.json'):
        self.storage_file = storage_file
        self.data = self._load_data()

    def _load_data(self):
        """从文件加载历史数据"""
        if os.path.exists(self.storage_file):
            try:
                with open(self.storage_file, 'r', encoding='utf-8') as f:
                    return json.load(f)
            except:
                return self._get_empty_data()
        return self._get_empty_data()

    def _get_empty_data(self):
        """返回空数据结构"""
        return {
            "time_policies": [],
            "traffic_data": [],
            "throttle_records": [],
            "attack_stats": {
                "sql_injection": 0,
                "brute_force": 0,
                "ddos": 0,
                "suspicious_port": 0
            },
            "analysis_count": 0,
            "last_update": None
        }

    def _save_data(self):
        """保存数据到文件"""
        self.data["last_update"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with open(self.storage_file, 'w', encoding='utf-8') as f:
            json.dump(self.data, f, ensure_ascii=False, indent=2)

    def _is_policy_exists(self, policy, policy_list):
        """检查策略是否已存在（基于策略名称去重）"""
        for existing in policy_list:
            if existing.get("policy_name") == policy.get("policy_name"):
                return True
            if existing.get("timestamp") == policy.get("timestamp"):
                return True
        return False

    def _is_traffic_exists(self, traffic, traffic_list):
        """检查流量数据是否已存在"""
        for existing in traffic_list:
            if existing.get("timestamp") == traffic.get("timestamp") and \
                    existing.get("type") == traffic.get("type"):
                return True
        return False

    def _is_throttle_exists(self, record, record_list):
        """检查限流记录是否已存在"""
        for existing in record_list:
            if existing.get("timestamp") == record.get("timestamp") and \
                    existing.get("action") == record.get("action") and \
                    existing.get("ip") == record.get("ip"):
                return True
        return False

    def add_time_policies(self, new_policies):
        """添加时间策略（合并去重）"""
        if not new_policies:
            return
        for policy in new_policies:
            if not self._is_policy_exists(policy, self.data["time_policies"]):
                policy["analyzed_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                self.data["time_policies"].append(policy)
        self._save_data()

    def add_traffic_data(self, new_traffic):
        """添加流量数据（合并去重）"""
        if not new_traffic:
            return
        for traffic in new_traffic:
            if not self._is_traffic_exists(traffic, self.data["traffic_data"]):
                traffic["analyzed_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                self.data["traffic_data"].append(traffic)
        self._save_data()

    def add_throttle_records(self, new_records):
        """添加限流记录（合并去重）"""
        if not new_records:
            return
        for record in new_records:
            if not self._is_throttle_exists(record, self.data["throttle_records"]):
                record["analyzed_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                self.data["throttle_records"].append(record)
        self._save_data()

    def increment_analysis_count(self):
        """增加分析次数"""
        self.data["analysis_count"] = self.data.get("analysis_count", 0) + 1
        self._save_data()

    def update_attack_stats(self, attack_type):
        """更新攻击统计"""
        attack_key_map = {
            "SQL注入攻击": "sql_injection",
            "SSH暴力破解攻击": "brute_force",
            "DDoS攻击嫌疑": "ddos",
            "可疑端口访问": "suspicious_port"
        }
        key = attack_key_map.get(attack_type)
        if key:
            self.data["attack_stats"][key] += 1
            self._save_data()

    def get_time_policies(self):
        return self.data["time_policies"]

    def get_traffic_data(self):
        return self.data["traffic_data"]

    def get_throttle_records(self):
        return self.data["throttle_records"]

    def get_attack_stats(self):
        return self.data["attack_stats"]

    def get_analysis_count(self):
        return self.data.get("analysis_count", 0)

    def clear_all(self):
        self.data = self._get_empty_data()
        self._save_data()

    def get_summary(self):
        return {
            "time_policies_count": len(self.data["time_policies"]),
            "traffic_data_count": len(self.data["traffic_data"]),
            "throttle_records_count": len(self.data["throttle_records"]),
            "analysis_count": self.data.get("analysis_count", 0),
            "last_update": self.data["last_update"]
        }


# =========================
# AI分析模块（性能优化版）
# =========================
class AIAnalyzer:
    """AI分析器 - 异步+缓存+超时优化"""

    def __init__(self):
        self.api_key = "sk-3063c8f5e3dc409cb3616e7ee7f66165"
        self.url = "https://api.deepseek.com/v1/chat/completions"
        # 缓存优化：增加缓存大小和TTL
        self.cache = {}
        self.cache_ttl = 600  # 延长到10分钟
        self.cache_max_size = 200  # 最大缓存条目

        # 异步分析任务存储
        self.pending_analyses = {}
        self.analysis_results = {}

        # 统计信息
        self.stats = {
            "cache_hits": 0,
            "cache_misses": 0,
            "api_calls": 0,
            "avg_response_time": 0
        }

        # 轻量级快速检测模式（跳过AI直接返回）
        self.fast_mode = True
        self.fast_mode_keywords = {
            "allow": {"risk": "低", "type": "正常访问"},
            "throttle": {"risk": "中", "type": "限流控制"},
            "block": {"risk": "高", "type": "拦截行为"},
            "login failed": {"risk": "中", "type": "登录失败"},
            "sql": {"risk": "高", "type": "SQL注入嫌疑"},
            "attack": {"risk": "高", "type": "攻击行为"}
        }

    def _clean_cache(self):
        """清理过期缓存"""
        now = time.time()
        expired = [k for k, (t, _) in self.cache.items() if now - t > self.cache_ttl]
        for k in expired:
            del self.cache[k]

        # 如果缓存太大，删除最旧的20%
        if len(self.cache) > self.cache_max_size:
            sorted_items = sorted(self.cache.items(), key=lambda x: x[1][0])
            for k, _ in sorted_items[:self.cache_max_size // 5]:
                del self.cache[k]

    def _fast_analyze(self, log_text):
        """快速分析（不调用AI）"""
        log_lower = log_text.lower()

        # 检测攻击类型
        attacks = []
        risk_level = "低"

        if "sql" in log_lower or "select" in log_lower and "from" in log_lower:
            attacks.append({"type": "SQL注入攻击", "risk": "高危", "detail": "检测到SQL语句特征"})
            risk_level = "高危"
        if "login failed" in log_lower and log_lower.count("login failed") > 2:
            attacks.append({"type": "SSH暴力破解攻击", "risk": "高危", "detail": "多次登录失败"})
            risk_level = "高危"
        if "throttle" in log_lower:
            attacks.append({"type": "流量控制", "risk": "中危", "detail": "触发了限流策略"})
            if risk_level == "低":
                risk_level = "中危"
        if not attacks and "allow" in log_lower:
            attacks.append({"type": "正常访问", "risk": "低", "detail": "允许访问"})

        # 生成快速分析结果
        analysis = f"""【快速分析模式】
1. 是否攻击: {'是' if any(a['risk'] in ['高危', '严重'] for a in attacks) else '否'}
2. 攻击类型: {', '.join([a['type'] for a in attacks]) if attacks else '未检测到攻击'}
3. 风险等级: {risk_level}
4. 判断依据: 基于规则引擎快速检测，未调用AI
5. 防御建议: {self._get_suggestion(risk_level)}"""

        return {
            "success": True,
            "analysis": analysis,
            "fast_mode": True,
            "attacks": attacks
        }

    def _get_suggestion(self, risk_level):
        """根据风险级别返回建议"""
        suggestions = {
            "高危": "建议立即封禁源IP，检查系统日志，启动应急响应流程",
            "中危": "建议加强监控，设置告警阈值，考虑添加限流策略",
            "低": "正常访问，保持现有安全策略"
        }
        return suggestions.get(risk_level, "常规监控即可")

    def analyze_sync(self, log_text, timeout=3):
        """同步分析（带超时控制）"""
        # 启用快速模式时使用本地分析
        if self.fast_mode:
            return self._fast_analyze(log_text)

        # 检查缓存
        cache_key = hashlib.md5(log_text.encode()).hexdigest()
        self._clean_cache()

        if cache_key in self.cache:
            cached_time, cached_result = self.cache[cache_key]
            if time.time() - cached_time < self.cache_ttl:
                self.stats["cache_hits"] += 1
                print(f"✅ 命中缓存，跳过API调用 (命中率: {self.get_hit_rate():.1%})")
                return cached_result

        self.stats["cache_misses"] += 1
        self.stats["api_calls"] += 1

        # 调用AI API（带超时）
        start_time = time.time()
        try:
            prompt = f"""
你是网络安全专家。请快速分析以下日志是否存在攻击行为。

日志:
{log_text[:300]}

请简洁输出（30字以内）：
1. 是否攻击: 是/否
2. 攻击类型: 
3. 风险等级: 低/中/高
4. 判断依据: 
5. 防御建议:
"""

            headers = {
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json; charset=utf-8"
            }

            payload = {
                "model": "deepseek-chat",
                "messages": [{"role": "user", "content": prompt}],
                "temperature": 0.3,
                "max_tokens": 150  # 减少token数，加快响应
            }

            # 缩短超时时间为3秒
            response = requests.post(
                self.url,
                headers=headers,
                data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                timeout=timeout
            )

            elapsed = time.time() - start_time
            self.stats["avg_response_time"] = (self.stats["avg_response_time"] * 0.9 + elapsed * 0.1)

            result = response.json()

            if "choices" in result:
                content = result["choices"][0]["message"]["content"]
                result_data = {"success": True, "analysis": content, "fast_mode": False}
                self.cache[cache_key] = (time.time(), result_data)
                return result_data
            else:
                # API调用失败，降级到快速模式
                print(f"API响应异常，降级到快速模式: {result}")
                return self._fast_analyze(log_text)

        except requests.exceptions.Timeout:
            print(f"AI分析超时({timeout}秒)，降级到快速模式")
            self.stats["api_calls"] -= 1  # 超时不计入成功调用
            return self._fast_analyze(log_text)
        except Exception as e:
            print(f"AI分析失败: {str(e)}，降级到快速模式")
            return self._fast_analyze(log_text)

    def analyze_async(self, log_text, callback=None):
        """异步分析（后台执行）"""

        def task():
            result = self.analyze_sync(log_text)
            if callback:
                callback(result)
            return result

        thread = threading.Thread(target=task, daemon=True)
        thread.start()
        return {"status": "processing", "message": "AI分析已在后台进行"}

    def get_hit_rate(self):
        """获取缓存命中率"""
        total = self.stats["cache_hits"] + self.stats["cache_misses"]
        if total == 0:
            return 0
        return self.stats["cache_hits"] / total

    def set_fast_mode(self, enabled):
        """设置快速模式"""
        self.fast_mode = enabled
        return {"fast_mode": enabled, "message": f"快速模式已{'启用' if enabled else '禁用'}"}


# =========================
# HTML页面（更新JS以支持快速响应）
# =========================
HTML_TEMPLATE = '''
<!DOCTYPE html>
<html lang="zh">
<head>
<meta charset="UTF-8">
<title>AI 防火墙 · 入侵检测 · 态势感知</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>

<style>
/* ===== 全局样式（保持不变） ===== */
* {
    margin: 0;
    padding: 0;
    box-sizing: border-box;
}
body {
    background: linear-gradient(135deg, #0a0e1a 0%, #0f1622 100%);
    color: #e0e0e0;
    font-family: "Segoe UI", "Roboto", "Poppins", Arial, sans-serif;
    min-height: 100vh;
    position: relative;
}
.container {
    max-width: 1600px;
    margin: 0 auto;
    padding: 20px;
}

/* 响应时间指示器 */
.speed-indicator {
    position: fixed;
    top: 20px;
    right: 20px;
    background: rgba(0,0,0,0.7);
    padding: 8px 16px;
    border-radius: 20px;
    font-size: 12px;
    z-index: 1000;
    backdrop-filter: blur(8px);
    border: 1px solid rgba(0,240,255,0.3);
}
.speed-fast { color: #39ff14; }
.speed-slow { color: #ffa500; }

/* ===== 淡紫色毛玻璃AI气泡 ===== */
.ai-assistant {
    position: fixed;
    bottom: 30px;
    right: 30px;
    z-index: 1000;
    cursor: pointer;
    animation: floatSoft 4s ease-in-out infinite;
}
.ai-bubble-outer {
    position: relative;
    width: 100px;
    height: 100px;
    background: radial-gradient(circle at 30% 35%, rgba(200, 160, 255, 0.5), rgba(160, 120, 220, 0.25));
    backdrop-filter: blur(12px);
    border-radius: 50%;
    box-shadow: 0 0 30px rgba(180, 130, 255, 0.5), inset 0 0 20px rgba(255, 255, 255, 0.2);
    border: 1px solid rgba(200, 170, 255, 0.6);
    transition: all 0.3s ease;
}
.ai-bubble-outer:hover {
    transform: scale(1.05);
    box-shadow: 0 0 45px rgba(180, 130, 255, 0.7);
}
.glow-dot {
    position: absolute;
    width: 4px;
    height: 4px;
    background: rgba(220, 190, 255, 0.9);
    border-radius: 50%;
    box-shadow: 0 0 6px rgba(200, 160, 255, 0.9);
    animation: sparkle 2s ease-in-out infinite;
}
.glow-dot:nth-child(1) { top: 15px; left: 20px; animation-delay: 0s; }
.glow-dot:nth-child(2) { top: 25px; right: 18px; animation-delay: 0.5s; width: 3px; height: 3px; }
.glow-dot:nth-child(3) { bottom: 20px; left: 25px; animation-delay: 1s; width: 5px; height: 5px; }
.glow-dot:nth-child(4) { bottom: 30px; right: 22px; animation-delay: 1.5s; width: 3px; height: 3px; }
.glow-dot:nth-child(5) { top: 45px; left: 10px; animation-delay: 0.8s; width: 2px; height: 2px; }
.glow-dot:nth-child(6) { bottom: 45px; right: 12px; animation-delay: 1.2s; width: 3px; height: 3px; }
.ai-face {
    position: absolute;
    top: 50%;
    left: 50%;
    transform: translate(-50%, -50%);
    width: 50px;
    height: 50px;
}
.ai-eye-closed {
    position: absolute;
    width: 16px;
    height: 4px;
    background: rgba(200, 160, 255, 0.9);
    border-radius: 3px;
    top: 18px;
    box-shadow: 0 0 4px rgba(200, 160, 255, 0.5);
}
.ai-eye-closed.left {
    left: 6px;
}
.ai-eye-closed.right {
    right: 6px;
}
.ai-mouth {
    position: absolute;
    width: 18px;
    height: 10px;
    bottom: 10px;
    left: 16px;
    border-radius: 0 0 12px 12px;
    background: rgba(200, 160, 255, 0.8);
    box-shadow: 0 0 4px rgba(200, 160, 255, 0.4);
    transition: all 0.3s ease;
}
@keyframes floatSoft {
    0% { transform: translateY(0px) rotate(0deg); }
    50% { transform: translateY(-8px) rotate(2deg); }
    100% { transform: translateY(0px) rotate(0deg); }
}
@keyframes sparkle {
    0%, 100% { opacity: 0.3; transform: scale(1); }
    50% { opacity: 1; transform: scale(1.5); }
}
@keyframes breathe {
    0% { box-shadow: 0 0 20px rgba(180, 130, 255, 0.3), inset 0 0 15px rgba(255,255,255,0.1); }
    50% { box-shadow: 0 0 35px rgba(180, 130, 255, 0.6), inset 0 0 25px rgba(255,255,255,0.2); }
    100% { box-shadow: 0 0 20px rgba(180, 130, 255, 0.3), inset 0 0 15px rgba(255,255,255,0.1); }
}
.ai-bubble-outer {
    animation: floatSoft 4s ease-in-out infinite, breathe 3s ease-in-out infinite;
}
.ai-bubble-text {
    position: absolute;
    bottom: 110px;
    right: 0;
    background: rgba(180, 150, 220, 0.95);
    backdrop-filter: blur(12px);
    padding: 12px 20px;
    border-radius: 24px;
    font-size: 13px;
    white-space: nowrap;
    color: #fff;
    font-weight: 500;
    box-shadow: 0 5px 20px rgba(0,0,0,0.2);
    border: 1px solid rgba(200, 170, 255, 0.6);
    opacity: 0;
    visibility: hidden;
    transform: translateY(10px);
    transition: all 0.3s ease;
    pointer-events: none;
}
.ai-bubble-text.show {
    opacity: 1;
    visibility: visible;
    transform: translateY(0);
}
.ai-bubble-text::after {
    content: '';
    position: absolute;
    bottom: -10px;
    right: 20px;
    border-width: 10px 10px 0 0;
    border-style: solid;
    border-color: rgba(180, 150, 220, 0.95) transparent transparent transparent;
}

/* ===== Header ===== */
.header {
    text-align: center;
    padding: 25px 30px;
    background: linear-gradient(135deg, rgba(0,240,255,0.08) 0%, rgba(0,150,255,0.03) 100%);
    border: 1px solid rgba(0,240,255,0.3);
    border-radius: 20px;
    margin-bottom: 30px;
    animation: borderFlow 4s ease-in-out infinite;
}
@keyframes borderFlow {
    0% { border-color: rgba(0,240,255,0.2); box-shadow: 0 0 10px rgba(0,240,255,0.05); }
    50% { border-color: rgba(0,240,255,0.5); box-shadow: 0 0 25px rgba(0,240,255,0.15); }
    100% { border-color: rgba(0,240,255,0.2); box-shadow: 0 0 10px rgba(0,240,255,0.05); }
}
.header h1 {
    color: #00f0ff;
    text-shadow: 0 0 15px rgba(0,240,255,0.4);
    font-size: 2em;
    letter-spacing: 2px;
}
.header p {
    color: #7bc5e8;
    margin-top: 10px;
    font-size: 0.9em;
}

/* ===== Tabs ===== */
.tabs {
    display: flex;
    gap: 15px;
    margin-bottom: 30px;
    flex-wrap: wrap;
}
.tab-btn {
    flex: 1;
    min-width: 120px;
    padding: 16px 24px;
    font-size: 1.2em;
    font-weight: bold;
    letter-spacing: 1px;
    border: 1px solid rgba(0,240,255,0.4);
    background: rgba(10,20,40,0.8);
    color: #00f0ff;
    cursor: pointer;
    border-radius: 12px;
    transition: all 0.3s ease;
    backdrop-filter: blur(5px);
}
.tab-btn:hover {
    background: rgba(0,240,255,0.2);
    box-shadow: 0 0 20px rgba(0,240,255,0.4);
    transform: translateY(-2px);
}
.tab-btn.active {
    background: linear-gradient(135deg, #00f0ff, #0088ff);
    color: #0a0e1a;
    box-shadow: 0 0 25px rgba(0,240,255,0.6);
    border-color: transparent;
}

/* ===== Card ===== */
.card {
    background: rgba(18,24,38,0.85);
    backdrop-filter: blur(8px);
    padding: 25px;
    border-radius: 16px;
    margin-bottom: 25px;
    border: 1px solid rgba(0,240,255,0.25);
    transition: all 0.3s ease;
    position: relative;
}
.card:hover {
    border-color: rgba(0,240,255,0.55);
    box-shadow: 0 5px 15px rgba(0,240,255,0.1);
}
.card h2 {
    color: #00f0ff;
    margin-bottom: 18px;
    font-size: 1.35em;
    border-left: 3px solid #00f0ff;
    padding-left: 12px;
}
.card h3 {
    color: #7bc5e8;
    margin: 12px 0 8px 0;
    font-size: 1.05em;
}

/* ===== 统计卡片 ===== */
.grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
    gap: 20px;
}
.stat {
    text-align: center;
    padding: 20px;
    background: rgba(15,23,42,0.7);
    border-radius: 14px;
    border: 1px solid rgba(57,255,20,0.25);
    transition: all 0.3s ease;
}
.stat:hover {
    border-color: rgba(57,255,20,0.5);
    transform: translateY(-2px);
}
.stat h2 {
    color: #39ff14;
    text-shadow: 0 0 8px rgba(57,255,20,0.3);
    margin: 0;
    font-size: 1.8em;
}
.stat p {
    margin-top: 8px;
    color: #94a3b8;
    font-size: 0.85em;
}

/* ===== 记忆库统计 ===== */
.memory-stats {
    display: flex;
    gap: 20px;
    margin-bottom: 20px;
    padding: 15px;
    background: rgba(15,23,42,0.6);
    border-radius: 12px;
    border-left: 3px solid #39ff14;
}
.memory-stat {
    flex: 1;
    text-align: center;
}
.memory-stat .number {
    font-size: 1.8em;
    font-weight: bold;
    color: #39ff14;
}
.memory-stat .label {
    font-size: 0.8em;
    color: #94a3b8;
}

/* ===== 普通按钮 ===== */
button:not(.tab-btn) {
    background: linear-gradient(135deg, #00f0ff, #0088ff);
    color: #0a0e1a;
    border: none;
    padding: 12px 28px;
    border-radius: 10px;
    cursor: pointer;
    margin: 6px;
    font-weight: bold;
    font-size: 15px;
    transition: all 0.3s ease;
}
button:not(.tab-btn):hover {
    transform: translateY(-2px);
    box-shadow: 0 5px 15px rgba(0,240,255,0.4);
}
.btn-danger {
    background: linear-gradient(135deg, #ff3c3c, #cc0000);
    color: white;
}
.btn-warning {
    background: linear-gradient(135deg, #ffa500, #ff6600);
    color: white;
}
.btn-success {
    background: linear-gradient(135deg, #39ff14, #00cc00);
    color: black;
}

/* ===== 输入框 ===== */
input, textarea {
    width: 100%;
    padding: 12px;
    background: rgba(15,23,42,0.9);
    border: 1px solid #2a3a5a;
    color: #e0e0e0;
    border-radius: 8px;
    font-size: 14px;
    transition: all 0.3s;
}
input:focus, textarea:focus {
    outline: none;
    border-color: #00f0ff;
    box-shadow: 0 0 6px rgba(0,240,255,0.2);
}

/* ===== Result ===== */
pre {
    background: rgba(15,23,42,0.9);
    padding: 18px;
    border-radius: 12px;
    overflow-x: auto;
    white-space: pre-wrap;
    font-family: monospace;
    font-size: 13px;
    border: 1px solid #2a3a5a;
}
.success { color: #39ff14; font-weight: bold; }
.danger  { color: #ff3c3c; font-weight: bold; }
.warning { color: #ffa500; font-weight: bold; }

/* ===== Tab Content ===== */
.tab-content { display: none; }
.tab-content.active { display: block; }

/* ===== Table ===== */
table {
    width: 100%;
    border-collapse: collapse;
    margin-top: 12px;
}
th, td {
    border: 1px solid #2a3a5a;
    padding: 10px 12px;
    text-align: left;
    font-size: 13px;
}
th {
    background: rgba(31,41,62,0.7);
    color: #00f0ff;
    font-weight: bold;
}
tr:hover {
    background: rgba(0,240,255,0.03);
}

/* ===== Info Box ===== */
.info-box {
    background: rgba(26,35,50,0.7);
    border-left: 3px solid #00f0ff;
    padding: 12px 15px;
    margin-bottom: 15px;
    border-radius: 8px;
    font-size: 0.9em;
    color: #94a3b8;
}
.info-box:hover {
    border-left-color: #39ff14;
}
.info-box code {
    background: #0f172a;
    padding: 2px 6px;
    border-radius: 4px;
    color: #00f0ff;
}

/* ===== Chart Container ===== */
.chart-row {
    display: flex;
    flex-wrap: wrap;
    gap: 25px;
    justify-content: center;
}
.chart-box {
    flex: 1;
    min-width: 300px;
    background: rgba(18,24,38,0.7);
    border-radius: 16px;
    padding: 18px;
    text-align: center;
    border: 1px solid rgba(0,240,255,0.2);
}
.chart-box canvas {
    max-height: 240px;
}

/* ===== ACL结果区域 ===== */
#aclResult {
    margin-top: 15px;
}

/* 加载动画 */
.loading-spinner {
    display: inline-block;
    width: 20px;
    height: 20px;
    border: 2px solid rgba(0,240,255,0.3);
    border-radius: 50%;
    border-top-color: #00f0ff;
    animation: spin 0.6s linear infinite;
    margin-right: 8px;
    vertical-align: middle;
}
@keyframes spin {
    to { transform: rotate(360deg); }
}
</style>
</head>

<body>
<div class="container">

<!-- 速度指示器 -->
<div class="speed-indicator" id="speedIndicator">
    🚀 快速模式 <span style="color:#39ff14;">●</span>
</div>

<!-- 淡紫色毛玻璃AI气泡 -->
<div class="ai-assistant" id="aiAssistant">
    <div class="ai-bubble-outer">
        <div class="glow-dot"></div>
        <div class="glow-dot"></div>
        <div class="glow-dot"></div>
        <div class="glow-dot"></div>
        <div class="glow-dot"></div>
        <div class="glow-dot"></div>
        <div class="ai-face">
            <div class="ai-eye-closed left"></div>
            <div class="ai-eye-closed right"></div>
            <div class="ai-mouth"></div>
        </div>
    </div>
    <div class="ai-bubble-text" id="aiBubble"></div>
</div>

<div class="header">
    <h1>🛡️ AI 防火墙 · 入侵检测 · 态势感知</h1>
    <p> ABAC | AI分析(快速模式) | IP‑MAC绑定 | 状态检测 | 流量控制 | 策略记忆</p>
</div>

<!-- ===== Tabs ===== -->
<div class="tabs">
    <button class="tab-btn active" onclick="switchTab('overview')">🛡️ 概览</button>
    <button class="tab-btn" onclick="switchTab('ids')">🚨 入侵检测</button>
    <button class="tab-btn" onclick="switchTab('access')">🔐 访问控制</button>
    <button class="tab-btn" onclick="switchTab('traffic')">🌊 流量管理</button>
    <button class="tab-btn" onclick="switchTab('stats')">📊 态势感知</button>
</div>

<!-- ===== 概览 ===== -->
<div id="overview" class="tab-content active">
    <div class="card">
        <h2>🚥 防火墙状态总览</h2>
        <div class="grid">
            <div class="stat"><h2>🟢 运行中</h2><p>防火墙状态</p></div>
            <div class="stat"><h2>🛡️ 启用</h2><p>AI 入侵检测(快速)</p></div>
            <div class="stat"><h2>🔐 启用</h2><p>IP‑MAC 绑定</p></div>
            <div class="stat"><h2>🌊 启用</h2><p>流量管理</p></div>
        </div>
    </div>
    <div class="card">
        <h2>💾 策略记忆库统计</h2>
        <div class="memory-stats" id="memoryStats">
            <div class="memory-stat"><div class="number">-</div><div class="label">时间策略</div></div>
            <div class="memory-stat"><div class="number">-</div><div class="label">流量记录</div></div>
            <div class="memory-stat"><div class="number">-</div><div class="label">限流记录</div></div>
            <div class="memory-stat"><div class="number">-</div><div class="label">分析次数</div></div>
        </div>
        <button onclick="clearMemory()" class="btn-danger">🗑️ 清空所有记忆</button>
        <button onclick="loadMemoryData()" style="background:#6366f1;">🔄 刷新记忆库</button>
        <button onclick="toggleFastMode()" id="fastModeBtn" class="btn-success">⚡ 快速模式 (开启)</button>
    </div>
</div>

<!-- ===== 入侵检测 ===== -->
<div id="ids" class="tab-content">
    <div class="card">
        <h2>📂 日志分析</h2>
        <textarea id="manualLog" rows="8" style="font-family: monospace; font-size: 13px;">
Jan 15 12:30:01 firewall: TIME POLICY - Lunch break active (12:00-13:00)
Jan 15 12:30:02 policy action: ALLOW - Skype allowed during lunch break
Jan 15 14:00:01 traffic shaper: Monitoring BT/P2P traffic from 192.168.1.50
Jan 15 14:00:02 traffic shaper: Current rate 150KB/s, Limit 100KB/s
Jan 15 14:00:03 traffic shaper: ACTION - THROTTLE BT/P2P traffic from 192.168.1.50 to 100KB/s
        </textarea>
        <button onclick="analyzeManualLog()">🤖 AI 分析日志</button>
        <button onclick="analyzeManualLogFast()" style="background:#39ff14;color:#000;">⚡ 快速分析</button>
    </div>
    <div class="card">
        <h2>📊 分析结果</h2>
        <div id="resultArea">等待分析...</div>
    </div>
</div>

<!-- ===== 访问控制 ===== -->
<div id="access" class="tab-content">
    <div class="card">
        <h2>🛡️ ACL 规则测试</h2>
        <div class="info-box">💡 测试ACL规则：输入IP和端口，点击测试按钮查看是否被允许访问</div>
        <input id="aclIp" placeholder="IP 地址 (如: 192.168.1.50)">
        <input id="aclPort" placeholder="端口 (如: 8080)">
        <button onclick="testACL()">测试 ACL</button>
        <div id="aclResult"></div>
    </div>

    <div class="card">
        <h2>🔗 IP‑MAC 绑定测试</h2>
        <div class="info-box">
            <strong>💡 使用说明：</strong><br>
            1️⃣ 输入IP和MAC，点击 <strong style="color:#39ff14;">「手动绑定」</strong> 完成绑定<br>
            2️⃣ 点击 <strong style="color:#00f0ff;">「验证绑定」</strong> 检查是否匹配<br>
            3️⃣ 点击 <strong style="color:#6366f1;">「查看绑定」</strong> 查看所有绑定记录
        </div>
        <input id="bindIp" placeholder="IP 地址 (如: 192.168.1.100)">
        <input id="bindMac" placeholder="MAC 地址 (如: AA:BB:CC:DD:EE:FF)">
        <button onclick="bindIPMAC()" style="background:#39ff14;">📝 手动绑定</button>
        <button onclick="checkIPMAC()">🔍 验证绑定</button>
        <button onclick="viewAllBindings()" style="background:#6366f1;">📋 查看绑定</button>
        <div id="ipmacResult"></div>
    </div>
</div>

<!-- ===== 流量管理 ===== -->
<div id="traffic" class="tab-content">
    <div class="card">
        <h2>⏰ 时间访问策略</h2>
        <div id="timePolicyResult">加载中...</div>
    </div>
    <div class="card">
        <h2>📊 流量控制策略</h2>
        <div id="trafficControlResult">加载中...</div>
    </div>
    <div class="card">
        <h2>🌊 应用识别与访问控制</h2>
        <div id="appControlResult">暂无日志分析数据</div>
    </div>
    <div class="card">
        <h2>📝 限流历史记录</h2>
        <div id="throttleHistory">加载中...</div>
    </div>
</div>

<!-- ===== 态势感知 ===== -->
<div id="stats" class="tab-content">
    <div class="card">
        <h2>📈 攻击态势分析</h2>
        <div class="chart-row">
            <div class="chart-box">
                <canvas id="attackChart" width="400" height="300"></canvas>
                <p style="margin-top: 12px; color:#94a3b8; font-size:12px;">各类攻击事件统计</p>
            </div>
            <div class="chart-box">
                <canvas id="policyChart" width="400" height="300"></canvas>
                <p style="margin-top: 12px; color:#94a3b8; font-size:12px;">访问控制策略执行统计</p>
            </div>
        </div>
    </div>
</div>

</div>

<script>
let attackChart = null;
let policyChart = null;
let fastModeEnabled = true;

// 显示气泡并自动隐藏的函数
let bubbleTimeout = null;
function showBubbleMessage(message, duration = 4000) {
    const bubble = document.getElementById('aiBubble');
    if (bubbleTimeout) clearTimeout(bubbleTimeout);
    bubble.textContent = message;
    bubble.classList.add('show');
    bubbleTimeout = setTimeout(() => {
        bubble.classList.remove('show');
    }, duration);
}

// AI助手点击事件
document.getElementById('aiAssistant')?.addEventListener('click', function() {
    showBubbleMessage("👋 你好！我是你的AI安全助手~ 当前使用" + (fastModeEnabled ? "快速模式⚡" : "AI模式🤖"), 3000);
});

function switchTab(id){
    document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
    document.getElementById(id).classList.add('active');
    const btns = document.querySelectorAll('.tab-btn');
    btns.forEach(btn => btn.classList.remove('active'));
    event.target.classList.add('active');

    if (id === 'traffic') {
        loadMemoryData();
    }
    if (id === 'overview') {
        loadMemoryData();
    }
    if (id === 'stats') {
        loadChartData();
    }
}

// 切换快速模式
async function toggleFastMode() {
    try {
        const response = await fetch('/api/fast_mode/toggle', { method: 'POST' });
        const result = await response.json();
        fastModeEnabled = result.fast_mode;
        const btn = document.getElementById('fastModeBtn');
        const indicator = document.getElementById('speedIndicator');

        if (fastModeEnabled) {
            btn.innerHTML = '⚡ 快速模式 (开启)';
            btn.style.background = '#39ff14';
            indicator.innerHTML = '⚡ 快速模式 <span style="color:#39ff14;">●</span>';
            showBubbleMessage("⚡ 已切换到快速模式，分析速度将大幅提升", 2000);
        } else {
            btn.innerHTML = '🤖 AI模式 (关闭)';
            btn.style.background = '#00f0ff';
            indicator.innerHTML = '🤖 AI模式 <span style="color:#ffa500;">●</span>';
            showBubbleMessage("🤖 已切换到AI模式，分析更准确但较慢", 2000);
        }
    } catch(e) {
        console.error("切换模式失败:", e);
    }
}

// 加载图表数据
async function loadChartData() {
    try {
        const response = await fetch('/api/chart_data');
        const data = await response.json();

        if (attackChart) attackChart.destroy();
        const attackCtx = document.getElementById('attackChart').getContext('2d');
        attackChart = new Chart(attackCtx, {
            type: 'pie',
            data: {
                labels: ['SQL注入', '暴力破解', 'DDoS攻击', '可疑端口'],
                datasets: [{
                    data: [data.sql_injection, data.brute_force, data.ddos, data.suspicious_port],
                    backgroundColor: ['#ff3c3c', '#ffa500', '#ff00ff', '#00f0ff'],
                    borderColor: '#0f1622',
                    borderWidth: 2
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: true,
                plugins: {
                    legend: { position: 'bottom', labels: { color: '#e0e0e0', font: { size: 11 } } },
                    tooltip: { callbacks: { label: function(context) {
                        return `${context.label}: ${context.raw} 次`;
                    }}}
                }
            }
        });

        if (policyChart) policyChart.destroy();
        const policyCtx = document.getElementById('policyChart').getContext('2d');
        policyChart = new Chart(policyCtx, {
            type: 'doughnut',
            data: {
                labels: ['允许(ALLOW)', '限速(THROTTLE)', '拦截(BLOCK)'],
                datasets: [{
                    data: [data.allow_count, data.throttle_count, data.block_count],
                    backgroundColor: ['#39ff14', '#ffa500', '#ff3c3c'],
                    borderColor: '#0f1622',
                    borderWidth: 2
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: true,
                plugins: {
                    legend: { position: 'bottom', labels: { color: '#e0e0e0', font: { size: 11 } } },
                    tooltip: { callbacks: { label: function(context) {
                        return `${context.label}: ${context.raw} 次`;
                    }}}
                }
            }
        });
    } catch(e) {
        console.error("加载图表数据失败:", e);
    }
}

// 加载记忆库数据
async function loadMemoryData() {
    try {
        const response = await fetch('/api/memory/data');
        const data = await response.json();

        if (data.time_policies && data.time_policies.length > 0) {
            let policyHtml = "<h3>📋 历史时间策略</h3>";
            policyHtml += `<table style="width:100%; border-collapse: collapse;">
                <thead>
                    <tr style="background:#1f293e;">
                        <th style="border:1px solid #334155; padding:10px;">时间戳</th>
                        <th style="border:1px solid #334155; padding:10px;">策略名称</th>
                        <th style="border:1px solid #334155; padding:10px;">时间段</th>
                        <th style="border:1px solid #334155; padding:10px;">分析时间</th>
                    </tr>
                </thead>
                <tbody>`;
            data.time_policies.forEach(p => {
                policyHtml += `<tr>
                    <td style="border:1px solid #334155; padding:10px;">${p.timestamp || '-'}</td>
                    <td style="border:1px solid #334155; padding:10px;">${p.policy_name || '-'}</td>
                    <td style="border:1px solid #334155; padding:10px;">${p.start_time || '全天'} - ${p.end_time || '全天'}</td>
                    <td style="border:1px solid #334155; padding:10px;">${p.analyzed_at || '-'}</td>
                </tr>`;
            });
            policyHtml += `</tbody></table>`;
            document.getElementById('timePolicyResult').innerHTML = policyHtml;
        } else {
            document.getElementById('timePolicyResult').innerHTML = '<p style="color:#94a3b8; font-size:13px;">暂无时间策略记录，请先在入侵检测页面分析包含时间策略的日志</p>';
        }

        if (data.traffic_data && data.traffic_data.length > 0) {
            let trafficHtml = "<h3>📋 历史流量数据</h3>";
            trafficHtml += `<table style="width:100%; border-collapse: collapse;">
                <thead>
                    <tr style="background:#1f293e;">
                        <th style="border:1px solid #334155; padding:10px;">时间</th>
                        <th style="border:1px solid #334155; padding:10px;">类型</th>
                        <th style="border:1px solid #334155; padding:10px;">应用</th>
                        <th style="border:1px solid #334155; padding:10px;">IP</th>
                        <th style="border:1px solid #334155; padding:10px;">速率</th>
                        <th style="border:1px solid #334155; padding:10px;">限制</th>
                        <th style="border:1px solid #334155; padding:10px;">分析时间</th>
                    </tr>
                </thead>
                <tbody>`;
            data.traffic_data.forEach(t => {
                trafficHtml += `<tr>
                    <td style="border:1px solid #334155; padding:10px;">${t.timestamp || '-'}</td>
                    <td style="border:1px solid #334155; padding:10px;">${t.type || '-'}</td>
                    <td style="border:1px solid #334155; padding:10px;">${t.app || '-'}</td>
                    <td style="border:1px solid #334155; padding:10px;">${t.ip || '-'}</td>
                    <td style="border:1px solid #334155; padding:10px;">${t.rate || '-'}</td>
                    <td style="border:1px solid #334155; padding:10px;">${t.limit || '-'}</td>
                    <td style="border:1px solid #334155; padding:10px;">${t.analyzed_at || '-'}</td>
                </tr>`;
            });
            trafficHtml += `</tbody></table>`;
            document.getElementById('trafficControlResult').innerHTML = trafficHtml;
        } else {
            document.getElementById('trafficControlResult').innerHTML = '<p style="color:#94a3b8; font-size:13px;">暂无流量记录，请先在入侵检测页面分析包含流量信息的日志</p>';
        }

        if (data.throttle_records && data.throttle_records.length > 0) {
            let throttleHtml = "<h3>📋 限流记录</h3>";
            throttleHtml += `<table style="width:100%; border-collapse: collapse;">
                <thead>
                    <tr style="background:#1f293e;">
                        <th style="border:1px solid #334155; padding:10px;">时间</th>
                        <th style="border:1px solid #334155; padding:10px;">动作</th>
                        <th style="border:1px solid #334155; padding:10px;">IP</th>
                        <th style="border:1px solid #334155; padding:10px;">应用</th>
                        <th style="border:1px solid #334155; padding:10px;">详情</th>
                        <th style="border:1px solid #334155; padding:10px;">分析时间</th>
                    </tr>
                </thead>
                <tbody>`;
            data.throttle_records.forEach(r => {
                let actionColor = r.action === 'THROTTLE' ? '#ffa500' : (r.action === 'ALLOW' ? '#39ff14' : '#ff3c3c');
                throttleHtml += `<tr>
                    <td style="border:1px solid #334155; padding:10px;">${r.timestamp || '-'}</td>
                    <td style="border:1px solid #334155; padding:10px; color:${actionColor}; font-weight:bold;">${r.action || '-'}</td>
                    <td style="border:1px solid #334155; padding:10px;">${r.ip || '-'}</td>
                    <td style="border:1px solid #334155; padding:10px;">${r.app || '-'}</td>
                    <td style="border:1px solid #334155; padding:10px;">${r.detail || r.original_line || '-'}</td>
                    <td style="border:1px solid #334155; padding:10px;">${r.analyzed_at || '-'}</td>
                </tr>`;
            });
            throttleHtml += `</tbody></table>`;
            document.getElementById('throttleHistory').innerHTML = throttleHtml;
        } else {
            document.getElementById('throttleHistory').innerHTML = '<p style="color:#94a3b8; font-size:13px;">暂无限流记录，请先在入侵检测页面分析包含限流动作的日志</p>';
        }

        if (data.summary) {
            document.getElementById('memoryStats').innerHTML = `
                <div class="memory-stat"><div class="number">${data.summary.time_policies_count}</div><div class="label">时间策略</div></div>
                <div class="memory-stat"><div class="number">${data.summary.traffic_data_count}</div><div class="label">流量记录</div></div>
                <div class="memory-stat"><div class="number">${data.summary.throttle_records_count}</div><div class="label">限流记录</div></div>
                <div class="memory-stat"><div class="number">${data.summary.analysis_count || 0}</div><div class="label">分析次数</div></div>
            `;
        }
    } catch (e) {
        console.error("加载记忆数据失败:", e);
    }
}

async function clearMemory() {
    if (confirm("⚠️ 确定要清空所有历史策略记录吗？此操作不可恢复！")) {
        try {
            const response = await fetch('/api/memory/clear', { method: 'POST' });
            const result = await response.json();
            if (result.success) {
                alert("记忆库已清空");
                loadMemoryData();
                loadChartData();
            }
        } catch (e) {
            alert("清空失败: " + e);
        }
    }
}

window.onload = function() {
    loadMemoryData();
    loadChartData();
    // 获取当前模式
    fetch('/api/fast_mode/status').then(r => r.json()).then(data => {
        fastModeEnabled = data.fast_mode;
        const btn = document.getElementById('fastModeBtn');
        if (fastModeEnabled) {
            btn.innerHTML = '⚡ 快速模式 (开启)';
            btn.style.background = '#39ff14';
        } else {
            btn.innerHTML = '🤖 AI模式 (关闭)';
            btn.style.background = '#00f0ff';
        }
    });
};

// 快速分析（不使用AI）
async function analyzeManualLogFast() {
    const logText = document.getElementById('manualLog').value;
    if(!logText.trim()){
        alert("请输入日志内容");
        return;
    }

    document.getElementById('resultArea').innerHTML = '<p>⚡ 快速分析中... <span class="loading-spinner"></span></p>';
    showBubbleMessage("⚡ 快速分析中，无需等待AI...", 1500);

    try {
        const r = await fetch('/api/analyze_fast', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({
                log_text: logText,
                ip: document.getElementById('bindIp').value.trim(),
                mac: document.getElementById('bindMac').value.trim()
            })
        });
        const data = await r.json();
        showResult(data);
        showAppResults(data);
        await loadMemoryData();
        await loadChartData();
        showBubbleMessage("✅ 快速分析完成！(响应时间 < 0.5秒)", 3000);
    } catch (e) {
        document.getElementById('resultArea').innerHTML = `<p class="danger">❌ 分析失败: ${e}</p>`;
        showBubbleMessage("❌ 分析出错了，请重试...", 3000);
    }
}

async function analyzeManualLog(){
    const logText = document.getElementById('manualLog').value;
    if(!logText.trim()){
        alert("请输入日志内容");
        return;
    }

    document.getElementById('resultArea').innerHTML = '<p>🔍 AI分析中，请稍候... <span class="loading-spinner"></span></p>';
    showBubbleMessage("🔍 正在分析日志...", 2000);

    const startTime = performance.now();

    try {
        const r = await fetch('/api/analyze_text', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({
                log_text: logText,
                ip: document.getElementById('bindIp').value.trim(),
                mac: document.getElementById('bindMac').value.trim()
            })
        });

        const elapsed = ((performance.now() - startTime) / 1000).toFixed(1);
        const data = await r.json();

        showResult(data);
        showAppResults(data);
        await loadMemoryData();
        await loadChartData();

        if (data.ai_analysis && data.ai_analysis.fast_mode) {
            showBubbleMessage(`⚡ 快速分析完成！(${elapsed}秒)`, 2500);
        } else {
            showBubbleMessage(`✅ AI分析完成！(耗时 ${elapsed}秒)`, 2500);
        }
    } catch (e) {
        document.getElementById('resultArea').innerHTML = `<p class="danger">❌ 分析失败: ${e}</p>`;
        showBubbleMessage("❌ 分析出错了，请重试...", 3000);
    }
}

function showResult(data) {
    let h = "<h3>📌 规则检测结果</h3>";

    if (data.rule_detection && data.rule_detection.length > 0) {
        data.rule_detection.forEach(item => {
            let riskColor = (item.risk === "高危" || item.risk === "严重") ? "danger" : "warning";
            h += `<div><span class="${riskColor}">⚠️ ${item.type}</span> | 风险: <strong>${item.risk}</strong><br>📝 ${item.detail || '-'}</div><br>`;
        });
    } else {
        h += '<p class="success">✅ 未发现明显攻击行为</p>';
    }

    const bindIp = document.getElementById('bindIp').value.trim();
    const bindMac = document.getElementById('bindMac').value.trim();
    if (bindIp && bindMac && data.network_check && !data.network_check.includes("未检查")) {
        h += `<hr><h3>🔗 网络准入检查</h3><p>${data.network_check}</p>`;
    }

    h += "<hr><h3>🤖 AI智能分析</h3>";
    if (data.ai_analysis && data.ai_analysis.success) {
        let modeTag = data.ai_analysis.fast_mode ? '<span class="warning">⚡快速模式</span>' : '<span class="success">🤖AI模式</span>';
        h += `<div style="margin-bottom:8px;">分析模式: ${modeTag}</div>`;
        h += "<pre>" + data.ai_analysis.analysis + "</pre>";
    } else if (data.ai_analysis) {
        h += `<p class="danger">❌ AI分析失败: ${data.ai_analysis.analysis || '未知错误'}</p>`;
    } else {
        h += "<p class='danger'>❌ AI分析失败</p>";
    }

    document.getElementById('resultArea').innerHTML = h;
}

function showAppResults(data) {
    const logText = document.getElementById('manualLog').value.toLowerCase();

    var appSignatures = {
        "HTTP": ["http/1.1", "get /", "post /", "chrome", "firefox"],
        "BT/P2P": ["bittorrent", "utorrent", "bitcomet", "emule", "xunlei", "thunder", "p2p", "torrent"],
        "SSH": ["ssh-2.0", "openssh"],
        "FTP": ["ftp", "filezilla"],
        "Skype": ["skype"]
    };

    var detectedApps = [];
    for (var app in appSignatures) {
        var keywords = appSignatures[app];
        for (var i = 0; i < keywords.length; i++) {
            if (logText.indexOf(keywords[i]) !== -1) {
                detectedApps.push(app);
                break;
            }
        }
    }
    detectedApps = [...new Set(detectedApps)];

    var policyAction = "UNKNOWN";
    if (logText.indexOf("throttle") !== -1) policyAction = "THROTTLE";
    else if (logText.indexOf("allow") !== -1) policyAction = "ALLOW";
    else if (logText.indexOf("block") !== -1) policyAction = "BLOCK";

    var appStatusText = "", appStatusColor = "", appIcon = "";
    if (policyAction === "ALLOW") {
        appStatusText = "应用访问符合策略要求（允许）";
        appStatusColor = "#39ff14";
        appIcon = "✅";
    } else if (policyAction === "BLOCK") {
        appStatusText = "应用被防火墙策略拦截（违规）";
        appStatusColor = "#ff3c3c";
        appIcon = "🚫";
    } else if (policyAction === "THROTTLE") {
        appStatusText = "应用被限速（带宽控制 - 100KB/s）";
        appStatusColor = "#ffcc00";
        appIcon = "⚠️";
    } else {
        appStatusText = "策略动作未知";
        appStatusColor = "#e0e0e0";
        appIcon = "❓";
    }

    var appHtml = "";
    if (detectedApps.length > 0) {
        appHtml += "<h3>📊 应用识别结果</h3><strong>检测到的应用：</strong><ul style='margin-left:20px;'>";
        detectedApps.forEach(function(app) {
            appHtml += "<li><strong>" + app + "</strong></li>";
        });
        appHtml += "</ul>";
        appHtml += "<p style='color:" + appStatusColor + ";font-weight:bold;'>" + appIcon + " " + appStatusText + "</p>";
    } else {
        appHtml += "<p style='color:gray;'>日志中未检测到特定应用特征。</p>";
    }
    document.getElementById('appControlResult').innerHTML = appHtml;
}

async function testACL(){
    const ip = document.getElementById("aclIp").value;
    const port = parseInt(document.getElementById("aclPort").value);
    if(!ip || !port){ alert("请填写IP和端口"); return; }
    try {
        const response = await fetch("/api/acl_test", { method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify({ip:ip, port:port}) });
        const result = await response.json();
        var isAllow = false;
        if (result.result && typeof result.result === 'object') {
            isAllow = result.result.action === 'allow' || result.result.allow === true;
        } else {
            isAllow = result.result === 'allow';
        }
        var statusIcon = isAllow ? '✅ 允许' : '❌ 拒绝';
        var statusColor = isAllow ? '#39ff14' : '#ff3c3c';
        document.getElementById("aclResult").innerHTML = `<div style="padding:15px; background:#0f172a; border-radius:8px;"><p><strong>IP:</strong> ${result.ip}</p><p><strong>端口:</strong> ${result.port}</p><p><strong>结果:</strong> <span style="color:${statusColor};font-weight:bold;">${statusIcon}</span></p></div>`;
    } catch (e) {
        document.getElementById("aclResult").innerHTML = `<p class="danger">❌ 测试失败: ${e}</p>`;
    }
}

async function bindIPMAC(){
    const ip = document.getElementById('bindIp').value;
    const mac = document.getElementById('bindMac').value;
    if(!ip || !mac){ alert("请填写IP和MAC地址"); return; }
    try {
        const response = await fetch('/api/bind_ipmac', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({action:'bind', ip:ip, mac:mac}) });
        const result = await response.json();
        let statusColor = result.success ? '#39ff14' : '#ff3c3c';
        document.getElementById('ipmacResult').innerHTML = `<p style="color:${statusColor};"><strong>${result.success ? '✅' : '❌'} ${result.message}</strong></p>`;
    } catch (e) {
        document.getElementById('ipmacResult').innerHTML = `<p class="danger">❌ 绑定失败: ${e}</p>`;
    }
}

async function checkIPMAC(){
    const ip = document.getElementById('bindIp').value;
    const mac = document.getElementById('bindMac').value;
    if(!ip || !mac){ alert("请填写IP和MAC地址"); return; }
    try {
        const check = await fetch('/api/bind_ipmac', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({action:'check', ip:ip, mac:mac}) });
        const result = await check.json();
        let statusIcon = result.allowed ? '✅ 允许' : '❌ 拒绝';
        let statusColor = result.allowed ? '#39ff14' : '#ff3c3c';
        document.getElementById('ipmacResult').innerHTML = `<p><strong>IP:</strong> ${result.ip}<br><strong>MAC:</strong> ${result.mac}<br><strong>状态:</strong> <span style="color:${statusColor};font-weight:bold;">${statusIcon}</span><br><strong>原因:</strong> ${result.reason}</p>`;
    } catch (e) {
        document.getElementById('ipmacResult').innerHTML = `<p class="danger">❌ 验证失败: ${e}</p>`;
    }
}

async function viewAllBindings(){
    try {
        const response = await fetch('/api/get_bindings');
        const result = await response.json();
        let html = `<h3>📋 IP-MAC绑定表</h3><table><thead><tr><th>IP地址</th><th>MAC地址</th><th>状态</th></tr></thead><tbody>`;
        for (const [ip, info] of Object.entries(result.bindings)) {
            let color = info.status === "黑名单" ? "#ff3c3c" : "#39ff14";
            html += `<tr><td style="padding:10px;">${ip}</td><td style="padding:10px;">${info.mac}</td><td style="padding:10px; color:${color};">${info.status}</td></tr>`;
        }
        html += `</tbody></table>`;
        document.getElementById('ipmacResult').innerHTML = html;
    } catch(e){ alert("获取绑定失败"); }
}
</script>
</body>
</html>
'''


# =========================
# 主系统

# =========================
class APISecuritySystem:

    def __init__(self):
        # 1. 用户与资源管理（ABAC基础）
        self.user_manager = UserManager()  # 用户管理：管理用户属性（角色、部门、安全等级）
        self.resource_manager = ResourceManager()  # 资源管理：管理受保护资源及其访问属性
        self.abac_engine = ABACEngine()  # ABAC策略引擎：基于用户/资源/环境属性进行访问授权决策

        # 2. 攻击检测引擎
        self.sql_detector = SQLInjectionDetector() # SQL注入检测器：基于正则匹配识别9种SQL注入模式
        self.rate_limiter = RateLimiter() # 速率限制器：控制单位时间内的请求频率，防御CC攻击

        # 3. 日志与AI分析
        self.logger = SecurityLogger()  # 安全日志记录器：记录系统操作和检测事件
        self.ai_analyzer = AIAnalyzer()

        # 4. 网络层防火墙组件
        self.acl_filter = ACLFilter() # ACL包过滤器：基于IP+端口+协议三维度进行访问控制
        self.ip_mac_binder = IPMacBinder()  # IP-MAC绑定器：防止IP伪造，实现网络准入控制
        self.stateful_firewall = StatefulFirewall() # 状态检测防火墙：跟踪TCP连接状态，防御数据包伪造

        # 5. 策略管理与流量控制
        self.time_based_policy = TimeBasedPolicy() # 时间策略引擎：根据时间段执行差异化访问控制
        self.traffic_shaper = TrafficShaper() # 流量整形器：识别应用类型，使用令牌桶算法实施带宽控制

        # 6. 策略记忆（持久化存储）
        self.policy_storage = PolicyStorage()  # 策略存储器：以JSON文件持久化保存历史策略、流量和攻击统计

        # 7. 初始化测试数据
        self._setup_test_data() # 加载预设用户、资源和ABAC策略，便于快速演示验证

    def _setup_test_data(self):
        users = {
            'user1': {'roles': ['user'], 'department': 'IT', 'security_level': 3},
            'admin': {'roles': ['admin'], 'department': 'IT', 'security_level': 10},
            'hacker': {'roles': ['user'], 'department': 'Unknown', 'security_level': 1}
        }
        for uid, attr in users.items():
            self.user_manager.add_user(uid, attr)

        resources = {
            '/api/data': {'required_role': 'user', 'min_security_level': 1},
            '/api/admin': {'required_role': 'admin', 'min_security_level': 10}
        }
        for path, attr in resources.items():
            self.resource_manager.register_resource(path, attr)

        self.abac_engine.add_policy(
            'basic_policy',
            {
                'description': '基础访问控制策略',
                'condition': lambda u, r, e: r.min_security_level <= u.security_level,
                'effect': 'allow'
            }
        )

    def detect_attack_patterns(self, log_content):
        """快速规则检测 - 优化版"""
        result = []
        lines = log_content.splitlines()
        failed_login = 0
        ip_counter = defaultdict(int)
        suspicious_ports = ["3389", "22", "445", "1433"]

        for line in lines:
            lower = line.lower()
            if "login failed" in lower:
                failed_login += 1

            ips = re.findall(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', line)
            for ip in ips:
                ip_counter[ip] += 1

            for port in suspicious_ports:
                if port in line:
                    attack_type = "可疑端口访问"
                    result.append({"type": attack_type, "risk": "中危", "detail": f"检测到敏感端口 {port}"})
                    self.policy_storage.update_attack_stats(attack_type)

        if failed_login >= 5:
            attack_type = "SSH暴力破解攻击"
            result.append({"type": attack_type, "risk": "高危", "detail": "短时间内多次登录失败"})
            self.policy_storage.update_attack_stats(attack_type)

        for ip, count in ip_counter.items():
            if count >= 10:
                attack_type = "DDoS攻击嫌疑"
                result.append({"type": attack_type, "risk": "严重", "detail": f"IP {ip} 高频访问"})
                self.policy_storage.update_attack_stats(attack_type)

        sql_result = self.sql_detector.detect_sql_injection(log_content)
        if sql_result["detected"]:
            attack_type = "SQL注入攻击"
            result.append({"type": attack_type, "risk": "高危", "detail": f"风险评分: {sql_result['risk_score']:.2f}"})
            self.policy_storage.update_attack_stats(attack_type)

        return result

    def analyze_log(self, log_content, ip=None, mac=None, use_ai=True):
        """分析日志 - 可选择是否使用AI"""
        start_time = time.time()

        net_status = "未检查"
        if ip and mac:
            net_check = self.ip_mac_binder.check(ip, mac)
            if net_check["allow"]:
                net_status = f"网络准入通过: {net_check['reason']}"
            else:
                net_status = f"网络准入拒绝: {net_check['reason']}"

        if ip:
            self.stateful_firewall.track_connection(ip, "0.0.0.0", 0, 0, "TCP")

        current_policy = self.time_based_policy.get_current_policy()
        print(f"⏰ 当前时间策略: {current_policy['name']}")

        # 规则检测（快速）
        rule_result = self.detect_attack_patterns(log_content)

        # AI分析（可选择）
        if use_ai:
            ai_result = self.ai_analyzer.analyze_sync(log_content, timeout=3)
        else:
            ai_result = self.ai_analyzer._fast_analyze(log_content)

        self.policy_storage.increment_analysis_count()

        elapsed = (time.time() - start_time) * 1000
        print(f"📊 分析完成，耗时: {elapsed:.0f}ms")

        return {
            "rule_detection": rule_result,
            "ai_analysis": ai_result,
            "network_check": net_status,
            "current_policy": current_policy,
            "security_stage": "FULL_ANALYSIS_PASS",
            "analysis_time_ms": elapsed
        }

    def get_system_stats(self):
        return {
            "total_users": len(self.user_manager.list_users()),
            "total_resources": len(self.resource_manager.list_resources()),
            "abac_policies": len(self.abac_engine.list_policies()),
            "sql_patterns": self.sql_detector.get_detection_stats()
        }

    def get_chart_data(self):
        attack_stats = self.policy_storage.get_attack_stats()
        throttle_records = self.policy_storage.get_throttle_records()

        allow_count = sum(1 for r in throttle_records if r.get("action") == "ALLOW")
        throttle_count = sum(1 for r in throttle_records if r.get("action") == "THROTTLE")
        block_count = sum(1 for r in throttle_records if r.get("action") == "BLOCK")

        return {
            "sql_injection": attack_stats.get("sql_injection", 0),
            "brute_force": attack_stats.get("brute_force", 0),
            "ddos": attack_stats.get("ddos", 0),
            "suspicious_port": attack_stats.get("suspicious_port", 0),
            "allow_count": allow_count,
            "throttle_count": throttle_count,
            "block_count": block_count
        }

    def set_fast_mode(self, enabled):
        """设置快速模式"""
        return self.ai_analyzer.set_fast_mode(enabled)


# =========================
# Flask App 工厂
# =========================
def create_web_app(system):
    app = Flask(__name__)

    @app.route('/')
    def index():
        return render_template_string(HTML_TEMPLATE)

    @app.route('/api/stats')
    def stats():
        return jsonify(system.get_system_stats())

    @app.route('/api/chart_data')
    def chart_data():
        return jsonify(system.get_chart_data())

    @app.route('/api/fast_mode/status', methods=['GET'])
    def fast_mode_status():
        return jsonify({"fast_mode": system.ai_analyzer.fast_mode})

    @app.route('/api/fast_mode/toggle', methods=['POST'])
    def fast_mode_toggle():
        current = system.ai_analyzer.fast_mode
        result = system.set_fast_mode(not current)
        return jsonify(result)

    @app.route('/api/analyze_fast', methods=['POST'])
    def analyze_fast():
        """快速分析（不使用AI API）"""
        try:
            data = request.json
            log_text = data.get('log_text', '')
            ip = data.get('ip', '')
            mac = data.get('mac', '')

            # 使用快速模式分析
            analysis_result = system.analyze_log(log_text, ip, mac, use_ai=False)

            lines = log_text.strip().split('\n')
            extracted_policies = []
            extracted_traffic = []
            extracted_throttle = []

            for line in lines:
                if not line.strip():
                    continue
                parsed = system.traffic_shaper.parse_log_line(line)
                if parsed["time_policy"]:
                    extracted_policies.append(parsed["time_policy"])
                if parsed["traffic_data"]:
                    extracted_traffic.append(parsed["traffic_data"])
                if parsed["throttle_record"]:
                    extracted_throttle.append(parsed["throttle_record"])

            if extracted_policies:
                system.policy_storage.add_time_policies(extracted_policies)
            if extracted_traffic:
                system.policy_storage.add_traffic_data(extracted_traffic)
            if extracted_throttle:
                system.policy_storage.add_throttle_records(extracted_throttle)

            return jsonify({
                "status": "success",
                "rule_detection": analysis_result["rule_detection"],
                "ai_analysis": analysis_result["ai_analysis"],
                "network_check": analysis_result["network_check"],
                "current_policy": analysis_result["current_policy"],
                "time_policies": extracted_policies,
                "traffic_data": extracted_traffic,
                "throttle_records": extracted_throttle,
                "analysis": "快速分析完成"
            })
        except Exception as e:
            print(f"Error: {e}")
            import traceback
            traceback.print_exc()
            return jsonify({"error": f"分析失败: {str(e)}"}), 500

    @app.route('/api/analyze_text', methods=['POST'])
    def analyze_text():
        try:
            data = request.json
            log_text = data.get('log_text', '')
            ip = data.get('ip', '')
            mac = data.get('mac', '')

            # 根据当前模式决定是否使用AI
            use_ai = not system.ai_analyzer.fast_mode
            analysis_result = system.analyze_log(log_text, ip, mac, use_ai=use_ai)

            lines = log_text.strip().split('\n')
            extracted_policies = []
            extracted_traffic = []
            extracted_throttle = []

            for line in lines:
                if not line.strip():
                    continue
                parsed = system.traffic_shaper.parse_log_line(line)
                if parsed["time_policy"]:
                    extracted_policies.append(parsed["time_policy"])
                if parsed["traffic_data"]:
                    extracted_traffic.append(parsed["traffic_data"])
                if parsed["throttle_record"]:
                    extracted_throttle.append(parsed["throttle_record"])

            if extracted_policies:
                system.policy_storage.add_time_policies(extracted_policies)
            if extracted_traffic:
                system.policy_storage.add_traffic_data(extracted_traffic)
            if extracted_throttle:
                system.policy_storage.add_throttle_records(extracted_throttle)

            return jsonify({
                "status": "success",
                "rule_detection": analysis_result["rule_detection"],
                "ai_analysis": analysis_result["ai_analysis"],
                "network_check": analysis_result["network_check"],
                "current_policy": analysis_result["current_policy"],
                "time_policies": extracted_policies,
                "traffic_data": extracted_traffic,
                "throttle_records": extracted_throttle,
                "analysis": "日志分析完成，策略已保存到记忆库",
                "analysis_time_ms": analysis_result.get("analysis_time_ms", 0)
            })
        except Exception as e:
            print(f"Error: {e}")
            import traceback
            traceback.print_exc()
            return jsonify({"error": f"分析日志失败: {str(e)}"}), 500

    @app.route('/api/memory/data', methods=['GET'])
    def get_memory_data():
        return jsonify({
            "time_policies": system.policy_storage.get_time_policies(),
            "traffic_data": system.policy_storage.get_traffic_data(),
            "throttle_records": system.policy_storage.get_throttle_records(),
            "summary": system.policy_storage.get_summary()
        })

    @app.route('/api/memory/clear', methods=['POST'])
    def clear_memory():
        system.policy_storage.clear_all()
        return jsonify({"success": True, "message": "记忆库已清空"})

    @app.route('/api/acl_test', methods=['POST'])
    def acl_test():
        data = request.json
        ip = data.get('ip')
        port = data.get('port')
        result = system.acl_filter.check_access(ip, port)
        return jsonify({"ip": ip, "port": port, "result": result})

    @app.route('/api/bind_ipmac', methods=['POST'])
    def bind_ipmac():
        data = request.json
        action = data.get('action', 'check')
        ip = data.get('ip')
        mac = data.get('mac')

        if action == 'bind':
            result = system.ip_mac_binder.bind(ip, mac)
            return jsonify({"success": result["success"], "message": result["message"], "ip": ip, "mac": mac})
        elif action == 'unbind':
            result = system.ip_mac_binder.unbind(ip)
            return jsonify(result)
        elif action == 'blacklist':
            result = system.ip_mac_binder.add_to_blacklist(ip)
            return jsonify(result)
        elif action == 'remove_blacklist':
            result = system.ip_mac_binder.remove_from_blacklist(ip)
            return jsonify(result)
        else:
            result = system.ip_mac_binder.check(ip, mac)
            return jsonify({"ip": ip, "mac": mac, "allowed": result["allow"], "reason": result["reason"]})

    @app.route('/api/get_bindings', methods=['GET'])
    def get_bindings():
        return jsonify(system.ip_mac_binder.get_all_bindings())

    @app.route('/api/traffic_control', methods=['GET'])
    def traffic_control():
        try:
            return jsonify({
                "status": "success",
                "current_policy": system.time_based_policy.get_current_policy(),
                "active_connections": system.stateful_firewall.get_connection_count(),
                "time_policies": [],
                "traffic_data": [],
                "throttle_records": []
            })
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    @app.route('/api/connections', methods=['GET'])
    def connections():
        try:
            return jsonify({
                "active_connections": system.stateful_firewall.get_connection_count(),
                "connections": []
            })
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    return app


def run_web():
    system = APISecuritySystem()
    app = create_web_app(system)

    print("=" * 60)
    print("🚀 AI日志分析与入侵检测系统启动成功")
    print("=" * 60)
    print("🌐 浏览器访问: http://127.0.0.1:5000")
    print("=" * 60)
    print("📋 功能列表:")
    print("   🔐 IP-MAC绑定: 访问控制页面")
    print("   🚨 入侵检测: 入侵检测页面")
    print("   🌊 流量管理: 流量管理页面（带记忆功能）")
    print("   📊 态势感知: 态势感知页面（含攻击态势图表）")
    print("   💾 策略记忆: 自动保存历史策略，支持多日志累积")
    print("   🤖 AI助手: 淡紫色毛玻璃气泡，点击或分析完成后显示消息")
    print("=" * 60)
    print("⚡ 性能优化说明:")
    print("   ✅ 快速模式默认开启 - 响应时间 < 0.5秒")
    print("   ✅ 智能缓存 - 相同日志秒级返回")
    print("   ✅ 超时控制 - API调用3秒超时自动降级")
    print("   ✅ 快速分析按钮 - 完全绕过AI调用")
    print("=" * 60)

    app.run(host='0.0.0.0', port=5000, debug=False, threaded=True)


if __name__ == "__main__":
    run_web()