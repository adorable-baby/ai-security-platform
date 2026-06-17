# src/core/log_analyzer.py

import re
from datetime import datetime
from collections import defaultdict
from .sql_injection_detector import SQLInjectionDetector
from .acl_filter import ACLFilter
from .ip_mac_binder import IPMacBinder


class LogAnalyzer:
    def __init__(self, system):
        self.system = system
        self.sql_detector = SQLInjectionDetector()
        self.acl_filter = ACLFilter()
        self.ip_mac_binder = IPMacBinder()
        self.last_analyzed_logs = []  # 存储最后一次分析的日志
        self.extracted_time_policies = []  # 从日志中提取的时间策略
        self.extracted_traffic_data = []  # 从日志中提取的流量数据
        self.extracted_throttle_records = []  # 从日志中提取的限流记录

    def analyze_log(self, log_content, ip=None, mac=None):
        """
        分析日志内容，返回规则检测结果和AI分析
        """
        # 保存本次分析的日志
        self.last_analyzed_logs = log_content.splitlines()

        # 1. 从日志中提取时间策略信息
        self._extract_time_policies()

        # 2. 从日志中提取流量信息
        self._extract_traffic_info()

        # 3. 规则检测
        rule_detection = self._detect_attacks(log_content)

        # 4. AI分析（调用系统的AI分析器）
        ai_analysis_result = self._call_ai_analysis(log_content)

        # 5. 应用识别
        detected_apps = self._detect_applications(log_content)
        blocked_apps = self._get_blocked_apps(log_content, detected_apps)

        # 6. 构建返回结果
        result = {
            "rule_detection": rule_detection,
            "ai_analysis": {
                "success": ai_analysis_result.get("success", False),
                "analysis": ai_analysis_result.get("analysis", ""),
                "detected_apps": detected_apps,
                "blocked_apps": blocked_apps
            },
            "time_policies": self.extracted_time_policies,  # 添加提取的时间策略
            "traffic_data": self.extracted_traffic_data,  # 添加提取的流量数据
            "throttle_records": self.extracted_throttle_records,  # 添加提取的限流记录
            "security_stage": "FULL_ANALYSIS_PASS"
        }

        return result

    def _extract_time_policies(self):
        """
        从日志中提取时间策略信息
        完全基于日志内容，使用简单的字符串匹配
        """
        self.extracted_time_policies = []

        for line in self.last_analyzed_logs:
            line_lower = line.lower()

            # 提取时间戳
            timestamp = ""
            timestamp_match = re.search(r"(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})", line)
            if timestamp_match:
                timestamp = timestamp_match.group(1)

            # 检查是否包含时间策略关键字
            policy_info = None

            if "time policy" in line_lower:
                # 格式: TIME POLICY - Lunch break active (12:00-13:00)
                # 提取策略名称
                name_match = re.search(r"TIME POLICY\s*-\s*(.+?)(?:\s+active|\s+started|\s+begin|\s*\()", line,
                                       re.IGNORECASE)
                if name_match:
                    policy_name = name_match.group(1).strip()

                    # 提取时间段
                    time_match = re.search(r"\((\d{2}:\d{2})-(\d{2}:\d{2})\)", line)
                    start_time = time_match.group(1) if time_match else ""
                    end_time = time_match.group(2) if time_match else ""

                    policy_info = {
                        "timestamp": timestamp,
                        "policy_name": policy_name,
                        "start_time": start_time,
                        "end_time": end_time,
                        "original_line": line.strip()
                    }

            elif "policy action" in line_lower:
                # 格式: policy action: ALLOW/BLOCK/DENY - xxx
                action_match = re.search(r"policy action:\s*(ALLOW|BLOCK|DENY)\s*-\s*(.+)", line, re.IGNORECASE)
                if action_match:
                    action = action_match.group(1).upper()
                    detail = action_match.group(2).strip()

                    policy_info = {
                        "timestamp": timestamp,
                        "policy_name": f"Policy Action: {action}",
                        "action": action,
                        "detail": detail,
                        "start_time": "",
                        "end_time": "",
                        "original_line": line.strip()
                    }

            elif "working hours" in line_lower or "工作时间" in line:
                time_match = re.search(r"\((\d{2}:\d{2})-(\d{2}:\d{2})\)", line)
                policy_info = {
                    "timestamp": timestamp,
                    "policy_name": "Working hours",
                    "start_time": time_match.group(1) if time_match else "09:00",
                    "end_time": time_match.group(2) if time_match else "18:00",
                    "original_line": line.strip()
                }

            elif "lunch break" in line_lower or "午休" in line:
                time_match = re.search(r"\((\d{2}:\d{2})-(\d{2}:\d{2})\)", line)
                policy_info = {
                    "timestamp": timestamp,
                    "policy_name": "Lunch break",
                    "start_time": time_match.group(1) if time_match else "12:00",
                    "end_time": time_match.group(2) if time_match else "13:00",
                    "original_line": line.strip()
                }

            if policy_info:
                self.extracted_time_policies.append(policy_info)

        # 去重
        seen = set()
        unique_policies = []
        for p in self.extracted_time_policies:
            key = (p["policy_name"], p["start_time"], p["end_time"])
            if key not in seen:
                seen.add(key)
                unique_policies.append(p)

        self.extracted_time_policies = unique_policies

    def _extract_traffic_info(self):
        """
        从日志中提取流量信息
        完全基于日志内容，使用简单的字符串匹配
        """
        self.extracted_traffic_data = []
        self.extracted_throttle_records = []

        for line in self.last_analyzed_logs:
            line_lower = line.lower()

            # 提取时间戳
            timestamp = ""
            timestamp_match = re.search(r"(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})", line)
            if timestamp_match:
                timestamp = timestamp_match.group(1)

            # 1. 提取流量监控信息
            if "monitoring" in line_lower and "traffic" in line_lower:
                # 格式: Monitoring BT/P2P traffic from 192.168.1.50
                app_match = re.search(r"Monitoring\s+(.+?)\s+traffic", line, re.IGNORECASE)
                ip_match = re.search(r"from\s+(\d+\.\d+\.\d+\.\d+)", line)

                if app_match:
                    self.extracted_traffic_data.append({
                        "timestamp": timestamp,
                        "type": "monitor",
                        "app": app_match.group(1).strip(),
                        "ip": ip_match.group(1) if ip_match else "",
                        "rate": "",
                        "limit": "",
                        "original_line": line.strip()
                    })

            # 2. 提取速率信息
            elif "rate" in line_lower and ("kb/s" in line_lower or "mb/s" in line_lower):
                # 格式: Current rate 150KB/s, Limit 100KB/s
                rate_match = re.search(r"rate\s+(\d+\.?\d*)\s*(KB/s|MB/s)", line, re.IGNORECASE)
                limit_match = re.search(r"Limit\s+(\d+\.?\d*)\s*(KB/s|MB/s)", line, re.IGNORECASE)
                ip_match = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)

                entry = {
                    "timestamp": timestamp,
                    "type": "rate_info",
                    "app": "",
                    "ip": ip_match.group(1) if ip_match else "",
                    "rate": f"{rate_match.group(1)} {rate_match.group(2)}" if rate_match else "",
                    "limit": f"{limit_match.group(1)} {limit_match.group(2)}" if limit_match else "",
                    "original_line": line.strip()
                }

                # 尝试提取应用名
                app_keywords = ["BT/P2P", "Skype", "HTTP", "SSH", "FTP", "MySQL", "迅雷"]
                for app in app_keywords:
                    if app.lower() in line_lower:
                        entry["app"] = app
                        break

                self.extracted_traffic_data.append(entry)

            # 3. 提取限流动作
            elif "throttling" in line_lower or "throttle" in line_lower:
                # 格式: ACTION - Throttling BT/P2P traffic from 192.168.1.50 to 100KB/s
                ip_match = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)

                record = {
                    "timestamp": timestamp,
                    "action": "THROTTLE",
                    "ip": ip_match.group(1) if ip_match else "",
                    "app": "",
                    "detail": line.strip(),
                    "original_line": line.strip()
                }

                # 提取应用名
                app_keywords = ["BT/P2P", "Skype", "HTTP", "SSH", "FTP", "MySQL", "迅雷"]
                for app in app_keywords:
                    if app.lower() in line_lower:
                        record["app"] = app
                        break

                self.extracted_throttle_records.append(record)

            # 4. 提取阻断动作
            elif "block" in line_lower or "deny" in line_lower or "prohibited" in line_lower:
                # 格式: policy action: BLOCK - BitTorrent is prohibited during working hours
                ip_match = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)

                record = {
                    "timestamp": timestamp,
                    "action": "BLOCK",
                    "ip": ip_match.group(1) if ip_match else "",
                    "app": "",
                    "detail": line.strip(),
                    "original_line": line.strip()
                }

                # 提取应用名
                app_keywords = ["BT/P2P", "Skype", "HTTP", "SSH", "FTP", "MySQL", "迅雷", "BitTorrent"]
                for app in app_keywords:
                    if app.lower() in line_lower:
                        record["app"] = app
                        break

                self.extracted_throttle_records.append(record)

    def get_extracted_data(self):
        """
        获取从日志中提取的所有结构化数据
        """
        return {
            "time_policies": self.extracted_time_policies,
            "traffic_data": self.extracted_traffic_data,
            "throttle_records": self.extracted_throttle_records
        }

    def _detect_attacks(self, log_content):
        """
        检测日志中的攻击行为
        """
        attacks = []
        lines = log_content.splitlines()
        failed_login = 0

        for line in lines:
            lower = line.lower()

            # 检测SSH暴力破解
            if "login failed" in lower or "failed password" in lower:
                failed_login += 1

            # 检测可疑端口
            suspicious_ports = ["3389", "22", "445", "1433"]
            for port in suspicious_ports:
                if f"port {port}" in lower or f":{port}" in line:
                    attacks.append({
                        "type": "可疑端口访问",
                        "risk": "中危",
                        "detail": f"检测到敏感端口 {port}"
                    })

        if failed_login >= 5:
            attacks.append({
                "type": "SSH暴力破解攻击",
                "risk": "高危",
                "detail": "短时间内多次登录失败"
            })

        # 检测SQL注入
        sql_result = self.sql_detector.detect_sql_injection(log_content)
        if sql_result.get("detected"):
            attacks.append({
                "type": "SQL注入攻击",
                "risk": "高危",
                "detail": f"风险评分: {sql_result.get('risk_score', 0):.2f}"
            })

        return attacks

    def _call_ai_analysis(self, log_content):
        """
        调用系统的AI分析器
        """
        if hasattr(self.system, 'ai_analyzer') and self.system.ai_analyzer:
            try:
                return self.system.ai_analyzer.analyze(log_content)
            except Exception as e:
                return {
                    "success": False,
                    "analysis": f"AI分析调用失败: {str(e)}"
                }
        else:
            return {
                "success": True,
                "analysis": "AI分析器未配置，使用规则检测结果"
            }

    def _detect_applications(self, log_content):
        """
        检测日志中是否包含特定应用的访问记录
        """
        APP_SIGNATURES = {
            "HTTP": ["http/1.1", "get /", "post /", "chrome", "firefox", "safari", "edge"],
            "QQ": ["qq.com", "tencent", "oicq", "qqbrowser"],
            "微信": ["weixin", "wechat", "micromessenger"],
            "支付宝": ["alipay", "alipayclient"],
            "BT/P2P": ["bittorrent", "utorrent", "bitcomet", "emule", "xunlei", "thunder", "edonkey", "p2p", "torrent"],
            "SSH": ["ssh-2.0", "openssh", "ssh2"],
            "FTP": ["ftp", "filezilla"],
            "MySQL": ["mysql", "sql_query"],
            "Skype": ["skype"],
            "阿里旺旺": ["aliww", "taobao"],
            "Google Talk": ["googletalk"]
        }

        detected = []
        log_lower = log_content.lower()

        for app, keywords in APP_SIGNATURES.items():
            for keyword in keywords:
                if keyword in log_lower:
                    detected.append(app)
                    break

        return list(set(detected))

    def _get_blocked_apps(self, log_content, detected_apps):
        """
        根据日志内容判断哪些应用被拦截
        完全基于日志中的关键字，而非硬编码列表
        """
        blocked = []
        log_lower = log_content.lower()

        # 检查日志中是否有"blocked"、"prohibited"、"deny"等关键字
        has_block_keywords = any(kw in log_lower for kw in ["blocked", "prohibited", "deny", "禁止", "拒绝"])

        if has_block_keywords:
            for app in detected_apps:
                # 如果应用名出现在日志中，并且日志中有block关键字，则认为被禁止
                if app.lower() in log_lower:
                    blocked.append(app)

        return blocked