# src/core/traffic_shaper.py
import re
import time
from collections import defaultdict


class TrafficShaper:
    def __init__(self):
        # 应用流量限制: {app_name: max_bytes_per_second}
        self.app_limits = {
            "BT/P2P": 102400,  # 100 KB/s
            "迅雷": 102400,  # 100 KB/s
            "Skype": 51200,  # 50 KB/s
            "HTTP": 1048576,  # 1 MB/s
            "SSH": 204800,  # 200 KB/s
            "FTP": 512000,  # 500 KB/s
            "MySQL": 204800,  # 200 KB/s
            "QQ浏览器": 512000,  # 500 KB/s
            "微信": 512000,  # 500 KB/s
            "默认": 204800  # 200 KB/s 默认限制
        }

        # 每个IP的流量统计
        self.ip_traffic = defaultdict(lambda: {
            "apps": defaultdict(lambda: {
                "bytes": 0,
                "packets": 0,
                "last_check": time.time(),
                "peak_rate": 0
            })
        })

        # 流量控制动作记录
        self.throttle_actions = []

        # 模拟流量数据（用于前端展示）
        self.simulated_traffic = {
            "192.168.1.50": {"app": "BT/P2P", "rate": 150, "limit": 100, "status": "超限"},
            "192.168.1.90": {"app": "Skype", "rate": 80, "limit": 50, "status": "超限"},
            "192.168.1.101": {"app": "HTTP", "rate": 500, "limit": 1024, "status": "正常"},
            "192.168.1.80": {"app": "迅雷", "rate": 200, "limit": 100, "status": "超限"}
        }

        # 模拟限流历史
        self.simulate_throttle_history()

    def simulate_throttle_history(self):
        """生成模拟的限流历史记录"""
        import random

        actions = [
            {"action": "THROTTLE", "detail": "Rate exceeded limit"},
            {"action": "THROTTLE", "detail": "Connection throttled"},
            {"action": "BLOCK", "detail": "Policy violation"}
        ]

        apps = ["BT/P2P", "Skype", "迅雷"]
        ips = ["192.168.1.50", "192.168.1.90", "192.168.1.80"]

        for i in range(5):
            hour = random.randint(9, 17)
            minute = random.randint(0, 59)
            second = random.randint(0, 59)
            action = random.choice(actions)
            app = random.choice(apps)
            ip = random.choice(ips)

            self.throttle_actions.append({
                "time": f"{hour:02d}:{minute:02d}:{second:02d}",
                "ip": ip,
                "app": app,
                "rate": f"{random.randint(100, 200)} KB/s",
                "limit": f"{self.app_limits.get(app, 102400) // 1024} KB/s",
                "action": action["action"]
            })

        # 按时间排序
        self.throttle_actions.sort(key=lambda x: x["time"])

    def get_app_limit(self, app_name):
        """获取应用的流量限制"""
        return self.app_limits.get(app_name, self.app_limits["默认"])

    def check_traffic_limit(self, ip, app_name, packet_size=1024):
        """检查是否超过流量限制"""
        limit = self.get_app_limit(app_name)
        stats = self.ip_traffic[ip]["apps"][app_name]

        current_time = time.time()
        elapsed = current_time - stats["last_check"]

        # 每秒重置统计
        if elapsed >= 1.0:
            stats["bytes"] = 0
            stats["packets"] = 0
            stats["last_check"] = current_time

        stats["bytes"] += packet_size
        stats["packets"] += 1

        current_rate = stats["bytes"] / max(elapsed, 0.001)

        # 更新峰值速率
        if current_rate > stats["peak_rate"]:
            stats["peak_rate"] = current_rate

        if current_rate > limit:
            action = {
                "time": time.strftime('%H:%M:%S'),
                "ip": ip,
                "app": app_name,
                "rate": f"{current_rate / 1024:.1f} KB/s",
                "limit": f"{limit / 1024:.0f} KB/s",
                "action": "THROTTLE"
            }
            self.throttle_actions.append(action)
            if len(self.throttle_actions) > 100:
                self.throttle_actions.pop(0)

            return False, f"IP {ip} 的 {app_name} 流量 {current_rate / 1024:.1f} KB/s 超过限制 {limit / 1024:.0f} KB/s，已限速"

        return True, f"IP {ip} 的 {app_name} 流量 {current_rate / 1024:.1f} KB/s 在限制 {limit / 1024:.0f} KB/s 以内"

    def get_traffic_stats(self, ip=None):
        """获取流量统计信息"""
        stats = []

        # 先添加模拟数据
        for sim_ip, sim_data in self.simulated_traffic.items():
            if ip and sim_ip != ip:
                continue
            stats.append({
                "ip": sim_ip,
                "app": sim_data["app"],
                "rate": f"{sim_data['rate']} KB/s",
                "limit": f"{sim_data['limit']} KB/s",
                "status": sim_data["status"]
            })

        # 再添加真实数据
        if ip:
            if ip in self.ip_traffic:
                for app_name, app_stats in self.ip_traffic[ip]["apps"].items():
                    # 避免重复
                    if not any(s["ip"] == ip and s["app"] == app_name for s in stats):
                        current_rate = app_stats["bytes"] / max(time.time() - app_stats["last_check"], 0.001) / 1024
                        limit_kb = self.get_app_limit(app_name) / 1024
                        stats.append({
                            "ip": ip,
                            "app": app_name,
                            "rate": f"{current_rate:.1f} KB/s",
                            "limit": f"{limit_kb:.0f} KB/s",
                            "status": "超限" if current_rate > limit_kb else "正常"
                        })
        else:
            for ip_addr, ip_data in self.ip_traffic.items():
                for app_name, app_stats in ip_data["apps"].items():
                    # 避免重复
                    if not any(s["ip"] == ip_addr and s["app"] == app_name for s in stats):
                        current_rate = app_stats["bytes"] / max(time.time() - app_stats["last_check"], 0.001) / 1024
                        limit_kb = self.get_app_limit(app_name) / 1024
                        stats.append({
                            "ip": ip_addr,
                            "app": app_name,
                            "rate": f"{current_rate:.1f} KB/s",
                            "limit": f"{limit_kb:.0f} KB/s",
                            "status": "超限" if current_rate > limit_kb else "正常"
                        })

        return stats

    def get_throttle_history(self):
        """获取限流历史记录"""
        # 如果有真实记录，返回真实记录
        if len(self.throttle_actions) > 0:
            return self.throttle_actions[-10:]
        # 否则返回模拟数据
        return self.throttle_actions[-10:] if self.throttle_actions else []

    def parse_log_line(self, log_line):
        """
        解析单条日志行，提取时间策略、流量数据和限流记录
        完全基于日志内容，不依赖预设配置
        """
        result = {
            "time_policy": None,
            "traffic_data": None,
            "throttle_record": None,
            "timestamp": ""
        }

        # 提取时间戳
        timestamp_match = re.search(r"(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})", log_line)
        if timestamp_match:
            result["timestamp"] = timestamp_match.group(1)

        line_lower = log_line.lower()

        # 1. 提取时间策略
        if "time policy" in line_lower:
            # 格式: TIME POLICY - Lunch break active (12:00-13:00)
            name_match = re.search(r"TIME POLICY\s*-\s*(.+?)(?:\s+active|\s+started|\s+begin|\s*\()", log_line,
                                   re.IGNORECASE)
            time_match = re.search(r"\((\d{2}:\d{2})-(\d{2}:\d{2})\)", log_line)
            if name_match:
                result["time_policy"] = {
                    "policy_name": name_match.group(1).strip(),
                    "start_time": time_match.group(1) if time_match else "",
                    "end_time": time_match.group(2) if time_match else "",
                    "timestamp": result["timestamp"]
                }

        elif "working hours" in line_lower:
            time_match = re.search(r"\((\d{2}:\d{2})-(\d{2}:\d{2})\)", log_line)
            result["time_policy"] = {
                "policy_name": "Working hours",
                "start_time": time_match.group(1) if time_match else "09:00",
                "end_time": time_match.group(2) if time_match else "18:00",
                "timestamp": result["timestamp"]
            }

        elif "lunch break" in line_lower or "午休" in log_line:
            time_match = re.search(r"\((\d{2}:\d{2})-(\d{2}:\d{2})\)", log_line)
            result["time_policy"] = {
                "policy_name": "Lunch break",
                "start_time": time_match.group(1) if time_match else "12:00",
                "end_time": time_match.group(2) if time_match else "13:00",
                "timestamp": result["timestamp"]
            }

        # 2. 提取流量监控数据
        if "monitoring" in line_lower and "traffic" in line_lower:
            # 格式: Monitoring BT/P2P traffic from 192.168.1.50
            app_match = re.search(r"Monitoring\s+(.+?)\s+traffic", log_line, re.IGNORECASE)
            ip_match = re.search(r"from\s+(\d+\.\d+\.\d+\.\d+)", log_line)
            if app_match:
                result["traffic_data"] = {
                    "type": "monitor",
                    "app": app_match.group(1).strip(),
                    "ip": ip_match.group(1) if ip_match else "",
                    "rate": "",
                    "limit": "",
                    "timestamp": result["timestamp"]
                }

        elif "rate" in line_lower and ("kb/s" in line_lower or "mb/s" in line_lower):
            # 格式: Current rate 150KB/s, Limit 100KB/s
            rate_match = re.search(r"rate\s+(\d+\.?\d*)\s*(KB/s|MB/s)", log_line, re.IGNORECASE)
            limit_match = re.search(r"Limit\s+(\d+\.?\d*)\s*(KB/s|MB/s)", log_line, re.IGNORECASE)
            ip_match = re.search(r"(\d+\.\d+\.\d+\.\d+)", log_line)

            entry = {
                "type": "rate_info",
                "app": "",
                "ip": ip_match.group(1) if ip_match else "",
                "rate": f"{rate_match.group(1)} {rate_match.group(2)}" if rate_match else "",
                "limit": f"{limit_match.group(1)} {limit_match.group(2)}" if limit_match else "",
                "timestamp": result["timestamp"]
            }

            # 尝试提取应用名
            app_keywords = ["BT/P2P", "Skype", "HTTP", "SSH", "FTP", "MySQL", "迅雷"]
            for app in app_keywords:
                if app.lower() in line_lower:
                    entry["app"] = app
                    break

            result["traffic_data"] = entry

        # 3. 提取限流/阻断记录
        if "throttling" in line_lower or "throttle" in line_lower or "action - throttle" in line_lower:
            # 格式: ACTION - Throttling BT/P2P traffic from 192.168.1.50 to 100KB/s
            ip_match = re.search(r"(\d+\.\d+\.\d+\.\d+)", log_line)
            record = {
                "action": "THROTTLE",
                "ip": ip_match.group(1) if ip_match else "",
                "app": "",
                "detail": log_line.strip(),
                "timestamp": result["timestamp"]
            }

            # 提取应用名
            app_keywords = ["BT/P2P", "Skype", "HTTP", "SSH", "FTP", "MySQL", "迅雷"]
            for app in app_keywords:
                if app.lower() in line_lower:
                    record["app"] = app
                    break

            result["throttle_record"] = record

        elif "block" in line_lower or "deny" in line_lower or "prohibited" in line_lower:
            # 格式: policy action: BLOCK - BitTorrent is prohibited during working hours
            ip_match = re.search(r"(\d+\.\d+\.\d+\.\d+)", log_line)
            record = {
                "action": "BLOCK",
                "ip": ip_match.group(1) if ip_match else "",
                "app": "",
                "detail": log_line.strip(),
                "timestamp": result["timestamp"]
            }

            # 提取应用名
            app_keywords = ["BT/P2P", "Skype", "HTTP", "SSH", "FTP", "MySQL", "迅雷", "BitTorrent"]
            for app in app_keywords:
                if app.lower() in line_lower:
                    record["app"] = app
                    break

            result["throttle_record"] = record

        elif "allow" in line_lower:
            # 格式: policy action: ALLOW - Skype allowed during lunch break
            ip_match = re.search(r"(\d+\.\d+\.\d+\.\d+)", log_line)
            record = {
                "action": "ALLOW",
                "ip": ip_match.group(1) if ip_match else "",
                "app": "",
                "detail": log_line.strip(),
                "timestamp": result["timestamp"]
            }

            # 提取应用名
            app_keywords = ["BT/P2P", "Skype", "HTTP", "SSH", "FTP", "MySQL", "迅雷", "BitTorrent"]
            for app in app_keywords:
                if app.lower() in line_lower:
                    record["app"] = app
                    break

            result["throttle_record"] = record

        return result