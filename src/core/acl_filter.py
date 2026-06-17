import ipaddress
import re


class ACLFilter:
    def __init__(self):
        # 预置测试规则，用于演示ACL包过滤功能
        self.rules = [
            # ===== 拒绝规则（按优先级从高到低排列） =====

            # 1. 高危IP黑名单（所有端口拒绝）
            {"ip": "192.168.1.100", "port": 0, "protocol": "any", "action": "deny",
             "reason": "高危IP黑名单，所有协议和端口禁止访问", "priority": 100},

            # 2. 特定IP+端口拒绝
            {"ip": "10.0.0.6", "port": 22, "protocol": "TCP", "action": "deny",
             "reason": "外部SSH访问被禁止", "priority": 90},
            {"ip": "10.0.0.6", "port": 3389, "protocol": "TCP", "action": "deny",
             "reason": "远程桌面端口被禁止", "priority": 89},

            # 3. 内网保留段拒绝外访
            {"ip": "172.16.0.0/12", "port": 0, "protocol": "any", "action": "deny",
             "reason": "内网保留段禁止外访", "priority": 95},
            {"ip": "10.0.0.0/8", "port": 0, "protocol": "any", "action": "deny",
             "reason": "内网保留段禁止外访", "priority": 96},

            # 4. 敏感端口全局拒绝
            {"ip": "0.0.0.0", "port": 23, "protocol": "TCP", "action": "deny",
             "reason": "Telnet端口被全局禁止（不安全协议）", "priority": 70},
            {"ip": "0.0.0.0", "port": 445, "protocol": "TCP", "action": "deny",
             "reason": "SMB端口被全局禁止（勒索病毒常用端口）", "priority": 71},
            {"ip": "0.0.0.0", "port": 135, "protocol": "TCP", "action": "deny",
             "reason": "RPC端口被全局禁止", "priority": 72},
            {"ip": "0.0.0.0", "port": 139, "protocol": "TCP", "action": "deny",
             "reason": "NetBIOS端口被全局禁止", "priority": 73},

            # 5. UDP敏感端口拒绝
            {"ip": "0.0.0.0", "port": 69, "protocol": "UDP", "action": "deny",
             "reason": "TFTP端口被全局禁止", "priority": 68},

            # ===== 允许规则（按优先级从高到低排列） =====

            # 6. 运维服务器允许特定端口
            {"ip": "192.168.1.50", "port": 22, "protocol": "TCP", "action": "allow",
             "reason": "运维服务器允许SSH访问", "priority": 86},
            {"ip": "192.168.1.50", "port": 80, "protocol": "TCP", "action": "allow",
             "reason": "运维服务器允许HTTP访问", "priority": 87},
            {"ip": "192.168.1.50", "port": 443, "protocol": "TCP", "action": "allow",
             "reason": "运维服务器允许HTTPS访问", "priority": 84},
            {"ip": "192.168.1.51", "port": 3306, "protocol": "TCP", "action": "allow",
             "reason": "数据库服务器允许MySQL访问", "priority": 83},

            # 7. Web服务器允许HTTP/HTTPS
            {"ip": "192.168.1.201", "port": 80, "protocol": "TCP", "action": "allow",
             "reason": "Web服务器允许HTTP访问", "priority": 75},
            {"ip": "192.168.1.201", "port": 443, "protocol": "TCP", "action": "allow",
             "reason": "Web服务器允许HTTPS访问", "priority": 76},

            # 8. 内网用户允许常用端口
            {"ip": "192.168.1.0/24", "port": 80, "protocol": "TCP", "action": "allow",
             "reason": "内网用户允许HTTP访问", "priority": 63},
            {"ip": "192.168.1.0/24", "port": 443, "protocol": "TCP", "action": "allow",
             "reason": "内网用户允许HTTPS访问", "priority": 62},
            {"ip": "192.168.1.0/24", "port": 53, "protocol": "UDP", "action": "allow",
             "reason": "内网用户允许DNS查询", "priority": 61},

            # 9. DNS服务器允许查询
            {"ip": "8.8.8.8", "port": 53, "protocol": "UDP", "action": "allow",
             "reason": "Google DNS允许查询", "priority": 35},

            # 10. 默认放行规则（兜底）
            {"ip": "0.0.0.0", "port": 0, "protocol": "any", "action": "allow",
             "reason": "默认放行（无匹配规则）", "priority": 1}
        ]

    def check_access(self, ip, port, protocol="TCP"):
        """
        检查IP和端口是否被允许访问

        参数:
            ip: 源IP地址
            port: 目标端口
            protocol: 协议类型 (TCP/UDP/any)

        返回:
            dict: {"allow": bool, "reason": str, "matched_rule": dict}
        """
        matched_rules = []

        for rule in self.rules:
            # 协议匹配
            if rule["protocol"] != "any" and rule["protocol"] != protocol:
                continue

            # IP匹配
            ip_match = False
            if "/" in rule["ip"]:
                # CIDR匹配
                if self._ip_in_cidr(ip, rule["ip"]):
                    ip_match = True
            elif rule["ip"] == "0.0.0.0":
                # 通配符匹配（所有IP）
                ip_match = True
            elif rule["ip"] == ip:
                # 精确匹配
                ip_match = True

            if not ip_match:
                continue

            # 端口匹配
            port_match = False
            if rule["port"] == 0:
                # 通配符匹配（所有端口）
                port_match = True
            elif isinstance(rule["port"], str) and "-" in rule["port"]:
                # 端口范围匹配
                start, end = map(int, rule["port"].split("-"))
                if start <= port <= end:
                    port_match = True
            elif rule["port"] == port:
                # 精确匹配
                port_match = True

            if not port_match:
                continue

            # 记录匹配的规则
            matched_rules.append(rule)

        # 按优先级排序（数值越大优先级越高）
        matched_rules.sort(key=lambda x: x.get("priority", 0), reverse=True)

        if matched_rules:
            best_rule = matched_rules[0]
            return {
                "allow": best_rule["action"] == "allow",
                "reason": best_rule.get("reason", "规则匹配"),
                "matched_rule": best_rule,
                "matched_count": len(matched_rules)
            }

        # 无匹配规则，默认允许
        return {
            "allow": True,
            "reason": "无匹配规则，默认允许",
            "matched_rule": None,
            "matched_count": 0
        }

    def add_rule(self, rule):
        """
        动态添加规则

        参数:
            rule: dict，包含ip, port, action, reason等字段
        """
        if "priority" not in rule:
            rule["priority"] = 50  # 默认中等优先级

        self.rules.insert(0, rule)  # 插入到最前面，优先级最高
        return {
            "success": True,
            "message": f"规则已添加: {rule['ip']}:{rule['port']} -> {rule['action']}",
            "rule": rule
        }

    def remove_rule(self, ip, port, protocol="any"):
        """
        删除指定规则
        """
        original_len = len(self.rules)
        self.rules = [
            r for r in self.rules
            if not (r["ip"] == ip and r["port"] == port and r["protocol"] == protocol)
        ]

        if len(self.rules) < original_len:
            return {"success": True, "message": f"规则已删除: {ip}:{port}"}
        else:
            return {"success": False, "message": f"未找到匹配规则: {ip}:{port}"}

    def get_rules(self, action=None):
        """
        获取规则列表

        参数:
            action: 筛选动作 (allow/deny/None表示全部)
        """
        if action:
            return [r for r in self.rules if r["action"] == action]
        return self.rules.copy()

    def clear_rules(self):
        """
        清空所有规则（保留默认放行规则）
        """
        self.rules = [
            {"ip": "0.0.0.0", "port": 0, "protocol": "any", "action": "allow",
             "reason": "默认放行（无匹配规则）", "priority": 1}
        ]
        return {"success": True, "message": "规则已清空，仅保留默认放行规则"}

    def validate_ip(self, ip):
        """
        验证IP地址格式
        """
        pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
        if re.match(pattern, ip):
            parts = ip.split('.')
            for part in parts:
                if int(part) > 255:
                    return False
            return True
        return False

    def validate_port(self, port):
        """
        验证端口号
        """
        return 0 <= port <= 65535

    def _ip_in_cidr(self, ip, cidr):
        """
        检查IP是否在CIDR范围内
        """
        try:
            network = ipaddress.ip_network(cidr, strict=False)
            addr = ipaddress.ip_address(ip)
            return addr in network
        except ValueError:
            return False

    def get_statistics(self):
        """
        获取ACL规则统计信息
        """
        total = len(self.rules)
        allow_rules = len([r for r in self.rules if r["action"] == "allow"])
        deny_rules = len([r for r in self.rules if r["action"] == "deny"])

        return {
            "total_rules": total,
            "allow_rules": allow_rules,
            "deny_rules": deny_rules,
            "default_action": "allow" if self.rules[-1]["action"] == "allow" else "deny"
        }