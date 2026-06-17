# src/core/ip_mac_binder.py

import json
import os
import re


class IPMacBinder:

    def __init__(self, config_path="config/ip_mac.json"):
        self.config_path = config_path
        # 企业允许的MAC前缀白名单（示例）
        self.mac_whitelist = {
            "AA:BB:CC",
            "11:22:33",
            "00:1A:2B",
            "3C:97:0E",
            "BC:5F:F4"
        }
        self.load_config()

    def load_config(self):
        """
        加载配置文件
        """

        if not os.path.exists(self.config_path):

            os.makedirs(
                os.path.dirname(self.config_path),
                exist_ok=True
            )

            default_config = {
                "bindings": {},
                "blacklist_ip": []
            }

            with open(
                    self.config_path,
                    "w",
                    encoding="utf-8"
            ) as f:
                json.dump(
                    default_config,
                    f,
                    indent=4,
                    ensure_ascii=False
                )

            self.bindings = {}
            self.blacklist_ip = set()

        else:

            with open(
                    self.config_path,
                    "r",
                    encoding="utf-8"
            ) as f:
                data = json.load(f)

            self.bindings = data.get(
                "bindings",
                {}
            )

            self.blacklist_ip = set(
                data.get(
                    "blacklist_ip",
                    []
                )
            )

    def save_config(self):
        """
        保存配置
        """

        data = {
            "bindings": self.bindings,
            "blacklist_ip": list(self.blacklist_ip)
        }

        with open(
                self.config_path,
                "w",
                encoding="utf-8"
        ) as f:
            json.dump(
                data,
                f,
                indent=4,
                ensure_ascii=False
            )

    def _validate_mac_format(self, mac):
        """
        验证MAC地址格式是否正确
        MAC格式: XX:XX:XX:XX:XX:XX (X为十六进制数字)
        """
        if not mac or len(mac) != 17:
            return False

        pattern = r'^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$'
        return bool(re.match(pattern, mac))

    def _validate_mac_whitelist(self, mac):
        """
        检查MAC地址是否在企业白名单中
        """
        mac_prefix = ":".join(mac.upper().split(':')[:3])
        return mac_prefix in self.mac_whitelist

    def _is_mac_bound_to_other_ip(self, ip, mac):
        """
        检查MAC是否已被其他IP绑定（防止一MAC多IP）
        """
        for existing_ip, existing_mac in self.bindings.items():
            if existing_mac.upper() == mac.upper() and existing_ip != ip:
                return True, existing_ip
        return False, None

    def bind(self, ip, mac):
        """
        绑定IP和MAC（增强版：防IP盗用、防覆盖、防伪造）
        """
        # 1. 检查IP是否在黑名单
        if ip in self.blacklist_ip:
            return {
                "success": False,
                "message": f"IP {ip} 在黑名单中，禁止绑定"
            }

        # 2. ★ 防覆盖：如果IP已经绑定，拒绝覆盖（必须先解绑）
        if ip in self.bindings:
            return {
                "success": False,
                "message": f"IP {ip} 已绑定到 {self.bindings[ip]}，如需修改请先解绑"
            }

        # 3. 检查MAC地址格式
        if not self._validate_mac_format(mac):
            return {
                "success": False,
                "message": f"MAC地址格式错误: {mac}（正确格式: AA:BB:CC:DD:EE:FF）"
            }

        # 4. 检查MAC地址是否在企业白名单中
        if not self._validate_mac_whitelist(mac):
            return {
                "success": False,
                "message": f"MAC地址 {mac} 不在企业允许的白名单中"
            }

        # 5. 检查MAC是否已被其他IP绑定
        is_bound, bound_ip = self._is_mac_bound_to_other_ip(ip, mac)
        if is_bound:
            return {
                "success": False,
                "message": f"MAC地址 {mac} 已被IP {bound_ip} 绑定，不能重复绑定"
            }

        # 6. 执行绑定
        self.bindings[ip] = mac.upper()
        self.save_config()

        return {
            "success": True,
            "message": f"IP {ip} 已绑定到 MAC {mac.upper()}"
        }

    def unbind(self, ip):
        """
        解绑IP
        """

        if ip in self.bindings:
            del self.bindings[ip]

            self.save_config()

            return {
                "success": True,
                "message": f"IP {ip} 已解绑"
            }

        return {
            "success": False,
            "message": f"IP {ip} 未绑定"
        }

    def add_to_blacklist(self, ip):
        """
        加入黑名单
        """

        self.blacklist_ip.add(ip)

        self.save_config()

        return {
            "success": True,
            "message": f"IP {ip} 已加入黑名单"
        }

    def remove_from_blacklist(self, ip):
        """
        从黑名单移除
        """

        if ip in self.blacklist_ip:
            self.blacklist_ip.remove(ip)

            self.save_config()

            return {
                "success": True,
                "message": f"IP {ip} 已从黑名单移除"
            }

        return {
            "success": False,
            "message": f"IP {ip} 不在黑名单中"
        }

    def check(self, ip, mac):
        """
        IP-MAC验证（增强版：符合老师要求，防IP盗用）
        """
        # 1. 黑名单优先
        if ip in self.blacklist_ip:
            return {
                "allow": False,
                "reason": f"IP {ip} 已被列入黑名单"
            }

        # 2. ★ 关键修改：未绑定IP直接拒绝（防止未授权设备接入）
        if ip not in self.bindings:
            return {
                "allow": False,
                "reason": f"IP {ip} 未绑定MAC地址，禁止访问（请先完成IP-MAC绑定）"
            }

        # 3. MAC匹配验证
        bind_mac = self.bindings[ip]
        if bind_mac.upper() == mac.upper():
            return {
                "allow": True,
                "reason": f"IP-MAC匹配成功 ({ip} ↔ {bind_mac})"
            }

        # 4. ★ MAC不匹配 → 拒绝（防IP盗用）
        return {
            "allow": False,
            "reason": f"IP地址盗用检测！IP {ip} 绑定的MAC是 {bind_mac}，但当前MAC是 {mac}"
        }

    def get_all_bindings(self):
        """
        获取所有绑定信息
        """

        result = {}

        for ip, mac in self.bindings.items():
            result[ip] = {
                "mac": mac,
                "status":
                    "黑名单"
                    if ip in self.blacklist_ip
                    else "正常"
            }

        return {
            "bindings": result,
            "blacklist": list(self.blacklist_ip)
        }