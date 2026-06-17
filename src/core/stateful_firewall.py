# src/core/stateful_firewall.py
import time
from collections import defaultdict


class StatefulFirewall:
    def __init__(self):
        # 连接状态表: {(src_ip, dst_ip, src_port, dst_port, protocol): timestamp}
        self.connection_table = {}
        self.connection_timeout = 60  # 连接超时时间（秒）

    def track_connection(self, src_ip, dst_ip, src_port, dst_port, protocol):
        """记录新的连接"""
        key = (src_ip, dst_ip, src_port, dst_port, protocol)
        self.connection_table[key] = time.time()

    def is_established(self, src_ip, dst_ip, src_port, dst_port, protocol):
        """检查是否是已建立的连接"""
        key = (src_ip, dst_ip, src_port, dst_port, protocol)
        if key in self.connection_table:
            if time.time() - self.connection_table[key] < self.connection_timeout:
                return True
            else:
                del self.connection_table[key]
        return False

    def cleanup_expired(self):
        """清理过期连接"""
        now = time.time()
        expired = [k for k, v in self.connection_table.items() if now - v > self.connection_timeout]
        for k in expired:
            del self.connection_table[k]

    def get_connection_count(self):
        """获取当前活跃连接数"""
        self.cleanup_expired()
        return len(self.connection_table)

    def get_connections_by_ip(self, ip):
        """获取某个IP的所有连接"""
        result = []
        for key, timestamp in self.connection_table.items():
            if key[0] == ip or key[1] == ip:
                result.append({
                    "src_ip": key[0],
                    "dst_ip": key[1],
                    "src_port": key[2],
                    "dst_port": key[3],
                    "protocol": key[4],
                    "established_time": time.strftime('%H:%M:%S', time.localtime(timestamp))
                })
        return result