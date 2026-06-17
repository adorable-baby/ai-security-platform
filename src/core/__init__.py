# src/core/__init__.py

from .log_analyzer import LogAnalyzer
from .sql_injection_detector import SQLInjectionDetector
from .acl_filter import ACLFilter
from .ip_mac_binder import IPMacBinder


class System:
    def __init__(self):
        # 初始化各个模块
        self.sql_detector = SQLInjectionDetector()
        self.acl_filter = ACLFilter()
        self.ip_mac_binder = IPMacBinder()

        # 初始化 LogAnalyzer（传入自身）
        self.log_analyzer = LogAnalyzer(self)

    def analyze_log(self, log_content, ip=None, mac=None):
        """
        分析日志内容，返回规则检测结果和AI分析
        """
        return self.log_analyzer.analyze_log(log_content, ip, mac)

    def get_system_stats(self):
        """
        获取系统状态统计
        """
        return {
            "total_users": 0,
            "total_resources": 0,
            "abac_policies": 0,
            "sql_patterns": {
                "total_patterns": len(self.sql_detector.patterns) if hasattr(self.sql_detector, 'patterns') else 0
            }
        }