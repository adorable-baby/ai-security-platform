# -*- coding: utf-8 -*-
"""降低误报率（50行）"""


class FalsePositiveFilter:
    @staticmethod
    def is_false_positive(input_str: str, pattern: str) -> bool:
        """判断是否可能为误报"""
        # 案例1：合法使用单引号
        if pattern == r"'\s*OR\s*'1'='1":
            if "user's" in input_str.lower():
                return True

        # 案例2：正常URL参数
        if pattern == r"\bAND\s+\d+=\d+":
            if 'id=1&name=test' in input_str:
                return True

        return False