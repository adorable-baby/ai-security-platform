# -*- coding: utf-8 -*-
"""基于行为特征的检测（150行）"""

import re
from typing import Dict, List
from .pattern_library import CONTEXT_KEYWORDS


class HeuristicDetector:
    def __init__(self):
        self.suspicious_ratios = {
            'quote': 0.3,  # 引号占比阈值
            'special': 0.25,  # 特殊字符占比
            'keyword': 2  # 关键词密度阈值
        }

    def detect(self, input_str: str) -> Dict:
        """执行启发式检测"""
        results = {
            'quote_ratio': self._check_quote_ratio(input_str),
            'special_chars': self._check_special_chars(input_str),
            'keyword_density': self._check_keyword_density(input_str),
            'hex_encoding': self._check_hex_encoding(input_str)
        }
        return results

    def _check_quote_ratio(self, s: str) -> float:
        """检测引号异常比例"""
        quote_chars = ["'", '"', '`']
        count = sum(s.count(c) for c in quote_chars)
        return count / len(s) if s else 0

    def _check_special_chars(self, s: str) -> List[str]:
        """检测高危特殊字符"""
        specials = [';', '--', '/*', '*/', '=', '%']
        return [c for c in specials if c in s]

    def _check_keyword_density(self, s: str) -> int:
        """统计SQL关键词密度"""
        return sum(1 for kw in CONTEXT_KEYWORDS
                   if re.search(r'\b' + kw + r'\b', s, re.I))

    def _check_hex_encoding(self, s: str) -> bool:
        """检测十六进制编码攻击"""
        return bool(re.search(r'0x[0-9a-fA-F]+', s))