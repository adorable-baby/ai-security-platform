# -*- coding: utf-8 -*-
"""测试SQL注入模式（100行）"""

import unittest
from .pattern_library import SQL_PATTERNS
from .heuristic_detector import HeuristicDetector


class TestSQLPatterns(unittest.TestCase):
    def test_union_patterns(self):
        test_cases = [
            ("SELECT * FROM users UNION SELECT * FROM passwords", True),
            ("SELECT * FROM products", False)
        ]
        for input_str, expected in test_cases:
            detected = any(re.search(p, input_str, re.I)
                           for p, _ in SQL_PATTERNS['union'])
            self.assertEqual(detected, expected)

    def test_heuristic_detector(self):
        detector = HeuristicDetector()
        res = detector.detect("admin' OR '1'='1")
        self.assertGreater(res['quote_ratio'], 0.3)
        self.assertIn("'", res['special_chars'])