#!/usr/bin/env python3
"""
SQL注入检测器
- 修复风险评分计算
- 提供详细检测报告
"""

import re
from typing import Dict, List, Any


class SQLInjectionDetector:
    def __init__(self):
        # 初始化攻击模式库
        self.patterns = self._load_patterns()
        self.compiled_patterns = [
            (re.compile(p, re.IGNORECASE), d, s)
            for p, d, s in self.patterns
        ]

    def _load_patterns(self) -> List[tuple]:
        """加载攻击模式及基础风险分"""
        return [
            # (正则模式, 描述, 基础风险分)
            (r"'\s*OR\s*'1'='1", "经典OR注入", 0.7),
            (r"'\s*;\s*--", "语句终止符", 0.5),
            (r"\bUNION\s+SELECT\b", "UNION查询攻击", 0.8),
            (r"\bDROP\s+TABLE\b", "DROP_TABLE攻击", 0.9),
            (r"\bXP_CMDSHELL\b", "危险系统函数", 1.0),

            # 时间盲注检测
            (r"\bWAITFOR\s+DELAY\b", "时间盲注攻击", 0.8),
            (r"SLEEP\s*\(\s*\d+\s*\)", "睡眠函数攻击", 0.7),
            (r"BENCHMARK\s*\(\s*\d+", "基准测试攻击", 0.7),
            (r";\s*WAITFOR", "语句分隔时间盲注", 0.9)
        ]

    def detect_sql_injection(self, input_data: str) -> Dict[str, Any]:
        enhanced_result = self.detect(input_data)
        return {
            'detected': enhanced_result['is_malicious'],
            'reason': 'SQL注入风险' if enhanced_result['is_malicious'] else '',
            'risk_score': enhanced_result['risk_score'],
            'pattern_matches': enhanced_result['pattern_matches']
        }

    def detect(self, input_data: str) -> Dict[str, Any]:
        if not isinstance(input_data, str):
            return self._safe_default_result()

        matches = []
        max_risk_score = 0.0

        # 执行模式匹配
        for pattern, description, base_score in self.compiled_patterns:
            match = pattern.search(input_data)
            if match:
                current_score = min(1.0, base_score + 0.1 * len(matches))
                max_risk_score = max(max_risk_score, current_score)
                matches.append({
                    'pattern': pattern.pattern,
                    'description': description,
                    'base_score': base_score,
                    'matched_text': match.group()
                })

        return {
            'is_malicious': len(matches) > 0,
            'risk_score': max_risk_score,
            'pattern_matches': matches
        }

    def get_detection_stats(self) -> Dict[str, int]:
        """获取统计信息（兼容旧版）"""
        high_risk_count = sum(1 for _, _, s in self.patterns if s >= 0.7)
        return {
            'total_patterns': len(self.patterns),
            'high_risk_patterns': high_risk_count
        }

    def _safe_default_result(self) -> Dict[str, Any]:
        """安全默认返回值"""
        return {
            'is_malicious': False,
            'risk_score': 0.0,
            'pattern_matches': []
        }


# 单元测试（可直接运行验证）
if __name__ == "__main__":
    print("=== SQL注入检测器自检 ===")
    detector = SQLInjectionDetector()

    test_cases = [
        ("合法输入", "SELECT * FROM products", 0.0),
        ("经典注入", "admin' OR '1'='1 --", 0.7),
        ("联合查询", "UNION SELECT * FROM users", 0.8),
        ("多重攻击", "admin' OR 1=1; DROP TABLE users --", 0.9)
    ]

    for name, test_input, expected_score in test_cases:
        result = detector.detect(test_input)
        status = "✅" if abs(result['risk_score'] - expected_score) < 0.01 else "❌"
        print(f"{status} {name}:")
        print(f"  输入: {test_input[:40]}{'...' if len(test_input) > 40 else ''}")
        print(f"  风险分: {result['risk_score']:.2f} (预期: {expected_score:.1f})")
        if result['pattern_matches']:
            print(f"  匹配规则: {result['pattern_matches'][0]['description']}")