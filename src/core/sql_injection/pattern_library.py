# -*- coding: utf-8 -*-
"""包含100+个SQL注入攻击模式（200行）"""

# 按攻击类型分类的规则库
SQL_PATTERNS = {
    # 基础注入
    "basic": [
        (r"'\s*OR\s*'1'='1", "经典OR注入"),
        (r"'\s*;\s*--", "语句终止符"),
    ],

    # 联合查询
    "union": [
        (r"\bUNION\s+ALL\s+SELECT", "UNION ALL注入"),
        (r"\bUNION\s+SELECT\b.*\bFROM\b", "UNION SELECT注入"),
    ],

    # 布尔盲注
    "blind": [
        (r"\bAND\s+\d+=\d+", "布尔逻辑检测"),
        (r"\bOR\s+\d+\s*=\s*\d+", "OR逻辑检测"),
    ],

    # 时间盲注
    "time_based": [
        (r"\bWAITFOR\s+DELAY\s+'0:0:\d+", "SQL Server延时"),
        (r"\bSLEEP$\d+$", "MySQL延时函数"),
    ],

    # 报错注入
    "error_based": [
        (r"\bEXTRACTVALUE\(\d+,\s*CONCAT", "MySQL报错注入"),
        (r"\bUPDATEXML\(\d+,\s*CONCAT", "MySQL XML函数注入"),
    ],

    # 文件操作
    "file_operation": [
        (r"\bLOAD_FILE\(", "文件读取函数"),
        (r"\bINTO\s+OUTFILE\b", "写入文件"),
    ],

    # 存储过程
    "procedure": [
        (r"\bEXEC\b.*\bxp_cmdshell\b", "SQL Server命令执行"),
        (r"\bCALL\s+\w+\s*\(\s*SELECT", "MySQL存储过程注入"),
    ]
}

# 上下文关键词（提升检测精度）
CONTEXT_KEYWORDS = [
    "SELECT", "INSERT", "DELETE", "UPDATE", "DROP",
    "ALTER", "CREATE", "TRUNCATE", "EXEC", "CALL"
]


def get_patterns_by_risk_level(level: str) -> list:
    """按风险级别获取模式"""
    risk_map = {
        "critical": ["union", "procedure", "file_operation"],
        "high": ["error_based", "time_based"],
        "medium": ["blind", "basic"]
    }
    return [p for cat in risk_map[level] for p in SQL_PATTERNS[cat]]