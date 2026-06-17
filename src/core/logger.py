from typing import List, Dict, Any
import logging
import json
from datetime import datetime


class SecurityLogger:
    """
    安全日志记录器，支持多种日志格式和输出
    """
    def __init__(self, log_file: str = 'security.log'):
        self.log_file = log_file
        self.setup_logging()

    def setup_logging(self):
        """配置日志系统"""
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler(self.log_file, encoding='utf-8'),
                logging.StreamHandler()  # 同时输出到控制台
            ]
        )

    def log_access_attempt(self, user_id: str, resource_path: str,
                           success: bool, details: Dict[str, Any]):
        """记录访问尝试"""
        log_entry = {
            'timestamp': datetime.now().isoformat(),
            'event_type': 'access_attempt',
            'user_id': user_id,
            'resource_path': resource_path,
            'success': success,
            'details': details,
            'ip_address': details.get('ip_address', 'unknown'),
            'user_agent': details.get('user_agent', 'unknown')
        }

        if success:
            logging.info(f"ACCESS GRANTED - User: {user_id}, Resource: {resource_path}")
        else:
            logging.warning(f"ACCESS DENIED - User: {user_id}, Resource: {resource_path}, "
                            f"Reason: {details.get('reason', 'unknown')}")

        # 写入JSON格式的详细日志
        self._write_json_log(log_entry)

    def log_security_event(self, event_type: str, severity: str,
                           user_id: str, details: Dict[str, Any]):
        """记录安全事件"""
        log_entry = {
            'timestamp': datetime.now().isoformat(),
            'event_type': event_type,
            'severity': severity,
            'user_id': user_id,
            'details': details
        }

        if severity == 'high':
            logging.error(f"SECURITY ALERT - {event_type}: {user_id} - {details}")
        elif severity == 'medium':
            logging.warning(f"SECURITY WARNING - {event_type}: {user_id} - {details}")
        else:
            logging.info(f"SECURITY INFO - {event_type}: {user_id} - {details}")

        self._write_json_log(log_entry)

    def log_system_event(self, event_type: str, message: str, details: Dict[str, Any] = None):
        """记录系统事件"""
        if details is None:
            details = {}

        log_entry = {
            'timestamp': datetime.now().isoformat(),
            'event_type': event_type,
            'message': message,
            'details': details
        }

        logging.info(f"SYSTEM - {event_type}: {message}")
        self._write_json_log(log_entry)

    def log_sql_injection(self, user_id: str, input_data: str, detection_details: Dict[str, Any]):
        """
        专门记录SQL注入事件
        :param user_id: 用户ID
        :param input_data: 输入数据
        :param detection_details: 检测详情（包含risk_score等）
        """
        # 创建详细日志条目
        log_entry = {
            'timestamp': datetime.now().isoformat(),
            'event_type': 'sql_injection',
            'user_id': user_id,
            'input_data': input_data[:100],  # 截断防止过长
            'risk_score': detection_details.get('risk_score', 0),
            'matched_patterns': detection_details.get('pattern_matches', []),
            'severity': 'high'
        }

        # 记录到控制台（WARNING级别，会显示在您的截图中）
        logging.warning(
            f"SQL_INJECTION - User: {user_id} | "
            f"Risk Score: {log_entry['risk_score']:.2f} | "
            f"Input: {input_data[:30]}..."
        )

        # 记录到JSON文件（详细记录）
        self._write_json_log(log_entry)

        # 同时记录到普通日志文件
        logging.info(
            f"SQL注入检测详情 - User: {user_id} | "
            f"Matched Patterns: {len(log_entry['matched_patterns'])} | "
            f"Input Length: {len(input_data)}"
        )

    def _write_json_log(self, log_entry: Dict):
        """写入JSON格式的日志文件"""
        try:
            with open('security_events.json', 'a', encoding='utf-8') as f:
                f.write(json.dumps(log_entry, ensure_ascii=False) + '\n')
        except Exception as e:
            logging.error(f"Failed to write JSON log: {e}")

    def get_recent_events(self, limit: int = 100) -> List[Dict]:
        """获取最近的安全事件"""
        try:
            with open('security_events.json', 'r', encoding='utf-8') as f:
                lines = f.readlines()[-limit:]
                return [json.loads(line) for line in lines]
        except FileNotFoundError:
            return []
        except Exception as e:
            logging.error(f"Failed to read log file: {e}")
            return []

    def clear_logs(self):
        """清空日志文件（谨慎使用）"""
        open(self.log_file, 'w').close()
        open('security_events.json', 'w').close()
        logging.info("Log files cleared")