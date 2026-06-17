import time
from collections import defaultdict, deque
from typing import Dict, List, Optional


class RateLimiter:
    """
    高级频率限制器，支持多种限制策略
    """

    def __init__(self):
        self.user_requests = defaultdict(deque) # 用户请求队列
        self.global_requests = deque() # 全局请求队列
        self.config = self._default_config() # 加载默认配置

    def _default_config(self) -> Dict:
        """默认频率限制配置"""
        return {
            'global_requests_per_minute': 1000, # 全局每分钟限制
            'user_requests_per_minute': 60, # 用户每分钟限制
            'user_requests_per_second': 5, # 用户每秒限制
            'burst_capacity': 10, # 突发流量容量
            'sliding_window_seconds': 60 # 滑动窗口时长
        }

    def check_rate_limit(self, user_id: str, resource_path: str = None) -> Dict:
        """
        检查频率限制
        返回包含决策和详细信息的字典
        """
        current_time = time.time()

        # 全局频率限制
        global_result = self._check_global_limit(current_time)
        if not global_result['allowed']:
            return global_result

        # 用户频率限制
        user_result = self._check_user_limit(user_id, current_time, resource_path)
        if not user_result['allowed']:
            return user_result

        # 资源特定限制（如果有）
        if resource_path:
            resource_result = self._check_resource_limit(user_id, resource_path, current_time)
            if not resource_result['allowed']:
                return resource_result

        # 记录成功的请求
        self._record_request(user_id, resource_path, current_time)

        return {
            'allowed': True,
            'reason': '频率限制检查通过',
            'user_remaining': self._calculate_user_remaining(user_id),
            'global_remaining': self._calculate_global_remaining()
        }

    def _check_global_limit(self, current_time: float) -> Dict:
        """检查全局频率限制"""
        # 清理过期记录
        self._clean_old_requests(self.global_requests, current_time - 60)

        if len(self.global_requests) >= self.config['global_requests_per_minute']:
            return {
                'allowed': False,
                'reason': '全局频率限制 exceeded',
                'retry_after': self._calculate_retry_time(self.global_requests)
            }

        return {'allowed': True}

    # 滑动窗口限流核心
    def _check_user_limit(self, user_id: str, current_time: float, resource_path: Optional[str]) -> Dict:
        """检查用户频率限制"""
        user_queue = self.user_requests[user_id]

        # 清理过期记录（滑动窗口）
        window_start = current_time - self.config['sliding_window_seconds']
        while user_queue and user_queue[0] < window_start:
            user_queue.popleft()

        # 检查秒级限制
        recent_requests = [t for t in user_queue if t > current_time - 1]
        if len(recent_requests) >= self.config['user_requests_per_second']:
            return {
                'allowed': False,
                'reason': '用户秒级频率限制 exceeded',
                'retry_after': 1.0
            }

        # 检查分钟级限制
        if len(user_queue) >= self.config['user_requests_per_minute']:
            return {
                'allowed': False,
                'reason': '用户分钟级频率限制 exceeded',
                'retry_after': self._calculate_retry_time(user_queue)
            }

        return {'allowed': True}

    def _check_resource_limit(self, user_id: str, resource_path: str, current_time: float) -> Dict:
        """检查资源特定的频率限制"""
        # 这里可以实现针对特定资源的限制逻辑
        # 例如：某些敏感API需要更严格的限制
        return {'allowed': True}

    def _record_request(self, user_id: str, resource_path: Optional[str], timestamp: float):
        """记录请求时间"""
        self.global_requests.append(timestamp)
        self.user_requests[user_id].append(timestamp)

    def _clean_old_requests(self, queue: deque, cutoff_time: float):
        """清理过期的请求记录"""
        while queue and queue[0] < cutoff_time:
            queue.popleft()

    def _calculate_retry_time(self, queue: deque) -> float:
        """计算重试等待时间"""
        if queue:
            return max(0, 60 - (time.time() - queue[0]))
        return 0

    def _calculate_user_remaining(self, user_id: str) -> int:
        """计算用户剩余请求次数"""
        user_queue = self.user_requests[user_id]
        current_time = time.time()
        window_start = current_time - 60

        # 计算一分钟内的请求数
        recent_requests = sum(1 for t in user_queue if t > window_start)
        return max(0, self.config['user_requests_per_minute'] - recent_requests)

    def _calculate_global_remaining(self) -> int:
        """计算全局剩余请求次数"""
        current_time = time.time()
        window_start = current_time - 60

        recent_requests = sum(1 for t in self.global_requests if t > window_start)
        return max(0, self.config['global_requests_per_minute'] - recent_requests)

    def update_config(self, new_config: Dict):
        """更新频率限制配置"""
        self.config.update(new_config)

    def get_stats(self, user_id: str = None) -> Dict:
        """获取频率限制统计信息"""
        stats = {
            'global_requests_last_minute': len([t for t in self.global_requests
                                                if t > time.time() - 60]),
            'total_users_tracked': len(self.user_requests)
        }

        if user_id:
            user_queue = self.user_requests[user_id]
            stats.update({
                'user_requests_last_minute': len([t for t in user_queue
                                                  if t > time.time() - 60]),
                'user_requests_last_second': len([t for t in user_queue
                                                  if t > time.time() - 1])
            })

        return stats