from typing import Dict, Any
from ..models.user import User
from ..models.resource import Resource


class ABACEngine:
    """
    ABAC（基于属性的访问控制）引擎
    实现复杂的属性匹配和策略评估
    """

    def __init__(self):
        self.policies = self._load_default_policies()

    def _load_default_policies(self) -> Dict:
        """加载默认的ABAC策略"""
        return {
            'time_based_policy': {
                'description': '工作时间访问策略',
                'condition': lambda user, resource, env: (
                        env.get('current_hour', 0) >= 9 and
                        env.get('current_hour', 0) <= 18
                ),
                'effect': 'allow'
            },
            'department_policy': {
                'description': '部门访问控制',
                'condition': lambda user, resource, env: (
                        not resource.allowed_departments or
                        user.department in resource.allowed_departments
                ),
                'effect': 'allow'
            }
        }

    def evaluate_access(self, user: User, resource: Resource, environment: Dict[str, Any] = None) -> bool:

        """
                   ABAC权限评估核心算法
                   算法原理：
                   1. 基于属性的多策略匹配
                   2. 环境上下文感知
                   3. 风险自适应决策

                   参数说明：
                   user: 用户对象，包含角色、部门等属性
                   resource: 资源对象，定义访问要求
                   environment: 环境变量，如时间、IP等

                   返回：布尔值，表示是否允许访问
        """

        # 评估用户对资源的访问权限
        if environment is None:
            environment = {}

        # 基本属性检查
        if not self._check_basic_attributes(user, resource):
            return False

        # 应用所有策略
        policy_results = []
        for policy_name, policy in self.policies.items():
            try:
                result = policy['condition'](user, resource, environment)
                policy_results.append((policy_name, result, policy['effect']))
            except Exception as e:
                print(f"策略 {policy_name} 执行错误: {e}")
                policy_results.append((policy_name, False, 'deny'))

        # 决策逻辑（简单多数通过）
        allowed_count = sum(1 for _, result, effect in policy_results
                            if result and effect == 'allow')
        denied_count = sum(1 for _, result, effect in policy_results
                           if not result and effect == 'deny')

        return allowed_count > denied_count

    def _check_basic_attributes(self, user: User, resource: Resource) -> bool:
        """检查基本用户属性权限"""
        # 角色检查
        if resource.required_role and not user.has_role(resource.required_role):
            return False

        # 安全级别检查
        if user.security_level < resource.min_security_level:
            return False

        return True

    def add_policy(self, policy_name: str, policy_config: Dict):
        """添加自定义策略"""
        self.policies[policy_name] = policy_config

    def list_policies(self):
        """列出所有策略"""
        return list(self.policies.keys())