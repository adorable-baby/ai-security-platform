class User:
    """
    用户实体类，包含用户属性和权限信息
    """

    def __init__(self, user_id: str, attributes: dict):
        self.user_id = user_id
        self.attributes = attributes
        self.roles = attributes.get('roles', [])
        self.department = attributes.get('department', '')
        self.security_level = attributes.get('security_level', 0)

    def has_role(self, role: str) -> bool:
        return role in self.roles

    def get_attribute(self, key: str, default=None):
        return self.attributes.get(key, default)

    def to_dict(self):
        return {
            'user_id': self.user_id,
            'attributes': self.attributes,
            'roles': self.roles,
            'department': self.department,
            'security_level': self.security_level
        }


class UserManager:
    """
    用户管理类，负责用户的创建、查找和管理
    """

    def __init__(self):
        self.users = {}
        self._initialize_default_users()

    def _initialize_default_users(self):
        # 默认用户配置
        default_users = {
            'admin': {'roles': ['admin'], 'department': 'IT', 'security_level': 10},
            'user1': {'roles': ['user'], 'department': 'Sales', 'security_level': 3},
            'user2': {'roles': ['user', 'manager'], 'department': 'HR', 'security_level': 5}
        }

        for user_id, attrs in default_users.items():
            self.add_user(user_id, attrs)

    def add_user(self, user_id: str, attributes: dict):
        self.users[user_id] = User(user_id, attributes)

    def get_user(self, user_id: str) -> User:
        return self.users.get(user_id)

    def validate_user(self, user_id: str) -> bool:
        return user_id in self.users

    def list_users(self):
        return list(self.users.keys())