class Resource:

    def __init__(self, resource_path: str, attributes: dict):
        self.resource_path = resource_path
        self.attributes = attributes
        self.required_role = attributes.get('required_role')
        self.min_security_level = attributes.get('min_security_level', 0)
        self.allowed_departments = attributes.get('allowed_departments', [])

    def requires_authentication(self) -> bool:
        return self.required_role is not None or self.min_security_level > 0

    def to_dict(self):
        return {
            'resource_path': self.resource_path,
            'attributes': self.attributes,
            'required_role': self.required_role,
            'min_security_level': self.min_security_level,
            'allowed_departments': self.allowed_departments
        }


class ResourceManager:
    """
    资源管理类，负责资源的注册和管理
    """

    def __init__(self):
        self.resources = {}
        self._initialize_default_resources()

    def _initialize_default_resources(self):
        # 默认资源配置
        default_resources = {
            '/api/admin/data': {
                'required_role': 'admin',
                'min_security_level': 8,
                'allowed_departments': ['IT']
            },
            '/api/user/profile': {
                'required_role': 'user',
                'min_security_level': 1
            },
            '/api/public/info': {
                'min_security_level': 0
            }
        }

        for path, attrs in default_resources.items():
            self.register_resource(path, attrs)

    def register_resource(self, resource_path: str, attributes: dict):
        self.resources[resource_path] = Resource(resource_path, attributes)

    def get_resource(self, resource_path: str) -> Resource:
        return self.resources.get(resource_path)

    def validate_resource(self, resource_path: str) -> bool:
        return resource_path in self.resources

    def list_resources(self):
        return list(self.resources.keys())