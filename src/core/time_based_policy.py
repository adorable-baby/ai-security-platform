# src/core/time_based_policy.py
import datetime


class TimeBasedPolicy:
    def __init__(self):
        self.policies = {
            "working_hours": {
                "name": "工作时间",
                "start": "09:00",
                "end": "18:00",
                "days": [0, 1, 2, 3, 4],  # 周一到周五
                "blocked_apps": ["BT/P2P", "迅雷", "Emule", "Edonkey"],
                "allowed_apps": ["HTTP", "SSH", "FTP", "MySQL", "QQ浏览器", "微信"]
            },
            "lunch_break": {
                "name": "午休时间",
                "start": "12:00",
                "end": "13:00",
                "days": [0, 1, 2, 3, 4],
                "blocked_apps": [],  # 午休允许所有
                "allowed_apps": ["HTTP", "SSH", "FTP", "MySQL", "Skype", "QQ浏览器", "微信", "BT/P2P", "迅雷"]
            },
            "weekend": {
                "name": "周末",
                "start": "00:00",
                "end": "23:59",
                "days": [5, 6],  # 周六周日
                "blocked_apps": ["BT/P2P", "迅雷", "Emule", "Edonkey"],
                "allowed_apps": ["HTTP", "SSH", "FTP", "MySQL", "Skype", "QQ浏览器", "微信"]
            },
            "night": {
                "name": "夜间时段",
                "start": "22:00",
                "end": "07:00",
                "days": [0, 1, 2, 3, 4, 5, 6],
                "blocked_apps": ["BT/P2P", "迅雷", "Skype", "Emule", "Edonkey"],
                "allowed_apps": ["HTTP", "SSH", "FTP", "MySQL", "QQ浏览器", "微信"]
            }
        }

    def get_current_policy(self):
        """获取当前生效的策略"""
        now = datetime.datetime.now()
        current_time = now.strftime("%H:%M")
        current_day = now.weekday()

        day_names = ["周一", "周二", "周三", "周四", "周五", "周六", "周日"]

        # 按优先级检查策略
        # 1. 先检查午休时间（优先级最高）
        if current_day in [0, 1, 2, 3, 4]:  # 工作日
            lunch_policy = self.policies["lunch_break"]
            if lunch_policy["start"] <= current_time <= lunch_policy["end"]:
                return {
                    "name": lunch_policy["name"],
                    "blocked_apps": lunch_policy["blocked_apps"],
                    "allowed_apps": lunch_policy["allowed_apps"],
                    "time_range": f"{lunch_policy['start']}-{lunch_policy['end']}",
                    "day": day_names[current_day]
                }

        # 2. 检查夜间时段
        night_policy = self.policies["night"]
        if night_policy["start"] <= current_time or current_time <= night_policy["end"]:
            if current_day in night_policy["days"]:
                return {
                    "name": night_policy["name"],
                    "blocked_apps": night_policy["blocked_apps"],
                    "allowed_apps": night_policy["allowed_apps"],
                    "time_range": f"{night_policy['start']}-{night_policy['end']}",
                    "day": day_names[current_day]
                }

        # 3. 检查周末
        weekend_policy = self.policies["weekend"]
        if current_day in weekend_policy["days"]:
            return {
                "name": weekend_policy["name"],
                "blocked_apps": weekend_policy["blocked_apps"],
                "allowed_apps": weekend_policy["allowed_apps"],
                "time_range": f"{weekend_policy['start']}-{weekend_policy['end']}",
                "day": day_names[current_day]
            }

        # 4. 检查工作时间
        working_policy = self.policies["working_hours"]
        if current_day in working_policy["days"]:
            if working_policy["start"] <= current_time <= working_policy["end"]:
                return {
                    "name": working_policy["name"],
                    "blocked_apps": working_policy["blocked_apps"],
                    "allowed_apps": working_policy["allowed_apps"],
                    "time_range": f"{working_policy['start']}-{working_policy['end']}",
                    "day": day_names[current_day]
                }

        # 5. 默认策略（放行所有）
        return {
            "name": "默认策略",
            "blocked_apps": [],
            "allowed_apps": ["HTTP", "SSH", "FTP", "MySQL", "Skype", "QQ浏览器", "微信", "BT/P2P", "迅雷"],
            "time_range": "全天",
            "day": day_names[current_day]
        }

    def check_app_allowed(self, app_name):
        """检查当前时间是否允许某个应用"""
        current_policy = self.get_current_policy()

        # 如果在禁止列表中，拒绝
        if app_name in current_policy["blocked_apps"]:
            return False, f"{app_name} 在 {current_policy['name']} ({current_policy['time_range']}) 期间被禁止"

        # 如果在允许列表中，允许
        if app_name in current_policy["allowed_apps"]:
            return True, f"{app_name} 在 {current_policy['name']} 期间允许访问"

        # 如果既不在禁止也不在允许列表，默认允许
        return True, f"{app_name} 当前时间允许访问（默认策略）"

    def get_all_policies_summary(self):
        """获取所有策略的摘要信息"""
        summary = []
        day_names = ["周一", "周二", "周三", "周四", "周五", "周六", "周日"]

        for policy_name, policy in self.policies.items():
            days_str = ", ".join([day_names[d] for d in policy["days"]])
            blocked_str = ", ".join(policy["blocked_apps"]) if policy["blocked_apps"] else "无限制"
            allowed_str = ", ".join(policy["allowed_apps"]) if policy["allowed_apps"] else "无"
            summary.append({
                "name": policy["name"],
                "time": f"{policy['start']}-{policy['end']}",
                "days": days_str,
                "blocked_apps": blocked_str,
                "allowed_apps": allowed_str
            })

        return summary