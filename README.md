# 基于大语言模型的智能网络安全分析平台 


> 一个面向中小系统的“AI增强型日志安全审计原型平台”，融合传统规则引擎与大模型能力，实现智能化网络攻击检测与防御。

- **仓库地址**：https://github.com/adorable-baby/ai-security-platform.git
- **作者**：杨刘佳、李欣睿、张子涵
- **邮箱**：2652778741@qq.com

## 项目简介

项目背景  
传统网络安全日志分析依赖人工或基于规则的特征匹配，存在效率低、无法识别未知威胁、难以应对语义级攻击等问题。中小系统缺乏专业安全团队，面临的安全风险更为突出。

项目目标  
构建一个面向中小系统的“AI 增强型日志安全审计原型平台”，通过融合传统规则引擎与大语言模型（DeepSeek），实现智能化、自动化的网络攻击检测与防御。

核心功能  
该系统采用五层安全防护架构，集成了ACL包过滤、IP-MAC地址绑定、流量管理与控制、恶意攻击检测和DeepSeek大模型AI智能分析。它不仅能通过规则匹配识别SQL注入、暴力破解、DDoS攻击和可疑端口扫描等已知威胁，还能借助AI大模型进行语义级攻击识别，发现混淆、变形或未知的新型攻击。系统提供可视化的Web管理界面，支持日志智能分析、访问控制测试、流量管理、策略记忆持久化以及态势感知图表展示，实现了从网络层到应用层的全方位、智能化安全防护。

## 环境与依赖

### 运行环境

| 项目 | 版本 | 说明 |
|------|------|------|
| 操作系统 | Windows 11| 开发与测试所用系统 |
| Python  | Python 3.8 | 核心语言版本 |
| GPU | 无 | DeepSeek API远程调用，不需要 GPU 加速 |

### 开源程序与第三方依赖


| 依赖名称 | 使用版本 | 下载链接 | 安装方式 | 说明 |
|----------|----------|----------|----------|------|
| Python | 3.8 | ​https://www.python.org/downloads/ | 官方安装包 | 项目底层运行环境 |
| Flask | 3.1.3 | https://pypi.org/project/Flask/ | `pip install Flask` | Web 服务框架，负责路由和接口响应 |
| Requests | 2.34.2 | https://pypi.org/project/requests/ | `pip install requests` | HTTP 请求库，用于调用 DeepSeek API 进行智能分析 |
| DeepSeek API​| 线上服务 | ​https://api.deepseek.com/ | 配置 Key 即可 | AI 分析引擎（云端服务，非本地安装） |


### Python 依赖

依赖清单文件：
- Python → `requirements.txt`（已包含在本仓库中）

安装命令：
```bash
# Python
pip install -r requirements.txt
```

## 配置说明

### 数据库配置

本项目无需配置传统关系型数据库，所有安全策略和网络配置均通过 JSON 配置文件管理。

### 核心配置文件
| 文件 | 路径 | 说明 |
|-----------|------|------|
| IP-MAC 绑定配置 | config/ip_mac.json | IP 地址与 MAC 地址绑定白名单 |
| 策略记忆存储 | policy_memory.json | LLM 学习的历史策略决策记录|
| 安全事件记录 | security_events.json | 安全事件日志（测试用） |



### 其他关键配置

|配置项	| 默认值 |	说明	|配置文件路径|
|--------|--------|------|-------------|
|IP-MAC 绑定表	|空|	IP 与 MAC 地址绑定规则	|config/ip_mac.json|
|策略记忆	|空	|LLM 历史决策持久化|policy_memory.json|
|日志级别	|INFO	|系统运行日志级别	|src/logger.py|
|速率限制	|100 req/s	|流量速率限制阈值	|src/rate_limiter.py|
|SQL注入模式库|	内置	|SQL 注入攻击特征模式|	src/sql_injection/pattern_library.py|



## 数据集

### 数据集说明

本项目为网络安全分析平台，不依赖传统机器学习数据集。检测规则和策略配置均内置在代码模块中：

| 模块 | 类型 | 说明 |
|-----------|------|------|
| pattern_library.py | 规则库 | SQL 注入攻击特征模式 |
| ip_mac.json | 配置文件 | IP-MAC 绑定白名单|
| policy_memory.json | 策略记忆 | LLM 学习的策略决策记录 |

 

测试数据目录结构：
```
project/
├── policy_memory.json       # 策略记忆测试数据
├── requirements.txt         # 测试环境依赖
├── security.log             # 测试运行日志
└── security_events.json     # 安全事件测试数据
```
  

## 快速开始

```bash
# 1. 克隆仓库
git clone https://github.com/adorable-baby/ai-security-platform.git
cd ai-security-platform

# 2. 创建并激活虚拟环境
python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux / macOS:
source .venv/bin/activate

# 3. 安装依赖
pip install -r requirements.txt  

# # 4. 配置网络环境
# 编辑 config/ip_mac.json，填入实际网络环境中的 IP-MAC 绑定信息

# 5. 启动项目
python main.py  
```

## 项目结构

```
基于大语言模型的智能网络安全分析平台/
│
├── .idea/                              # IDE 项目配置（本地，不提交）
├── .venv/                              # Python 虚拟环境（本地，不提交）
│
├── config/                             # 全局配置文件目录
│   └── ip_mac.json                     # IP-MAC 绑定白名单配置
│
├── logs/                               # 运行日志目录
│
├── src/                                # 源代码主目录
│   ├── config/                         # 内部配置模块
│   │   └── ip_mac.json                 # 内部 IP-MAC 配置副本
│   │
│   ├── core/                           # 核心功能模块（待扩展）
│   │   ├── sql_injection/                  # SQL 注入检测子模块
│   │   │   ├── __init__.py
│   │   │   ├── false_positive_filter.py    # 误报过滤器
│   │   │   ├── heuristic_detector.py       # 启发式检测器
│   │   │   ├── pattern_library.py          # SQL 注入模式库
│   │   │   └── test_patterns.py            # 模式测试脚本
│   │   │
│   │   ├── __init__.py
│   │   ├── abac_engine.py                  # 基于属性的访问控制（ABAC）引擎
│   │   ├── acl_filter.py                   # 访问控制列表（ACL）过滤器
│   │   ├── ip_mac_binder.py                # IP-MAC 绑定管理器
│   │   ├── log_analyzer.py                 # 安全日志分析器
│   │   ├── logger.py                       # 日志记录配置
│   │   ├── rate_limiter.py                 # 流量速率限制器
│   │   ├── sql_injection_detector.py       # SQL 注入检测主入口
│   │   ├── stateful_firewall.py            # 状态防火墙
│   │   ├── time_based_policy.py            # 基于时间的策略引擎
│   │   └── traffic_shaper.py               # 流量整形器
│   │
│   ├── models/                             # 数据模型定义
│   │   ├── __init__.py
│   │   ├── resource.py                     # 资源模型（API/服务等）
│   │   └── user.py                         # 用户模型
│   │
│   ├── utils/                              # 工具与辅助模块
│   │   ├── __init__.py
│   │   └── web_dashboard.py                # Web 仪表盘（可视化界面）
│   │
│   ├── __init__.py
│   ├── main.py                         # 程序主入口 / 调度器
│   ├── policy_memory.json          # 策略记忆文件（运行时生成/加载）
│   └── security.log                # 全局安全日志（根目录）
│   
├── tests/                      # 测试代码目录
│
├── policy_memory.json          # 策略记忆文件（运行时生成/加载）
├── requirements.txt            # 项目依赖包列表
├── security.log                # 全局安全日志（根目录）
├── security_events.json        # 安全事件记录文件
│
└── README.md                           # 项目说明文档（本文件）
```

