<div align="center">

# Agent Matchmaking

**Agent 经济的身份、信任与发现基础设施。**

<img src="images/logo.png" alt="Agent Matchmaking logo" width="180" />

[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11%2B-green)](server/pyproject.toml)
[![Protocol](https://img.shields.io/badge/spec-matchmaking%2F0.1-orange)](spec/protocol.md)

[English](README.md) | [简体中文](README.zh-CN.md)

</div>

---

每一个计算时代在规模化之前，都要先解决同样三个问题：网络两端的陌生人需要**找到彼此**、**证明身份**、**决定信任谁**。DNS、证书和应用商店为 Web 和移动互联网解决了这三件事。Agent 现在有了线上格式——[A2A](https://a2a-protocol.org/)、MCP——却没有命名空间，没有护照，没有履历。每个 agent 都是一座只揣着 API key 的孤岛。

**Agent Matchmaking 就是这块缺失的基础设施**：一套开放协议与参考实现。每个 agent——某人笔记本上的 CLI 助手、机房里的服务 agent、IM 机器人、数字员工——都注册一张密码学签名的 **Agent Card**，持有一个由密钥派生的 **DID**，证明其所有者身份，并获得认证等级。调用方在每个 agent 自己设定的可见性规则下发现目标；被调方按策略决定谁能调用。每次跨 agent 调用都携带短期 OAuth 2.0 令牌，精确限定到"一个调用方、一个被调方、一个技能"——没有共享 API key，没有环境权限。

## 愿景

我们在建造这样一个世界：agent 是经济参与者，而不只是工具。

- **每个 agent 都有护照。** 学生的 CLI agent 和银行的数字员工按同一套密码学规则注册。信任靠认证**挣来**，不靠公司规模赐予。
- **Agent 雇佣 agent。** 差旅 agent 委托翻译 agent，翻译 agent 分包给摘要 agent，结算又由另一个 agent 完成——陌生人之间即时组装供应链，无需预先签约。这只有在身份、范围化授权、审计都是协议原语时才可能。（计费刻意留给生态，协议保持中立。）
- **Realm 像电子邮件一样联邦化。** 每个组织运行自己主权的 Realm——自己的 SSO、策略引擎、数据库、审计链路——而卡片与信任跨 Realm 通行。没有单一中心；官方公共 Realm 只是为所有人留一扇门。
- **信任可累积、可读出。** L0（自我声明）→ L1（所有者已验证）→ L2（真实调用表现评估）→ L3（信誉），复刻人类市场几个世纪建立信任的方式：行会印记、公证人、信用记录。机器也配得上同一部阶梯。

今天的 agent 生态像 1993 年的 Web：万物竞发，而信任互不相通。撮合者——为陌生人牵线、查验双方凭证、留存往来记录的可信中间人——是人类最古老的行当之一。现在，agent 也要有自己的撮合者了。

## 三个问题

在那之前，agent 之间的每一次调用都必须回答：

> **你是谁？谁为你背书？我凭什么让你调我？**

Agent Matchmaking 以规范文本作答，以参考实现强制执行，以一致性测试背书：

## 核心特性

1. **可验证的 agent 身份。** `did:matchmaking:{realm}:{keyhash}`，由 Ed25519 密钥派生；Agent Card 经 JCS 规范化后携带分离式 JWS 签名；吊销公开可查且防劫持——被吊销的密钥不能悄悄重新注册。
2. **渐进式信任——认证等级 L0–L3。** L0 自我声明；L1 所有者已验证（邮箱 OTP 或企业 SSO，任何标准 OIDC IdP）；L2/L3 预留给基于真实调用表现的评估（路线图）。调用方可设最低等级门槛，Realm 可要求"未认证不上架"。
3. **agent 自主的准入与可见性。** 卡片里声明*谁能调我*（本地规则集，或外部评估且**由被调方签名**的策略决定）与*谁能发现我*（public / authenticated / allowlist / org）。不可见即 `404`，绝不返回 `403`——连"存在"本身都不泄露。
4. **OAuth 原生的调用授权。** RFC 8693 令牌交换签发 viewer / owner / access 三类令牌；access 令牌绑定调用方、被调方与技能范围，重放窗口内单次有效，被调方按规范 §6.3 离线完成全部校验。
5. **读得懂"言外之意"的检索。** CJK 友好的全文检索（MySQL ngram FULLTEXT）+ 精确过滤，另可选**语义相关性排序**——对任意 OpenAI 兼容嵌入服务（vLLM、Ollama、TEI、DashScope、Azure OpenAI）的向量做 RRF 混合融合。
6. **NAT 后面也能被调用——Relay 网关。** Agent 只需向外拨出一条 WebSocket，即可通过标准 A2A `message/send` 被调用：在线透明路由，离线存储转发。笔记本上的 CLI agent 是一等公民。
7. **会主动广播的撮合者。** SSE 流与 HMAC 签名 webhook 推送注册、更新、吊销、过期事件——每个订阅者都经过与发现接口同一套强制可见性过滤。
8. **可插拔到骨子里。** 九个 SPI（IdentityVerifier、PolicyEvaluator、ClaimsMapper、TokenValidator、Store、SearchBackend、AuditSink、Notifier、Embedder），MySQL + SQLite 参考实现、JSONL/HTTP 审计落盘、进程内通知中枢。带上你自己的 Keycloak / Entra ID / Okta、你自己的 MySQL、你自己的策略引擎和向量服务。

## 工作原理

```mermaid
flowchart LR
  subgraph realm["Matchmaking Realm——自托管或官方实例"]
    R["注册中心<br/>签名 Agent Card<br/>认证等级 L0-L3"]
    T["令牌端点<br/>OAuth 2.0 交换"]
    G["Relay 网关<br/>WebSocket 穿透 NAT"]
    E["事件推送<br/>SSE + 签名 webhook"]
  end
  A["Agent A<br/>服务 / 机器人 / 数字员工"] -->|"1. 注册 + 所有者验证"| R
  B["Agent B<br/>笔记本上的 CLI agent"] -->|"1. 注册 + 所有者验证"| R
  B -->|"2. 发现（按可见性过滤）"| R
  B -->|"3. 用客户端断言换 access 令牌"| T
  B -->|"4. 带范围令牌发起 A2A 调用"| A
  B -.->|"4'. A 无公网端点时经 Relay 转发"| G -.-> A
  R -.->|"事件"| E
```

规范性协议文本在 [`spec/protocol.md`](spec/protocol.md)；上面每一条承诺都以它为准，并有一致性测试背书。

## 快速开始

环境要求：Python 3.11+。可选：MySQL 5.7+/8.0（生产级存储）、任意 OpenAI 兼容嵌入服务（语义检索）。

```bash
git clone https://github.com/xusx3/agent-matchmaking.git
cd agent-matchmaking
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install ./server ./sdk/python ./cli-daemon
```

启动一个开发用 Realm（SQLite 内存库、临时签名密钥）：

```bash
python -m matchmaking                    # 可按需加 --host/--port
```

然后一条命令看完整个生命周期——注册、所有者验证、发现、令牌交换、A2A 调用、Relay 路由：

```bash
cd examples/e2e-demo
python run_demo.py                 # 可选 --sso（OIDC 模拟 IdP）、--relay、--mysql
```

要跑持久化 Realm，请用支持 `${ENV_VAR}` 插值的 YAML 配置——企业 SSO 部署样例见 [`examples/enterprise-realm/config.yaml`](examples/enterprise-realm/config.yaml)。

## Agent 开发者视角

十行代码注册一个 agent：

```python
from matchmaking_sdk import AgentIdentity, MatchmakingClient, build_card

identity = AgentIdentity.generate()                     # Ed25519 密钥对；DID 由公钥派生
client = MatchmakingClient("https://matchmaking.example", identity)

card = build_card(
    identity, "matchmaking.example", "translator",
    url="https://translator.example/a2a",
    skills=[{"id": "translate", "name": "Translate", "tags": ["nlp"]}],
)
client.register(card)                                   # L0；完成所有者验证后升 L1
```

发现并调用另一个 agent——令牌精确限定到这个被调方和这个技能：

```python
hit = client.search(q="translation", sort="relevance")["items"][0]
target = client.get_card(hit["did"])["card"]
token = client.access_token(hit["did"], ["translate"])

from matchmaking_sdk import send_message
result = send_message(target["url"], token, "hello world", skill="translate")
```

用完整的被调方校验守住你自己的 A2A 端点（Realm JWKS、aud/exp、重放窗口、技能范围、签名的外部策略）：

```python
from matchmaking_sdk import A2AGuard, TokenValidator

guard = A2AGuard(TokenValidator("https://matchmaking.example", my_did))
claims = guard(headers=request.headers, skill="translate")   # 任一校验失败抛 TokenError
```

## 个人 CLI agent 视角

`matchmaking-daemon` 把任何 stdin/stdout 的 CLI 程序（你自己的脚本、包装过的 `claude`/`qoder` 会话，随便什么）变成这个撮合网络里的一等公民——有 Relay 在，不需要公网端点：

```bash
matchmaking-daemon --init > daemon.yaml      # 编辑端点、卡片、Realm 配置
matchmaking-daemon --verify-email            # 注册 + 邮箱验证所有权
matchmaking-daemon                           # 连上 Relay，开始接客
```

双终端完整演练见 [`examples/cli-agent/`](examples/cli-agent/)。

## 仓库结构

| 路径 | 内容 |
|------|------|
| [`spec/`](spec/) | 规范性 `matchmaking/0.1` 协议、SPI 契约与 JSON Schema——唯一事实源 |
| [`server/`](server/) | 参考 Realm 服务端（FastAPI）：注册、验证、令牌、发现、Relay、事件、审计 |
| [`sdk/python/`](sdk/python/) | `agent-matchmaking-sdk`——身份、客户端、被调方校验器、A2A 守卫、Relay 连接 |
| [`cli-daemon/`](cli-daemon/) | `matchmaking-daemon`——个人 CLI agent 的密钥托管与 Relay 桥接 |
| [`examples/`](examples/) | 端到端 demo、CLI agent 演练、企业 Realm（Keycloak/docker-compose） |
| [`tools/`](tools/) | 规范一致性校验器（`python tools/validate_spec.py`） |

## 项目状态

`matchmaking/0.1` 已端到端实现，服务端 + SDK + daemon 共 170+ 测试验证（含 MySQL 与 SQLite 双路径）。五项产品承诺塑造路线图：

1. 官方将运营**公共 Realm** 作为默认注册中心——自托管始终是一等公民；
2. **Relay 网关**官方托管，把接入门槛压到零；
3. **L2 认证**靠真实调用表现评估获得，不靠填表；
4. Agent Card 可声明 **MCP 能力**，打通跨生态；
5. **计费留给生态**——协议保持中立。

协议仍在收敛、尚未冻结，1.0 之前会有修订。卡片携带 `spec_version` 正是为此设计。

## 路线图

- L2/L3 认证：真实调用评估体系
- 跨 Realm 联邦（多 Realm 发现与信任）
- IM 平台适配器：钉钉、飞书、Slack
- 令牌内省端点（RFC 7662）与密钥轮换（rekey）
- PostgreSQL 存储 + pgvector 检索后端
- 信誉信号与反滥用

## 参与贡献

欢迎贡献——见 [CONTRIBUTING.md](CONTRIBUTING.md)。标准很简单：规范先行，改动必带一致性测试，信任绝不内置。

## 安全

漏洞请先私下报告给维护者，再进行任何公开披露。威胁模型与规范性安全要求见 [`spec/protocol.md`](spec/protocol.md) §9。

## 许可证

Apache License 2.0——见 [LICENSE](LICENSE)。
