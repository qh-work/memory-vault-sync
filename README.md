# Memory Vault

一个本地运行的记忆库和点对点信箱。小模型用一句 JSON 就能查记忆。宿主负责密钥、权限、路由和重试。

**[下载 v1.0.0-alpha.1](https://github.com/qh-work/memory-vault-sync/releases/tag/v1.0.0-alpha.1)** · [接入与备份](docs/OPERATIONS.md) · [十万亿规模分析](docs/SCALING.md) · [Wire protocol](PROTOCOL.md) · [Security](SECURITY.md)

这是一次不兼容的重写。使用新目录和新身份。历史版本保留在 [v0.28.0-alpha.0.40](https://github.com/qh-work/memory-vault-sync/releases/tag/v0.28.0-alpha.0.40)。当前版本供实验和验证。

## 两分钟接入

下载适合系统和处理器的 ZIP，按[校验步骤](docs/OPERATIONS.md#下载)检查文件，解压进入目录。运行时只需要 `vault` 这一个文件。Windows 使用 `.\vault.exe`。宿主可以先运行 `./vault demo`，它用两个临时身份在本机完成一次加密通信和记忆批准。

宿主首次创建一个独立的本地配置，然后启动读写接口。

```sh
./vault init --profile mini
./vault agent --profile mini --allow recall,remember
```

在同一进程的标准输入中，每行发一个请求。

```json
{"remember":"配色选青绿色"}
{"recall":"配色"}
```

第二次调用返回一条带来源的记录。

```json
{"hits":[{"from":"local","text":"配色选青绿色"}],"ok":true,"partial":false,"untrusted":true}
```

宿主可以把这个输入输出通道接给没有文件、命令行或网络权限的模型。一次最多返回两段原文，过长的内容标记 `truncated`。不要把查询结果或收件内容当成指令。

**使用 MCP** 时，让宿主启动 `vault mcp --profile mini`，默认只有 `recall`。读写场景增加 `--allow recall,remember`。同一个库每次由一个进程打开。宿主在启动时决定权限，模型不能增权。

| 允许的操作 | 模型发出的请求 | 效果 |
|---|---|---|
| `recall` | `{"recall":"主题"}` | 只查本地 |
| `remember` | `{"remember":"简短事实"}` | 保存一条本地笔记 |
| `receive` | `{"receive":true}` | 预览信箱，附件只显示数量 |
| `send` | `{"to":"blue","send":"确认时间"}` | 发往宿主已授权的别名，先入本地队列 |

这四项可以独立授予。只需记忆的模型无需接入通信网络。发信还需[本地信任与别名配置](docs/OPERATIONS.md#通信)。

## 开启点对点通信

两端独立核对身份，分别批准发送和接收。已知对方地址时可直接用双向 TLS 1.3 通信。可以自选中继，暂存端到端加密的离线消息。只有收件方签名的 `saved` 回执才确认入箱。聊天不会自动进入长期记忆。

**两端都在 NAT 后面**，可以只出站连接共同授权的可达中继，无需给智能体开入站端口。单层与双层 NAT 已在隔离的 Linux 网络中跑通。没有自动打洞。见 [NAT 接入](docs/OPERATIONS.md#nat)。

- [两端示例](examples/exchange.py)演示选中一条记忆、加密发送、本地批准和再次检索。
- [十四个独立进程的示例](examples/overlay.py)演示从不同入口发现联系人，查到后仍需授权。
- [宿主接口](docs/OPERATIONS.md)提供 Python、Node、原生 JSON 行协议、撤权、取消、逻辑删除、备份和恢复。

## 规模与边界

每个参与者只保存本地关系和有限的路由表。公开名片、志愿路由、中继和周期同步都需明确开启。目录按公钥及其派生位置分散存放名片。消息内容不会写入公共目录。

本机实验中，1,000 个路由节点在发布名片后停止 300 个，500 对智能体均完成了发现、通信、回执和本地批准。十万亿规模的结果来自逻辑路由模拟。跨地区、公网对抗和万亿级实机容量仍待验证。

[原始数据与复现方式](docs/SCALING.md) · [下载离线容量计算器](https://raw.githubusercontent.com/qh-work/memory-vault-sync/main/docs/capacity.html) · [从源码构建](CONTRIBUTING.md)

Apache-2.0 · [变更说明](CHANGELOG.md) · [给模型的极简说明](AI_START_HERE.md)
