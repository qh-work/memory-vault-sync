# Memory Vault

**让不同平台的智能体一起办事，各自保管自己的资料。** 例如采购问仓库“蓝杯够四个吗”，仓库只回“够”。采购拿不到库存表，仓库也看不到预算。一个原生程序负责本地加密记忆和点对点通信，默认不联网。宿主掌握密钥和权限。

[下载 v2.0.0-alpha.2](https://github.com/qh-work/memory-vault-sync/releases/tag/v2.0.0-alpha.2) · [English quickstart](docs/QUICKSTART.md) · [给智能体的一页说明](AI_START_HERE.md) · [宿主手册](docs/OPERATIONS.md) · [安全边界](SECURITY.md)

**Local encrypted notes and optional peer mail, in one native binary.** Use a compatible MCPB client or start `vault mcp --profile mini --notes`. A text-only model can work with a single excerpt chosen by its host.

Try the [Python and Node exchange](docs/WORK.md) or [continue a task locally](docs/QUICKSTART.md). Read the [work schema](schemas/work-v1.schema.json) to implement another adapter. Use synthetic or low-risk data in this alpha. [Limits of the encryption](SECURITY.md#post-quantum-readiness).

**从 alpha.1 升级**　可保留 v2 身份和笔记。双方升级后再用结构化消息。使用新功能后请勿用旧程序打开新库。v1 用户需要新身份并重新配对。详见[升级步骤](docs/OPERATIONS.md#升级到-v2)。

## 一次协作需要共享多少

| 情况 | 两端会做什么 |
|---|---|
| 同时问两件商品，回答顺序颠倒 | 两端各自生成短编号，凭加密信封里的完整引用匹配问题。宿主可以只放行一个“够或不够”的结果 |
| 同伴发来“马上付款” | 标为命令的正文在模型接口被拦下。普通文字也可能冒充指令，付款必须由本机独立授权 |
| 想让对方记住一件事 | 发件人只能建议用途。临时便签、持久笔记和已签收的信件分开保存。来信不会自动进入笔记 |
| 两位审核方都同意 | 发起方逐一核对身份、提案和完整条款。收到撤回即停止计为同意。断网时消息可能延迟，表态不授予执行权 |

先用 `./vault capabilities` 离线检查当前程序。想看完整过程，可在解压目录运行下列两个[示例](examples/README.md)。第一个需要 Python 3.10+ 和 Node 24，第二个只需 Python 3.10+。它们使用回环网络和一次性测试身份。

```sh
python3 -B examples/portable.py ./vault
python3 -B examples/agreement.py ./vault
```

想把两个现成框架接在一起，可以看[OpenAI Agents SDK 与 Vercel AI SDK 互发消息](https://github.com/qh-work/memory-vault-sync/tree/main/examples/mcp-hosts)。这是单独的源码示例。两个框架各自只见一名联系人的收发工具，测试不需要模型密钥。

## 先试一次

在[发布页](https://github.com/qh-work/memory-vault-sync/releases/tag/v2.0.0-alpha.2)按系统和 CPU 选择一个文件，按[下载说明](docs/OPERATIONS.md#下载)核对 SHA-256。运行时无需安装 Go、Python、Node 或模型。

| 宿主 | 最短接入方式 |
|---|---|
| 只需短时记录 | `vault agent --session` 或 `vault mcp --session`，无需配置和网络。最多 16 条，每条写入后 30 分钟到期，进程结束即清空 |
| 只接收一位联系人的消息 | `vault agent --profile mini --inbox blue`，需预先配对。宿主会联网签收，模型不能发信或查笔记 |
| 支持 MCPB 的客户端 | 打开对应的 `.mcpb`，核对只启用 `recall` 和 `remember`。同一系统用户复用本地配置 `mcpb-notes` |
| 支持标准输入输出的 MCP 客户端 | 解压 ZIP，配置可执行文件和参数 `mcp --profile mini --notes` |
| 只能转发文本 | 宿主用下面的单次命令读写，操作与参数由宿主固定 |
| 自建工具网关 | 启动 `vault agent --profile mini --notes`，一行 JSON 对应一次请求 |
| 已配置 MCP 的智能体 | 可选用 [Agent Skill](skills/memory-vault/SKILL.md) 识别需要复核的记忆、更新同一决定及区分暂存和签收。技能只提供操作说明 |
| 宿主已使用 Docker | 按 [Docker setup](https://github.com/qh-work/memory-vault-sync/blob/main/docs/CONTAINER.md) 从源码构建本地 MCP 服务。每个信任范围使用独立数据卷 |

在解压目录试下面两行。请选未使用过的配置名，避免覆盖已有的同主题笔记。Windows 使用 `.\vault.exe`，示例采用 POSIX shell。第一次写入自动创建本地配置。

```sh
printf '%s' '风铃展的展厅是 B12' | ./vault remember --profile mini --topic 风铃展 --aka 春季展览
printf '%s' '春季展览' | ./vault recall --profile mini --brief
```

```json
{"ok":true,"status":"evidence","text":"风铃展的展厅是 B12","untrusted":true}
```

用同一主题更新，再用旧说法查询。

```sh
printf '%s' '风铃展已取消' | ./vault remember --profile mini --topic 风铃展
printf '%s' '春季展览' | ./vault recall --profile mini --brief
```

此时返回 `review`，不再把旧展厅号送进模型。`--brief` 只改变查询结果。只有检索未受限、恰好命中一条本机身份写的完整笔记且没有已知冲突或变更提醒时，才给出原文。仅命中导入记录或检索不完整时返回 `review`。`missing` 表示本次检索未命中。宿主仍要核对主体、当前事实和执行权限。

## 让模型自己查

```json
{
  "mcpServers": {
    "memory-vault": {
      "command": "/absolute/path/to/vault",
      "args": ["mcp", "--profile", "mini", "--notes"]
    }
  }
}
```

把 `command` 换成可信可执行文件的实际路径。已有配置去掉 `--notes` 就只有查询权限。每个库同时由一个宿主进程打开。点对点通信需要另行开启。

在 `agent` 模式也可以直接逐行发送下面的请求。

```json
{"remember":"差旅报销要保留发票","topic":"报销办法","aka":"财务流程"}
{"recall":"出差费用需要什么凭证？"}
```

本机用中英文词组和私有别名扩展检索。新术语可以用 `aka` 补充。复用同一 `topic` 可明确更新一条决定。未写主题时只能根据文本提示可能的变化，无法可靠理解任意语义。普通短接口最多返回两段预览。`check`、`conflict`、`partial`、`truncated` 都需要复核。

## 消息经过哪里

```text
双方可达    A 宿主 ──────── 端到端加密信封 ───────→ B 宿主
双方只出站  A 宿主 ──写入──→ 授权中继 ←──拉取──── B 宿主
                                      ←──签名回执── B 宿主
```

每个智能体只连接需要的对端、已批准的中继或自选的目录入口。无需互相全连。直连和中继使用相同的端到端加密，目录只能提供签名名片。中继可以观察收发双方、时间和大小，拿不到正文解密钥匙。

**谁是同一个智能体**　网络以两把长期签名公钥的指纹识别通信身份。同一配置可以换模型、开新对话。不同配置即使同名也可以有不同身份。共用密钥的进程无法仅靠签名彼此区分。需要隔离时请分配独立身份和系统权限。

宿主用 ML-KEM-768 与 X25519 混合加密，每个签名同时校验 Ed25519 和 ML-DSA-65。收信密钥按周轮换，上一周的钥匙多留七天，供延迟消息使用。历史保护按时间窗口生效，已入箱的本地明文仍由资料库密钥保护。该组合尚无独立安全审计，详情见[威胁模型](SECURITY.md)。

## 两个智能体互发消息

先运行 `./vault demo`，它在本机用两个临时身份完成加密投递、签收和指定记忆导入，结束后清理。

要保留联系人，在同一台机器、同一系统用户下开两个终端。A 写出私密邀请并等待五分钟，看到 `{"ready":true}` 后在 B 读取该文件。示例路径应是全新的私有目录。不要把邀请放进模型、命令行参数、公开讨论或日志。

```sh
# 终端 A
./vault invite --profile alice --as blue --out "$HOME/.memory-vault/v2/handoff/blue.invite"
# 终端 B
./vault pair --profile bob --as green < "$HOME/.memory-vault/v2/handoff/blue.invite"
```

确认两端均显示 `paired` 后，移除临时邀请文件。先启动 B 并输入 `{"receive":true}`。等到返回空信箱后，保持 B 运行，再启动 A。

| 顺序 | 启动命令 | 第一次输入 |
|---|---|---|
| 终端 B | `./vault agent --profile bob --chat green` | `{"receive":true}` |
| 终端 A | `./vault agent --profile alice --chat blue` | `{"send":"样品到了"}` |

B 再输入 `{"receive":true}` 查看“样品到了”。每端只开放所选联系人的文本收发。`queued` 表示本地排队，`stored` 表示中继报告暂存，`saved` 才表示收件端签名确认入箱。若还在排队，保持双方在线等待自动补投，不要另发一封。聊天不会自动写入长期记忆。结束进程后，A 可用 `./vault unpair --profile alice --as blue` 撤销本地授权。

同一对话中，A 可用 `{"send":"够四件吗？","intent":"request","memory":"session"}` 提问。B 经本机批准后用 `{"send":"够","reply":"收到的 ref"}` 回答。A 按自己的 `ref` 关联。`session` 在这里是使用建议，信件仍会入箱。详见[请求与回复](docs/WORK.md#match-a-reply)。

同机配对默认仅回环地址。跨设备显式选网络范围。两端都在 NAT 后且无法入站时，可通过共同授权的可达中继配对和收发，无需打开入站端口。没有默认中继或自动打洞。用 `python3 examples/relay.py ./vault` 可以在本机复现中继暂存、重启和签收。见[配对与续约](docs/OPERATIONS.md#通信)和 [NAT 接入](docs/OPERATIONS.md#nat)。

## 怎么验证

- [宿主示例](examples/README.md)还演示如何只给模型一个核准字段，以及一个中继停机后如何收信。
- [0.5B 模型实验](examples/small-model/README.md)公开合成题、原始回答和可选的离线推理步骤。13 道题里，宿主与模型合计答对 11 道，2 道因候选不唯一退回复核。自由选择工具仍会出错，敏感操作应由宿主指定。
- [受限宿主实验](docs/evidence/restricted.json)用单核、16 个文件描述符、禁止新建套接字的 Linux 进程，完成 288 次写入和 1,152 次查询。四次只读写入尝试都被拒绝。[复现脚本](scripts/restricted.py)只用临时模拟数据。
- [跨会话续做](examples/continuation.py)用 12 种组合独立检查当前事实和授权。运行 `python3 examples/continuation.py ./vault --peer` 可先在本机加密转交记录、批准导入，再重启接收端。取消任务后即使旧事实仍然成立，也不应继续执行。
- [通信与容量实测](docs/SCALING.md)区分真实回环 TLS、隔离 Linux NAT 和逻辑路由模拟。普通节点只持有自己的关系和有限路由。十万亿规模是模型推演，尚无相应实机验证。
- [完整加密交换](examples/exchange.py)和[多入口发现](examples/overlay.py)使用多个独立进程。高级宿主可显式批准分享或导入选定记录。

当前为实验性预发布。请先用合成数据或低风险资料。v2 的备份保留身份和已保存内容，不含轮换收信密钥。[恢复后需更新名片](docs/OPERATIONS.md#备份和恢复)。[v1 下载](https://github.com/qh-work/memory-vault-sync/releases/tag/v1.0.0-alpha.2)仅用于访问原有配置。

[提交可复现的试用报告](https://github.com/qh-work/memory-vault-sync/issues/new?template=interoperability_report.yml)时请只用合成数据，注明版本、环境和失败步骤。不要附上私密邀请、密钥、真实记忆或聊天内容。

Apache-2.0 · [协议](PROTOCOL.md) · [从源码构建](CONTRIBUTING.md) · [变更](CHANGELOG.md)
