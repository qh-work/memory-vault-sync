# 宿主操作手册

普通模型只需看 [一页操作说明](../AI_START_HERE.md)。本文面向安装程序、持有密钥和决定授权的人。命令示例从解压目录执行。Windows 把 `./vault` 换成 `.\vault.exe`。

## 下载

从 [v1.0.0-alpha.1](https://github.com/qh-work/memory-vault-sync/releases/tag/v1.0.0-alpha.1) 下载 ZIP 和 `SHA256SUMS`。每个 ZIP 包含一个独立可执行文件、示例和文档。运行时无需 Go、Python、Node、GitHub 账号或模型服务。

| 系统 | x86-64 | ARM64 |
|---|---|---|
| Linux | `linux-amd64` | `linux-arm64` |
| macOS | `darwin-amd64` | `darwin-arm64` |
| Windows | `windows-amd64` | `windows-arm64` |

例如 Linux x86-64 使用 `memory-vault-v1.0.0-alpha.1-linux-amd64.zip`。解压前计算 SHA-256，逐字符比对同名条目。macOS 可用 `shasum -a 256 文件名`，Linux 可用 `sha256sum 文件名`，PowerShell 可用 `Get-FileHash 文件名 -Algorithm SHA256`。同渠道的校验表只能检查文件是否匹配。发布物未经 Apple 公证或 Windows 代码签名。可在可信机器上按 [源码构建说明](https://github.com/qh-work/memory-vault-sync/blob/main/CONTRIBUTING.md) 重建并核对二进制摘要。

## 最小接入

先执行 `./vault demo`。输出中 `delivery` 为 `saved`，批准前后命中数分别为 0 和 1，`recall_network` 为 `false`。程序结束后删除这次演示的临时身份。

```sh
./vault init --profile mini
./vault agent --profile mini --allow recall,remember
```

`init` 只需成功执行一次。`agent` 按行读取 UTF-8 JSON，每次回一行。关闭标准输入结束进程。可只复制 `vault` 到安装目录。宿主负责运行进程、传递请求和保存密钥。给不具备工具调用能力的模型传入宿主选中的少量结果即可，不要把模型的任意输出直接作为命令。

| 操作 | 单行请求 | 边界 |
|---|---|---|
| 查询 | `{"recall":"配色"}` | 查询最多 256 个 UTF-8 字节，最多 2 条预览 |
| 记录 | `{"remember":"配色选青绿色"}` | 最多 1,024 字节，只写普通笔记，默认相同文本幂等 |
| 收信 | `{"receive":true}` | 最多两条文本，附件仅显示数量 |
| 翻页 | `{"receive":true,"after":2}` | 使用上次返回的 `next`，预览不会删除来信 |
| 发信 | `{"send":"周五见","to":"blue"}` | 最多 1,024 字节，只能向授权别名排队发文本 |

`--allow` 是完整权限清单，默认仅 `recall`。可以只给 `remember`，使采集端无法读回历史。每次向模型返回的内容均为不可信数据。`truncated` 表示这段原文被截断，`partial` 表示检索结果受预算或数量限制。出现 `conflict` 时请同时核对有冲突的证据。短接口不提供改写关系、导入、确认消费、删除、重试、配置或网络同步工具。

紧凑 JSON 行请求最多 4,096 字节。宿主可以给写入或发信附加 `request`，它应在重试时保持不变，例如 `{"send":"周五见","to":"blue","request":"event_2026_01"}`。省略时每次发信都会新建消息。MCP 没有提供请求键参数，尤其不要在结果未知时自动重放发信工具。

### MCP

宿主先完成 `init`。下面是常见配置结构。把 `vault` 换成宿主可执行文件路径，或让宿主在已配置的 PATH 中找到它。

```json
{
  "mcpServers": {
    "notes": {
      "command": "vault",
      "args": ["mcp", "--profile", "mini", "--allow", "recall,remember"]
    }
  }
}
```

MCP 使用 JSON-RPC 2.0 标准输入输出。`recall` 只需 `query`，`remember` 只需 `text`，`receive` 可带 `after`，`send` 需要 `text` 和 `to`。只列出选中的工具。模型没有文件、命令行或网络权限时，进程由受信任的宿主或网关运行。宿主必须提供传输渠道。工具权限限制不约束本来就拥有宿主文件权限的程序。

### 配置目录和隔离

`--profile mini` 对应主目录下的 `.memory-vault/data/v-mini/vault.db` 和 `.memory-vault/keys/v-mini.key`。名称使用小写字母开头，后续可含数字、下划线或短横线，总长至多 32。这里的配置名只是选择本地数据库的快捷方式。不同信任范围使用不同数据库和系统权限。

所有命令都能把 `--profile mini` 替换为 `--state DIR --key-file FILE`。生产环境建议把密钥放在单独挂载的受保护目录。密钥文件是 32 个随机字节，必须在状态目录之外。新建时使用私有目录和文件，Unix 下对应 0700 和 0600。Windows 需要操作者限制 NTFS ACL。不要让密钥和备份一起进入共享盘、仓库、聊天或模型上下文。

同一数据库只允许一个宿主进程持有写锁。多个模型可由同一宿主排队调用，互不信任的模型不要共用此连接。`--allow recall` 可以查询这个库的所有可检索笔记。若同时授予检索和发信，模型可能把读到的文本再发出。敏感库宜分开。

## 通信

已授权的直连双方无需目录。先在本机查看完整流程。

```sh
python3 examples/exchange.py ./vault
python3 examples/overlay.py ./vault
```

第一条命令需要 Python 3.10 或更新版本，使用两个新进程。第二条命令另建 12 个临时路由进程，两边从不同入口发现对方。全部地址为回环 IP。独立部署时，由双方各自控制自己的库。

1. 两端分别运行 `init`，通过独立可信渠道核对输出中的完整 `id`。再以 `run --admin --listen 127.0.0.1:7101` 和 `run --admin --listen 127.0.0.1:7102` 启动，各自加上自己的 `--profile`。输入 `{"op":"card"}`，交换响应中的 `result`。
2. 发送端向本地管理进程提交 `trust`。`expected` 填独立核对过的收件方 ID，`card` 填对方签名卡片，`allow` 填 `{"send":true}`。收件端反向核对发送方，授予 `{"receive":true}`。下文列出完整参数。每次 `trust` 替换整份授权。
3. 关闭发送端管理进程，再让宿主执行 `./vault agent --profile alice --allow send --to "blue=$BOB_ID" --network --sync-every 10s`。`BOB_ID` 是宿主保存的公开 ID。别名用小写字母开头，总长最多 24，可包含数字、下划线或短横线，`local` 与 `peer` 为保留字。最多设置八个互异的 `--to`。模型只需发送 `{"to":"blue","send":"周五见"}`。
4. 收件端须维持已公开地址的监听，也可以在同一地址改用 `agent --allow receive --listen 127.0.0.1:7102`。轮询 `{"receive":true}` 查看来信。收到 `queued` 只能说明发送端已经入队。操作者可在完整接口中检查 `progress` 和签名回执。

`--network` 开启出站能力，`--listen IP:PORT` 同时开启入站和出站。使用端口 0 可让系统选择空闲端口。`--scope` 默认 `loopback`，`lan` 只用私网地址，`internet` 限制为允许的公网地址。端点只支持标准数字 IP 和端口。`--advertise` 可指定实际可达的映射地址。跨设备部署需要额外处理端口映射、防火墙、时钟和访问控制。没有内置 NAT 穿透。不要在未评估风险前向公网开放端口。

## 宿主管理

`vault run` 使用 `{"op":"名称","args":{}}`，响应含 `ok`、`authority` 和 `result` 或 `error`。`args` 为空时可省略。所有不可信结果只供参考。`--admin` 只交给受信任的本地程序，严禁将它直接暴露为模型工具。Python 和 Node 包装在 `clients/` 内，不依赖第三方包。

示例中的 `alice`、`bob` 是 [exchange.py](../examples/exchange.py) 用 `init` 得到的公开 ID，`a` 和 `b` 是已开启管理权限的本地客户端。

```python
a.call("trust", expected=bob, card=b.call("card"), allow={"send": True, "share": True})
b.call("trust", expected=alice, card=a.call("card"), allow={"receive": True, "import": True})
```

| 操作 | 参数与行为 |
|---|---|
| `status` | 本地身份、版本和分项数量 |
| `remember` | `request,kind,text`，可选 `tags,related,supersedes,conflicts`。关联项填已有记录 ID 的数组 |
| `inspect` / `recall` | 按 `id` 查看签名和关系，或以 `query,limit` 搜索，最多 16 条 |
| `receive` | `after,limit`，按本地入箱序号分页，最多 6 条。不会自动消费 |
| `send` | `request,to,text`，可选 `reply_to,ttl,memories`。`run --send` 限文本，`--admin` 可选自己的原始记录 ID，最多 4 条 |
| `progress` / `retry` | `id` 为消息 ID。查询完全本地。重试要求已开网络及 `--admin` 或 `--send` |
| `sync` | 已开启网络时执行一次有界同步。`limit` 为 1 至 64，默认 16。收发分别有工作预算 |

以下操作只在 `run --admin` 可用。

| 操作 | 参数与行为 |
|---|---|
| `card` / `peer` | 生成自己的签名卡片，或用 `id` 查询已授权联系人。生成卡片时使用当前监听或通告地址 |
| `trust` | `expected,card,allow`，可选 `via,replicas,restore`。`restore:true` 才能明确恢复撤销过的联系人 |
| `revoke` | 按 `id` 撤销当前本地权限。旧授权下的排队消息不会因重新授权而恢复发送 |
| `accept` / `consume` | `accept` 用 `id,memories` 导入收到的精确记录子集。`consume` 用 `id` 删除该条收件内容 |
| `sharing` / `cancel` / `forget` | `sharing` 用记忆 ID 列出最早 32 条待发引用。`cancel` 用消息 ID 停止后续尝试。`forget` 用记忆 ID 逻辑删除本地内容，有待发引用则返回 `busy` |
| `lane` | 在中继上为 `from,to` 设置 `until,items,bytes`，三个额度均为 0 时撤销 |
| `lookup` / `announce` | 查找 `id`，或主动发布自己的卡片。可选 `spread` 为 1 至 3。发布还可选 `copies`，默认为 5 |
| `join` / `refresh` | 志愿路由节点联系入口，或轮换检查已学习邻居。普通记忆节点不需要它们 |
| `sweep` | 手动回收过期项目，`limit` 默认为 128，最大 512 |

`request` 为 8 至 96 个 ASCII 字母、数字、下划线或短横线。保存和投递用不同的请求键。超时重试时保留相同参数与请求键，更改输入会返回 `conflict`。`ttl` 以秒为单位，范围 60 至 604800，默认 86400。`kind` 支持 `note`、`fact`、`decision`、`preference`、`goal`、`progress`、`correction` 和 `experience`。

### 离线中继

双方先分别核对中继卡片，并以 `allow={"relay": True}` 授权。中继操作者为每一条方向设置独立配额。然后双方在各自 `trust` 中把中继 ID 列入 `via`。发送端可用 `replicas` 选择 1 至 3 份，默认最多 2 份。收件端应批准所有可能被选择的中继。

```python
import time
relay.call("lane", **{"from": alice, "to": bob, "until": int(time.time()) + 172800,
                     "items": 100, "bytes": 4 * 1024 * 1024})
a.call("trust", expected=bob, card=card_b, allow={"send": True}, via=[relay_id])
b.call("trust", expected=alice, card=card_a, allow={"receive": True}, via=[relay_id])
```

直连不可用时只使用冻结在消息上的已授权中继。收件方可以不监听，改用 `--network --sync-every 10s`。空信箱会逐步延后下次后台轮询，最长约五分钟，再加定时器间隔和信箱轮换时间。显式 `sync` 会立即尝试选中的信箱。`stored` 表示中继报告暂存，`saved` 才有目的端签名。`blocked`、`cancelled_unconfirmed`、`expired_unconfirmed` 表示本端不会继续发送，无法排除先前已送达。

### NAT

| 条件 | 最短路径 |
|---|---|
| 在同一可路由私网 | 两端用 `--scope lan` 和可达的私网监听地址 |
| 目的端具有公网地址或既有映射 | 目的端用 `--scope internet --listen 0.0.0.0:7400 --advertise 实际公网IP:外部端口`。发送方只需主动连出。反向投递仍需独立可达路径 |
| 双方都无法接受入站连接 | 使用共同可达的中继，并为两个方向分别授权。双方只运行 `--network --scope internet --sync-every 15s` 加各自配置，不设置监听端口 |
| 既没有可达的对方，也没有获准且可达的中继 | 无法跨网络交付。缺少地址和路由时拒绝入队。已有待发信件会在到期前有限重试 |

中继可由通信参与者自行部署。没有默认中继，也没有自动打洞、UPnP 开端口或 NAT 类型探测。公开目录只解决找地址的问题。单独发布一张没有监听端点的名片无法产生投递路径。

[隔离内核测试](SCALING.md#nat)使用模拟公网段，测试时各进程选择 LAN 范围。实际部署按中继对外地址所在的范围选择。中继能看到双方 ID、时间和流量，无法解开正文。没有可用出站 TCP 的封闭网络需要额外的宿主传输支持。

### 可选目录

`--directory N` 开放公开名片目录，容量最高 100 万。`--router` 另行选择成为志愿路由节点，必须配置目录和监听。使用 `trust` 给互相独立的入口授予 `router`。只有允许公开介绍该手动入口时才同时授予 `introduce`。志愿路由节点通过 `join` 学习其它自愿参与者。第一个节点可以单独启动，后来的节点从已核对入口加入。

终端可以用 `announce` 公开自己的签名卡片，用 `lookup` 按已知身份定位。结果不能替代独立核对和本地授权。卡片最长有效 30 天。对方换地址或到期时，用新卡片和完整权限重新 `trust`。同一身份不接受旧修订号或不同加密公钥。

`--route-every 30m` 让志愿路由定期复查邻居并重新加入。`--announce-every 24h` 定期向目录发布自己的卡片。这两个选项分别启用，首次执行在一个周期后。`--sync-every` 只处理信件和到期回收。当前台无需标准输入时，用 `serve --listen IP:PORT` 加相应选项，启动时输出自己的卡片。若只需与已知联系人通信，可以完全省略目录。

## 备份和恢复

关闭占用数据库的进程。备份覆盖完整的加密状态，包括已有信任、待发任务与历史收件。保管好独立的密钥文件，没有它无法恢复。以下示例假设备份目录由当前用户独占。

```sh
./vault backup --profile mini --out ./backups/mini.vault
./vault restore --state ./recovered --key-file "$HOME/.memory-vault/keys/v-mini.key" --from ./backups/mini.vault
./vault agent --state ./recovered --key-file "$HOME/.memory-vault/keys/v-mini.key"
```

恢复必须使用原密钥，目标必须是尚不存在的数据库文件。目标文件系统需支持硬链接。恢复前验证整个归档的 HMAC。核对恢复后的身份，先离线检查授权、撤销记录、待发任务和备份时间。旧快照可能复活过期的本地决定或重复外部动作。不要让同一身份的两个分叉同时上线。历史版本数据库没有迁移入口。

`forget` 和 `consume` 只改变当前逻辑数据。之前的备份、文件系统快照、数据库空闲页、其它设备和已经发出的副本仍可能保留历史内容。更多边界见 [安全说明](../SECURITY.md)。
