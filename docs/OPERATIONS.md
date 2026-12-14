# 宿主操作手册

普通模型只需看 [一页操作说明](../AI_START_HERE.md)。本文面向安装程序、持有密钥和决定授权的人。命令示例从解压目录执行。Windows 把 `./vault` 换成 `.\vault.exe`。

## 升级到 v2

请先保存旧版本、原始解锁文件和可验证备份。v2 使用独立目录，新身份需要重新核对。原有数据库、名片、邀请、备份和排队密文仍属于原版本。即使配置名相同，v2 初次使用也是新库，MCPB 同样如此。旧版数据可用对应程序离线查看。不要把旧文件移进 v2 目录，也不要让两代程序共写一个路径。

通信双方及使用的中继和目录都需要升级。v2 只接受混合 TLS 密钥交换和双签名身份验证。消息另用 ML-KEM-768 与 X25519 的混合 HPKE 加密。模型无需新工具和密钥权限。加密覆盖正文，通信元数据和本机系统管理员仍在信任边界内。

## 下载

从 [v2.0.0-alpha.1](https://github.com/qh-work/memory-vault-sync/releases/tag/v2.0.0-alpha.1) 下载 ZIP 和 `SHA256SUMS`。每个 ZIP 包含一个独立可执行文件、示例和文档。运行时无需 Go、Python、Node、GitHub 账号或模型服务。

| 系统 | x86-64 | ARM64 |
|---|---|---|
| Linux | `linux-amd64` | `linux-arm64` |
| macOS | `darwin-amd64` | `darwin-arm64` |
| Windows | `windows-amd64` | `windows-arm64` |

例如 Linux x86-64 使用 `memory-vault-v2.0.0-alpha.1-linux-amd64.zip`。解压前计算 SHA-256，逐字符比对同名条目，十六进制字母忽略大小写。macOS 可用 `shasum -a 256 文件名`，Linux 可用 `sha256sum 文件名`，PowerShell 可用 `Get-FileHash 文件名 -Algorithm SHA256`。同渠道的校验表只能检查文件是否匹配。发布物未经 Apple 公证或 Windows 代码签名。可在可信机器上按 [源码构建说明](../CONTRIBUTING.md)从对应版本标签的源码重建并核对二进制摘要。如要对整个发布目录做离线复核，下载全部 6 个 ZIP、6 个 MCPB、`manifest.json` 和 `SHA256SUMS` 到一个空目录，在对应版本源码中运行完整校验。

### MCPB 安装

支持 MCPB 0.3 二进制扩展的客户端可以直接打开 `memory-vault-notes-v2.0.0-alpha.1-系统-架构.mcpb`。先和 ZIP 一样校验下载摘要。MCPB 清单限制操作系统，处理器架构仍由你选择。内部 `server/vault` 或 `server/vault.exe` 与同平台 ZIP 程序逐字节相同。启动参数固定为 `mcp --profile mcpb-notes --notes`，只开放本地笔记读写。它不启用网络。

这些包没有应用商店签名或公证。若客户端限制未签名扩展，使用 ZIP 和下方标准输入输出配置即可。相同系统用户默认复用同一 `mcpb-notes`，不要让多个客户端同时占用它。更换安装包不会轮换身份，也不会删除现有数据。不同信任范围请用 ZIP 分配独立的配置。

## 最小接入

先执行 `./vault demo`。输出中 `delivery` 为 `saved`，批准前后命中数分别为 0 和 1，`recall_network` 为 `false`。程序结束后删除这次演示的临时身份。

```sh
./vault agent --profile mini --notes
```

`--notes` 允许本地读写，首次在资料库和密钥都缺失时自动初始化。只剩其中之一会拒绝启动。也能先单独运行 `./vault init --profile mini` 取得公开 ID，再在已有配置上启动默认只读接口。`agent` 按行读取 UTF-8 JSON，每次回一行。关闭标准输入结束进程。可只复制 `vault` 到安装目录。宿主负责运行进程、传递请求和保存密钥。给不具备工具调用能力的模型传入宿主选中的少量结果即可，不要把模型的任意输出直接作为命令。

| 操作 | 单行请求 | 边界 |
|---|---|---|
| 查询 | `{"recall":"配色"}` | 查询最多 256 个 UTF-8 字节，分词后须有 1 至 32 个不同索引词。长问题先提取关键词。最多 2 条预览 |
| 记录 | `{"remember":"配色选青绿色"}` | 最多 1,024 字节，未分主题时默认相同内容和别名幂等 |
| 定向更新 | `{"remember":"配色改用深蓝","topic":"主色","aka":"品牌颜色"}` | 自首次写入就固定同一主题。以后同名写入将替代该主题当前版本。别名可省略 |
| 收信 | `{"receive":true}` | 最多两条文本，附件仅显示数量 |
| 翻页 | `{"receive":true,"after":2}` | 使用上次返回的 `next`，预览不会删除来信 |
| 发信 | `{"send":"周五见","to":"blue"}` | 最多 1,024 字节，只能向授权别名排队发文本 |

`--allow` 是完整权限清单，默认仅 `recall`。可以只给 `remember`，使采集端无法读回历史。每次向模型返回的内容均为不可信数据。`truncated` 表示这段原文被截断，`partial` 表示检索结果受预算或数量限制。出现 `conflict` 时请同时核对有冲突的证据。短接口不能提供任意关系 ID、导入、消费、删除、配置或手动同步。只写采集端不能指定 `topic`。`--notes` 和 `--chat` 是明确的预设，不能与 `--allow`、`--to` 或底层网络参数混用。

`topic` 最长 64 个 UTF-8 字节，`aka` 最长 128 字节。原文及规范化后都要满足上限。未使用的字段直接省略。标签必须能分词，禁止空串、控制符、换行、半角双引号和反斜线。主题用 Unicode NFKC、大小写折叠和统一空白来比较，作用域为整个本地配置。两个标签都仅在本地加密保存，不随选中记录发送。主题更新保留旧版历史，在查询预算内可通过旧词定位新版。已有显式纠正或未解决的冲突时会拒绝替换。相同主题按有效提交顺序更新，没有版本前置条件，多个调用方应由宿主协调。不同主题可以避免误替换，同库仍可互查。隔离权限需要独立配置。

普通短接口的 `check` 表示需复核。一条笔记里的取消或变更措辞就可能触发它，包括带主题的笔记和已导入记录。系统还会比较本机同类型、同一可识别主语、无主题和显式关系的短笔记，隐藏疑似过时的正文。管理端 `run` 的 `recall` 可返回 `older` 和 `review` 供复核。规则会错判和漏判，不应据此猜测实时状态。旧库不会被后台扫描以补建提示索引。

### 无工具权限的模型

宿主固定操作，将正文以 UTF-8 写入标准输入，关闭管道后读取一条 JSON。换行和看似 JSON 的文本按字面处理，只移除最后一个 LF 或 CRLF。密钥和操作参数均不交给模型。

```sh
printf '%s' '下周读书会在北厅' | ./vault remember --profile mini --topic 读书会
printf '%s' '读书会' | ./vault recall --profile mini --brief
```

`recall`、`agent` 与 `mcp` 都可使用 `--brief`。它只改变查询结果。检索未受限、恰好命中一条由本机身份创作的完整候选，且没有冲突或变更提示时，返回 `status=evidence` 和 `text`。`missing` 表示本次检索无命中。多条候选、仅命中导入记录、正文截断或检索不完整（包括受限时零命中）均返回 `review`。`missing` 和 `review` 都没有正文。让宿主先检查状态，核对主体与时效后只向模型提供必要的原文。单条候选也可能不相关。缺资料时不要让模型自行补写或发信。可用 [0.5B 合成实验](../examples/small-model/README.md)复现。

紧凑 JSON 行请求最多 4,096 字节。宿主可以给写入或发信附加 `request`，它应在重试时保持不变，例如 `{"send":"周五见","to":"blue","request":"event_2026_01"}`。省略时每次发信都会新建消息。单次 `send`、`remember` 支持 `--request`。命令行参数可能被进程列表或历史记录保存。私密标签用 JSON 行传入。同一主题的正文和 `aka` 都与当前原文完全相同才不创建新版本。省略原先的 `aka` 也会更新。重试旧请求键时，若该版本已被替代则返回 `conflict`，已遗忘则返回 `not_found`。缺少稳定请求键时，A 更新为 B 后再提交 A 被视为主动恢复。MCP 不接受请求键参数，结果未知时要先核对当前状态，禁止盲目重发。

### MCP

下面的配置可直接创建本地读写配置。把 `vault` 换成宿主可执行文件路径，或让宿主在已配置的 PATH 中找到它。

```json
{
  "mcpServers": {
    "notes": {
      "command": "vault",
      "args": ["mcp", "--profile", "mini", "--notes"]
    }
  }
}
```

MCP 使用 JSON-RPC 2.0 标准输入输出。`recall` 只需 `query`，`remember` 只需 `text`，可选 `topic` 和 `aka`。`receive` 可带 `after`。`--chat` 的 `send` 只需 `text`，底层 `--allow send --to 别名=ID` 模式还需 `to`。只列出选中的工具。模型没有文件、命令行或网络权限时，进程由受信任的宿主或网关运行。宿主必须提供传输渠道。工具权限限制不约束本来就拥有宿主文件权限的程序。

### 配置目录和隔离

`--profile mini` 对应主目录下的 `.memory-vault/v2/data/v-mini/vault.db` 和 `.memory-vault/v2/keys/v-mini.key`。名称使用小写字母开头，后续可含数字、下划线或短横线，总长至多 32。这里的配置名只是选择本地数据库的快捷方式。不同信任范围使用不同数据库和系统权限。

生成联系人名片时，宿主在数据库旁创建加密文件 `vault.db.keys`，保存独立随机生成的收信密钥。本地笔记配置无需这个文件。不要单独删改或从旧快照替换它。已经签发名片的配置在缺少该文件、内容损坏或与名片不符时拒绝打开。只要资料库和解锁文件仍完整，就能用只读命令 `vault backup` 另存本地记录，再恢复到全新目录。该命令不访问、修复或清理轮换密钥。

使用 `--state DIR --key-file FILE` 时需要先执行 `init`，再用 `--allow recall,remember` 选择权限。单独的 `--notes` 快捷方式要求命名配置。生产环境建议把密钥放在单独挂载的受保护目录。密钥文件是 32 个随机字节，必须在状态目录之外。新建时使用私有目录和文件，Unix 下对应 0700 和 0600。Windows 需要操作者限制 NTFS ACL。不要让密钥和备份一起进入共享盘、仓库、聊天或模型上下文。

同一数据库只允许一个宿主进程持有写锁。多个模型可由同一宿主排队调用，互不信任的模型不要共用此连接。`--allow recall` 可以查询这个库的所有可检索笔记。若同时授予检索和发信，模型可能把读到的文本再发出。敏感库宜分开。

## 通信

### 一次邀请

以下操作由可信宿主执行。先用两个新配置在同一台机器尝试。全部模型工具均无配对权限。

1. A 执行 `./vault invite --profile alice --as blue --out "$HOME/.memory-vault/v2/handoff/blue.invite"`。收到 `{"ready":true}` 后保持运行。它只在私有目录新建文件，不能覆盖已有文件。邀请五分钟内有效。
2. B 在同机同账号的另一终端执行 `./vault pair --profile bob --as green < "$HOME/.memory-vault/v2/handoff/blue.invite"`。跨设备请通过认证的私密渠道传递文件。已知公钥时，双方分别加 `--expect 对方公开ID`。任何能拿到邀请并连上 A 的人都可能先行兑换。配对或超时后移除临时文件。
3. 两端都应返回 `paired` 和对方公开 `id`。核对后，A 启动 `./vault agent --profile alice --chat blue`，B 启动 `./vault agent --profile bob --chat green`。把 `agent` 换成 `mcp` 可给宿主两个工具。`--chat` 开启已保存范围内的网络，双向文本授权只限这一位联系人。需要记忆时可同时给 `--notes`，此时要考虑模型转发笔记的风险。
4. A 输入 `{"send":"下周见"}`，B 输入 `{"receive":true}`。非空回复的 `next` 可作为下次的 `after`，收件游标只计算该联系人。每次最多展示两条，读取不删除。消息可能乱序。宿主可用完整接口消费已处理的信件。
5. 关闭常驻进程后可以改用下方单次模式。完成示例后再撤销授权。

省略 `--out` 时，宿主把以 `mv2.` 开头的一整行写到标准输出。请使用私密管道。邀请最长 36 KiB，直接粘贴到终端可能被静默截断。避免把邀请及其证明放入提示词、公开网页、命令参数、笔记或日志。续约请另选新文件名。Windows PowerShell 可以在同一私有目录用 `Get-Content -LiteralPath .\blue.invite | .\vault.exe pair --profile bob --as green` 读取单行 ASCII 邀请。

默认监听本机回环地址，首次分配空闲端口并保存。`--chat` 重启时需要该端口仍可用。同一私网的两台设备分别在 `invite` 和 `pair` 加上 `--scope lan --listen 本机私网IP:0`。直连要求两边有路由、IP 与连接来源相符。IP 改变或名片到期（最长 30 天）时，A 运行 `./vault invite --profile alice --as blue --renew --out "$HOME/.memory-vault/v2/handoff/renew.invite"`。`--renew` 内置原身份校验，不能同时加 `--expect`。B 用原短名再执行 `pair`。双方保留原网络范围，跨设备时带上新的本地监听地址，使用中继时带上原 `--via`。若中继名片已过期，请先按原授权刷新。续约不能恢复已撤销的联系人。若确认回包丢失或写盘失败，可能只完成一侧。先核对双方公开 ID，再用同一短名和 `--expect` 重做。发现身份不符先撤销。

单次模式适合只有一种权限的上游。发送完成后进程会退出，`queued` 或 `stored` 可由常驻发送端自动补投。也可带不变的请求键和原文再次执行单次发送，任务到达重试时间后才会再尝试投递。直连新来信需要常驻接收端监听。单次读取展示本地已保存的信件，经过中继时额外尝试一次有界拉取，离线缓存会标 `offline` 和 `partial`。

```sh
printf '%s' '只发送这段获准文字' | ./vault send --profile alice --chat blue --request event-1042
./vault receive --profile bob --chat green
```

常驻 `--chat` 启动时同步一次，每五秒检查到期任务，空白中继轮询逐步退避。每轮只处理所选联系人的至多 8 条出站任务，在指定中继最多读取 4 页，不确认其他人的消息。每次预览仅代表本地已到达的页面。空白预览无法证明所有上游都没有新信。重启后可继续补投，默认时效 24 小时。`saved` 表示目的端已签收入箱，仍需另行确认是否阅读或执行。

完成后关闭相应进程。A 可用 `./vault unpair --profile alice --as blue` 撤销本地授权，B 用 `./vault unpair --profile bob --as green` 独立撤销。该操作保留原短名，无法远程删除副本。管理端手动改权或撤销后，即使重新授予普通联系人权限也不会复原短名。

### 自定义单向授权和导入

已授权的直连双方无需目录。需要单向权限、附带记录或自定义路由时，使用下方管理流程和独立配置。

```sh
python3 examples/exchange.py ./vault
python3 examples/overlay.py ./vault
```

第一条命令需要 Python 3.10 或更新版本，使用两个新进程。第二条命令另建 12 个临时路由进程，两边从不同入口发现对方。全部地址为回环 IP。独立部署时，由双方各自控制自己的库。

1. 两端分别运行 `init`，通过独立可信渠道核对输出中的完整 `id`。再以 `run --admin --listen 127.0.0.1:7101` 和 `run --admin --listen 127.0.0.1:7102` 启动，各自加上自己的 `--profile`。输入 `{"op":"card"}`，交换响应中的 `result`。
2. 发送端向本地管理进程提交 `trust`。`expected` 填独立核对过的收件方 ID，`card` 填对方签名卡片，`allow` 填 `{"send":true}`。收件端反向核对发送方，授予 `{"receive":true}`。下文列出完整参数。每次 `trust` 替换整份授权。
3. 关闭发送端管理进程，再让宿主执行 `./vault agent --profile alice --allow send --to "blue=$BOB_ID" --network --sync-every 10s`。`BOB_ID` 是宿主保存的公开 ID。别名用小写字母开头，总长最多 24，可包含数字、下划线或短横线，`local` 与 `peer` 为保留字。最多设置八个互异的 `--to`。模型只需发送 `{"to":"blue","send":"周五见"}`。
4. 收件端须维持已公开地址的监听，也可以在同一地址改用 `agent --allow receive --listen 127.0.0.1:7102`。轮询 `{"receive":true}` 查看来信。收到 `queued` 只能说明发送端已经入队。操作者可在完整接口中检查 `progress` 和签名回执。

**权限范围**　`--to` 只限制新发信的目标。未启用 `--chat` 时，`--allow receive` 可预览整个配置的收件箱，包括已撤权联系人的历史来信。普通 `--sync-every` 也会处理整个配置的待发任务和信箱。只允许一位联系人时，请使用 `--chat` 或独立配置。模型能看到可用工具和展示的别名，避免用隐私信息命名。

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
| `remember` | `request,kind,text`，可选 `tags,related,supersedes,conflicts`。关联项填已有记录 ID 的数组。仅用 `kind=correction` 不会替换旧记录，需指定 `supersedes`。这些关系不随记录发送 |
| `inspect` / `recall` | 按 `id` 查看签名和关系，或以 `query,limit` 搜索，最多 16 条 |
| `receive` | `after,limit`，按本地入箱序号分页，最多 6 条。不会自动消费 |
| `send` | `request,to`，可选 `reply_to,ttl`。`run --send` 需要 `text` 且不能附加记录。`--admin` 可发送 `text`、`memories` 或两者，记录限自己写的原始记录 ID，最多 4 条 |
| `progress` / `retry` | `id` 为消息 ID。查询完全本地。重试要求已开网络及 `--admin` 或 `--send` |
| `sync` | 已开启网络时执行一次有界同步。`limit` 为 1 至 64，默认 16。收发分别有工作预算 |

以下操作只在 `run --admin` 可用。

| 操作 | 参数与行为 |
|---|---|
| `card` / `peer` | 生成自己的签名卡片，或用 `id` 查询已授权联系人。使用当前监听或通告地址。仅管理员可传 `renew:true` 强制签发更高修订号 |
| `trust` | `expected,card,allow`，可选 `via,replicas,restore`。`restore:true` 才能明确恢复撤销过的联系人 |
| `revoke` | 按 `id` 撤销当前本地权限。旧授权下的排队消息不会因重新授权而恢复发送 |
| `accept` / `consume` | `accept` 用 `id,memories` 导入收到的精确记录子集。`consume` 用 `id` 删除该条收件内容 |
| `sharing` / `cancel` / `forget` | `sharing` 用记忆 ID 列出最早 32 条待发引用。`cancel` 用消息 ID 停止后续尝试。`forget` 用记忆 ID 逻辑删除本地内容，有待发引用则返回 `busy` |
| `lane` | 在中继上为 `from,to` 设置 `until,items,bytes`。有效期最多 90 天，1 至 16,384 项，8,541 字节至 256 MiB，三者均为 0 时撤销 |
| `lookup` / `announce` | 查找 `id`，或主动发布自己的卡片。可选 `spread` 为 1 至 3。发布还可选 `copies`，范围 1 至 8，默认为 5 |
| `join` / `refresh` | 志愿路由节点联系入口，或轮换检查已学习邻居。普通记忆节点不需要它们 |
| `sweep` | 手动回收过期项目，`limit` 默认为 128，最大 512 |

`request` 为 8 至 96 个 ASCII 字母、数字、下划线或短横线。保存和投递用不同的请求键。超时重试时保留相同参数与请求键，更改输入会返回 `conflict`。`ttl` 以秒为单位，范围 60 至 604800，默认 86400。`kind` 支持 `note`、`fact`、`decision`、`preference`、`goal`、`progress`、`correction` 和 `experience`。

### 离线中继

本节介绍手动管理联系人。若要用 `--via` 邀请配对，请跳到 [NAT](#nat)，不要先手动授权对方。

双方先分别核对中继卡片，并以 `allow={"relay": True}` 授权。中继操作者为每一条方向设置独立配额。然后双方在各自 `trust` 中把中继 ID 列入 `via`。发送端可用 `replicas` 选择 1 至 3 份，默认最多 2 份。收件端应批准所有可能被选择的中继。

```python
import time
relay.call("lane", **{"from": alice, "to": bob, "until": int(time.time()) + 172800,
                     "items": 100, "bytes": 4 * 1024 * 1024})
a.call("trust", expected=bob, card=card_b, allow={"send": True}, via=[relay_id])
b.call("trust", expected=alice, card=card_a, allow={"receive": True}, via=[relay_id])
```

直连不可用时只使用冻结在消息上的已授权中继。收件方可以不监听，改用 `--network --sync-every 10s`。空信箱会逐步延后下次后台轮询，最长约五分钟，再加定时器间隔和信箱轮换时间。显式 `sync` 会立即尝试选中的信箱。`stored` 表示中继报告暂存，`saved` 才有目的端签名。`blocked`、`cancelled_unconfirmed`、`expired_unconfirmed` 表示本端不会继续发送，无法排除先前已送达。

中继每条队列记录按 1,024 字节元数据、5,357 字节签名加实际密文字节数计费。最小一封占 8,541 字节，配额小于这个数会被拒绝。确认后仅保留 6,381 字节的回执与元数据额度，过期清理后释放。索引、Base64 和数据库页还会占用额外空间。请用实际磁盘监测和限额管理物理用量。续期或撤销授权不清除旧用量。每个中继总计上限为 65,536 项和 512 MiB。

本地待发上限为 32,768 条和 256 MiB。中继暂存后仍占本地额度，直到重试或同步确认终态，或宿主明确取消。未消费收件箱最多 16,384 条和 256 MiB，单发送者最多用 32 MiB。两者按密文长度加 5,357 字节计费。收件箱满时收件人不签收，请先消费，再在有效期内重试。防重记录最多 65,536 条，每发送者最多 4,096 条，须满足已消费和过期清理两个条件才能释放。

### NAT

用 `python3 examples/relay.py ./vault` 在本机试跑[中继示例](../examples/relay.py)，需要 Python 3.10 或更新版本。它使用回环地址和三个临时身份，先建立双向限额，再通过一次私密邀请配对。接收端离线时先得到 `stored`，重启中继、拉取信件后才得到 `saved`。这个演示与下文的 Linux NAT 实验分开。

两端无法入站时，先为两个独立配置分别 `init`。双方通过可信渠道核对同一中继的 ID 和名片。只给中继执行 `trust` 并授予 `allow={"relay": True}`。不要预先对另一方执行 `trust`，已有手动联系人不能自动转为短名联系人。中继操作者为两个方向分别设置 `lane`。每次发信时授权均须覆盖该消息的整个有效期，`--chat` 默认为 24 小时。随后在各自宿主使用如下命令，`RELAY_ID` 为已核对的中继公开身份，示例采用公网范围。

```sh
./vault invite --profile edgea --as blue --scope internet --via "$RELAY_ID" --out ./private/relay.invite
./vault pair --profile edgeb --as green --scope internet --via "$RELAY_ID" < ./private/relay.invite
```

仍只需传递一次邀请。配对应答经端到端加密和签名确认，使用中继共享信箱，不进入终端普通收件箱。它会占用一项应答方到邀请方的额度，建议为配对应答单独预留至少 32 KiB，确认后仍须保留回执到过期清理。请给普通消息另留名额和字节预算。应答自封装起有效 300 秒，中继授权需覆盖这段时间，不能仅到邀请截止时刻。之后仍用 `--chat`，两端均无需监听。邀请不会授予中继权限、创建额度或选用陌生服务器。若中继位于可路由私网，双方按地址选择 `--scope lan`。下表也列出使用底层接口的选项。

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

终端可以用 `announce` 公开自己的签名卡片，用 `lookup` 按已知身份定位。结果不能替代独立核对和本地授权。卡片最长有效 30 天。对方换地址或到期时，用新卡片和完整权限重新 `trust`。同一身份拒绝较旧修订，修订号相同时名片内容必须完全一致。新修订允许更新收信公钥，身份仍绑定两种签名公钥。

`--route-every 30m` 让志愿路由定期复查邻居并重新加入。`--announce-every 24h` 定期向目录发布自己的卡片。这两个选项分别启用，首次执行在一个周期后。`--sync-every` 只处理信件和到期回收。当前台无需标准输入时，用 `serve --listen IP:PORT` 加相应选项，启动时输出自己的卡片。若只需与已知联系人通信，可以完全省略目录。

## 密钥轮换

名片携带未来 30 天内各周的收信公钥，收发双方按消息创建时间选用。每 604,800 秒换一把独立随机钥匙。前一把多留七天，保证最后发出的长时效消息仍有机会送达。无需双方同时上线，平时不用每周配对。常驻宿主定期清理，关机期间不会清理，下次启动时补做。时钟错跳可能提前移除需要的钥匙，回拨也不能找回它们。

这项保护针对被截留的历史密文。泄露当前收信密钥文件及解锁材料可能影响尚未清理的窗口和已预生成的后续窗口。已保存的笔记和收件历史仍能用资料库密钥读取。旧系统快照也可能保留收信密钥。请参阅[安全说明](../SECURITY.md)。

## 备份和恢复

关闭占用数据库的进程。备份包含身份所需的盐值、已有信任、待发任务、笔记、已保存回执与历史收件。轮换收信密钥保存在独立文件中，明确排除在备份之外。保管好独立的密钥文件，没有它无法恢复。以下示例假设备份目录由当前用户独占。

```sh
./vault backup --profile mini --out ./backups/mini.vault
./vault restore --state ./recovered --key-file "$HOME/.memory-vault/v2/keys/v-mini.key" --from ./backups/mini.vault
./vault agent --state ./recovered --key-file "$HOME/.memory-vault/v2/keys/v-mini.key"
```

备份和恢复的目标文件必须尚不存在，所在文件系统须支持硬链接。备份先在目标目录写完并同步临时文件，再建立最终文件名。异常中断后可能留下私有的 `.backup-*.tmp`。恢复必须使用原密钥。恢复前验证整个归档的 HMAC。核对恢复后的身份，先离线检查授权、撤销记录、待发任务和备份时间。旧快照可能恢复此后已撤销的授权及已取消任务。按独立记录核对并补做撤销或取消，再启用会自动同步的 `--chat` 或网络服务。无法核实时，先留在离线模式。不要让同一身份的两个分叉同时上线。历史版本数据库没有迁移入口。

恢复后先检查本机时钟。恢复的身份不变，旧收信名片失效。重新生成名片并让联系人更新授权卡片，已配对的联系人使用原别名续约，公开节点还须重新发布。修订号取上次加一和当前 Unix 秒乘 1,024 中较大的值。如果对方保存的修订号相同或更高，先核对时钟。待当前 Unix 秒乘 1,024 超过对方保存的修订号后，在 `run --admin` 输入 `{"op":"card","args":{"renew":true}}`，再交换新名片。普通 `card` 请求可能返回缓存。切勿放宽身份校验。旧消息如果已经入箱、回执也在备份内，且有效期、权限和路径仍符合，可原样重发回执。此前没有收到的旧密文无法解密。双方先核对是否已交付，再确定是否重新发送。

`forget` 和 `consume` 只改变当前逻辑数据。之前的备份、文件系统快照、数据库空闲页、其它设备和已经发出的副本仍可能保留历史内容。更多边界见 [安全说明](../SECURITY.md)。
