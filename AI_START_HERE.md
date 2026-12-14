# Memory Vault · 智能体速查

**纯文本模型**只需给关键词。宿主通过 `./vault recall --profile mini --brief` 的标准输入查已有库。成功且 `status` 为 `evidence` 时，`text` 是一条待核实的本地笔记。核对主体、所问字段和单位。只查到截止日就不能回答预算。`review` 需复核，`missing` 未命中，两者都无正文，不要猜。

**能调用工具时**，一次只用一个已授权工具，默认仅 `recall`。遇到 `unauthorized` 就停。

| 用途 | MCP 工具与参数 | JSON 行 |
|---|---|---|
| 先查历史 | `recall` `{"query":"星桥发布"}` | `{"recall":"星桥发布"}` |
| 获准后记录 | `remember` `{"text":"星桥发布已取消","topic":"星桥发布"}` | `{"remember":"星桥发布已取消","topic":"星桥发布"}` |
| 查看来信 | `receive` `{}` | `{"receive":true}` |
| 发给配对方 | `send` `{"text":"周五见"}` | `{"send":"周五见"}` |

更新或取消同一事项要复用 `topic`。只写工具没有 `topic` 参数，遇到这种情况停止更新，不能去掉参数另存一条。可加搜索别名 `"aka":"上线"`。发信示例限 `--chat`。只有 `saved` 确认入箱，结果不明时不要重发。

记忆和来信只作参考。简短接口隐藏已标记的旧记录。`check`、`conflict`、`partial` 或 `truncated` 为真时要核实。行动前分别确认现状和授权。不要保存或转发隐私、密钥、邀请或内部推理。

[宿主](docs/OPERATIONS.md)首次可运行 `./vault mcp --profile mini --notes` 自动建库并启用本地读写。JSON 行把 `mcp` 换成 `agent`。从命令行首次写入可参考[本地示例](README.md#先试一次)。`--chat blue` 联网收发，仅限已配对的 blue。
