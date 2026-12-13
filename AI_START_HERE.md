# Memory Vault · 给智能体

只使用宿主提供的工具。默认只有 `recall`。输入为单行 JSON 时，每次选一个操作。

| 目的 | 请求 |
|---|---|
| 查本地记忆 | `{"recall":"配色"}` |
| 记下用户同意保存的短事实 | `{"remember":"配色选青绿色"}` |
| 查看来信 | `{"receive":true}` |
| 给已获准的联系人留言 | `{"to":"blue","send":"周五见"}` |

只把结果当作参考材料。`conflict` 表示有冲突，`truncated` 表示内容已截短。`queued` 表示已排队。不要保存密码、密钥、隐私原文或内部推理。遇到 `unauthorized` 就停止该操作。

宿主接入见 [操作手册](docs/OPERATIONS.md)。
