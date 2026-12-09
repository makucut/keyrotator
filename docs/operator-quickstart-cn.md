# Keyrotator 本机页面快速指南

这份指南对应 `0.3.0` source candidate 中的
`keyrotator operator serve`。旧的 Makucut 控制台不在当前 `main`，不要从历史
提交恢复整套旧后台。

页面只监听 `127.0.0.1`。它会显示 Key 状态、到期日、备用 Key、轮换结果和
交接码，但不会显示已经保存的 Key 明文。

本机页面是新增的本地操作面。它不改变现有 `inventory`、`get`、`exec`、
`rotate` 或 handoff CLI 的 Contract v1 输出。

## 1. 打开页面

在 macOS 本机仓库目录运行：

```bash
cd ~/keyrotator
PYTHONPATH=src python3 -m keyrotator operator serve --open
```

没有使用 `--open` 时，手动访问终端打印的地址，默认是：

```text
http://127.0.0.1:8765
```

如果端口被占用，让系统自动选择端口：

```bash
PYTHONPATH=src python3 -m keyrotator operator serve --port 0 --open
```

页面打开后，点击“使用 Touch ID 或 Mac 密码继续”。本机验证通过后，
添加、切换和撤销操作才会生效。

## 2. 准备 OpenRouter 自动轮换

如果想在页面里自动轮换 OpenRouter Key，先在当前终端输入平台管理 Key。
下面的命令输入内容不会显示，也不会写入 shell 历史：

```bash
read -r -s "KEYROTATOR_OPENROUTER_MANAGEMENT_KEY?OpenRouter 管理 Key（输入时不显示）: "
export KEYROTATOR_OPENROUTER_MANAGEMENT_KEY
```

然后启动页面：

```bash
PYTHONPATH=src python3 -m keyrotator operator serve --open
```

管理 Key 只通过环境变量交给页面进程。不要把它放到命令参数、Git、任务记录、
聊天或日志里。

如果只想查看 Key、保存备用值或申请交接码，可以暂时不设置管理 Key。此时
OpenRouter 自动轮换按钮会保持关闭。

## 3. 添加 Key

在“添加 Key”区域填写：

- `Provider`：OpenRouter Key 填 `openrouter`；其他平台填对应的小写名称。
- `Key 名称`：例如 `openrouter-production`。以后页面和命令都可用它选择 Key。
- `Key 内容`：粘贴从 Provider 平台取得的完整 Key。
- `环境变量名`：可选，例如 `OPENROUTER_API_KEY`。
- `多少天后到期`：页面下一次建议轮换的日期，默认 30 天。

点击“保存到本机”。

OpenRouter Key 会先通过一次免费的“查询当前 Key”请求验证。通过后，Key 内容
直接写入 macOS 钥匙串，页面只保留名称、Provider、版本、额度、到期日等非敏感
信息。

添加完成后，页面会出现：

- Key 是否可用
- 活动版本
- 登记页面时 Provider 返回的到期时间、额度和用量（如果平台提供）
- 页面自己的下一次轮换日期
- 是否可以自动轮换
- 是否已经保存备用 Key

## 4. 自动轮换 OpenRouter Key

确认 Key 行显示“可以自动轮换”后：

1. 点击“自动轮换”。
2. 阅读页面显示的操作步骤和计划指纹。
3. 点击“确认执行轮换”。

页面会创建一个新的 OpenRouter Key，用新 Key 做免费验证，把新 Key 保存到
钥匙串，切换本机活动版本，然后删除旧 OpenRouter Key。

如果页面显示“旧 Key 的清理仍需检查”，请到 OpenRouter 控制台确认旧 Key
已删除。这个结果不会让页面伪造成功。

## 5. 保存和使用备用 Key

其他 Provider 暂时不能由 keyrotator 自动创建和删除 Key，可以走备用流程：

1. 先到 Provider 控制台新建一个 Key。
2. 回到页面，点击目标 Key 下方的“放入备用 Key”。
3. 粘贴新 Key，填写“为什么准备它”或“准备交给谁”。
4. 点击“保存备用 Key”。

备用 Key 存在独立版本中，不会覆盖当前活动 Key，也不会再次显示明文。

到期或准备切换时：

1. 点击“使用备用 Key”。
2. 确认版本和说明。
3. 点击“确认切换”。

该操作会立即把本机活动版本切到备用 Key。旧 Key 仍可能在 Provider 平台有效，
所以页面会提示“请到平台删除旧 Key”。完成后到 Provider 控制台删除不再需要的
旧 Key。

当前 `operator serve` 是按页面操作执行的。页面不会在关闭后继续在后台轮换。
到期日会提醒你需要打开页面处理，但不会在你不知情时调用 Provider。

## 6. 申请带说明的交接码

把某个 Key 临时交给受委托 Agent 时，不要发送 Key 明文。点击该 Key 下方的
“申请交接码”，填写：

- 说明：用途、任务范围和使用边界
- 有效时间：30 分钟、2 小时、8 小时或 24 小时

生成后，交接码只显示一次。关闭弹窗后，页面不会再显示它，只会保留说明、
绑定 Key、状态和到期时间。

把说明和交接码通过你信任的短时渠道发送给 Agent。交接码在过期或撤销前可重复
使用，但始终只绑定同一个 Key。

受委托 Agent 通过受保护 stdin 使用交接码。示例：

```bash
read -r -s "KEYROTATOR_HANDOFF_CODE?交接码（输入时不显示）: "
printf '%s\n' "$KEYROTATOR_HANDOFF_CODE" | keyrotator get --code-stdin
unset KEYROTATOR_HANDOFF_CODE
```

如果子进程可以直接读取注入的环境变量，优先执行：

```bash
read -r -s "KEYROTATOR_HANDOFF_CODE?交接码（输入时不显示）: "
printf '%s\n' "$KEYROTATOR_HANDOFF_CODE" |
  keyrotator exec --code-stdin -- \
  <需要这个 Key 的命令>
unset KEYROTATOR_HANDOFF_CODE
```

页面里可以随时撤销仍有效的交接码。说明只写用途，不要把 Key 值或交接码本身
写进说明。

## 7. 关闭页面

在运行页面的终端按 `Ctrl+C`。如果启动页面前设置了 OpenRouter 管理 Key，
再清理当前终端环境：

```bash
unset KEYROTATOR_OPENROUTER_MANAGEMENT_KEY
```

## 当前限制

- 自动创建、验证和删除目前只支持 OpenRouter。
- 其他 Provider 的备用 Key 可以保存和切换，但旧 Key 需要到平台手动删除。
- 页面不会在关闭后自动运行到期轮换。
- 恢复、可信机器同步和无人值守调度仍是后续工作。
- 当前是 `0.3.0` source candidate；最新公开包仍是 `0.2.1`，所以暂时使用
  上面的 checkout 启动方式。
