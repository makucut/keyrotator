# Keyrotator 本机页面快速指南

这份指南对应 `0.6.0` 中的
`keyrotator operator serve`。旧的 Makucut 控制台不在当前 `main`，不要从历史
提交恢复整套旧后台。

页面只监听 `127.0.0.1`。它会显示 Key 状态、到期日、备用 Key、轮换结果和
交接码，但不会显示已经保存的 Key 明文。

本机页面是新增的本地操作面。它不改变现有 `inventory`、`get`、`exec`、
`rotate` 或 handoff CLI 的 Contract v1 输出。

## 1. 打开页面

在 macOS 本机运行：

```bash
uvx --from 'keyrotator==0.6.0' keyrotator operator serve --open
```

没有使用 `--open` 时，手动访问终端打印的地址，默认是：

```text
http://127.0.0.1:8766
```

如果端口被占用，让系统自动选择端口：

```bash
uvx --from 'keyrotator==0.6.0' keyrotator operator serve --port 0 --open
```

页面打开后，点击“使用 Touch ID 或 Mac 密码继续”。本机验证通过后，
添加、切换和撤销操作才会生效。

## 2. 创建轮换适配器

页面中的“轮换适配器”区域负责创建可复用的 Provider 适配器实例：

1. 填一个适配器名称，例如 `openrouter-main`。
2. 选择 `OpenRouter` Provider 预设。
3. 填写有 Key 创建和删除权限的 OpenRouter Management Key。
4. 点击“创建适配器”。

管理凭据不会回显，保存前会通过免费的管理接口验证，通过后只写入 macOS
钥匙串。每个适配器实例使用独立 Keychain 项，因此不同 OpenRouter 账号或
workspace 可以同时存在。

Provider 预设只是适配器模板。只有后续把具体 Key 显式绑定到这个实例，
Key 才能进入自动轮换。没有适配器时，普通 Key 查看、备用值和交接码仍可
使用。

## 3. 创建 Key 组和授权 Agent

页面里的“Key 分组与 Agent 授权”区域建议按这个顺序操作：

1. 填一个组名称，勾选要放进这一组的 Key，然后点“保存授权组”。
2. 填 Agent 名称，选择授权组和权限，点“创建 Agent 用户”。这一步只创建用户和
   授权，不生成授权码。
3. 之后随时在该 Agent 卡片或“待交接 Agent”列表点“生成授权交接码”。交接码只
   显示一次，默认 10 分钟有效，只能兑换一次。
4. 把授权交接码交给 Agent。不要把它写进长期文件、聊天记录或任务说明。
5. Agent 用下面的命令兑换。它的新授权码只写入专用文件描述符，不会打印到终端。
   如果是已领取过授权码的 Agent，兑换会轮换授权码，旧授权码立即失效。

Agent 侧兑换示例：

```bash
umask 077
mkdir -p "$HOME/.config/keyrotator/agents"
touch "$HOME/.config/keyrotator/agents/local-worker.credential"
chmod 600 "$HOME/.config/keyrotator/agents/local-worker.credential"

read -r -s "KEYROTATOR_RECEIVE_CODE?接收码（输入时不显示）: "
printf '%s\n' "$KEYROTATOR_RECEIVE_CODE" |
  keyrotator agents redeem \
    --receive-code-stdin \
    --credential-fd 3 \
    3> "$HOME/.config/keyrotator/agents/local-worker.credential"
unset KEYROTATOR_RECEIVE_CODE
```

如果 Agent 有自己的安全存储，就不要落到上面的示例文件；把专用文件描述符交给
它自己的注入器即可。兑换后授权交接码立即作废。

权限建议默认只保留“查看元数据”“执行命令”“发交接码”。除非任务确实需要读出
原值，否则不要勾选“读取原值”。如果需要让它创建或执行轮换计划，再单独勾选对应
轮换权限。

以后调整组内成员时，重新勾选并保存同名组即可。已授权 Agent 的下一次请求会按新
成员生效。清空授权或删除授权组会撤销对应 Agent 权限；删除组也会同时撤销指向
这个组的授权规则。

已领取凭证的 Agent 不需要逐个领取交接码。执行命令时优先使用：

```bash
keyrotator exec \
  --key <组内-key-1> \
  --key <组内-key-2> \
  --credential-fd <credential-fd> \
  -- <使用注入环境的命令>
```

Agent 卡片上的“生成授权交接码”用于交接 Agent 用户授权码，不是交接某一把具体
Key。若只是要把一把 Key 临时交给别的任务，仍然使用 Key 行的“申请交接码”。

## 4. 添加 Key

在“添加 Key”区域填写：

- `Provider`：OpenRouter Key 填 `openrouter`；其他平台填对应的小写名称。
- `轮换适配器`：要自动轮换时选择匹配的 OpenRouter 适配器；留空表示手动模式。
- `Key 名称`：例如 `openrouter-production`。以后页面和命令都可用它选择 Key。
- `Key 内容`：粘贴从 Provider 平台取得的完整 Key。
- `环境变量名`：可选的 `exec` 投影，例如 `OPENROUTER_API_KEY`。不同 Key
  可以使用同一个变量名；只有同一次 `exec` 选择多个 Key 时才不能冲突。
- `多少天后到期`：页面下一次建议轮换的日期，默认 30 天。

点击“保存到本机”。

选择适配器后，OpenRouter Key 会先通过一次免费的“查询当前 Key”请求验证，
并解析它对应的 Provider resource。验证通过后，Key 内容直接写入 macOS
钥匙串，同时保存自动轮换绑定。页面只保留名称、Provider、版本、额度、到期日
等非敏感信息。

已有 Key 行下方有“编辑”按钮，可修改 Key 名称、备注、本地环境变量和轮换
适配器。更改为有效适配器时会重新验证当前 Key。选择“不绑定”会停止自动轮换
并回到手动模式，但不会删除 Key、版本历史或钥匙串值。

`0.6.0` 也提供命令行导入，适合不想打开页面的场景：

```bash
uvx --from 'keyrotator==0.6.0' keyrotator keys import \
  --provider openrouter \
  --name openrouter-production \
  --key-stdin \
  --env-var OPENROUTER_API_KEY
```

命令会先要求 Touch ID 或 Mac 密码确认，然后从隐藏输入读取 Key。也可以把
Key 通过管道送入同一个 stdin，但不能把 Key 放进命令参数。成功后只显示 Key
名称、Key ID、Provider 和下次轮换日期，不显示 Key 值。

CLI 导入默认生成手动模式 Key。需要自动轮换时，在页面“编辑”中选择适配器并
保存，keyrotator 会重新验证当前 Key 后建立绑定。

## 5. 删除本机 Key

Key 行上的“删除本机记录”会先要求确认。它会删除：

- 本机 Key 记录和版本状态
- 自动轮换绑定
- 该 Key 的授权组和 scope 关系
- 该 Key 的交接码记录
- 已知的 Keychain 历史版本

它不会撤销或删除 Provider 平台上的远端 Key。如果还需要清理远端，请先记录
Provider 资源位置，或到对应平台手动操作。

命令行入口：

```bash
uvx --from 'keyrotator==0.6.0' keyrotator keys delete \
  --key openrouter-production \
  --confirm-delete
```

命令同样先要求本机人工认证，并且不会把远端 Key 当作删除对象。

添加完成后，页面会出现：

- Key 是否可用
- 活动版本
- 登记页面时 Provider 返回的到期时间、额度和用量（如果平台提供）
- 页面自己的下一次轮换日期
- 是否已绑定轮换适配器以及是否可以自动轮换
- 是否已经保存备用 Key

## 6. 自动轮换 OpenRouter Key

确认 Key 行显示“可以自动轮换”后：

1. 点击“自动轮换”。
2. 阅读页面显示的操作步骤和计划指纹。
3. 点击“确认执行轮换”。

页面会创建一个新的 OpenRouter Key，用新 Key 做免费验证，把新 Key 保存到
钥匙串，切换本机活动版本，然后删除旧 OpenRouter Key。

如果页面显示“旧 Key 的清理仍需检查”，请到 OpenRouter 控制台确认旧 Key
已删除。这个结果不会让页面伪造成功。

### 到期自动检查

页面顶部“预览到期项”会先执行一次免费只读扫描，并显示最多 5 个到期自动
绑定中有多少可以轮换、多少会回退手动、多少只是提醒。只有随后点击“执行
到期轮换”并再次确认，才会调用 Provider。

要在页面进程运行期间持续检查，用下面的命令重启：

```bash
uvx --from 'keyrotator==0.6.0' keyrotator operator serve \
  --auto-rotate \
  --auto-rotate-interval-seconds 300 \
  --open
```

进程启动后会立即检查一次，之后默认每 300 秒检查一次。关闭进程后自动检查
停止。每个到期窗口使用确定性 idempotency，不会因重复扫描重复轮换。

自动轮换失败时，当前 active Key 保持不变。Key 的绑定会从 `automatic`
切回 `manual`，页面显示失败原因并继续提醒。手动模式 Key 到期后只提醒，
不会创建、禁用、撤销或删除 Provider Key。

## 7. 保存和使用备用 Key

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

默认启动方式只执行手动触发的轮换。只有带 `--auto-rotate` 启动，或在页面
预览后点击“执行到期轮换”，才会处理到期自动绑定。OpenRouter 可以自动创建、
验证、切换和删除普通 Key；其他 Provider 只能保存和切换备用值。

## 8. 申请带说明的交接码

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

## 9. 关闭页面

在运行页面的终端按 `Ctrl+C`。已经创建的适配器和 Keychain 凭据会保留。
要彻底移除适配器，先在 Key 编辑页解除绑定，再在适配器列表点击“删除适配器”。

CLI rotation 仍支持环境变量后备方式。使用过该方式时，在终端结束前清理：

```bash
unset KEYROTATOR_OPENROUTER_MANAGEMENT_KEY
```

## 当前限制

- adapter instance 和 Key binding 是通用模型，当前只注册 OpenRouter 一个真实
  Provider 预设。
- OpenRouter 到期扫描需要页面进程保持运行并启用 `--auto-rotate`，或者人工
  点击“检查到期项”。
- 其他 Provider 的备用 Key 可以保存和切换，但旧 Key 需要到平台手动删除。
- 页面关闭后不会继续运行到期轮换。
- 持久 LaunchAgent、单实例锁、operation recovery 和可信机器同步仍是后续工作。
- 页面内管理 Key 设置、Key 组、Agent 授权交接码和 Key 元数据编辑从
  `0.4.0` 开始提供。
