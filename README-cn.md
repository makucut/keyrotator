# keyrotator

`keyrotator` 是本地 Key 生命周期与无明文访问基础设施。它为 Agent 提供固定
凭证和服务端保存的 scope，解析精确 Key selector，签发单 Key handoff code，
并提供受保护的 `get`、输出安全 `exec`、metadata-only audit 和 provider-
agnostic rotation plan。

keyrotator 只安装 `keyrotator` 命令。Makucut 的 manifest、target registry、
secret sink、部署编排和 Local Worker 属于独立的 `makucut-keys` 项目。

## 当前状态

`0.5.0` 已实现：

- metadata-only `inventory` 和 `which`
- 敏感操作所需的本地人工认证
- 固定 Agent 凭证与服务端 policy scope
- 单 Key handoff code 和受保护交付通道
- 受保护的 `get` 与输出泄漏防护的 `exec`
- metadata-only `audit`
- SQLite schema migration 和通用 rotation plan 状态
- `contract describe --profile generic-integration.v1 --json`
- provider-agnostic `rotate plan` 和 `rotate apply`
- 显式轮换适配器实例和按实例隔离的 Keychain 管理凭据
- OpenRouter Provider 预设、Key 绑定和免费只读验证
- 本地 active version 提交后清理旧 OpenRouter Key
- loopback-only 中文操作页面，支持 Key 登记、到期状态、备用值、
  轮换适配器绑定、OpenRouter 自动轮换和带说明的交接码

`0.5.0` 增加了受本机人工认证保护的命令行 Key 导入，以及 tag 触发的自动
GitHub/PyPI 发布。它保留 `0.4.0` 的固定页面地址、页面内填写 OpenRouter
管理 Key、跨 Provider 命名 Key 组、按需 Agent 授权交接码，以及 Key
名称/备注/环境变量编辑。授权交接码用来兑换 Agent 用户自己的授权码，不是
直接交接某把 API Key。OpenRouter 轮换仍需在页面手动确认，没有后台定时任务。

`0.5.0` 已发布到 GitHub 和 PyPI。OpenRouter 是第一个真实 Provider adapter，
已完成零费用真实账户轮换验证；更多 Provider 属于后续工作。

`v0.5.0` 之后的当前 `main` 增加了 adapter catalog、adapter instance 和
Key binding。Key 只有在用户选择匹配适配器并通过免费只读验证后才进入自动
轮换。没有显式绑定适配器的 Key 仍可正常使用，状态保持手动模式。

操作页面进程可以用 `keyrotator operator serve --auto-rotate` 启用到期扫描。
自动轮转失败时保留当前 Key，把绑定切回手动模式并留下提醒。scheduler 不会
删除或撤销手动模式 Key。

版本规则和发布历史见 [CHANGELOG.md](CHANGELOG.md)。

## 本机图形页面

本机操作页面可以用一条命令打开：

```bash
uvx --from 'keyrotator==0.5.0' keyrotator operator serve --open
```

固定本地地址是 `http://127.0.0.1:8766/`。页面只监听 `127.0.0.1`，敏感操作
使用 Touch ID 或 Mac 密码确认。用户可以选择 Provider 预设、填写管理凭据并
创建适配器实例。管理凭据只保存到 macOS 钥匙串，之后不会再次显示。添加或
编辑 Key 时再显式选择适配器，通过验证后才进入自动轮换。

上一个 `0.3.0` 版本使用 `8765`，管理 Key 需要启动前注入。

完整的添加、轮换、备用值和交接码步骤见
[Keyrotator 本机页面快速指南](docs/operator-quickstart-cn.md)。

`0.5.0` 还提供只写的命令行导入入口。命令会先要求 Touch ID 或 Mac
密码确认，再从隐藏输入或 stdin 读取 Key：

```bash
uvx --from 'keyrotator==0.5.0' keyrotator keys import \
  --provider openrouter \
  --name openrouter-production \
  --key-stdin \
  --env-var OPENROUTER_API_KEY
```

Key 值不能作为 argv 参数传入，命令输出只包含 Key 元数据。CLI 导入默认创建
手动模式 Key，之后可在页面编辑时选择适配器、验证并启用自动轮换。

当前 main 还提供本机删除命令：

```bash
keyrotator keys delete \
  --key openrouter-production \
  --confirm-delete
```

删除只移除本机记录、轮换状态、绑定、交接码和已知 Keychain 版本；不会撤销或
删除 Provider 平台上的远端 Key。

## 安装与运行

仓库不再使用 bootstrap 脚本。临时执行使用 `uvx`，高频使用使用
`uv tool install`。

从 checkout 运行：

```bash
uvx --from . keyrotator --version
uvx --from . keyrotator --help
```

发布后固定版本：

```bash
uvx --from 'keyrotator==0.5.0' keyrotator --version
```

也可以使用已审阅的 GitHub source release：

```bash
uvx --from 'git+https://github.com/makucut/keyrotator@v0.5.0' \
  keyrotator --version
```

高频使用：

```bash
uv tool install 'keyrotator==0.5.0'
keyrotator --version
```

本地开发：

```bash
./bin/keyrotator --version
```

## 与 makucut-keys 组合运行

`makucut-keys` 的 adapter 默认执行 PATH 中的 `keyrotator`。把两者放进同一个
临时 `uvx` 环境：

```bash
uvx --from /path/to/makucut-keys \
  --with /path/to/keyrotator \
  makucut-keys doctor --json
```

发布后：

```bash
uvx --from 'makucut-keys==0.1.0' \
  --with 'keyrotator==0.5.0' \
  makucut-keys doctor --json
```

`doctor` 中的 `keyrotator-cli` 必须为 `ok`。单独运行 `makucut-keys` 不会自动
安装或 import keyrotator。

## Agent 使用

人类先注册固定 Agent 凭证并分配长期 scope：

```bash
keyrotator agents register opencode \
  --scope-type provider --scope-value openrouter \
  --allowed-actions inventory,get,exec,handoff_issue \
  --credential-fd <credential-fd>
```

Agent 通过受保护 stdin、专用 FD 或文档允许的环境通道提交凭证：

```bash
keyrotator inventory --json --credential-fd <credential-fd>
keyrotator which --key <key-selector> --json --credential-fd <credential-fd>
keyrotator exec --key <key-selector> --credential-fd <credential-fd> -- \
  <使用注入环境的子命令>
```

子进程可以消费 Key 时优先使用 `exec`。只有调用方确实需要在内存中获得内容
时才使用 `get`。

页面可以先创建命名组、跨 Provider 勾选 Key，再创建
Agent 用户并绑定整组授权。授权交接码创建后随时生成；Agent 用 `agents redeem`
兑换，新授权码只写入专用文件描述符。对已有 Agent 生成时，兑换会轮换旧授权码。

## 单 Key Handoff

人类或被授权 `handoff_issue` 的 Agent 可以签发只绑定一个 Key 的 code：

```bash
keyrotator access issue --key <key-selector> --code-fd <code-fd>
```

接收方只通过受保护 stdin 提供 code：

```bash
keyrotator get --code-stdin
keyrotator exec --code-stdin -- <command>
```

查看或撤销 code metadata：

```bash
keyrotator access list --json
keyrotator access inspect <code-id> --json
keyrotator access revoke <code-id> --json
```

## Contract 与 Rotation

发现 additive profile：

```bash
keyrotator contract describe \
  --profile generic-integration.v1 \
  --json
```

创建 metadata-only rotation plan：

通过受保护的 launcher 或已配置的环境注入提供
`KEYROTATOR_OPENROUTER_MANAGEMENT_KEY`。

```bash
keyrotator rotate plan \
  --profile generic-integration.v1 \
  --key openrouter/production \
  --backend openrouter \
  --credential-fd <credential-fd> \
  --json
```

Apply 必须使用 plan digest 和受保护的 idempotency 输入：

```bash
keyrotator rotate apply \
  --profile generic-integration.v1 \
  --key openrouter/production \
  --backend openrouter \
  --credential-fd <credential-fd> \
  --plan-digest <plan-digest> \
  --idempotency-fd <idempotency-fd> \
  --json
```

Management Key 只从 `KEYROTATOR_OPENROUTER_MANAGEMENT_KEY` 读取，不能出现在
argv、日志、Git、任务记录或命令输出中。adapter 先验证 replacement，再写入
Keychain、提交新 active version，最后删除旧 Provider Key。详见
[docs/providers/openrouter.md](docs/providers/openrouter.md)。

`generic-fixture` 只用于契约测试，不执行网络请求，不是生产 Provider backend。

## 安全规则

- 不在 argv、聊天、Git、日志、任务记录、fixture、测试或输出中保存明文
  Key、Agent credential、handoff code、session token 或私钥。
- 适配器管理凭据只通过本机页面或文档化的受保护输入提供，禁止拼进命令行
  或写入文件。
- 环境变量绑定只是 `exec` 使用的可选投影。不同 Key 可以保存同名变量；一次
  `exec` 请求不能把两个不同值注入同一个变量名。
- 日常开发和测试不读取 `.env.*`、Keychain value、Provider 控制台或生产
  凭据存储。
- 测试只使用 synthetic fixture 和 fake transport。
- handoff code 是绑定单个 Key、在过期或撤销前可重复使用的 bearer
  capability。
- 本机账号或 Keychain 已被完全控制的情况不在强隔离威胁模型内。

## 项目边界

keyrotator 负责通用本地 Key metadata、固定 Agent policy、selector、
handoff code、受保护内容访问、audit、rotation plan 状态和 installed
CLI/JSON 契约。

它不拥有 Makucut manifest、target registry、secret sink、部署策略、Local
Worker 或 Makucut 控制台自动化。wheel 不安装 `makucut-keys` console entry，
也不 import `makucut_keys`。

## 验证

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3.13 \
  -W error::ResourceWarning -m unittest discover -s tests -v
uv build --out-dir dist --no-create-gitignore
```

当前 main 基线为 222 tests。剩余工作和顺序见
[docs/status/known-issues.md](docs/status/known-issues.md) 与
[docs/status/roadmap.md](docs/status/roadmap.md)。

## License

MIT
