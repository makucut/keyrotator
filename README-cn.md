# keyrotator

[![Website](https://img.shields.io/badge/website-makucut.com-blue)](https://makucut.com)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org)
[![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux-lightgrey.svg)](https://github.com/makucut/keyrotator)
[![English](https://img.shields.io/badge/README-English-blue)](README.md)

安装 Agent Skill：

```bash
npx skills add makucut/keyrotator
```

本机 API Key 轮转、备份和无明文 Agent 访问工具，支持 macOS 和 Linux。

keyrotator 管理会产生使用费用的模型 API Key：跟踪轮转周期、备份到 macOS Keychain、提供本地 Dashboard 可视化，并让 AI Agent 在永远接触不到明文的前提下使用密钥。

它是一个参考实现。设计模式——Keychain 作为存储、CLI 作为唯一访问边界、输出扫描 `exec`、临时授权和审计——适用于任何在 macOS 上管理模型 API Key 的开发者。

## keyrotator 的差异化能力

现有项目没有同时做到以下五点：

**1. Registry 驱动的轮转生命周期**
每个 Key 有轮转日期、到期日和年龄，记录在本地注册表中。Dashboard 一眼看到逾期/即将到期/剩余天数。没有其他工具把轮转元数据和实际 Keychain 条目关联起来。

**2. Agent 无明文访问边界**
Agent 获得一个临时授权（限定 TTL、provider、profile），限制其可访问的 Key。如未提供 `--allow-command`，则不限制命令。Key 从 Keychain 读取，仅注入子进程环境变量，输出经过泄漏扫描。Agent 永远看不到值。创建授权需要交互式终端和人工确认。

**3. 最小环境隔离**
`exec` 为子进程构建干净的环境：只有 `PATH`、`HOME`、`LANG`、`LC_ALL`、`TMPDIR`、`SHELL`、`TERM`，加上一个目标 Key。其他环境变量中的 Secret（`DATABASE_URL`、Session Token、其他 Provider Key）对子进程完全不可见。大多数替代方案直接传递完整 `os.environ`。

**4. Per-profile .env 同步**
Key 按 profile（`cn`、`local`、`intl`）管理。轮转后原子更新所有匹配的 `.env.*` 文件并保留备份。Keychain 和 `.env` 是独立的恢复层，保持同步。

**5. 本地 Dashboard 带操作按钮**
单文件 HTML Dashboard 在 `localhost:8787` 展示轮转年龄、余额/用量（30 分钟缓存）、控制台链接、无管理 API 的 Provider 手动输入，以及可复制的 Agent grant/exec 规则。不存在明文 Key 接口。

## 架构设计

```
macOS Keychain（存储 Key 值）
        │
keyrotator CLI（唯一运行时访问边界）
        ├── inventory    仅元数据（id、provider、年龄、状态）
        ├── which        按 provider/profile 解析 Key 元数据
        ├── exec         注入 Key 到最小子进程环境
        ├── grant/revoke 给 Agent 的临时授权
        ├── sync         通过 SSH 双向同步 Keychain
        │                （范围：all | provider | profile）
        └── audit        仅元数据的追加式审计日志
        │
Dashboard（localhost:8787）
        └── 轮转年龄、余额、手动输入、操作按钮
        │
Agent Skill（SKILL.md）
        └── OpenCode / Claude Code / Codex / Gemini CLI
            规则：不读 .env、不 echo、只通过 exec 使用
```

核心原则：**Agent 永远不持有 Key 值。** Agent 申请授权，然后通过 `exec` 运行命令。`exec` 从 Keychain 读取值，仅设置子进程的环境变量，并扫描输出是否泄漏（精确匹配、base64、hex、URL 编码）。

## 快速开始

需要 Python 3.11+，无第三方依赖。如系统 `python3` 版本过旧（如 macOS 自带 3.9），请显式使用较新版本：

```bash
python3.11 -m unittest discover -s tests -v
```

```bash
# 1. 初始化本地配置
cp config/local.env.example config/local.env
cp rotation-registry.example.json rotation-registry.json
# 编辑两个文件，填入你的 provider 和设置

# 2. 验证环境
./bin/makucut-keys doctor
./bin/makucut-keys keychain-check

# 3. 查看管理的 Key（仅元数据，永远不返回值）
./bin/makucut-keys inventory --json

# 4. 不看到值的前提下使用 Key
./bin/makucut-keys exec --provider openrouter --profile intl -- \
  sh -c 'echo "key length: ${#OPENROUTER_API_KEY}"'

# 5. 同步到另一台机器
./bin/makucut-keys sync mac-local

# 6. 打开 Dashboard
./bin/makucut-keys dashboard
```

## Agent 访问

安装无明文 Skill 到你的 Agent（OpenCode、Claude Code、Codex、Gemini CLI 等）：

```bash
./bin/makucut-keys install-skill
```

或通过 npx skills：

```bash
npx skills add makucut/keyrotator
```

Agent 工作流：

```bash
# 查看有哪些 Key（无值）
makucut-keys inventory --json

# 获取临时授权（人类在终端运行）
makucut-keys grant --agent opencode --profile intl --providers openrouter --ttl 2h

# 通过授权执行（Agent 永远看不到值）
makucut-keys exec --grant-id <grant-id> --provider openrouter -- \
  sh -c 'curl -sS -H "Authorization: Bearer $OPENROUTER_API_KEY" https://openrouter.ai/api/v1/models'

# 用完后撤销
makucut-keys revoke --grant-id <grant-id>

# 审计日志（仅元数据）
makucut-keys audit tail
```

仅限人类的命令（需要 TTY + 确认）：`grant`、`revoke`、`sync`、`backup`、轮转命令。Agent 可以运行：`inventory`、`which`、`exec`（需要已有 grant）、`audit tail`。

## 跨机器同步

通过 SSH 在两台 Mac 之间同步 Keychain，不需要 1Password。Linux 远端使用 `~/.config/keyrotator/secrets.json`（权限 600）。

```bash
# 自动同步所有模型 API Key（registry 日期新的覆盖旧的）
./bin/makucut-keys sync user@other-mac

# 只同步某个 provider 的 Key
./bin/makucut-keys sync user@other-mac --scope provider --key-id cloudflare-ai

# 只同步某个 profile 的 Key
./bin/makucut-keys sync user@other-mac --scope profile --profile intl

# 强制方向
./bin/makucut-keys sync user@other-mac --direction push
./bin/makucut-keys sync user@other-mac --direction pull

# 预览不执行
./bin/makucut-keys sync user@other-mac --dry-run
```

IAM/CLI/证书/账单凭据（`io.keyrotator.aliyun.*`、`io.keyrotator.tencent.*` 等）默认排除，只同步模型 API Key（`io.keyrotator.makucut.*`）。

## Dashboard

```bash
./bin/makucut-keys dashboard
```

打开 `http://127.0.0.1:8787`。功能：

- 每个 Key 的轮转年龄、到期日和状态
- 余额/用量列（30 分钟缓存）
- 无管理 API 的 Provider 手动输入
- 每个 Provider 的控制台直达链接
- 每个渠道的启用/禁用开关
- 复制 Agent grant/exec 规则（永不复制 Key 值）

## 配置

`config/local.env`（gitignored）存放个人设置：

```env
KEYROTATOR_SYNC_HOST=user@other-mac
MAKUCUT_ROOT=~/your-project
KEYROTATOR_REGISTRY=rotation-registry.json
```

`rotation-registry.json`（gitignored）定义管理的 Key。复制 `rotation-registry.example.json` 并编辑：

```json
{
  "id": "my-provider",
  "provider": "My Provider",
  "profiles": ["intl"],
  "env_var": "MY_API_KEY",
  "console_url": "https://console.example.com/keys",
  "automation": "manual"
}
```

## 测试

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## 项目结构

```
src/makucut_keys/       Python CLI 和核心模块
dashboard/              本地轮转 Dashboard（单文件 HTML）
rotation-registry.example.json  通用 Key 元数据模板
config/bootstrap.example.json   工具安装模板
config/local.env.example        个人设置模板
skills/keyrotator-secrets/      Agent 无明文 Skill 源文件
scripts/                Bootstrap 和工具脚本
docs/                   架构决策和运维文档
tests/                  标准库 unittest 测试
```

## 安全规则

- 不在聊天、Issue、PR、日志或 Git 中传递 Secret。
- 测试中不调用真实 Provider API。
- `.env.*` 和 Keychain 是独立恢复层，轮转后同步两者。
- `exec` 扫描子进程输出，检测到 Key 值时拦截（精确、base64、hex、URL 编码）。
- Dashboard 没有明文 Key 接口；从未有过，也永远不会加。
- 非交互 `exec` 必须提供有效 `--grant-id`。人类 TTY 需 `--force-grant`。
- `grant`、`revoke`、`sync` 需要交互式终端和显式确认。

## 同类项目

| 项目 | 做什么 | keyrotator 增加了什么 |
|---|---|---|
| [akm](https://github.com/paperfoot/api-key-manager) | 注入 Keychain Secret 到子进程 | TTL 限定授权、审计日志、Dashboard、registry 轮转、跨机同步 |
| [secret-keychain](https://github.com/c0x12c/secret-keychain) | 80 行 bash 包装 Keychain | Registry 元数据（年龄/到期日）、per-profile .env 同步、余额查询、Agent Skill |
| [kc](https://github.com/v-gutierrez/kc) | Keychain TUI + 轮转跟踪 | Agent 访问边界（exec/grant/revoke）、输出泄漏检测、多 Agent Skill |
| [sekret](https://github.com/eazyhozy/sekret) | 加载 OS keyring 到环境变量 | 最小环境隔离（子进程只看到 PATH/HOME + 目标 Key）、TTL 授权 |
| GitHub osxkeychain | 存 Git 凭据到 Keychain | 不适用于 API Key；keyrotator 面向模型/API Key 生命周期管理 |

**keyrotator 的差异化**是五个能力的组合：registry 驱动轮转 + Agent 无明文访问（grant → exec → audit）+ 最小环境隔离 + per-profile .env 同步 + 本地 Dashboard。大多数替代项目只做其中一两项。

## 已知限制

- macOS 本地存储依赖 Keychain；Linux 远端用 JSON 文件。
- Agent Skill 支持 OpenCode、Claude Code、Codex、Gemini CLI 及任何能执行 Shell 命令的 Agent。
- 同步到 Linux 服务器需要在远端创建 `~/.config/keyrotator/` 目录。

## 许可证

MIT
