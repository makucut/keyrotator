# 跨机器部署

本文只覆盖 Key Rotator 自身的软件安装、本机 Key 恢复和验证。Makucut 生产应用部署、Cloud Run Secret Manager、数据库和 CI 仍由主项目运维面管理。

## 安全模型

跨机器恢复使用三层存储：

| 层 | 用途 | 是否跨机器 |
|---|---|---|
| 1Password Vault | 人类授权的新机器交接入口 | 是，由 1Password 同步 |
| macOS Keychain | 本机运行缓存；每台机器独立 | 否，不迁移 Keychain 文件 |
| `.env.<profile>` | Makucut 本机运行入口 | 只由导入脚本恢复 |

规则：

- 仓库只保存软件清单和非敏感配置，不保存 Secret。
- 交接清单只包含 `op://Private/<item>/password` 引用，权限必须是 `600`。
- 默认只恢复费用 API Key；云供应商轮换身份 AccessKey 需要 `--include-operators`。
- 不要在两台机器都保留高权限轮换身份，除非确实都要执行轮转。
- `security` 和 `op` 的输出不进入日志；脚本不打印 Secret。

## 新机安装

在新的 macOS 机器上执行：

```bash
git clone <this-repo-url>
cd keyrotator
./scripts/bootstrap.sh --with-1password
```

脚本会：

1. 安装 Homebrew（如果缺失）。
2. 安装 Python、gcloud、Aliyun CLI、pipx、Node、gcloud cask。
3. 安装 `tccli`、Cloudflare `cf`、Volcengine `ve`、MiniMax `mmx-cli`。
4. 创建 `~/.local/bin/makucut-keys` 链接。
5. 运行项目测试和 doctor。

幂等执行可用：

```bash
./scripts/bootstrap.sh --check-only
```

## 旧机导出

先确认旧机 1Password CLI 已登录：

```bash
op account list
```

导出费用 API Key：

```bash
./scripts/onepassword-export.py \
  --manifest var/machine-handoff.json \
  --apply
```

如果要连同云供应商轮换身份一起迁移，显式执行：

```bash
./scripts/onepassword-export.py \
  --manifest var/machine-handoff.json \
  --apply \
  --include-operators
```

1Password 里每个 Key 是一个 `Password` item，title 就是 Keychain service，例如：

```text
io.keyrotator.makucut.intl.GEMINI_API_KEY
```

`var/machine-handoff.json` 只包含 service、profile、env key 和 `op://` 引用；它不在 Git 中，复制到新机后保持权限 `600`。

## 新机恢复

把交接清单复制到新机后执行：

```bash
./scripts/onepassword-import.py \
  --manifest var/machine-handoff.json \
  --apply
```

脚本会：

1. 用 `op read` 读取每个引用。
2. 写入本机 Keychain 并回读验证。
3. 同步对应 `.env.cn`、`.env.local`、`.env.intl`。
4. 生成带时间戳的 env 备份。

云轮换身份默认跳过；确需恢复时加 `--include-operators`。

## 登录与验证

1Password 恢复的是 API Key 运行值，不是云 CLI OAuth 登录态。完成 `config/bootstrap.json` 里的 `manual_login` 后执行：

```bash
./bin/makucut-keys doctor
./bin/makucut-keys env-check
./bin/makucut-keys keychain-check
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

如果只迁移运行环境，不迁移轮换身份，则轮转操作应在旧机执行；新机只读取当前值。
