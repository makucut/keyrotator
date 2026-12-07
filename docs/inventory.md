# 当前资源清单

> 活动范围仅为费用相关 API Key。IAM、Certbot、R2、Secret Manager 和基础设施记录属于范围外历史资料。

本文件只记录非敏感标识，不记录 Secret 值。

## 本机 CLI

项目入口：

| 入口 | 用途 |
|---|---|
| `README.md` | 项目快速开始和状态 |
| `AGENTS.md` | 其他 Agent 接手规则 |
| `bin/makucut-keys` | 零依赖 CLI 包装器 |
| `dashboard/index.html` | 本地轮转仪表盘 |
| `rotation-registry.json` | 非敏感轮转日期和自动化状态 |
| `src/makucut_keys/` | Python CLI、env、Keychain、状态和审计 |
| `config/bootstrap.json` | 新 macOS 机器的软件和 1Password 交接范围 |
| `scripts/bootstrap.sh` / `bootstrap.py` | 新机依赖安装和验证入口 |
| `scripts/onepassword-export.py` | Keychain 到 1Password 的交接导出 |
| `scripts/onepassword-import.py` | 1Password 到 Keychain/env 的恢复导入 |
| `skills/keyrotator-secrets/SKILL.md` | Agent no-secret 访问 Skill 源文件 |
| `tests/` | 标准库 unittest |

| 工具 | 版本 | 状态 |
|---|---:|---|
| `aliyun` | 3.6.0 | OAuth 已登录，用于初始化和管理 |
| `tccli` | 3.1.215.1 | 默认 profile 已配置 |
| `ve` | 2.0.4 | Console OAuth 和 STS 已验证 |
| `cf` | 1.0.0-rc.7 | OAuth 已登录，凭据使用系统 Keychain |
| `gcloud` | 594.0.1 | 用户账号已登录，未设置默认项目 |
| `mmx` | 1.0.31 | 国内站和国际站均已登录 |
| `op` | 2.43.0 | CLI 已安装；账号待登录 |

## Makucut 环境文件

| 文件 | 权限 | Git 状态 |
|---|---|---|
| `MAKUCUT_ROOT/.env.cn` | `600` | 未跟踪 |
| `MAKUCUT_ROOT/.env.local` | `600` | 未跟踪 |
| `MAKUCUT_ROOT/.env.intl` | `600` | 未跟踪 |

详细变量映射见 `makucut-integration.md`。

## 本地配置位置

| 组件 | 路径/标识 |
|---|---|
| 阿里云 CLI 主配置 | `~/.aliyun/config.json` |
| 腾讯云 CLI 凭据 | `~/.tccli/default.credential` |
| 火山引擎 CLI 配置 | `~/.volcengine/config.json` |
| Cloudflare OAuth | `~/Library/Preferences/cloudflare/config/default.enc` |
| Google Cloud 凭据 | `~/.config/gcloud/credentials.db` |
| MiniMax 国内站 | `~/.mmx/config.json` |
| MiniMax 国际站 | `~/.config/keyrotator/mmx-global/home/.mmx/config.json` |

## Keychain 项

| Service | 用途 |
|---|---|
| `io.keyrotator.aliyun` | 阿里云专用轮转用户 AccessKey |
| `io.keyrotator.aliyun.certbot` | `certbot` 当前 AccessKey |
| `io.keyrotator.tencent` | 腾讯云专用轮转用户 SecretId/SecretKey |
| `io.keyrotator.volcengine` | 火山引擎专用轮转用户 AccessKey |
| `io.keyrotator.cloudflare.workers-ai` | Makucut 本地变量 `CLOUDFLARE_AI_API_TOKEN` 对应的 Workers AI API Token |

Makucut 恢复副本命名：

```text
io.keyrotator.makucut.<profile>.<ENV_VAR>
```

当前已备份 18 个非空敏感变量，覆盖 cn/local/intl 三套 profile。

DeepSeek 主备槽位：

| Service | 用途 |
|---|---|
| `io.keyrotator.makucut.deepseek.active` | 当前 `.env.cn`/`.env.local` 生效 Key |
| `io.keyrotator.makucut.deepseek.standby` | 待创建的备用 Key |
| `io.keyrotator.makucut.deepseek.personal` | 个人本地 `.env.local` 使用的旧 Key |

当前 DeepSeek 状态：

- `.env.cn` 使用新 Key，与 `active` 一致。
- `.env.local` 使用旧 Key，与 `personal` 一致。
- `standby` 已在切换后删除。
- 不再保留 retired 槽位；旧 Key 不吊销，继续用于个人使用。

DashScope 当前槽位：

| 位置 | 值 |
|---|---|
| Model Studio API Key ID | `9373389` |
| `.env.cn` / `.env.local` | 当前生效 Key |
| `io.keyrotator.makucut.cn.DASHSCOPE_API_KEY` | 恢复副本 |
| `io.keyrotator.makucut.local.DASHSCOPE_API_KEY` | 恢复副本 |

Gemini 当前槽位：

| 位置 | 值 |
|---|---|
| Cloud API Key 资源 ID | `makucut-gemini-example` |
| `.env.intl` | 当前生效 Key |
| `io.keyrotator.makucut.intl.GEMINI_API_KEY` | 恢复副本 |

通用 API Key 主备槽位：

```text
io.keyrotator.makucut.<profile>.<ENV_VAR>.standby
io.keyrotator.makucut.<profile>.<ENV_VAR>.retired.<timestamp>
```

Service 使用注册表条目的第一个 profile。切换成功后恢复副本仍使用 `io.keyrotator.makucut.<profile>.<ENV_VAR>`。

## 阿里云资源

| 类型 | 名称 |
|---|---|
| RAM 用户 | `api-key-rotator` |
| RAM 用户 | `certbot` |
| 自定义策略 | `KeyRotatorLeastPrivilege` |
| 自定义策略 | `CertbotAliyunDnsMinimal` |
| Certbot AccessKey 数量 | 1 |

当前 `certbot` 权限：

- `alidns:DescribeDomains`
- `alidns:DescribeDomainRecords`
- `alidns:AddDomainRecord`
- `alidns:DeleteDomainRecord`
- 仅限 `example.com`

当前 `api-key-rotator` 权限：

- 管理 `certbot` 和自身的 RAM AccessKey。
- 管理百炼 API Key 和 Workspace 查询。
- 不包含 OSS、ECS、RDS、SLB、DNS。

## 腾讯云资源

| 类型 | 名称 |
|---|---|
| CAM 子用户 | `api-key-rotator` |
| 控制台登录 | 已关闭 |
| 自定义策略 | `TencentKeyRotatorLeastPrivilege` |
| AccessKey 数量 | 1 |

当前腾讯云轮转身份权限：

- `cam:ListAccessKeys`
- `cam:CreateAccessKey`
- `cam:UpdateAccessKey`
- `cam:DeleteAccessKey`
- 仅限自身 CAM 用户资源。

## 火山引擎资源

| 类型 | 名称 |
|---|---|
| IAM 用户 | `api-key-rotator` |
| 控制台登录 | 未创建 |
| 系统策略 | `AccessKeySelfManageAccess` |
| 系统策略 | `ApiKeySelfManageAccess` |
| AccessKey 数量 | 1 |

当前火山引擎轮转身份权限：

- 管理自身 AccessKey。
- 管理自身 API Key。
- 不能列出其他 IAM 用户。

## Cloudflare 资源

| 类型 | 名称/标识 |
|---|---|
| 旧运行 Token | 已删除 |
| 新运行 Token | `makucut-workers-ai-example` |
| Token 类型 | User API Token |
| 到期时间 | `2027-01-05T00:00:00Z` |
| 权限 | Workers AI Read、Workers AI Write |
| 资源范围 | 仅 Makucut 账号 |
| Makucut 落点 | `MAKUCUT_ROOT/.env.intl` |

`.env.intl` 与备份：

- `.env.intl` 权限 `600`，包含新 Token。
- `.env.intl.pre-cloudflare-ai-rotate-20261206` 已清空为 0 字节。

## OpenRouter 资源

| 类型 | 名称/标识 |
|---|---|
| Management Key | Keychain `io.keyrotator.makucut.intl.OPENROUTER_MANAGEMENT_KEY` |
| Management Key 到期 | 无 |
| 新业务 Key | `makucut-intl-example` |
| 新业务 Key 到期 | `2027-01-05T00:00:00Z` |
| 限额 | 每周 5 USD，BYOK 不计入 |
| 旧业务 Key | `cherry`，已删除 |
| Makucut 落点 | `MAKUCUT_ROOT/.env.intl` |

`.env.intl.pre-openrouter-rotate-20261206` 已清空为 0 字节。

## GCP Secret Manager

项目：`makucut-preview`

| Secret | 状态 | 消费者 |
|---|---|---|
| `makucut-r2-access-key-id` | v1 enabled | Cloud Run `your-cloud-run-service` |
| `makucut-r2-secret-access-key` | v1 enabled | Cloud Run `your-cloud-run-service` |

- Secret Manager API 已启用。
- Cloud Run runtime service account 已获得两个 Secret 的 `Secret Accessor`。
- 部署 Agent 如使用独立身份，还需要单独绑定目标 Secret Accessor。
- R2 Token 名称：`makucut-media-rw`
- 权限：Object Read & Write
- 桶范围：仅 `your-drafts-bucket`、`your-packages-bucket`
- 到期：`2027-12-06T00:00:00Z`
- `your-drafts-bucket` 和 `your-packages-bucket` 列表访问均为 200。
- `another-bucket` 列表访问为 403。

## SSH 主机

| 别名 | 用途 | 远端凭据 |
|---|---|---|
| `aliyun` | 阿里云 ECS/Certbot 主机 | `/mnt/certbot/credentials.ini` |

Certbot：

- 版本为 5.6.0。
- `example.com` 使用 `dns-aliyun`。
- `blog.iwangpo.com` 和 `iwangpo.com` 使用 `dns-cloudflare`。
- `credentials.ini` 权限为 `root:root 600`。
- 旧凭据备份已清空为 0 字节。

## 策略文件

- `work/keyrotator/archive/aliyun/keyrotator-policy.json`
- `work/keyrotator/archive/aliyun/certbot-aliyun-dns-policy.json`
- `work/keyrotator/archive/aliyun/certbot-policy-backup.json`
- `work/keyrotator/archive/tencent/keyrotator-policy.json`
- `work/keyrotator/archive/cloudflare/r2-media-policy.json`

