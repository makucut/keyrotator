# 决策记录

> ADR-001 至 ADR-009 含范围外基础设施历史。当前活动范围以 ADR-011 之后的 API Key 决策和 `goals.md` 为准。

## ADR-001：本机主身份使用 macOS Keychain

- 日期：2026-12-06
- 状态：已采用
- 决策：轮转身份和 break-glass 凭据使用 macOS Keychain 保存，不放入项目目录。
- 原因：系统自带、支持访问控制、避免明文文件。
- 代价：自动任务受本机登录和 Keychain 状态影响。

## ADR-002：轮转任务与部署流程分离

- 日期：2026-12-06
- 状态：已采用
- 决策：独立运行轮转任务，部署流程只消费新的 Secret 引用。
- 原因：避免部署时无意创建或删除 Key，降低耦合。

## ADR-003：默认 30 天和双 Key

- 日期：2026-12-06
- 状态：已采用
- 决策：默认每 30 天轮转，使用新 Key 先行的双 Key 过渡。
- 原因：减少停机风险，支持回滚。
- 例外：不支持多 Key 的供应商使用维护窗口或主备池。

## ADR-004：不安装非官方 Key 管理 CLI

- 日期：2026-12-06
- 状态：已采用
- 决策：DeepSeek 和 OpenRouter 不安装第三方 Key 管理 CLI。
- 原因：避免引入不可信凭据处理程序；OpenRouter 使用官方 Management API。

## ADR-005：Certbot 权限只覆盖 example.com

- 日期：2026-12-06
- 状态：已采用
- 决策：`certbot` RAM 用户只允许查询域名和操作 `example.com` 的 DNS 记录。
- 原因：实际 renewal 配置中只有 `example.com` 使用阿里云 DNS。
- 约束：新增阿里云 DNS 域名时必须显式更新策略。

## ADR-006：阿里云轮转身份使用独立 RAM 用户

- 日期：2026-12-06
- 状态：已采用
- 决策：使用 `api-key-rotator`，不复用 `certbot` 或 root。
- 原因：权限边界清晰，避免轮转器拥有 OSS/ECS/RDS 等无关权限。
- 后续：生产阶段迁移到 RAM 角色/STS 或 KMS 托管凭据。

## ADR-007：腾讯云轮转身份先只管理自身 AccessKey

- 日期：2026-12-06
- 状态：已采用
- 决策：腾讯云 `api-key-rotator` 当前只允许管理自身 AccessKey。
- 原因：账号当前没有业务 CAM 子用户，避免为了将来提前授予 `*` 资源权限。
- 后续：创建业务运行时 UIN 后，按具体 UIN 增加资源，不使用通配符。

## ADR-008：火山引擎使用官方自管理策略和临时 AK profile

- 日期：2026-12-06
- 状态：已采用
- 决策：使用系统策略 `AccessKeySelfManageAccess` 和 `ApiKeySelfManageAccess`。
- 原因：系统策略已按 `${volc:UserName}` 限制到自身，避免维护重复的自定义策略。
- 操作约束：因默认 Console OAuth profile 优先，使用 Keychain Secret 创建临时 AK profile，操作完成后立即删除。

## ADR-009：Makucut 以环境 profile 为运行配置入口

- 日期：2026-12-06
- 状态：已采用
- 决策：轮转项目的产品落点为 `MAKUCUT_ROOT` 的 `.env.cn`、`.env.local`、`.env.intl`，并同步实际运行环境。
- 原因：这些 profile 决定国内、本地/测试和国际站的供应商 Key。
- 约束：`.env.intl` 不等于国际站生产唯一真源，Cloud Run Secret Manager 和 Worker Secret 仍是生产落点。
- 约束：`CREATOR_CREDENTIALS_MASTER_KEY` 不能直接轮换，需要单独设计迁移。

## ADR-010：Makucut 的 Workers AI API Token 使用账号限定且 30 天到期

- 日期：2026-12-06
- 状态：已采用
- 决策：为 Makucut 本地变量 `CLOUDFLARE_AI_API_TOKEN` 单独创建 Workers AI Read/Write API Token，资源只绑定 Makucut 账号，并设置 30 天到期。
- 原因：旧 Token 的资源范围覆盖 `account.*`，且令牌生命周期无限，权限范围过大。
- 约束：新 Token 只写入 Keychain 和 `.env.intl`，不得复用 DNS、R2 或 Worker 部署 Token。

## ADR-011：所有 Makucut 敏感变量必须有 Keychain 恢复副本

- 日期：2026-12-06
- 状态：已采用
- 决策：使用 `io.keyrotator.makucut.<profile>.<ENV_VAR>` 保存所有非空敏感变量副本。
- 原因：防止 `.env.*` 被误删、截断或覆盖后无法恢复。
- 约束：每次 Key 轮转后必须重新运行备份脚本。

## ADR-012：OpenRouter 业务 Key 使用 pending/main 双阶段 Keychain

- 日期：2026-12-06
- 状态：已采用
- 决策：新业务 Key 先写入 `.pending` Keychain，验证通过后再写主 Keychain 备份并更新 `.env.intl`。
- 原因：避免验证失败时覆盖旧 Key 的唯一本地副本。
- 约束：旧业务 Key 只有在 env 更新、模型调用和健康检查成功后才能删除。

## ADR-013：DeepSeek 网站与个人 Key 分离

- 日期：2026-12-06
- 状态：已采用
- 决策：DeepSeek 网站 Key 使用 `active/standby/retired` 池；个人 Key 使用独立 `personal` 槽位。
- 原因：DeepSeek 当前没有公开的 Key 生命周期 API，无法完全自动创建和吊销。
- 约束：后续轮转脚本只更新 `.env.cn`，绝不能覆盖 `.env.local` 的 personal Key。

## ADR-014：部署凭据通过 GCP Secret Manager 交接

- 日期：2026-12-06
- 状态：已采用
- 决策：R2/部署凭据由 GCP Secret Manager 交接，不使用 1Password，不通过聊天传递。
- Secret：
  - `makucut-r2-access-key-id`
  - `makucut-r2-secret-access-key`
- 权限：只给部署 Agent 和 Cloud Run runtime service account 目标 Secret 的 Accessor。
- 文档：`MAKUCUT_ROOT/docs/ops/r2-token-handoff.md`

## ADR-015：Key Rotator 跨机交接使用 1Password 引用

- 日期：2026-12-06
- 状态：已采用
- 决策：新 macOS 机器先执行 `bootstrap.sh` 安装软件；费用 API Key 通过 1Password Password item 和 `op://` 引用恢复到目标机独立 Keychain。
- 原因：1Password Vault 可跨设备同步，适合人类授权的一次性交接；不把 Secret 放入 Git、聊天或普通清单。
- 约束：交接清单只保存引用且权限为 `600`；目标机仍需独立 Keychain 和云 CLI 登录。云轮换身份默认不迁移，`--include-operators` 是显式例外。生产服务运行时凭据仍遵循 ADR-014。

## ADR-016：本机 Key 只有 keyrotator exec 一个运行时出口

- 日期：2026-12-06
- 状态：已采用
- 决策：Agent 和普通运行命令只使用 `makucut-keys exec` 注入子进程环境；`inventory`、`which`、`grant`、`revoke` 和 `audit` 只返回元数据。
- 原因：避免 Agent 通过 Dashboard、`.env`、Keychain 命令或聊天获得明文，同时保留最小范围临时授权和审计。
- 约束：Dashboard 已删除 `/api/secret`；`exec` 从 Keychain 读取，拦截含 Key 的输出，审计不保存 Secret。`.env` 引用化和生产 Secret Manager 迁移是后续部署改造。

