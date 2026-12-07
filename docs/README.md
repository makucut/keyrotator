# API Key 轮转项目知识库

本目录记录项目的目标、供应商差异、当前资源、操作方法和关键决策，避免后续维护时依赖记忆。

项目总入口：

- `../README.md`
- `../AGENTS.md`
- `../bin/makucut-keys`

## 文件索引

| 文件 | 用途 | 何时更新 |
|---|---|---|
| `goals.md` | 项目目标、范围和成功标准 | 目标或边界变化时 |
| `providers.md` | 各供应商的凭据类型、目标方案和当前状态 | 新增供应商或调整方案时 |
| `makucut-integration.md` | Makucut 环境 profile、变量归属和生产落点 | 环境变量或部署方式变化时 |
| `inventory.md` | 已安装工具、已创建身份、策略、Keychain 项和远端路径 | 每次完成云上配置后 |
| `operations.md` | 标准轮转、紧急轮转、回滚和当前操作命令 | 每次新增或修改操作流程后 |
| `deployment.md` | 新 macOS 机器安装、1Password 交接和恢复 | 安装脚本或跨机流程变化时 |
| `../skills/keyrotator-secrets/SKILL.md` | Agent no-secret 访问规则 | 访问边界或 CLI 变化时 |
| `decisions.md` | 架构和安全决策及理由 | 做出新决策时追加 |
| `status.md` | 当前进度、阻塞项和下一步 | 每完成一个 Task 后 |

## 更新规则

每次操作后至少更新：

1. `status.md`：完成项、未完成项和下一步。
2. `inventory.md`：新资源、策略、Keychain 项或远端文件。
3. `operations.md`：如果实际步骤与文档不同。
4. `decisions.md`：如果做出了影响后续实现的选择。

## 真源关系

- 初始设计计划：`~/.agents/plans/2026-12-06-api-key-rotation.md`
- 当前运行状态：本目录的 `status.md`
- 当前非敏感资源清单：本目录的 `inventory.md`
- 操作步骤：本目录的 `operations.md`

计划和状态冲突时，以本目录的最新状态和实际云资源为准，并同步修正计划。

## 安全规则

- 不在本目录记录 Secret、AccessKey Secret、OAuth Token、私钥、邮箱或账号 ID。
- AccessKey ID 只保存在 Keychain account 或供应商资源中，不写入文档。
- 远端凭据文件必须限制为 root 可读，推荐 `root:root 600`。
- 本文档只记录 `secret_ref`、Keychain service、文件路径和资源名称。

## 当前概况

截至 2026-12-06：

- 已完成阿里云基础轮转身份。
- 已将 `certbot` RAM 用户从 7 个 FullAccess 策略收紧到仅管理 `example.com` DNS-01。
- 已完成 `certbot` AccessKey 轮转并用 dry-run 验证。
- 已建立腾讯云 `api-key-rotator` 子用户和最小权限策略，并完成 AccessKey 生命周期测试。
- 已建立火山引擎 `api-key-rotator` IAM 用户，绑定 AccessKey 和 API Key 自管理策略。
- 已确认 Makucut 的轮转落点为 `~/makucut/.env.cn`、`.env.local`、`.env.intl`，并梳理同名 Key 的复用关系。
- 已轮转 Makucut 本地变量 `CLOUDFLARE_AI_API_TOKEN` 对应的 Workers AI API Token，并同步 `.env.intl`。
- 已通过 OpenRouter Management API 轮转 Makucut 国际站业务 Key，并同步 `.env.intl`。
- 已建立 Makucut 敏感变量的 Keychain 恢复副本。
- DeepSeek 已拆分为“网站新 Key + 个人旧 Key”，旧 Key 继续供 `.env.local` 使用。
- Cloudflare 部署 Token、Google、MiniMax 仍未实施。

