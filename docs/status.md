# 当前状态

最后更新：2026-12-08

## 项目范围

只管理会产生 API 使用费用的第三方模型/API Key。

不在范围：

- IAM/AccessKey
- Certbot
- R2/对象存储
- OAuth/支付
- 数据库、Session 和应用主密钥
- Tencent Coding Plan 内测 `TENCENT_API_KEY`

## 总览

| 区域 | 状态 | 说明 |
|---|---|---|
| CLI 与项目骨架 | 已完成 | Python 标准库、README、AGENTS |
| Keychain API Key 备份 | 已完成 | 仅费用相关 API Key |
| 跨机器部署 | 已完成 | macOS bootstrap、1Password 导出/导入和验证 |
| Agent no-secret 访问 | 已完成 | human auth、固定 Agent 凭证/scope、inventory/which/get/exec、单 Key handoff code、metadata-only audit 和 Skill |
| Dashboard | 已完成 | 显示轮转年龄、到期状态和动作 |
| Dashboard 页内 Key 输入 | 已完成 | 手动项可在页内粘贴并直接轮转 |
| 控制台直达链接 | 已完成 | DeepSeek、Ark 和 MiniMax 可从页面直接打开 |
| 渠道暂不启用开关 | 已完成 | 主表可暂停渠道并单独计数 |
| 非强制 Key 主表展示 | 已完成 | 预留 Key 同表显示、开关、指导和复制 |
| 余额 / 用量主表展示 | 已完成 | DeepSeek、OpenRouter、DashScope 已显示；缓存 30 分钟 |
| Cloudflare / Ark / Gemini 余额接入 | 已完成 | Cloudflare Credits 和 Ark 折后消费可查；Gemini 等待 Billing Export 配置 |
| Key 提示命令 | 已完成 | `hints` 输出非敏感处理命令 |
| Key 复制弹窗 | 已完成 | Key 名称可按 profile 复制人类值或 Agent 说明 |
| DeepSeek 网站 Key | 已完成 | 一键切换已接入 |
| DeepSeek 个人 Key | 已完成 | `.env.local` 保留个人 Key |
| OpenRouter Business Key | 已完成 | 业务 Key 已轮换，Dashboard 一键已接入 |
| Cloudflare Workers AI | 已完成 | Token 已轮换，Dashboard 一键已接入 |
| DashScope | 已轮换 | Model Studio API 全自动，旧 Key 已删除 |
| 火山方舟 Ark | 已轮换 | Dashboard 页内输入完成，cn/local 已同步 |
| 腾讯 TokenHub MaaS | 已轮换 | 管理 API 全自动，旧 Key 已删除 |
| MiniMax 国内站 | 暂不启用 | 渠道已禁用；启用后再预置备用 Key |
| MiniMax 国际站 | 暂不启用 | 渠道已禁用；启用后再预置备用 Key |
| Google Gemini | 已轮换 | gcloud API Keys 全自动，旧资源已删除 |

## 实现进度

| 阶段 | 状态 | 说明 |
|---|---|---|
| keyrotator R0-R2 | 已完成 | 安装/路径、metadata-only inventory、SQLite、人类认证、Agent 授权主路径完成至 `d73c23d` |
| keyrotator Contract v1 | 已冻结 | 命令、JSON、错误码、访问和 audit 契约已落入 `docs/product/keyrotator-contract-v1.md` |
| keyrotator R3-R5 | 部分完成 | KR-100 Provider Adapter 契约已完成；KR-110+ Provider 迁移、R4/R5 和发布仍未完成 |
| makucut-keys M0 | 已完成 | Contract v1 已冻结，可作为后续独立包的兼容基础 |
| makucut-keys M1 | 已完成 | 独立包已具备路径/权限、包资源、稳定退出码、基础 CI、wheel/sdist 和仓库外 `uvx` 验证；公网发布延后到 M5 |
| makucut-keys M2 | 待接手 | Manifest、Profile 与 Target 校验已定义，尚未实施 |
| makucut-keys M3-M5 | 未开始 | secure apply、sinks、verify/rollback 尚未实施 |

## Dashboard 当前统计

截至 2026-12-06：

- 全部 API Key：11
- 暂不启用：2
- 非强制：1
- 正常：7
- 个人保留：1
- 未登记轮转时间：0
- 逾期：0
- 7 天内到期：0

## 已完成

- 建立 `makucut-key-rotator` Python 项目。
- 建立 localhost Dashboard。
- 建立非敏感轮转注册表。
- 建立 API Key 的 Keychain 恢复备份。
- DeepSeek 网站/个人 Key 分离。
- OpenRouter Business Key 轮转。
- Cloudflare Workers AI Token 轮转。
- DashScope API Key 轮转。
- Gemini API Key 轮转。
- TokenHub MaaS API Key 轮转。
- Volces Ark API Key 轮转。
- Tencent Coding Plan Key 明确移出轮转范围；TokenHub MaaS Key 已纠正并同步。
- 完成 keyrotator R0-R2 与 Contract v1 实现。
- 建立独立 `makucut-keys` 包骨架，wheel/sdist 和临时 venv 版本入口已验证。
- 完成独立包的本地 `uvx` 运行、wheel/sdist、发布说明和升级/回滚预案。
- 完成 `makucut-keys` M1：config/state/plan/evidence 路径、`0700`/`0600` 权限检查、importlib package data、稳定退出码、基础 CI 和仓库外安装冒烟测试已落地。
- 完成 KR-100 Provider Adapter 契约，typed capability/operation 和 fake adapter 测试已落地。
- Python 3.15 下 242 项 unittest 通过，且 `ResourceWarning` 作为错误执行。
- 桌面和手机截图检查通过。

## 未完成

- 其他预留 Key：1 条（Tencent Coding Plan，暂不启用）。
- keyrotator R3-R5：KR-110 rotation service、Provider 迁移、recovery/operator surface 和发布。
- makucut-keys M2-M5：manifest、secure apply、sinks、verify/rollback 与最终公网发布。
- 当前机 `op` CLI 已安装，但未登录 1Password；跨机导出待用户登录后执行。
- 费用 API Key 以外的生产密钥仍由其他运维面管理。

## 下一步

1. 接手 `makucut-keys` M2，完成 Manifest、Profile 与 Target 校验。
2. 重新启用 MiniMax 时，先建立主备池。
3. 为 DeepSeek 预置下一周期 standby。
4. 完成旧 R2 Token 撤销前的应用级发布验证（范围外交接）。
5. 在 Google Cloud Billing Export 中启用标准用量成本导出到 `keyrotator_billing`。

## 风险

- 通用 standby-swap 只同步本机 `.env` 和 Keychain，不探测模型 API，也不吊销旧 Key；Dashboard 页内输入可减少命令行操作。
- 当前 DeepSeek、DashScope、TokenHub、Gemini、OpenRouter、Cloudflare Workers AI 支持一键轮转；MiniMax 两条已暂不启用。
- Gemini 余额查询等待 Billing Export 写入 `keyrotator_billing`。
- 费用 API Key 以外未覆盖：R2 旧 Token 撤销和应用级发布验证、Supabase/DB、Cloudflare 部署、GCP、CI、SESSION_SECRET、MAKUCUT_EDGE_SECRET、OPS_ADMIN_TOKEN、MAKUCUT_INTERNAL_TOKEN、X OAuth、Creem API/Webhook、备份口令/1Password/定时器告警。
- DeepSeek 当前已登记为正常，页面显示“已轮转”，下一周期再预置 standby。
- OpenRouter Management Key 没有到期时间。
- 未接入自动化的 Key 需要人工执行和吊销提醒。

