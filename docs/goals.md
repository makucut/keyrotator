# 目标与范围

## 主目标

管理 Makucut 中会产生 API 使用费用的第三方模型/API Key，默认每 30 天轮转一次，并在疑似泄漏时支持立即轮转。

## 服务对象

- 项目目录：`MAKUCUT_ROOT`
- 国内 profile：`.env.cn`
- 本地/测试 profile：`.env.local`
- 国际 profile：`.env.intl`

## 活动范围

只包括：

- DeepSeek
- 阿里云百炼 DashScope
- 火山方舟 Ark
- 腾讯 TokenHub MaaS
- MiniMax 国内站
- MiniMax 国际站
- OpenRouter
- Google Gemini
- Cloudflare Workers AI

## 轮转不做；资产覆盖只登记元数据，不自动轮换

- 云 IAM、RAM、CAM、AccessKey 操作员身份。
- Certbot、DNS、服务器、SSH 和部署 Token。
- R2、对象存储和 Secret Manager 部署交接。
- X OAuth、Creem、支付、数据库、Session、JWT。
- Supabase/DB、Cloudflare 部署、GCP、CI。
- SESSION_SECRET、MAKUCUT_EDGE_SECRET、OPS_ADMIN_TOKEN、MAKUCUT_INTERNAL_TOKEN。
- Creem API/Webhook、备份口令/1Password、定时器告警。
- Tencent Coding Plan 专用内测配置 `TENCENT_API_KEY`；只保留本机恢复备份，不纳入 API Key 轮转。
- `CREATOR_CREDENTIALS_MASTER_KEY`、BYOK 加密和重加密迁移。

这些内容不属于强制轮转。Dashboard 可登记存在、年龄证据和余额状态；实际轮换/迁移仍属于 Makucut 安全运维的其他工作面，历史资料只作为 `archive/` 参考。

## 成功标准

- Dashboard 打开即可看到每把 API Key 最近轮转时间和已用天数。
- 到期、逾期和未登记状态清晰可见。
- 已接入自动化的 Key 可以点击确认后轮转。
- 新 Key 验证成功前不删除旧 Key。
- 轮转后同步 `.env.*` 和 Keychain 恢复副本。
- Dashboard 和 SQLite 不包含 Secret。

## 安全不变量

1. 任何时刻至少保留一个可用 Key。
2. 新 Key 未经探测通过前不得删除旧 Key。
3. 测试不得使用真实计费 Key。
4. 真实供应商调用必须得到用户明确同意。
5. Secret 不进入聊天、日志、SQLite、Git 或 Dashboard。
6. 每次轮转后必须更新 `rotation-registry.json`。

