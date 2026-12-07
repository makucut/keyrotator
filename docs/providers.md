# 费用相关 API Key 矩阵

本项目只管理能直接产生模型/API 使用费用的 Key。

| Key | Profile | 当前状态 | 自动化 | 下一步 |
|---|---|---|---|---|
| DeepSeek 网站 | cn | 已轮换 | Dashboard 一键 | 下一周期创建新 standby |
| DeepSeek 个人 | local | 个人保留 | 人工 | 不计入 30 天轮转 |
| DashScope | cn/local | 已轮换 | Dashboard 一键 | 下一周期由 Model Studio API 自动轮转 |
| Volces Ark | cn/local | 未登记 | 预置备用后一键 | 创建备用 Key，双 profile 同步 |
| TokenHub MaaS | cn/local | 已轮换 | Dashboard 一键 | 下一周期由 TokenHub 管理 API 自动轮转 |
| MiniMax 国内 | cn/local | 未登记 | 预置备用后一键 | 建立国内主备池 |
| MiniMax 国际 | intl | 未登记 | 预置备用后一键 | 建立国际主备池 |
| OpenRouter Business | intl | 已轮换 | Dashboard 一键 | 下一周期验证 |
| Google Gemini | intl | 已轮换 | Dashboard 一键 | 下一周期由 gcloud API Keys 自动轮转 |
| Cloudflare Workers AI | intl | 已轮换 | Dashboard 一键 | 下一周期验证 |

## 不在范围

- IAM/AccessKey
- Certbot
- R2 / 对象存储
- OAuth / 支付
- 数据库和会话密钥
- 应用加密主密钥
- Tencent Coding Plan 专用内测配置 `TENCENT_API_KEY`；不按 API Key 生命周期轮转

