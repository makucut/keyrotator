# 操作方法

> 活动操作只包括费用相关 API Key。R2、Certbot、IAM 等章节属于范围外历史记录，不应由本项目继续扩展。

## 通用轮转流程

1. 生成 `request_id`，读取当前 active Key 和目标权限。
2. 创建新 Key，设置最小权限、IP 白名单、预算或额度限制。
3. 将新 Secret 写入 Secret Manager 或 Keychain。
4. 将新 `secret_ref` 发布到产品接口。
5. 等待产品返回 `active`。
6. 执行最小探测请求或 staging 验证。
7. 保留旧 Key 24 小时。
8. 确认旧 Key 无流量后禁用、删除。
9. 写入审计记录，更新 `status.md` 和 `inventory.md`。

## Makucut Profile 更新

- `.env.cn`：国内站配置入口，阿里云正式运行环境上线后还要同步到云侧。
- `.env.local`：本地和测试站，修改后需要同步到远端测试机运行 env。
- `.env.intl`：国际站配置入口，Cloud Run 敏感变量应以 Secret Manager/部署 env 为准。

同名 Key 更新时，先检查 `makucut-integration.md` 的复用关系。当前 DeepSeek、DashScope、Volces 和 MiniMax 国内 Key 在 `.env.cn` 与 `.env.local` 中复用。

## Makucut Keychain 恢复备份

脚本：

```text
work/keyrotator/scripts/backup-makucut-secrets.sh
```

命令：

```bash
bash work/keyrotator/scripts/backup-makucut-secrets.sh --dry-run
bash work/keyrotator/scripts/backup-makucut-secrets.sh
```

命名规则：

```text
io.keyrotator.makucut.<profile>.<ENV_VAR>
```

要求：

- 每次更换 Key 后重新运行备份脚本。
- Keychain 备份是 `.env` 被破坏时的恢复副本；日常使用必须通过 `exec`，不要直接读取。

## Agent 无明文访问

先查看元数据：

```bash
makucut-keys inventory --json
makucut-keys which --provider openrouter --profile intl --json
```

需要临时授权时由人执行：

```bash
makucut-keys grant --agent opencode --profile intl --providers openrouter --ttl 2h
```

Agent 只能通过子进程使用 Key：

```bash
makucut-keys exec --grant-id <grant-id> --profile intl --provider openrouter -- \
  sh -c 'curl -sS -H "Authorization: Bearer $OPENROUTER_API_KEY" https://openrouter.ai/api/v1/models'
```

审计：

```bash
makucut-keys audit tail
```

Agent Skill 源文件在 `skills/keyrotator-secrets/SKILL.md`；安装命令：

```bash
makucut-keys install-skill
```
- 输出只显示变量名，不显示 Secret。

## 本地轮转 Dashboard

启动：

```bash
./bin/makucut-keys dashboard
```

默认地址：

```text
http://127.0.0.1:8787
```

当前能力：

- 显示费用相关 API Key 的最近轮转时间、已用天数和下次到期。
- DeepSeek 网站 Key 可确认后直接执行切换。
- 通用备用 Key 可在页内粘贴新 Key；后端只接受 localhost 请求，先写入 Keychain standby，再复用安全切换流程。
- 未接入自动化的 Key 显示下一步要求。
- 操作记录写入 SQLite。
- 每个主轮转项可勾选“暂不启用”；禁用后不会触发轮转，也不会计入逾期/临期/未登记统计。
- `extra_keys` 会并入主表，状态标记为“非强制”；只保存 provider、label、env 变量名、profile、控制台 URL、提示和轮换指导，不保存 Secret。它们不会进入强制轮转待办。
- Key 名称链接提供无值弹窗；只能复制 `which` 元数据命令和 Agent `grant`/`exec` 规则，不能复制 Key 值。

`rotation-registry.json` 只保存非敏感元数据，禁止加入 Secret。`extra_keys` 只作为预留登记区，启用后必须先接入专用 Adapter，不得直接套用其他供应商轮转。

Dashboard 手动 Key 输入：

- 端点：`POST /api/standby`。
- 渠道开关端点：`POST /api/enabled`；旧预留开关端点 `POST /api/extra-enabled` 保留兼容。
- 仅接受 `127.0.0.1` / `::1`。
- 只允许 DeepSeek、Volces Ark 和 MiniMax 的登记条目。
- 已轮转的手动项显示“已轮转”并禁用填写；未登记、临期或逾期的项显示红色“填入 Key”。
- 操作列和弹窗提供 `console_url` 控制台直达链接，链接地址保存在非敏感注册表中。
- 请求体中的 Key 不进入日志、SQLite、审计记录或响应。
- Dashboard 不提供 `/api/secret`；Key 运行时读取只允许 `makucut-keys exec`。
- 写入 standby 后校验 Keychain 回读、长度和控制字符，并拒绝与任一 active Key 相同。
- staging 成功但轮转失败时，standby 会保留，页面刷新后可直接点击“开始轮转”重试。

## 余额 / 用量与资产覆盖

`asset-registry.json` 记录费用 API Key 以外的资产元数据：

- `coverage=auto`：Cloudflare User Token 元数据、GCP API Key / service account key 元数据，可读取创建和最近使用时间。
- `coverage=presence`：DATABASE_URL、Session/内部/运维 Token、X OAuth、Creem API/Webhook，仅检查 profile 中变量是否存在。
- `coverage=not_covered`：CI 身份、备份口令/1Password。
- `coverage=special`：BYOK 加密主密钥，必须走重加密迁移。

覆盖缓存 5 分钟，余额缓存 30 分钟。余额结果显示在轮转主表“余额 / 用量”列。当前支持 DeepSeek 可用余额、OpenRouter 剩余额度、DashScope 本月已出账、Cloudflare 账户 Credits。Cloudflare Billing Token 只保留在 macOS Keychain `io.keyrotator.cloudflare.billing-credits`，仅有账户级 Billing Read 权限，2027-03-06 到期。

火山 Ark 查询当月产品折后消费。`api-key-rotator` 绑定自定义策略（只允许 `billing:ListBillOverviewByProd`）。Gemini 查询 BigQuery Billing Export 的本月出账；BigQuery 数据集 `your-gcp-project-id:keyrotator_billing` 已创建，还必须在 Google Cloud Billing Export 页面把该账户的标准用量成本导出到这个数据集。缓存只保存 provider、金额、币种、状态和说明，不保存 Secret。

## 紧急轮转

1. 立即创建新 Key，或在多 Key 平台切换到备用 Key。
2. 发布新 Key 到产品接口。
3. 探测生产关键路径。
4. 立即禁用旧 Key，不等待宽限期。
5. 保留操作记录和供应商审计日志。
6. 事后分析泄漏路径并更新策略。

## 跨机器部署

新 macOS 机器、1Password 导出/导入和本机恢复步骤见 [deployment.md](deployment.md)。不要手工迁移 Keychain 数据库；交接清单只能包含 `op://` 引用并保持 `600`。

## 阿里云轮转身份

当前专用 RAM 用户为 `api-key-rotator`，AccessKey 保存在 Keychain `io.keyrotator.aliyun`。

读取 Keychain 后，可以创建临时 profile 执行操作，操作结束后删除 profile：

```bash
ak=$(security find-generic-password -s io.keyrotator.aliyun | awk -F'"' '/"acct"<blob>=/{print $4; exit}')
sk=$(security find-generic-password -s io.keyrotator.aliyun -w)
aliyun configure set --profile rotator-temp --mode AK \
  --access-key-id "$ak" --access-key-secret "$sk" --region cn-hangzhou
ALIBABA_CLOUD_PROFILE=rotator-temp aliyun sts GetCallerIdentity
aliyun configure delete --profile rotator-temp
```

注意：临时 profile 会短暂写入本地配置文件。执行后必须删除，不应长期保留。

## 腾讯云轮转身份

当前专用 CAM 子用户为 `api-key-rotator`，SecretId/SecretKey 保存在 Keychain `io.keyrotator.tencent`。

用临时环境变量调用，不把 Secret 写入命令行：

```bash
sid=$(security find-generic-password -s io.keyrotator.tencent | awk -F'"' '/"acct"<blob>=/{print $4; exit}')
skey=$(security find-generic-password -s io.keyrotator.tencent -w)
TENCENTCLOUD_SECRET_ID="$sid" TENCENTCLOUD_SECRET_KEY="$skey" \
  tccli sts GetCallerIdentity --region ap-guangzhou
```

AccessKey 生命周期已验证：

```text
CreateAccessKey -> UpdateAccessKey Inactive -> DeleteAccessKey
```

该轮转身份目前只能管理自身 AccessKey，不能读取用户列表。新增业务运行时 UIN 后，必须显式扩展策略资源，不能改成 `*`。

## 火山引擎轮转身份

当前专用 IAM 用户为 `api-key-rotator`，AccessKey 保存在 Keychain `io.keyrotator.volcengine`。

火山 CLI 的环境变量会被默认 Console OAuth profile 覆盖，因此使用临时 AK profile：

```bash
ak=$(security find-generic-password -s io.keyrotator.volcengine | awk -F'"' '/"acct"<blob>=/{print $4; exit}')
sk=$(security find-generic-password -s io.keyrotator.volcengine -w)
ve configure set --profile volc-rotator-temp --mode ak --region cn-beijing \
  --access-key "$ak" --secret-key "$sk"
ve sts GetCallerIdentity --profile volc-rotator-temp --region cn-beijing
ve configure delete --profile volc-rotator-temp
```

注意：

- 必须显式传 `--profile volc-rotator-temp`。
- 临时 profile 使用后必须删除。
- AccessKey 禁用状态使用小写 `inactive`，不是 `Inactive`。
- 删除 AccessKey 前必须先禁用。
- 火山 CLI 安装或升级继续设置 `VOLCENGINE_CLI_SKIP_SKILLS=1`。

## Cloudflare Workers AI API Token 轮转

`CLOUDFLARE_AI_API_TOKEN` 是 Makucut 的本地配置变量名，不是 Cloudflare 官方术语。它保存的值是一个只具备 Workers AI 调用权限的 Cloudflare API Token。

当前运行 Token：

- 名称：`makucut-workers-ai-20261206`
- Keychain：`io.keyrotator.cloudflare.workers-ai`
- 到期时间：`2027-01-05T00:00:00Z`
- 权限：Workers AI Read、Workers AI Write
- 资源范围：Makucut 账号

流程：

1. 用 `cf user tokens create` 创建新 User Token。
2. 只授权目标 Cloudflare Account 的 Workers AI Read/Write。
3. 设置 30 天到期。
4. Token Secret 写入 Keychain。
5. 调用 `/user/tokens/verify` 检查状态和 ID。
6. 调用 Workers AI 最小模型请求验证。
7. 更新 `MAKUCUT_ROOT/.env.intl` 的 `CLOUDFLARE_AI_API_TOKEN`。
8. 从 `.env.intl` 重新读取 Token，再调用一次 Workers AI。
9. 确认旧 Token 不在其他配置文件后删除旧 Token。
10. 清空旧 env 备份。

禁止：

- 不要复用 DNS、R2 或 Worker 部署 Token。
- 不要把 Token 输出到日志。
- 不要把资源范围改成 `account.*`。

## OpenRouter 业务 Key 轮转

当前 Management Key：

- Keychain：`io.keyrotator.makucut.intl.OPENROUTER_MANAGEMENT_KEY`
- 当前未设置到期时间，后续需要重建并替换。

业务 Key：

- 名称：`makucut-intl-20261206`
- 每周限额：5 USD
- BYOK 不计入限额
- 到期时间：`2027-01-05T00:00:00Z`

流程：

1. `GET /api/v1/keys`，用 label 和 usage 找到当前业务 Key hash。
2. `POST /api/v1/keys` 创建新 Key，保持原 limit、limit_reset 和 BYOK 设置。
3. 新 Key 先存入 pending Keychain。
4. 用新 Key 调用 `/api/v1/key` 和一次最小 `chat/completions`。
5. 更新 `.env.intl`。
6. 从 `.env.intl` 重新读取 Key，再做模型调用。
7. 更新主 Keychain 备份。
8. `DELETE /api/v1/keys/{hash}` 删除旧 Key。
9. 验证旧 Key 返回 401。
10. 清理 pending Keychain 和 env 备份。

## DashScope / 阿里云百炼 API Key 轮转

当前身份可以使用 Model Studio `2026-02-10` 的 Key 管理 API。自动化动作是 `dashscope_auto`：

1. `ListApiKeys` 定位唯一启用 Key；如果有多把启用 Key，用旧 Key 掩码后缀精确匹配。
2. `CreateApiKey` 创建同 workspace 新 Key。
3. 新 Key 写入 pending Keychain，调用免费 `/compatible-mode/v1/models`。
4. 同步 `.env.cn` 和 `.env.local`，从文件重新探测。
5. 更新两份恢复副本。
6. `DisableApiKey` 旧 Key，再次确认旧 Key 不可用。
7. `DeleteApiKey` 旧 Key，清理 pending。

失败路径会恢复两套 env、恢复两份 Keychain、重新启用旧 Key，并删除新建 Key。当前 API Key 不支持设置到期时间，因此仍依赖注册表 30 天提醒和 Model Studio 控制台额度控制。

当前记录：

- 切换日期：`2026-12-06`
- 新 API Key ID：`9373389`
- 旧 API Key ID：`1643233`，已禁用并删除

## Google Gemini API Key 轮转

当前身份可以使用 `gcloud services api-keys`。自动化动作是 `gemini_auto`：

1. `lookup` 当前 Key 字符串，得到项目、location 和资源名。
2. `describe` 读取限制；当前仅限制 `generativelanguage.googleapis.com`。
3. 在同一项目创建同限制、同 annotations 的新 Key，并追加 `makucutRotatedOn`。
4. 新 Key 写入 pending Keychain，调用免费 `/v1beta/models`。
5. 同步 `.env.intl`，从文件重新探测。
6. 更新 Keychain 恢复副本。
7. 删除旧资源；因 Google 会对最近 7 天有流量的 Key 加保护，删除命令显式使用 `--no-check-existing-usage`。
8. 探测旧 Key 应返回 400/401/403。

失败路径会恢复 `.env.intl` 和 Keychain，并删除新资源。Google API Key 本身没有到期时间，仍依赖注册表 30 天提醒。

当前记录：

- 切换日期：`2026-12-06`
- 新资源 ID：`makucut-gemini-20261206074058`
- 项目：`your-gcp-project-id`
- 旧资源：`projects/1048285922303/locations/global/keys/8abae166-c792-4023-b86f-4feea14743b9`，已删除

## 腾讯 TokenHub MaaS Key 核对

变量语义：

- `TOKENHUB_API_KEY`：只用于 `https://tokenhub.tencentmaas.com` 的 MaaS 通道，纳入轮转。
- `TENCENT_API_KEY`：只用于 Tencent Coding Plan 内测通道 `https://api.lkeap.cloud.tencent.com/coding/v3`，不纳入本项目轮转。

2026-12-06 核对结果：

- 账号下唯一启用 MaaS Key ID：`ak-YYYYMMDD-old-key-id`。
- `.env.cn` 和 `.env.local` 已同步这把 MaaS Key。
- 从两个 env 文件重新读取后，`GET /v1/models` 均返回 200，模型列表数量 160。
- 原 `.env` 中的 Coding Plan Key 曾误放在 `TOKENHUB_API_KEY`，已纠正；`TENCENT_API_KEY` 保持不变。
- MaaS Key 创建时间是 `2026-11-26`，注册表下次到期为 `2026-12-26`。

自动化动作 `tokenhub_auto`：

1. 用旧 Key 调用 `DescribeApiKey`，确认启用状态和 `BindType`。
2. `CreateApiKey` 创建新 Key，保持绑定类型。
3. 从 `DescribeApiKey` 取回新 Key，写入 pending Keychain。
4. 调用免费 `/v1/models` 验证。
5. 同步 `.env.cn` 和 `.env.local`，从文件重新探测。
6. 更新两份恢复副本。
7. `ModifyApiKeyStatus` 禁用旧 Key，再次确认旧 Key 不可用。
8. `DeleteApiKey` 删除旧 Key，清理 pending。

失败路径会恢复两套 env、恢复两份 Keychain、重新启用旧 Key，并删除新建 Key。

当前记录：

- 切换日期：`2026-12-06`
- 新 API Key ID：`ak-YYYYMMDD-new-key-id`
- 旧 API Key ID：`ak-YYYYMMDD-old-key-id`，已禁用并删除

## DeepSeek 主备 Key 池

### 通用备用 Key 换主

适用于火山 Ark 和 MiniMax。这些控制台没有统一公开的 Key 生命周期 API，因此先人工创建备用 Key：

```bash
security add-generic-password -U -a makucut \
  -s io.keyrotator.makucut.<profile>.<ENV_VAR>.standby -w
```

Service 首个 profile 由注册表决定：Volces 和 MiniMax 国内使用 `cn`；MiniMax 国际使用 `intl`。

先执行 dry-run：

```bash
./bin/makucut-keys standby-swap --key-id <registry-key-id>
```

确认后正式切换，也可以在 Dashboard 点击：

```bash
./bin/makucut-keys standby-swap --key-id <registry-key-id> --apply
```

它会验证备用值与所有 active 值不同、同步全部登记 profile、刷新 Keychain 恢复副本、把旧值放入 `retired.<timestamp>`，然后删除备用槽位。它不调用计费 API、不吊销旧 Key、不更新生产云 Secret。切换后必须在控制台确认旧 Key 流量为零，再人工禁用或删除。

DeepSeek 没有公开 Key 生命周期 API，因此使用人工预置 standby：

1. 在 DeepSeek 控制台创建新 Key。
2. 将新 Key 存入 Keychain `io.keyrotator.makucut.deepseek.standby`。
3. 执行 dry-run：

```bash
bash work/keyrotator/scripts/switch-deepseek.sh --dry-run
```

4. 正式切换：

```bash
bash work/keyrotator/scripts/switch-deepseek.sh
```

脚本会：

- 验证 standby Key 的 `/models` 调用。
- 只更新网站使用的 `.env.cn`。
- 不修改个人使用的 `.env.local`。
- 失败时恢复 `.env.cn`。
- 将旧 Key 移入 `retired.<timestamp>` Keychain 槽位。
- 清空 env 备份。

切换成功后，必须在 DeepSeek 控制台人工删除 retired 网站 Key。个人 Key 不在此流程中。

当前记录：

- 切换时间：`2026-12-06 12:08:09`
- 网站 Key：`.env.cn` 使用 `io.keyrotator.makucut.deepseek.active`
- 个人 Key：`.env.local` 使用 `io.keyrotator.makucut.deepseek.personal`
- 两把 Key 均已通过 `/models`
- 旧 Key 保留供个人使用，不执行吊销

## R2 部署凭据交接

- 文档：`MAKUCUT_ROOT/docs/ops/r2-token-handoff.md`
- 项目：`makucut-preview`
- Secret：
  - `makucut-prod-r2-access-key-id`
  - `makucut-prod-r2-secret-access-key`
- 不使用 1Password，不通过聊天传输。
- Cloud Run 已切换到 GCP Secret Manager（`--set-secrets`）；Cloudflare Worker 部署 Secret 已切换到 Worker Secret 存储。
- R2 Token `makucut-media-rw-2026-12` 已创建并通过桶边界验证。
- 两个 Secret 已有 v1，Cloud Run runtime SA 已授权。
- 剩余动作是完成应用级发布验证；验证完成前不撤销旧 R2 Token。
- 部署验证完成前不撤销旧 R2 Token。

## Certbot AccessKey 轮转

当前流程已在 2026-12-06 验证：

1. 使用 `aliyun` 管理身份为 RAM 用户 `certbot` 创建第二个 AccessKey。
2. 将新 Secret 写入 Keychain `io.keyrotator.aliyun.certbot`。
3. 在远端 `ssh aliyun` 备份 `/mnt/certbot/credentials.ini`。
4. 写入新内容并保持 `root:root 600`。
5. 校验远端 AccessKey 与 Keychain 一致。
6. 执行：

```bash
ssh aliyun 'sudo certbot renew --cert-name example.com --dry-run --non-interactive'
```

7. 成功后删除旧 AccessKey。
8. 清空远端旧凭据备份。
9. 清理 `_acme-challenge` TXT 残留记录。

## 回滚规则

- 远端证书失败时，从 `/mnt/certbot/credentials.ini.pre-rotate-20261206` 恢复旧凭据。
- 新 Key 尚未删除旧 Key 时，禁用或删除新 Key。
- 产品接口超时不应触发旧 Key 删除。
- 回滚后必须重新运行 dry-run，并记录失败原因。

## 权限检查

阿里云轮转身份的最小验证：

```bash
ALIBABA_CLOUD_PROFILE=rotator-temp aliyun ram ListAccessKeys --UserName certbot
ALIBABA_CLOUD_PROFILE=rotator-temp aliyun modelstudio ListApiKeys --region cn-beijing
```

`ram:ListUsers` 应被拒绝，若成功说明权限过大。

## 日志和审计

每次操作记录：

- 供应商
- 环境和业务空间
- Key ID 摘要
- `request_id`
- 新 Key 创建时间
- 产品切换时间
- 探测结果
- 旧 Key 禁用/删除时间
- 操作者和回滚路径

禁止记录：

- Secret 明文
- AccessKey Secret
- OAuth Token
- 私钥
- 完整请求 Authorization header


## 跨机器 Keychain 同步

两台 Mac 之间通过 SSH 直接同步 Keychain，不需要 1Password：

```bash
# 自动同步（默认，registry 日期新的覆盖旧的）
./bin/makucut-keys sync --host user@other-mac

# 强制本地覆盖远端
./bin/makucut-keys sync --host user@other-mac --direction push

# 强制远端覆盖本地
./bin/makucut-keys sync --host user@other-mac --direction pull

# 预览但不执行
./bin/makucut-keys sync --host user@other-mac --dry-run
```

同步范围：
- Keychain 中的所有 keyrotator 服务条目
- rotation-registry.json（按 key_id 合并 last_rotated）
