# keyrotator

`keyrotator` 是通用的本地 API Key 访问与生命周期基础设施。它通过固定 Agent
凭证、服务端存储的 scope、精确 Key selector、单 Key handoff code、受保护的
`get`/`exec` 和 metadata-only audit，让 Agent 在不接触明文 Key 的情况下工作。

Makucut 的 deployment manifest、target registry、secret sink 和
plan/apply/verify/rollback 已由独立 `makucut-keys` 包负责。keyrotator 只保留
通用能力，不重新吸收 Makucut deployment runtime。

## 当前状态

`0.2.1` 实现 Contract v1 的核心访问面：

- metadata-only `inventory` 和 `which`
- fixed Agent credential 与 server-side policy scope
- 单 Key handoff code
- 受保护的 `get` 与输出泄漏防护的 `exec`
- metadata-only audit
- 通用数据库迁移
- additive `generic-integration.v1` profile，包括 `contract describe` 与
  provider-agnostic `rotate plan/apply`

源码树中旧的 Makucut migration shim 已移除。旧 deployment command 名称仍会返回
稳定诊断：

```text
MAKUCUT_KEYS_LEGACY_SURFACE_REMOVED
exit 69
```

## 安装与运行

```bash
./bin/keyrotator --version
uvx --from . keyrotator --version
```

构建 wheel：

```bash
uv build --wheel
uv tool install dist/keyrotator-0.2.1-py3-none-any.whl
```

## Agent 使用

人类先注册固定 Agent 凭证和 scope：

```bash
keyrotator agents register opencode \
  --scope-type provider --scope-value openrouter \
  --allowed-actions inventory,get,exec,handoff_issue \
  --credential-fd <credential-fd>
```

Agent 只看到被授权的 metadata，并通过 `exec` 使用 Key：

```bash
keyrotator inventory --json --credential-fd <credential-fd>
keyrotator exec --key <key-selector> --credential-fd <credential-fd> -- \
  sh -c 'curl -sS -H "Authorization: Bearer $OPENROUTER_API_KEY" \
  https://openrouter.ai/api/v1/models'
```

单 Key handoff code 通过专用 FD 交付：

```bash
keyrotator access issue --key <key-selector> --code-fd <code-fd>
keyrotator get --code-stdin
keyrotator exec --code-stdin -- <command>
```

## 验证

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3.13 \
  -W error::ResourceWarning -m unittest discover -s tests -v
```

## 安全规则

- 不读取 `.env.*`、Keychain value、provider key、handoff code 或 session
  token，除非通过明确授权的 CLI 操作。
- 不在 argv、日志、输出、Git、任务记录、fixture 或 artifact 中保存明文
  secret。
- 测试只使用 synthetic fixture 和 fake transport。
- 本机账号或 Keychain 已被完全控制的情况不在强隔离威胁模型内。

## License

MIT
