from __future__ import annotations

import json
import shutil
import subprocess
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

from keyrotator.providers import ProviderCapability
from keyrotator.resources import (
    CLOUDFLARE_POLICY_RESOURCE,
    resource_exists,
    resource_path,
)

from .config import SCRIPTS, makucut_root
from .envfile import read_value, replace_value
from .keychain import KeychainClient


OPENROUTER_API = "https://openrouter.ai/api/v1"
OPENROUTER_MANAGEMENT_SERVICE = (
    "io.keyrotator.makucut.intl.OPENROUTER_MANAGEMENT_KEY"
)
OPENROUTER_BUSINESS_SERVICE = (
    "io.keyrotator.makucut.intl.OPENROUTER_API_KEY"
)
OPENROUTER_PENDING_SERVICE = (
    "io.keyrotator.makucut.intl.OPENROUTER_API_KEY.pending"
)
CLOUDFLARE_AI_SERVICE = "io.keyrotator.cloudflare.workers-ai"
CLOUDFLARE_AI_PENDING_SERVICE = "io.keyrotator.cloudflare.workers-ai.pending"
DEEPSEEK_STANDBY_SERVICE = "io.keyrotator.makucut.deepseek.standby"
DASHSCOPE_PENDING_SERVICE = (
    "io.keyrotator.makucut.cn.DASHSCOPE_API_KEY.pending"
)
DASHSCOPE_REGION = "cn-beijing"
DASHSCOPE_API_VERSION = "2026-02-10"
GEMINI_PENDING_SERVICE = (
    "io.keyrotator.makucut.intl.GEMINI_API_KEY.pending"
)
TOKENHUB_PENDING_SERVICE = (
    "io.keyrotator.makucut.cn.TOKENHUB_API_KEY.pending"
)

STANDBY_MANAGED_KEYS = {
    "volces-shared": {
        "env_var": "VOLCES_API_KEY",
        "profiles": ("cn", "local"),
    },
    "minimax-cn": {
        "env_var": "MINIMAX_API_KEY",
        "profiles": ("cn", "local"),
    },
    "minimax-intl": {
        "env_var": "MINIMAX_API_KEY",
        "profiles": ("intl",),
    },
}

STANDBY_HINTS = {
    "volces-shared": "Create a new Ark model key in the Volcengine console, then return here to paste it.",
    "minimax-cn": "Create a new MiniMax key in the CN console, then return here to paste it.",
    "minimax-intl": "Create a new MiniMax key in the Global console, then return here to paste it.",
}

MANUAL_STANDBY_ACTIONS = {
    "deepseek_site",
    *STANDBY_MANAGED_KEYS.keys(),
}


@dataclass(frozen=True)
class LegacyProviderDispatch:
    """Compatibility routing for provider code that has not migrated yet."""

    action: str
    provider_id: str
    capability: ProviderCapability

    def execute(self) -> str:
        return _dispatch_legacy_rotation_action(self.action)


_LEGACY_PROVIDER_DISPATCHES = {
    "deepseek_site": LegacyProviderDispatch(
        "deepseek_site",
        "deepseek",
        ProviderCapability.MANUAL,
    ),
    "volces-shared": LegacyProviderDispatch(
        "volces-shared",
        "volces",
        ProviderCapability.ASSISTED,
    ),
    "minimax-cn": LegacyProviderDispatch(
        "minimax-cn",
        "minimax",
        ProviderCapability.ASSISTED,
    ),
    "minimax-intl": LegacyProviderDispatch(
        "minimax-intl",
        "minimax",
        ProviderCapability.ASSISTED,
    ),
    "dashscope_auto": LegacyProviderDispatch(
        "dashscope_auto",
        "dashscope",
        ProviderCapability.AUTOMATIC,
    ),
    "gemini_auto": LegacyProviderDispatch(
        "gemini_auto",
        "gemini",
        ProviderCapability.AUTOMATIC,
    ),
    "tokenhub_auto": LegacyProviderDispatch(
        "tokenhub_auto",
        "tokenhub",
        ProviderCapability.AUTOMATIC,
    ),
    "openrouter_business": LegacyProviderDispatch(
        "openrouter_business",
        "openrouter",
        ProviderCapability.AUTOMATIC,
    ),
    "cloudflare_ai": LegacyProviderDispatch(
        "cloudflare_ai",
        "cloudflare",
        ProviderCapability.AUTOMATIC,
    ),
}


def legacy_provider_dispatch(action: str) -> LegacyProviderDispatch:
    try:
        return _LEGACY_PROVIDER_DISPATCHES[action]
    except KeyError:
        raise KeyError(action) from None


class HttpStatusError(RuntimeError):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(f"HTTP {status}: {message[:300]}")
        self.status = status


def _http_json(
    url: str,
    *,
    token: str,
    method: str = "GET",
    payload: dict[str, object] | None = None,
) -> dict[str, object]:
    data = None
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
    }
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(
        url,
        data=data,
        headers=headers,
        method=method,
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        body = error.read().decode("utf-8", errors="replace")
        raise HttpStatusError(error.code, body) from error
    except urllib.error.URLError as error:
        raise RuntimeError(f"request failed: {error.reason}") from error


def _openrouter_get_key(token: str) -> dict[str, object]:
    result = _http_json(f"{OPENROUTER_API}/key", token=token)
    return dict(result["data"])


def _openrouter_chat(token: str) -> None:
    result = _http_json(
        f"{OPENROUTER_API}/chat/completions",
        token=token,
        method="POST",
        payload={
            "model": "openai/gpt-4o-mini",
            "messages": [{"role": "user", "content": "Reply with OK only."}],
            "max_tokens": 8,
        },
    )
    choices = result.get("choices")
    if not isinstance(choices, list) or not choices:
        raise RuntimeError("OpenRouter probe returned no choices")


def standby_service(key_id: str) -> str:
    config = STANDBY_MANAGED_KEYS.get(key_id)
    if config is None:
        raise KeyError(key_id)
    profile = config["profiles"][0]
    return (
        "io.keyrotator.makucut."
        f"{profile}.{config['env_var']}.standby"
    )


def manual_standby_service(action: str) -> str:
    if action == "deepseek_site":
        return DEEPSEEK_STANDBY_SERVICE
    if action in STANDBY_MANAGED_KEYS:
        return standby_service(action)
    raise KeyError(action)


def stage_standby_secret(
    action: str,
    secret: str,
    *,
    keychain: KeychainClient | None = None,
) -> str:
    if action not in MANUAL_STANDBY_ACTIONS:
        raise KeyError(action)
    normalized = secret.strip()
    if (
        len(normalized) < 16
        or len(normalized) > 4096
        or any(ord(char) < 32 or ord(char) == 127 for char in normalized)
    ):
        raise ValueError("invalid standby key format")

    service = manual_standby_service(action)
    client = keychain or KeychainClient()
    client.set_password(
        service,
        normalized,
        label="Makucut dashboard standby",
        comment="Staged from localhost dashboard; never displayed",
    )
    try:
        stored = client.get_password(service)
        if stored != normalized:
            raise RuntimeError("standby key verification failed")
        if action == "deepseek_site":
            env_file = makucut_root() / ".env.cn"
            if read_value(env_file, "DEEPSEEK_API_KEY") == normalized:
                raise RuntimeError("standby key must differ from the active key")
        else:
            validate_standby_key(action, keychain=client)
    except Exception:
        client.delete_password(service)
        raise
    return service


def validate_standby_key(
    key_id: str,
    *,
    keychain: KeychainClient | None = None,
) -> str:
    config = STANDBY_MANAGED_KEYS.get(key_id)
    if config is None:
        raise KeyError(key_id)

    client = keychain or KeychainClient()
    service = standby_service(key_id)
    standby = client.get_password(service)
    if not standby:
        raise RuntimeError(f"standby key is empty in {service}")

    root = makucut_root()
    env_var = str(config["env_var"])
    old_values: list[str] = []
    for profile in config["profiles"]:
        env_file = root / f".env.{profile}"
        if not env_file.is_file():
            raise FileNotFoundError(str(env_file))
        old_values.append(read_value(env_file, env_var))

    if any(old == standby for old in old_values):
        raise RuntimeError("standby key must differ from every active profile key")
    return service


def _aliyun_call(arguments: list[str]) -> dict[str, object]:
    command = [
        "aliyun",
        "modelstudio",
        *arguments,
        "--region",
        DASHSCOPE_REGION,
        "--version",
        DASHSCOPE_API_VERSION,
        "--force",
    ]
    result = subprocess.run(
        command,
        check=False,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or result.stdout.strip() or "aliyun call failed")
    try:
        return dict(json.loads(result.stdout))
    except json.JSONDecodeError as error:
        raise RuntimeError("aliyun returned invalid JSON") from error


def _dashscope_models(token: str) -> None:
    result = _http_json(
        "https://dashscope.aliyuncs.com/compatible-mode/v1/models",
        token=token,
    )
    data = result.get("data")
    if not isinstance(data, list) or not data:
        raise RuntimeError("DashScope model probe returned no models")


def _find_dashscope_key(
    old_key: str,
    listed: dict[str, object],
) -> dict[str, object]:
    keys = listed.get("apiKeys")
    if not isinstance(keys, list) or not keys:
        raise RuntimeError("no enabled DashScope API keys found")
    active = [item for item in keys if item.get("disabled") == 0]
    if len(active) == 1 and isinstance(active[0], dict):
        return active[0]
    suffix = old_key[-4:]
    matches = [
        item
        for item in active
        if str(item.get("apiKeyValue", "")).endswith(suffix)
    ]
    if len(matches) != 1 or not isinstance(matches[0], dict):
        raise RuntimeError(
            "could not uniquely identify the active DashScope key from metadata"
        )
    return matches[0]


def _dashscope_delete_key(api_key_id: int) -> None:
    result = _aliyun_call(
        ["DeleteApiKey", "--apiKeyId", str(api_key_id)]
    )
    if result.get("success") is not True:
        raise RuntimeError("failed to delete old DashScope API key")


def rotate_dashscope(
    *,
    keychain: KeychainClient | None = None,
) -> str:
    if shutil.which("aliyun") is None:
        raise RuntimeError("aliyun CLI is required")

    root = makucut_root()
    profiles = ("cn", "local")
    env_var = "DASHSCOPE_API_KEY"
    env_file = root / ".env.cn"
    old_key = read_value(env_file, env_var)
    old_item = _find_dashscope_key(
        old_key,
        _aliyun_call(
            [
                "ListApiKeys",
                "--maxResults",
                "100",
                "--order",
                "DESC",
                "--orderBy",
                "gmtCreate",
            ]
        ),
    )
    old_id = int(old_item["apiKeyId"])
    workspace_id = old_item.get("workspaceId")
    timestamp = datetime.now(UTC).strftime("%Y%m%d%H%M%S")
    description = f"makucut-dashscope-{timestamp}"
    create_args = ["CreateApiKey", "--description", description]
    if workspace_id:
        create_args.extend(["--workspaceId", str(workspace_id)])

    created = _aliyun_call(create_args)
    api_key = created.get("apiKey")
    if not isinstance(api_key, dict):
        raise RuntimeError("DashScope API key creation returned no key payload")
    new_key = str(api_key.get("apiKeyValue", ""))
    new_id = int(api_key["apiKeyId"])
    client = keychain or KeychainClient()
    backups: dict[str, Path] = {}
    old_values = {profile: read_value(root / f".env.{profile}", env_var) for profile in profiles}

    try:
        client.set_password(
            DASHSCOPE_PENDING_SERVICE,
            new_key,
            label="Makucut DashScope pending",
            comment="Pending DashScope replacement key",
        )
        metadata = _aliyun_call(
            ["GetApiKey", "--apiKeyId", str(new_id)]
        )
        new_item = metadata.get("apiKey")
        if not isinstance(new_item, dict) or new_item.get("disabled") != 0:
            raise RuntimeError("new DashScope API key is not enabled")
        if workspace_id and new_item.get("workspaceId") != workspace_id:
            raise RuntimeError("new DashScope API key workspace mismatch")
        _dashscope_models(new_key)

        for profile in profiles:
            profile_file = root / f".env.{profile}"
            backups[profile] = replace_value(profile_file, env_var, new_key)
            if read_value(profile_file, env_var) != new_key:
                raise RuntimeError(f"DashScope env verification failed for {profile}")
        _dashscope_models(new_key)

        for profile in profiles:
            recovery_service = f"io.keyrotator.makucut.{profile}.{env_var}"
            client.set_password(
                recovery_service,
                new_key,
                label=f"Makucut {env_var} {profile}",
                comment=f"Recovery copy for .env.{profile}",
            )

        disabled = _aliyun_call(
            ["DisableApiKey", "--apiKeyId", str(old_id)]
        )
        if disabled.get("success") is not True:
            raise RuntimeError("failed to disable old DashScope API key")
        try:
            _dashscope_models(old_key)
        except HttpStatusError as error:
            if error.status not in {400, 401, 403}:
                raise
        else:
            raise RuntimeError("old DashScope API key is still enabled")

        _dashscope_delete_key(old_id)
    except Exception:
        for profile, backup in reversed(list(backups.items())):
            shutil.copy2(backup, root / f".env.{profile}")
            (root / f".env.{profile}").chmod(0o600)
            recovery_service = f"io.keyrotator.makucut.{profile}.{env_var}"
            keychain.set_password(
                recovery_service,
                old_values[profile],
                label=f"Makucut {env_var} {profile}",
                comment=f"Recovery copy for .env.{profile}",
            )
        try:
            _aliyun_call(["EnableApiKey", "--apiKeyId", str(old_id)])
        except Exception:
            pass
        try:
            _aliyun_call(["DeleteApiKey", "--apiKeyId", str(new_id)])
        except Exception:
            pass
        client.delete_password(DASHSCOPE_PENDING_SERVICE)
        raise

    client.delete_password(DASHSCOPE_PENDING_SERVICE)
    for backup in backups.values():
        backup.unlink(missing_ok=True)
    return (
        f"DashScope key rotated to API key {new_id}; "
        f"old API key {old_id} disabled and deleted"
    )


def _gcloud_call(arguments: list[str]) -> dict[str, object] | list[object]:
    command = ["gcloud", *arguments, "--format=json", "--quiet"]
    result = subprocess.run(
        command,
        check=False,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if result.returncode != 0:
        raise RuntimeError(
            result.stderr.strip() or result.stdout.strip() or "gcloud call failed"
        )
    try:
        value = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError("gcloud returned invalid JSON") from error
    if isinstance(value, list):
        return value
    return dict(value)


def _gcloud_value(arguments: list[str]) -> str:
    command = ["gcloud", *arguments, "--format=value(keyString)", "--quiet"]
    result = subprocess.run(
        command,
        check=False,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if result.returncode != 0:
        raise RuntimeError(
            result.stderr.strip() or result.stdout.strip() or "gcloud call failed"
        )
    return result.stdout.strip()


def _gemini_models(api_key: str) -> None:
    request = urllib.request.Request(
        "https://generativelanguage.googleapis.com/v1beta/models",
        headers={
            "x-goog-api-key": api_key,
            "Accept": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            result = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        body = error.read().decode("utf-8", errors="replace")
        raise HttpStatusError(error.code, body) from error
    except urllib.error.URLError as error:
        raise RuntimeError(f"request failed: {error.reason}") from error
    if not isinstance(result.get("models"), list) or not result["models"]:
        raise RuntimeError("Gemini model probe returned no models")


def _gemini_resource(old_key: str) -> tuple[str, str, dict[str, object]]:
    lookup = _gcloud_call(["services", "api-keys", "lookup", old_key])
    if not isinstance(lookup, dict) or "name" not in lookup:
        raise RuntimeError("could not locate the current Gemini API key resource")
    resource = str(lookup["name"])
    parts = resource.split("/")
    if len(parts) < 2 or parts[0] != "projects":
        raise RuntimeError("unexpected Gemini API key resource name")
    project_id = parts[1]
    described = _gcloud_call(["services", "api-keys", "describe", resource])
    return resource, project_id, described


def _create_gemini_key(
    project_id: str,
    old_metadata: dict[str, object],
) -> tuple[str, str]:
    timestamp = datetime.now(UTC).strftime("%Y%m%d%H%M%S")
    display_name = f"makucut-gemini-{timestamp}"
    arguments = [
        "services",
        "api-keys",
        "create",
        "--project",
        project_id,
        "--display-name",
        display_name,
        "--key-id",
        display_name,
    ]
    restrictions = old_metadata.get("restrictions")
    if isinstance(restrictions, dict):
        targets = restrictions.get("apiTargets")
        if isinstance(targets, list):
            for target in targets:
                if not isinstance(target, dict):
                    continue
                service = str(target.get("service", ""))
                if service:
                    arguments.append(f"--api-target=service={service}")
    annotations = old_metadata.get("annotations")
    if isinstance(annotations, dict):
        rendered = {
            str(key): str(value)
            for key, value in annotations.items()
            if not str(key).startswith("makucut")
        }
        rendered["makucutRotatedOn"] = date.today().isoformat()
        arguments.append(
            "--annotations=" + ",".join(f"{key}={value}" for key, value in rendered.items())
        )

    operation = _gcloud_call(arguments)
    resource = ""
    if isinstance(operation, dict):
        candidate = operation.get("response")
        if isinstance(candidate, dict):
            resource = str(candidate.get("name", ""))
        if not resource:
            resource = str(operation.get("name", ""))
    if not resource or "/locations/global/keys/" not in resource:
        listed = _gcloud_call(
            [
                "services",
                "api-keys",
                "list",
                "--project",
                project_id,
                "--filter",
                f'displayName="{display_name}"',
            ]
        )
        if not isinstance(listed, list) or len(listed) != 1:
            raise RuntimeError("new Gemini API key resource was not uniquely found")
        item = listed[0]
        if not isinstance(item, dict):
            raise RuntimeError("new Gemini API key list item is invalid")
        resource = str(item["name"])

    new_key = _gcloud_value(
        ["services", "api-keys", "get-key-string", resource, "--project", project_id]
    )
    if not new_key:
        raise RuntimeError("new Gemini API key string was empty")
    return resource, new_key


def _delete_gemini_key(resource: str, project_id: str) -> None:
    result = _gcloud_call(
        [
            "services",
            "api-keys",
            "delete",
            resource,
            "--project",
            project_id,
            "--no-check-existing-usage",
        ]
    )
    if isinstance(result, dict) and result.get("error") is not None:
        raise RuntimeError("failed to delete old Gemini API key")


def rotate_gemini(
    *,
    keychain: KeychainClient | None = None,
) -> str:
    if shutil.which("gcloud") is None:
        raise RuntimeError("gcloud CLI is required")

    root = makucut_root()
    env_file = root / ".env.intl"
    env_var = "GEMINI_API_KEY"
    old_key = read_value(env_file, env_var)
    old_resource, project_id, old_metadata = _gemini_resource(old_key)
    old_restrictions = old_metadata.get("restrictions")
    new_resource, new_key = _create_gemini_key(project_id, old_metadata)
    client = keychain or KeychainClient()
    backup: Path | None = None

    try:
        client.set_password(
            GEMINI_PENDING_SERVICE,
            new_key,
            label="Makucut Gemini pending",
            comment="Pending Gemini replacement key",
        )
        new_metadata = _gcloud_call(
            ["services", "api-keys", "describe", new_resource]
        )
        if old_restrictions != new_metadata.get("restrictions"):
            raise RuntimeError("new Gemini API key restrictions mismatch")
        _gemini_models(new_key)

        backup = replace_value(env_file, env_var, new_key)
        if read_value(env_file, env_var) != new_key:
            raise RuntimeError("Gemini env verification failed")
        _gemini_models(new_key)

        client.set_password(
            "io.keyrotator.makucut.intl.GEMINI_API_KEY",
            new_key,
            label="Makucut Gemini API key",
            comment="Recovery copy for .env.intl",
        )
        _delete_gemini_key(old_resource, project_id)
        try:
            _gemini_models(old_key)
        except HttpStatusError as error:
            if error.status not in {400, 401, 403}:
                raise
        else:
            raise RuntimeError("old Gemini API key is still enabled")
    except Exception:
        if backup and backup.exists():
            shutil.copy2(backup, env_file)
            env_file.chmod(0o600)
            old_value = read_value(env_file, env_var)
            client.set_password(
                "io.keyrotator.makucut.intl.GEMINI_API_KEY",
                old_value,
                label="Makucut Gemini API key",
                comment="Recovery copy for .env.intl",
            )
        try:
            _delete_gemini_key(new_resource, project_id)
        except Exception:
            pass
        client.delete_password(GEMINI_PENDING_SERVICE)
        raise

    client.delete_password(GEMINI_PENDING_SERVICE)
    if backup:
        backup.unlink(missing_ok=True)
    return (
        f"Gemini key rotated; old resource deleted: {old_resource}"
    )


def _tccli_call(arguments: list[str]) -> dict[str, object]:
    command = ["tccli", "tokenhub", *arguments]
    result = subprocess.run(
        command,
        check=False,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if result.returncode != 0:
        raise RuntimeError(
            result.stderr.strip() or result.stdout.strip() or "tccli call failed"
        )
    try:
        value = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError("tccli returned invalid JSON") from error
    if not isinstance(value, dict):
        raise RuntimeError("tccli returned an unexpected payload")
    return value


def _tokenhub_describe_key(
    *,
    api_key_id: str | None = None,
    api_key: str | None = None,
) -> dict[str, object]:
    arguments = ["DescribeApiKey", "--Platform", "maas"]
    if api_key_id is not None:
        arguments.extend(["--ApiKeyId", api_key_id])
    if api_key is not None:
        arguments.extend(["--ApiKey", api_key])
    return _tccli_call(arguments)


def _tokenhub_list_keys() -> list[dict[str, object]]:
    result = _tccli_call(["DescribeApiKeyList", "--Limit", "100"])
    keys = result.get("ApiKeySet")
    if not isinstance(keys, list):
        raise RuntimeError("TokenHub key list response is invalid")
    return [dict(item) for item in keys if isinstance(item, dict)]


def _tokenhub_models(api_key: str) -> None:
    result = _http_json(
        "https://tokenhub.tencentmaas.com/v1/models",
        token=api_key,
    )
    models = result.get("data", result.get("models"))
    if not isinstance(models, list) or not models:
        raise RuntimeError("TokenHub model probe returned no models")


def rotate_tokenhub(
    *,
    keychain: KeychainClient | None = None,
) -> str:
    if shutil.which("tccli") is None:
        raise RuntimeError("tccli CLI is required")

    root = makucut_root()
    env_var = "TOKENHUB_API_KEY"
    profiles = ("cn", "local")
    old_values = {
        profile: read_value(root / f".env.{profile}", env_var)
        for profile in profiles
    }
    if len(set(old_values.values())) != 1:
        raise RuntimeError("TokenHub cn and local active keys must match before rotation")
    old_key = next(iter(old_values.values()))
    old_item = _tokenhub_describe_key(api_key=old_key)
    old_id = str(old_item["ApiKeyId"])
    if old_item.get("Status") != "enable":
        raise RuntimeError("active TokenHub key is not enabled")
    old_bind_type = str(old_item.get("BindType", "all"))
    if old_bind_type not in {"all", "model_custom_endpoint_custom"}:
        raise RuntimeError(f"unsupported TokenHub bind type: {old_bind_type}")

    timestamp = datetime.now(UTC).strftime("%Y%m%d%H%M%S")
    created = _tccli_call(
        [
            "CreateApiKey",
            "--ApiKeyName",
            f"makucut-tokenhub-{timestamp}",
            "--Platform",
            "maas",
            "--BindType",
            old_bind_type,
            "--Status",
            "enable",
            "--Remark",
            "Managed by makucut-key-rotator",
        ]
    )
    new_id = str(created.get("ApiKeyId", ""))
    if not new_id:
        raise RuntimeError("TokenHub key creation returned no API key ID")

    client = keychain or KeychainClient()
    pending_service = TOKENHUB_PENDING_SERVICE
    backups: dict[str, Path] = {}
    new_key = ""
    try:
        new_item = _tokenhub_describe_key(api_key_id=new_id)
        if new_item.get("Status") != "enable":
            raise RuntimeError("new TokenHub key is not enabled")
        if new_item.get("BindType") != old_bind_type:
            raise RuntimeError("new TokenHub key bind type mismatch")
        new_key = str(new_item.get("ApiKey", ""))
        if not new_key or "*" in new_key:
            raise RuntimeError("TokenHub did not return the new key value")
        client.set_password(
            pending_service,
            new_key,
            label="Makucut TokenHub pending",
            comment="Pending TokenHub replacement key",
        )
        _tokenhub_models(new_key)

        for profile in profiles:
            profile_file = root / f".env.{profile}"
            backups[profile] = replace_value(profile_file, env_var, new_key)
            if read_value(profile_file, env_var) != new_key:
                raise RuntimeError(f"TokenHub env verification failed for {profile}")
        _tokenhub_models(new_key)

        for profile in profiles:
            client.set_password(
                f"io.keyrotator.makucut.{profile}.{env_var}",
                new_key,
                label=f"Makucut {env_var} {profile}",
                comment=f"Recovery copy for .env.{profile}",
            )

        disabled = _tccli_call(
            [
                "ModifyApiKeyStatus",
                "--ApiKeyId",
                old_id,
                "--Platform",
                "maas",
                "--Status",
                "disable",
            ]
        )
        if not isinstance(disabled, dict):
            raise RuntimeError("failed to disable old TokenHub key")
        try:
            _tokenhub_models(old_key)
        except HttpStatusError as error:
            if error.status not in {400, 401, 403}:
                raise
        else:
            raise RuntimeError("old TokenHub key is still enabled")

        deleted = _tccli_call(
            ["DeleteApiKey", "--ApiKeyId", old_id, "--Platform", "maas"]
        )
        if not isinstance(deleted, dict):
            raise RuntimeError("failed to delete old TokenHub key")
    except Exception:
        if old_id:
            try:
                _tccli_call(
                    [
                        "ModifyApiKeyStatus",
                        "--ApiKeyId",
                        old_id,
                        "--Platform",
                        "maas",
                        "--Status",
                        "enable",
                    ]
                )
            except Exception:
                pass
        for profile, backup in reversed(list(backups.items())):
            shutil.copy2(backup, root / f".env.{profile}")
            (root / f".env.{profile}").chmod(0o600)
            client.set_password(
                f"io.keyrotator.makucut.{profile}.{env_var}",
                old_values[profile],
                label=f"Makucut {env_var} {profile}",
                comment=f"Recovery copy for .env.{profile}",
            )
        if new_id:
            try:
                _tccli_call(
                    ["DeleteApiKey", "--ApiKeyId", new_id, "--Platform", "maas"]
                )
            except Exception:
                pass
        client.delete_password(pending_service)
        raise

    client.delete_password(pending_service)
    for backup in backups.values():
        backup.unlink(missing_ok=True)
    return f"TokenHub key rotated to {new_id}; old key {old_id} disabled and deleted"


def rotate_standby_key(
    key_id: str,
    *,
    keychain: KeychainClient | None = None,
) -> str:
    config = STANDBY_MANAGED_KEYS.get(key_id)
    if config is None:
        raise KeyError(key_id)

    service = validate_standby_key(key_id, keychain=keychain)
    client = keychain or KeychainClient()
    standby = client.get_password(service)
    root = makucut_root()
    env_var = str(config["env_var"])
    profiles = tuple(str(profile) for profile in config["profiles"])
    pending_service = f"{service}.pending"
    timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    backups: dict[str, Path] = {}
    retired_services: dict[str, str] = {}
    client.set_password(
        pending_service,
        standby,
        label=f"Makucut {env_var} pending",
        comment=f"Pending replacement for {key_id}",
    )

    try:
        for profile in profiles:
            env_file = root / f".env.{profile}"
            old_value = read_value(env_file, env_var)
            retired_services[profile] = (
                f"io.keyrotator.makucut.{profile}.{env_var}."
                f"retired.{timestamp}"
            )
            backups[profile] = replace_value(env_file, env_var, standby)
            if read_value(env_file, env_var) != standby:
                raise RuntimeError(f"{env_var} verification failed for {profile}")
            client.set_password(
                retired_services[profile],
                old_value,
                label=f"Makucut {env_var} retired {timestamp}",
                comment=f"Retired by {key_id}; review then revoke manually",
            )

        for profile in profiles:
            recovery_service = (
                f"io.keyrotator.makucut.{profile}.{env_var}"
            )
            client.set_password(
                recovery_service,
                standby,
                label=f"Makucut {env_var} {profile}",
                comment=f"Recovery copy for .env.{profile}",
            )
    except Exception:
        for profile, backup in reversed(list(backups.items())):
            shutil.copy2(backup, root / f".env.{profile}")
            (root / f".env.{profile}").chmod(0o600)
        for profile in retired_services:
            client.delete_password(retired_services[profile])
        client.delete_password(pending_service)
        raise

    client.delete_password(pending_service)
    client.delete_password(service)
    for backup in backups.values():
        backup.unlink(missing_ok=True)
    retired = ", ".join(f"{profile}={service}" for profile, service in retired_services.items())
    return f"{env_var} switched for {', '.join(profiles)}; review retired slots: {retired}"


def rotate_openrouter_business() -> str:
    env_file = makucut_root() / ".env.intl"
    keychain = KeychainClient()
    old_key = read_value(env_file, "OPENROUTER_API_KEY")
    management_key = keychain.get_password(OPENROUTER_MANAGEMENT_SERVICE)
    current = _openrouter_get_key(old_key)
    label = str(current["label"])

    listed = _http_json(
        f"{OPENROUTER_API}/keys",
        token=management_key,
    )
    old_item = next(
        (
            item
            for item in listed.get("data", [])
            if item.get("label") == label and not item.get("disabled")
        ),
        None,
    )
    if not isinstance(old_item, dict):
        raise RuntimeError("current OpenRouter key not found in management list")
    old_hash = str(old_item["hash"])

    expires_on = (date.today() + timedelta(days=30)).isoformat() + "T00:00:00Z"
    created = _http_json(
        f"{OPENROUTER_API}/keys",
        token=management_key,
        method="POST",
        payload={
            "name": f"makucut-intl-{datetime.now(UTC).strftime('%Y%m%d%H%M%S')}",
            "limit": current.get("limit"),
            "limit_reset": current.get("limit_reset"),
            "include_byok_in_limit": bool(
                current.get("include_byok_in_limit", False)
            ),
            "expires_at": expires_on,
        },
    )
    new_key = str(created["key"])
    new_hash = str(created["data"]["hash"])
    backup: Path | None = None

    try:
        keychain.set_password(
            OPENROUTER_PENDING_SERVICE,
            new_key,
            label="Makucut OpenRouter pending",
            comment="Pending OpenRouter business key",
        )
        new_metadata = _openrouter_get_key(new_key)
        if new_metadata.get("is_management_key"):
            raise RuntimeError("created OpenRouter key is unexpectedly a management key")

        backup = replace_value(env_file, "OPENROUTER_API_KEY", new_key)
        if read_value(env_file, "OPENROUTER_API_KEY") != new_key:
            raise RuntimeError("OpenRouter env verification failed")
        _openrouter_chat(new_key)

        keychain.set_password(
            OPENROUTER_BUSINESS_SERVICE,
            new_key,
            label="Makucut OpenRouter business key",
            comment="Active business key for .env.intl",
        )
        _http_json(
            f"{OPENROUTER_API}/keys/{old_hash}",
            token=management_key,
            method="DELETE",
        )
        try:
            _openrouter_get_key(old_key)
        except HttpStatusError as error:
            if error.status != 401:
                raise
        else:
            raise RuntimeError("old OpenRouter key still validates")
    except Exception:
        if backup and backup.exists():
            shutil.copy2(backup, env_file)
            env_file.chmod(0o600)
        try:
            _http_json(
                f"{OPENROUTER_API}/keys/{new_hash}",
                token=management_key,
                method="DELETE",
            )
        except Exception:
            pass
        keychain.delete_password(OPENROUTER_PENDING_SERVICE)
        raise

    keychain.delete_password(OPENROUTER_PENDING_SERVICE)
    if backup:
        backup.unlink(missing_ok=True)
    return f"OpenRouter business key rotated; expires {expires_on}"


def _cloudflare_verify(token: str) -> dict[str, object]:
    result = _http_json(
        "https://api.cloudflare.com/client/v4/user/tokens/verify",
        token=token,
    )
    if not result.get("success"):
        raise RuntimeError("Cloudflare token verification failed")
    return dict(result["result"])


def _cloudflare_ai_probe(token: str, account_id: str) -> None:
    result = _http_json(
        f"https://api.cloudflare.com/client/v4/accounts/{account_id}/ai/run/"
        "@cf/meta/llama-3.1-8b-instruct",
        token=token,
        method="POST",
        payload={"prompt": "Reply with OK only.", "max_tokens": 8},
    )
    if result.get("success") is not True or "result" not in result:
        raise RuntimeError("Cloudflare Workers AI probe failed")


def rotate_cloudflare_ai() -> str:
    if shutil.which("cf") is None:
        raise RuntimeError("cf CLI is required")
    if not resource_exists(CLOUDFLARE_POLICY_RESOURCE):
        raise RuntimeError("Cloudflare AI policy file is missing")

    env_file = makucut_root() / ".env.intl"
    old_token = read_value(env_file, "CLOUDFLARE_AI_API_TOKEN")
    account_id = read_value(env_file, "CLOUDFLARE_ACCOUNT_ID")
    old_metadata = _cloudflare_verify(old_token)
    old_id = str(old_metadata["id"])
    name = f"makucut-workers-ai-{datetime.now(UTC).strftime('%Y%m%d%H%M%S')}"
    expires_on = (date.today() + timedelta(days=30)).isoformat() + "T00:00:00Z"

    with resource_path(CLOUDFLARE_POLICY_RESOURCE) as policy_path:
        result = subprocess.run(
            [
                "cf",
                "user",
                "tokens",
                "create",
                "--name",
                name,
                "--policies",
                f"@{policy_path}",
                "--expires-on",
                expires_on,
                "--quiet",
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=60,
        )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "Cloudflare token creation failed")
    created = json.loads(result.stdout)
    new_id = str(created["id"])
    new_token = str(created["value"])
    keychain = KeychainClient()
    backup: Path | None = None

    try:
        keychain.set_password(
            CLOUDFLARE_AI_PENDING_SERVICE,
            new_token,
            label="Makucut Cloudflare AI pending",
            comment="Pending Workers AI API token",
        )
        _cloudflare_verify(new_token)
        _cloudflare_ai_probe(new_token, account_id)

        backup = replace_value(env_file, "CLOUDFLARE_AI_API_TOKEN", new_token)
        if read_value(env_file, "CLOUDFLARE_AI_API_TOKEN") != new_token:
            raise RuntimeError("Cloudflare AI env verification failed")
        _cloudflare_ai_probe(new_token, account_id)

        keychain.delete_password(CLOUDFLARE_AI_SERVICE)
        keychain.set_password(
            CLOUDFLARE_AI_SERVICE,
            new_token,
            label="Makucut Cloudflare Workers AI",
            comment="Active Workers AI API token",
        )
        deleted = subprocess.run(
            ["cf", "user", "tokens", "delete", old_id, "--force", "--quiet"],
            check=False,
            capture_output=True,
            text=True,
            timeout=60,
        )
        if deleted.returncode != 0:
            raise RuntimeError(
                deleted.stderr.strip() or "failed to delete old Cloudflare token"
            )
        try:
            _cloudflare_verify(old_token)
        except HttpStatusError as error:
            if error.status not in {400, 401, 403}:
                raise
        else:
            raise RuntimeError("old Cloudflare token still validates")
    except Exception:
        if backup and backup.exists():
            shutil.copy2(backup, env_file)
            env_file.chmod(0o600)
        subprocess.run(
            ["cf", "user", "tokens", "delete", new_id, "--force", "--quiet"],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=60,
        )
        keychain.delete_password(CLOUDFLARE_AI_PENDING_SERVICE)
        raise

    keychain.delete_password(CLOUDFLARE_AI_PENDING_SERVICE)
    if backup:
        backup.unlink(missing_ok=True)
    return f"Cloudflare Workers AI token rotated; expires {expires_on}"


def action_ready(action: str, keychain: KeychainClient | None = None) -> bool:
    client = keychain or KeychainClient()
    if action == "deepseek_site":
        return client.exists(DEEPSEEK_STANDBY_SERVICE)
    if action == "dashscope_auto":
        return shutil.which("aliyun") is not None
    if action == "gemini_auto":
        return shutil.which("gcloud") is not None
    if action == "tokenhub_auto":
        return shutil.which("tccli") is not None
    if action in STANDBY_MANAGED_KEYS:
        return client.exists(standby_service(action))
    if action == "openrouter_business":
        return client.exists(OPENROUTER_MANAGEMENT_SERVICE)
    if action == "cloudflare_ai":
        return (
            shutil.which("cf") is not None
            and resource_exists(CLOUDFLARE_POLICY_RESOURCE)
        )
    return False


def _dispatch_legacy_rotation_action(action: str) -> str:
    if action == "deepseek_site":
        with resource_path(SCRIPTS["deepseek-switch"]) as script_path:
            result = subprocess.run(
                ["bash", str(script_path)],
                check=False,
                capture_output=True,
                text=True,
                timeout=120,
            )
        output = "\n".join(
            part.strip()
            for part in (result.stdout, result.stderr)
            if part.strip()
        )
        if result.returncode != 0:
            raise RuntimeError(output or "DeepSeek rotation failed")
        return output
    if action in STANDBY_MANAGED_KEYS:
        return rotate_standby_key(action)
    if action == "dashscope_auto":
        return rotate_dashscope()
    if action == "gemini_auto":
        return rotate_gemini()
    if action == "tokenhub_auto":
        return rotate_tokenhub()
    if action == "openrouter_business":
        return rotate_openrouter_business()
    if action == "cloudflare_ai":
        return rotate_cloudflare_ai()
    raise KeyError(action)


def run_rotation_action(action: str) -> str:
    return legacy_provider_dispatch(action).execute()

