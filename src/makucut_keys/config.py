from __future__ import annotations

import os
from pathlib import Path

from keyrotator.paths import registry_path
from keyrotator.resources import (
    BACKUP_SCRIPT_RESOURCE,
    DASHBOARD_RESOURCE,
    DEEPSEEK_SCRIPT_RESOURCE,
    REGISTRY_RESOURCE,
    REQUIRED_RESOURCES,
    SKILL_RESOURCE,
)


PROJECT_ROOT = Path(__file__).resolve().parents[2]
REGISTRY_PATH = registry_path()

def makucut_root() -> Path:
    return Path(os.environ.get("MAKUCUT_ROOT", "~/makucut")).expanduser()


ENV_PROFILES = {
    "cn": ".env.cn",
    "local": ".env.local",
    "intl": ".env.intl",
}

MANAGED_ENV_KEYS = (
    "DEEPSEEK_API_KEY",
    "DASHSCOPE_API_KEY",
    "VOLCES_API_KEY",
    "TOKENHUB_API_KEY",
    "TENCENT_API_KEY",
    "MINIMAX_API_KEY",
    "OPENROUTER_API_KEY",
    "GEMINI_API_KEY",
    "CLOUDFLARE_AI_API_TOKEN",
)

KEYCHAIN_SERVICES = {
    "cloudflare_workers_ai": "io.keyrotator.cloudflare.workers-ai",
    "deepseek_active": "io.keyrotator.makucut.deepseek.active",
    "deepseek_personal": "io.keyrotator.makucut.deepseek.personal",
    "openrouter_management": (
        "io.keyrotator.makucut.intl.OPENROUTER_MANAGEMENT_KEY"
    ),
    "openrouter_business": (
        "io.keyrotator.makucut.intl.OPENROUTER_API_KEY"
    ),
}

CLI_TOOLS = (
    "security",
    "gcloud",
    "cf",
    "aliyun",
    "tccli",
    "ve",
)

SCRIPTS = {
    "backup": BACKUP_SCRIPT_RESOURCE,
    "deepseek-switch": DEEPSEEK_SCRIPT_RESOURCE,
}

FILES_TO_CHECK = REQUIRED_RESOURCES

__all__ = [
    "CLI_TOOLS",
    "DASHBOARD_RESOURCE",
    "ENV_PROFILES",
    "FILES_TO_CHECK",
    "KEYCHAIN_SERVICES",
    "MANAGED_ENV_KEYS",
    "PROJECT_ROOT",
    "REGISTRY_PATH",
    "REGISTRY_RESOURCE",
    "SCRIPTS",
    "SKILL_RESOURCE",
    "makucut_root",
]

