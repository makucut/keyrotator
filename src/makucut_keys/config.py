from __future__ import annotations

import os
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]
REGISTRY_PATH = Path(os.environ.get("KEYROTATOR_REGISTRY", str(PROJECT_ROOT / "rotation-registry.json")))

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
    "backup": PROJECT_ROOT / "scripts" / "backup-makucut-secrets.sh",
    "deepseek-switch": PROJECT_ROOT / "scripts" / "switch-deepseek.sh",
}

FILES_TO_CHECK = (
    PROJECT_ROOT / "README.md",
    PROJECT_ROOT / "AGENTS.md",
    PROJECT_ROOT / "config" / "bootstrap.json",
    PROJECT_ROOT / "rotation-registry.json",
    PROJECT_ROOT / "dashboard" / "index.html",
    PROJECT_ROOT / "docs" / "README.md",
    PROJECT_ROOT / "docs" / "status.md",
    PROJECT_ROOT / "docs" / "operations.md",
    *SCRIPTS.values(),
    PROJECT_ROOT / "scripts" / "bootstrap.sh",
    PROJECT_ROOT / "scripts" / "bootstrap.py",
    PROJECT_ROOT / "scripts" / "onepassword-export.py",
    PROJECT_ROOT / "scripts" / "onepassword-import.py",
    PROJECT_ROOT / "skills" / "keyrotator-secrets" / "SKILL.md",
)

