"""Built-in secret detection patterns and repository readiness rules."""

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class SecretRule:
    rule_id: str
    description: str
    severity: str
    pattern: re.Pattern[str]


SECRET_RULES: tuple[SecretRule, ...] = (
    SecretRule(
        rule_id="SEC001",
        description="AWS Access Key ID",
        severity="HIGH",
        pattern=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    SecretRule(
        rule_id="SEC002",
        description="GitHub Personal Access Token",
        severity="HIGH",
        pattern=re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b"),
    ),
    SecretRule(
        rule_id="SEC003",
        description="GitHub Fine-Grained Token",
        severity="HIGH",
        pattern=re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
    ),
    SecretRule(
        rule_id="SEC004",
        description="OpenAI / Anthropic-style API Key",
        severity="HIGH",
        pattern=re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{24,}\b"),
    ),
    SecretRule(
        rule_id="SEC005",
        description="Google API Key",
        severity="HIGH",
        pattern=re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ),
    SecretRule(
        rule_id="SEC006",
        description="Private Key Header",
        severity="HIGH",
        pattern=re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
    ),
    SecretRule(
        rule_id="SEC007",
        description="Hardcoded password or secret assignment",
        severity="MEDIUM",
        pattern=re.compile(
            r"""(?i)\b(?:password|passwd|api_key|secret_key|access_token)\s*[:=]\s*["']([^"'\s]{10,})["']"""
        ),
    ),
)

SENSITIVE_FILENAMES: frozenset[str] = frozenset(
    {
        ".env",
        ".env.local",
        ".env.production",
        ".env.development",
        "id_rsa",
        "id_ed25519",
        "credentials.json",
        "service-account.json",
    }
)

IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "__pycache__",
        ".venv",
        "venv",
        "node_modules",
        ".mypy_cache",
        ".pytest_cache",
        "dist",
        "build",
    }
)

TEXT_SKIP_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".exe",
        ".dll",
        ".so",
        ".pyc",
        ".woff",
        ".woff2",
        ".mp3",
        ".mp4",
    }
)

MAX_FILE_SIZE_BYTES = 5 * 1024 * 1024  # 5 MB warning threshold
MAX_SCAN_BYTES = 2 * 1024 * 1024       # Skip text scan for files > 2 MB
