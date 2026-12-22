"""Core directory scanner for secrets and open-source readiness."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .rules import (
    IGNORED_DIRS,
    MAX_FILE_SIZE_BYTES,
    MAX_SCAN_BYTES,
    SECRET_RULES,
    SENSITIVE_FILENAMES,
    TEXT_SKIP_EXTENSIONS,
)

SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "INFO": 2}


@dataclass(frozen=True)
class Finding:
    severity: str
    rule_id: str
    message: str
    path: str
    line: int | None = None
    snippet: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _redact(value: str) -> str:
    if len(value) <= 8:
        return "****"
    return f"{value[:4]}...{value[-4:]}"


def _is_binary_bytes(sample: bytes) -> bool:
    return b"\x00" in sample


def _check_repo_readiness(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    entries_lower = {p.name.lower() for p in root.iterdir() if p.is_file()}

    if not any(name.startswith("readme") for name in entries_lower):
        findings.append(
            Finding(
                severity="INFO",
                rule_id="OSS001",
                message="Missing README.md file (recommended for open-source projects).",
                path=".",
            )
        )
    if not any(name.startswith("license") for name in entries_lower):
        findings.append(
            Finding(
                severity="INFO",
                rule_id="OSS002",
                message="Missing LICENSE file (add e.g. MIT or Apache-2.0 before publishing).",
                path=".",
            )
        )
    if ".gitignore" not in entries_lower:
        findings.append(
            Finding(
                severity="INFO",
                rule_id="OSS003",
                message="Missing .gitignore file.",
                path=".",
            )
        )
    return findings


def _scan_file_contents(file_path: Path, rel_path: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        raw = file_path.read_bytes()
    except OSError:
        return findings

    if _is_binary_bytes(raw[:4096]):
        return findings

    text = raw.decode("utf-8", errors="ignore")
    for line_no, line in enumerate(text.splitlines(), start=1):
        for rule in SECRET_RULES:
            match = rule.pattern.search(line)
            if not match:
                continue
            secret_val = match.group(1) if match.lastindex else match.group(0)
            findings.append(
                Finding(
                    severity=rule.severity,
                    rule_id=rule.rule_id,
                    message=rule.description,
                    path=rel_path,
                    line=line_no,
                    snippet=_redact(secret_val),
                )
            )
    return findings


def scan_directory(target: Path, ignore_dirs: set[str] | None = None) -> list[Finding]:
    """Scan a directory and return sorted findings."""
    root = target.resolve()
    if not root.exists():
        raise FileNotFoundError(f"Path does not exist: {target}")
    if not root.is_dir():
        raise NotADirectoryError(f"Path is not a directory: {target}")

    ignored = IGNORED_DIRS | (ignore_dirs or set())
    findings: list[Finding] = _check_repo_readiness(root)

    for path in sorted(root.rglob("*")):
        if any(part in ignored for part in path.relative_to(root).parts):
            continue
        if not path.is_file():
            continue

        rel_path = str(path.relative_to(root)).replace("\\", "/")
        name_lower = path.name.lower()

        if name_lower in SENSITIVE_FILENAMES or name_lower.endswith((".pem", ".key")):
            findings.append(
                Finding(
                    severity="HIGH",
                    rule_id="FILE001",
                    message=f"Sensitive file present in repository: {path.name}",
                    path=rel_path,
                )
            )

        try:
            size = path.stat().st_size
        except OSError:
            continue

        if size > MAX_FILE_SIZE_BYTES:
            size_mb = size / (1024 * 1024)
            findings.append(
                Finding(
                    severity="MEDIUM",
                    rule_id="FILE002",
                    message=f"Large file ({size_mb:.1f} MB) may bloat the repository.",
                    path=rel_path,
                )
            )

        if path.suffix.lower() not in TEXT_SKIP_EXTENSIONS and size <= MAX_SCAN_BYTES:
            findings.extend(_scan_file_contents(path, rel_path))

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.path, f.line or 0))
    return findings
