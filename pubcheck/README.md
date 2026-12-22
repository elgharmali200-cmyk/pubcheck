# pubcheck

A lightweight, **zero-dependency** Python CLI that scans a project directory before you make it public on GitHub.

It catches two common mistakes developers make when open-sourcing a project:
1. **Accidentally leaking secrets** (API keys, GitHub tokens, AWS keys, private keys, `.env` files, or hardcoded passwords).
2. **Missing open-source essentials** (`README.md`, `LICENSE`, `.gitignore`, or unexpectedly large files).

## Features

- Zero external dependencies (Python standard library only, Python 3.9+)
- Redacts detected secret values in output so nothing leaks into terminal logs or CI
- Machine-readable `--json` output for automation
- Returns exit code `1` on `HIGH` severity findings (ready for pre-commit hooks and GitHub Actions)

## Installation

```bash
git clone https://github.com/elgharmali200-cmyk/pubcheck.git
cd pubcheck
pip install .
```

## Usage

Scan the current directory:

```bash
pubcheck
```

Scan a specific project folder:

```bash
pubcheck /path/to/your/project
```

Output findings as JSON:

```bash
pubcheck --json
```

Ignore extra directories:

```bash
pubcheck --ignore-dir data --ignore-dir tmp
```

Run without installing:

```bash
python -m pubcheck .
```

## Built-in Rules

| Rule ID | Severity | Check |
| :--- | :--- | :--- |
| `SEC001` | `HIGH` | AWS Access Key ID |
| `SEC002` | `HIGH` | GitHub Personal Access Token |
| `SEC003` | `HIGH` | GitHub Fine-Grained Token |
| `SEC004` | `HIGH` | OpenAI / Anthropic-style API Key |
| `SEC005` | `HIGH` | Google API Key |
| `SEC006` | `HIGH` | Private Key Header |
| `SEC007` | `MEDIUM` | Hardcoded password or secret assignment |
| `FILE001` | `HIGH` | Sensitive filenames (`.env`, `id_rsa`, `credentials.json`, `.pem`, `.key`) |
| `FILE002` | `MEDIUM` | Large files (> 5 MB) |
| `OSS001` | `INFO` | Missing `README.md` |
| `OSS002` | `INFO` | Missing `LICENSE` |
| `OSS003` | `INFO` | Missing `.gitignore` |

## Running Tests

```bash
python -m unittest discover -s tests -v
```

## License

MIT
