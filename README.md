# ClipVault

**Pure Python 3.12 standard-library offline bookmark denoiser & bidirectional knowledge-graph vault.**  
**纯 Python 3.12 标准库零依赖、零联网的跨平台书签去噪与离线双向链接知识库。**

[![CI](https://github.com/3090568928-hub/ClipVault/actions/workflows/ci.yml/badge.svg)](https://github.com/3090568928-hub/ClipVault/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB.svg)](https://www.python.org/)

Repository: <https://github.com/3090568928-hub/ClipVault>

---

## Architecture Pipeline / 知识图谱管线

```mermaid
flowchart LR
    A["Chrome / Edge / Brave<br/>Bookmarks JSON (RO)"] --> B["URL Hygiene & Redaction<br/>Strip Auth / Tracking / Tokens"]
    C["Local Markdown / TXT / HTML<br/>Notes Directory (RO)"] --> D["Safe Text Extraction<br/>Strip Script / Style / Noise"]
    B --> E["SQLite Vault (WAL)<br/>Deduplication & Theme Tags"]
    D --> F["Bidirectional Link Graph<br/>WikiLinks + Relative + Overlap"]
    F --> E
    E --> G["CJK Bigram + ASCII<br/>Okapi BM25 Search"]
    E --> H["Self-Contained HTML<br/>Deep Blue-Gray SVG Graph"]
```

---

## Key Features / 核心特性

- **Zero dependencies & zero network / 零依赖、零联网**: Pure Python 3.12 stdlib (`sqlite3`, `html.parser`, `urllib.parse`, `json`, `re`, `hashlib`). Never phones home, never writes `.pyc` (`sys.dont_write_bytecode = True`).
- **Cross-platform read-only import / 跨平台只读导入**: Auto-discovers Edge, Chrome, and Brave `Bookmarks` files on Windows, macOS, and Linux, or accepts an explicit `--bookmarks-file <path>` (`--path` alias supported). Source files are never modified.
- **URL hygiene & deduplication / URL 去噪与多维去重**: Strips Basic Auth (`user:pass@`), removes tracking query parameters (`utm_*`, `fbclid`, `gclid`, `spm`, etc.), redacts sensitive tokens, and groups canonical duplicates.
- **Offline bidirectional link graph / 离线双向链接图谱**: Parses WikiLinks, relative links, titles, and filename references across Markdown/TXT/HTML; detects orphan documents and Jaccard/Cosine similarity overlaps.
- **CJK + English BM25 search / 中英文联合 BM25 检索**: Sub-second Okapi BM25 ranking over weighted title, metadata/tags, and body fields.
- **Offline interactive HTML export / 离线交互深蓝灰图谱导出**: Deep blue-gray (`#0f172a` / `#162033` / `#1e293b`) single-file SVG graph with zero external CDN links and zero pure black `#000000` backgrounds.

---

## Privacy & Redaction Principles / 隐私脱敏原则

- All exported HTML reports, JSON summaries, and error messages automatically redact:
  - Home directory paths on Windows, macOS, and Linux (`[REDACTED_PATH]`)
  - Email addresses (`[REDACTED_EMAIL]`)
  - API keys, Bearer tokens, OAuth codes, and sensitive URL query parameters (`[REDACTED]`)
- All unit tests use strictly synthetic placeholders (e.g., `test_alice`, `user@example.com`, `192.0.2.10`).

---

## Quick Start / 快速上手

```bash
# Check version
python -B clip_vault.py --version

# 1. Read-only import & sanitize bookmarks (auto-discover or specify --bookmarks-file)
python -B clip_vault.py import-bookmarks --bookmarks-file ./Bookmarks --db ./state/vault.db

# 2. Read-only scan local Markdown / TXT / HTML notes & build bidirectional graph
python -B clip_vault.py ingest-docs --dir ./docs --db ./state/vault.db

# 3. Search bookmarks & docs with CJK + English Okapi BM25
python -B clip_vault.py search "sqlite graph" --db ./state/vault.db --json

# 4. Export self-contained deep blue-gray interactive HTML report
python -B clip_vault.py export-html --db ./state/vault.db --out ./state/knowledge-vault.html --summary-out ./state/vault-summary.json

# 5. View vault statistics
python -B clip_vault.py stats --db ./state/vault.db --json
```

---

## Testing / 离线测试

```bash
python -B -m unittest discover -s tests -v
```

---

## Design Lineage / 设计溯源

Inspired by the local-first bookmark hygiene concept explored in `blue-idea/linkit`, rebuilt cleanly from scratch using only the Python 3.12 standard library with zero cloud sync and integrated offline bidirectional PKM graph analysis.

## License

[MIT](LICENSE)
