# 浏览器书签去重与离线双链知识库（ClipVault）

> 纯标准库、零联网的书签追踪参数清洗、双向链接构建与 BM25 检索引擎。

[![CI](https://github.com/3090568928-hub/ClipVault/actions/workflows/ci.yml/badge.svg)](https://github.com/3090568928-hub/ClipVault/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-475569)](LICENSE)

## 核心能力

- **跨平台书签清洗与去重（`import-bookmarks`）**：只读导入 Edge、Chrome 与 Brave 书签（自动发现或通过 `--bookmarks-file` 显式指定），剥离内嵌鉴权、`utm_*`、`fbclid`、`gclid`、`spm` 等追踪参数与敏感令牌，自动合并规范化重复项。
- **离线双向链接图谱（`ingest-docs`）**：只读扫描 Markdown、TXT 与 HTML 文档，提取 `[[WikiLinks]]`、相对路径引用与标题关联，识别孤立文档及相似度重叠节点。
- **中英文联合检索（`search`）**：基于中文 Bigram 与英文分词的加权 Okapi BM25 排序，持久化于本地 SQLite WAL 库，完全离线检索。
- **单文件交互图谱导出（`export-html`）**：生成深蓝灰主题（`#0f172a` / `#162033` / `#1e293b`）单页 SVG HTML 图谱，零外网 CDN 与零纯黑底色。

## 快速开始

仅依赖 Python 3.12 标准库，无需安装第三方包：

```bash
# 查看版本
python -B clip_vault.py --version

# 导入并清洗浏览器书签（省略 --bookmarks-file 可自动探测）
python -B clip_vault.py import-bookmarks --bookmarks-file ./Bookmarks --db ./state/vault.db

# 扫描本地笔记并构建双链图谱
python -B clip_vault.py ingest-docs --dir ./docs --db ./state/vault.db

# 执行中英文 BM25 检索
python -B clip_vault.py search "sqlite graph" --db ./state/vault.db --json

# 导出单文件深蓝灰交互 SVG 知识图谱与统计摘要
python -B clip_vault.py export-html --db ./state/vault.db \
  --out ./state/knowledge-vault.html --summary-out ./state/vault-summary.json
python -B clip_vault.py stats --db ./state/vault.db --json
```

## 设计原则与安全边界

- **源数据严格只读、零联网**：仅读取浏览器书签与本地文档，绝不修改源文件或发起外部网络请求。
- **全域自动脱敏**：HTML 报告、JSON 摘要与错误输出自动将主目录路径替换为 `[REDACTED_PATH]`、邮箱替换为 `[REDACTED_EMAIL]`、API Key / Bearer 令牌 / OAuth 参数替换为 `[REDACTED]`。
- **离线验证与致谢**：单元测试全部使用合成占位符（`python -B -m unittest discover -s tests -v`）；书签去噪思路受 `blue-idea/linkit` 启发，由纯 Python 3.12 标准库独立实现。

---

<details>
<summary>English Documentation</summary>

# ClipVault

**Pure Python 3.12 standard-library offline bookmark denoiser & bidirectional knowledge-graph vault.**

Repository: <https://github.com/3090568928-hub/ClipVault>

## Architecture Pipeline

```mermaid
flowchart LR
    A["Chrome / Edge / Brave Bookmarks JSON (RO)"] --> B["URL Hygiene & Redaction (Strip Auth / Tracking / Tokens)"]
    C["Local Markdown / TXT / HTML Notes Directory (RO)"] --> D["Safe Text Extraction (Strip Script / Style / Noise)"]
    B --> E["SQLite Vault (WAL, Deduplication & Theme Tags)"]
    D --> F["Bidirectional Link Graph (WikiLinks + Relative + Overlap)"]
    F --> E
    E --> G["CJK Bigram + ASCII Okapi BM25 Search"]
    E --> H["Self-Contained HTML (Deep Blue-Gray SVG Graph)"]
```

## Key Features

- **Zero dependencies & zero network**: Pure Python 3.12 stdlib (`sqlite3`, `html.parser`, `urllib.parse`, `json`, `re`, `hashlib`). Never phones home, never writes `.pyc` (`sys.dont_write_bytecode = True`).
- **Cross-platform read-only import**: Auto-discovers Edge, Chrome, and Brave `Bookmarks` files on Windows, macOS, and Linux, or accepts an explicit `--bookmarks-file <path>` (`--path` alias supported). Source files are never modified.
- **URL hygiene & deduplication**: Strips Basic Auth (`user:pass@`), removes tracking query parameters (`utm_*`, `fbclid`, `gclid`, `spm`, etc.), redacts sensitive tokens, and groups canonical duplicates.
- **Offline bidirectional link graph**: Parses WikiLinks, relative links, titles, and filename references across Markdown/TXT/HTML; detects orphan documents and Jaccard/Cosine similarity overlaps.
- **CJK + English BM25 search**: Sub-second Okapi BM25 ranking over weighted title, metadata/tags, and body fields.
- **Offline interactive HTML export**: Deep blue-gray (`#0f172a` / `#162033` / `#1e293b`) single-file SVG graph with zero external CDN links and zero pure black `#000000` backgrounds.

## Privacy & Redaction Principles

- All exported HTML reports, JSON summaries, and error messages automatically redact:
  - Home directory paths on Windows, macOS, and Linux (`[REDACTED_PATH]`)
  - Email addresses (`[REDACTED_EMAIL]`)
  - API keys, Bearer tokens, OAuth codes, and sensitive URL query parameters (`[REDACTED]`)
- All unit tests use strictly synthetic placeholders (e.g., `test_alice`, `user@example.com`, `192.0.2.10`).

## Quick Start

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

## Testing

```bash
python -B -m unittest discover -s tests -v
```

## Design Lineage

Inspired by the local-first bookmark hygiene concept explored in `blue-idea/linkit`, rebuilt cleanly from scratch using only the Python 3.12 standard library with zero cloud sync and integrated offline bidirectional PKM graph analysis.

## License

[MIT](LICENSE)

</details>
