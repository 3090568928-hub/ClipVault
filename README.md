# 浏览器书签去重与本地双链笔记库（ClipVault）

[![CI](https://github.com/3090568928-hub/ClipVault/actions/workflows/ci.yml/badge.svg)](https://github.com/3090568928-hub/ClipVault/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB.svg)](https://www.python.org/)

**把杂乱的浏览器书签和本地笔记洗干净、去掉追踪尾巴、合并重复项，再搭成一座断网也能秒搜的双链知识库。**

纯 Python 3.12 标准库实现，零外部依赖、零联网、源书签与文档严格只读。仓库地址：[https://github.com/3090568928-hub/ClipVault](https://github.com/3090568928-hub/ClipVault)

---

## 它能帮你干什么

- **一键清洗书签追踪尾巴与重复链接**：只读导入 Edge、Chrome、Brave 书签（支持自动发现或手动指定文件），剥离 URL 里的内嵌鉴权、`utm_*`、`fbclid`、`gclid`、`spm` 等追踪参数和敏感令牌，自动合并规范化重复项。
- **把本地笔记连成双向链接图谱**：只读扫描 Markdown、TXT、HTML 文档，提取 `[[WikiLinks]]`、相对路径引用和标题关联，自动找出孤立笔记和内容高度重叠的文档。
- **中英文离线秒搜（Okapi BM25）**：基于中文 Bigram 与英文分词联合加权标题、标签和正文，建在本地 SQLite WAL 库里，断网也能毫秒级查到结果。
- **导出单文件深蓝灰交互知识图谱**：生成零外链、无纯黑底（`#0f172a` / `#162033` / `#1e293b`）的单页 SVG HTML，随时双击浏览整个知识库。

---

## 30 秒上手

无需安装第三方包（纯 Python 3.12 标准库，不生成 `.pyc`）：

```bash
# 查看版本信息
python -B clip_vault.py --version

# 1. 只读导入并清洗浏览器书签（也可省略 --bookmarks-file 自动查找）
python -B clip_vault.py import-bookmarks --bookmarks-file ./Bookmarks --db ./state/vault.db

# 2. 只读扫描本地 Markdown / TXT / HTML 笔记并构建双链图谱
python -B clip_vault.py ingest-docs --dir ./docs --db ./state/vault.db

# 3. 用中英文 BM25 搜索书签与文档
python -B clip_vault.py search "sqlite graph" --db ./state/vault.db --json

# 4. 导出单文件深蓝灰交互式 SVG 知识图谱
python -B clip_vault.py export-html --db ./state/vault.db --out ./state/knowledge-vault.html --summary-out ./state/vault-summary.json

# 5. 查看知识库统计与运行离线单测
python -B clip_vault.py stats --db ./state/vault.db --json
python -B -m unittest discover -s tests -v
```

---

## 工作原理

```mermaid
flowchart LR
    A["浏览器书签 JSON (Chrome / Edge / Brave 只读)"] --> B["URL 去噪脱敏 (移除鉴权 / 追踪参数 / 令牌)"]
    C["本地文档目录 (MD / TXT / HTML 只读)"] --> D["安全正文提取 (剥离脚本与样式噪声)"]
    B --> E["SQLite 知识库 (WAL 去重与主题标签)"]
    D --> F["双向链接图谱 (WikiLinks / 相对链接 / 重叠度)"]
    F --> E
    E --> G["中英文联合检索 (CJK Bigram + Okapi BM25)"]
    E --> H["离线深蓝灰 SVG 交互图谱 HTML"]
```

---

## 安全与隐私边界

- **源数据零修改、零联网**：只读打开浏览器书签与本地笔记文件，不上传任何数据到云端，也不请求外网 CDN。
- **自动隐私脱敏**：所有导出的 HTML、JSON 摘要与报错信息会自动把 Windows / macOS / Linux 用户主目录替换为 `[REDACTED_PATH]`、邮箱替换为 `[REDACTED_EMAIL]`、API Key / Bearer Token / OAuth Code 与敏感参数替换为 `[REDACTED]`。
- **合成测试数据**：单元测试全部使用合成占位符，不触碰任何真实书签或文档。
- **设计溯源与协议**：[MIT License](LICENSE)（书签去噪理念受 `blue-idea/linkit` 启发，由纯 Python 3.12 标准库从零实现）。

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
