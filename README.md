# 浏览器书签去重与离线双链知识库（ClipVault）

> 纯标准库、零联网的书签追踪参数清洗、Markdown 双向链接图谱构建与中英文 BM25 检索引擎。

[![CI](https://github.com/3090568928-hub/ClipVault/actions/workflows/ci.yml/badge.svg)](https://github.com/3090568928-hub/ClipVault/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/release-v1.0.0-38bdf8)](CHANGELOG.md)
[![Deps](https://img.shields.io/badge/deps-Python%203.12%2B%20stdlib-475569)](#安装与依赖)
[![License: MIT](https://img.shields.io/badge/license-MIT-475569)](LICENSE)

## 项目定位与核心价值

长期积累的浏览器书签常夹杂 `utm_*`、`fbclid`、`gclid`、`spm` 等追踪参数和重复链接，甚至残留敏感查询令牌；分散的本地 Markdown、TXT 与离线 HTML 笔记又缺乏统一的双向链接分析与跨源全文检索。

`ClipVault` 基于纯 Python 3.12 标准库实现（零第三方依赖、零联网、源数据严格只读），将书签清洗去重、本地文档双链图谱、中英文 Okapi BM25 检索与离线深蓝灰交互 SVG 图谱集成于单一工具中。

## 目录导航

- [架构与数据处理流水线](#架构与数据处理流水线)
- [核心功能与关键机制](#核心功能与关键机制)
- [安装与依赖](#安装与依赖)
- [完整 CLI 参考与实战示例](#完整-cli-参考与实战示例)
- [核心类与函数接口](#核心类与函数接口)
- [设计原则与安全边界](#设计原则与安全边界)
- [目录结构与离线单测](#目录结构与离线单测)
- [常见问题排障](#常见问题排障)
- [English Documentation](#english-documentation)

## 架构与数据处理流水线

```mermaid
flowchart LR
    BM["浏览器书签 JSON (Chrome / Edge / Brave 只读)"] --> SAN["sanitize_url (剥离鉴权 / 追踪参数 / 敏感令牌)"]
    DOC["本地文档目录 (MD / TXT / 离线 HTML 只读)"] --> PAR["SafeOfflineHTMLParser (剥离脚本与样式噪声)"]
    SAN --> DB["SQLite WAL 金库 (规范化去重与主题分类)"]
    PAR --> GRF["双链图谱分析 (WikiLinks / 相对链接 / 相似度)"]
    GRF --> DB
    DB --> SRCH["tokenize_for_bm25 (CJK Bigram + ASCII BM25)"]
    DB --> HTML["export_html (深蓝灰离线交互 SVG 图谱)"]
```

## 核心功能与关键机制

| 子命令 | 核心机制 | 主要产出 |
| :--- | :--- | :--- |
| **`import-bookmarks`** | 只读发现或指定 Chrome / Edge / Brave `Bookmarks` JSON，转换 WebKit 时间戳（偏移 `11644473600` 秒），剥离 Basic Auth、追踪参数前缀（`utm_` / `hsa_` / `pk_` / `mtm_` / `matomo_` / `_ga` / `_gl`）与敏感查询令牌，按规范化 URL 去重并执行主题分类 | SQLite 记录、去重统计与可选 JSON 报告 |
| **`ingest-docs`** | 只读扫描 Markdown / TXT / 离线 HTML（经 `SafeOfflineHTMLParser` 剥离脚本/样式），提取 `[[WikiLinks]]`、相对路径引用与标题关联，基于 Jaccard（默认 `0.32`）和 Cosine（默认 `0.55`）阈值检出高相似重叠文档与孤立节点 | 双链图谱、孤立与高相似文档告警 |
| **`search`** | 跨书签与文档执行 CJK 二元分词 + ASCII 词法 Okapi BM25 排序，支持按 `--type {all,doc,bookmark}` 过滤 | Top-N 命中列表与得分 |
| **`export-html`** | 导出单文件深蓝灰（`#0f172a` / `#162033` / `#1e293b`）交互 SVG 知识图谱与统计面板 | 零外链离线 HTML 与可选摘要 JSON |
| **`stats`** | 输出当前 SQLite 金库的书签数、文档数、主题分布与链接统计 | 终端摘要或结构化 JSON |

## 安装与依赖

零第三方依赖，仅需 Python 3.12+ 标准库（`sqlite3`、`html.parser`、`urllib.parse`、`json`、`re`、`hashlib`）：

```bash
git clone https://github.com/3090568928-hub/ClipVault.git
cd ClipVault
python -B clip_vault.py --version
```

## 完整 CLI 参考与实战示例

### 子命令与参数速查表

| 子命令 | 必填参数 | 可选参数与默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| 全局 | — | `--version`、`-h/--help` | 查看版本（`1.0.0`）与帮助 |
| **`import-bookmarks`** | 无 | `--bookmarks-file`（别名 `--path`，省略自动发现）、`--db`、`--source-label`、`--json-out`、`--json` | 只读导入并清洗浏览器书签 |
| **`ingest-docs`** | `--dir <dir>` | `--db`、`--jaccard-threshold`（默认 `0.32`）、`--cosine-threshold`（默认 `0.55`）、`--source-label`（默认 `<workspace>/docs`）、`--json-out`、`--json` | 扫描本地笔记并构建双链图谱 |
| **`search`** | `query` | `--db`、`--type {all,doc,bookmark}`（默认 `all`）、`--limit`（默认 `10`）、`--json` | 执行中英文 BM25 联合检索 |
| **`export-html`** | 无 | `--db`、`--out`、`--summary-out`、`--title`、`--json` | 导出离线单页交互知识图谱 HTML |
| **`stats`** | 无 | `--db`、`--json` | 查看当前金库统计摘要 |

### 实战命令示例

```bash
# 1. 只读导入并清洗指定书签文件（省略 --bookmarks-file 可自动探测 Edge/Chrome/Brave）
python -B clip_vault.py import-bookmarks --bookmarks-file ./Bookmarks \
  --db ./state/vault.db --json-out ./state/bookmarks-report.json --json

# 2. 只读扫描本地笔记并自定义重叠告警阈值
python -B clip_vault.py ingest-docs --dir ./docs --db ./state/vault.db \
  --jaccard-threshold 0.32 --cosine-threshold 0.55 --json

# 3. 跨书签与文档执行 BM25 检索（仅搜文档加 --type doc）
python -B clip_vault.py search "sqlite graph" --db ./state/vault.db \
  --type all --limit 10 --json

# 4. 导出单文件深蓝灰交互 SVG 知识图谱与脱敏摘要
python -B clip_vault.py export-html --db ./state/vault.db \
  --out ./state/knowledge-vault.html --summary-out ./state/vault-summary.json --json

# 5. 查看知识金库统计摘要
python -B clip_vault.py stats --db ./state/vault.db --json
```

## 核心类与函数接口

- **核心类**：`SanitizedURLResult`、`SafeOfflineHTMLParser`。
- **核心函数**：`sanitize_url`、`redact_sensitive_text`、`classify_themes`、`tokenize_for_bm25`、`distinctive_tokens`、`open_vault_db`、`webkit_timestamp_to_iso`、`discover_browser_bookmarks_readonly`、`import_bookmarks`、`ingest_docs`、`search_vault`、`build_vault_summary`、`export_html`。

## 设计原则与安全边界

- **源数据零修改、零联网**：严格只读打开书签 JSON 与本地文档，不修改原文件、不访问任何外部 URL 或 CDN。
- **全域自动脱敏**：`redact_sensitive_text()` 自动将 Windows / macOS / Linux 主目录路径替换为 `[REDACTED_PATH]`、邮箱替换为 `[REDACTED_EMAIL]`、API Key / Bearer 令牌 / OAuth 参数与 Basic Auth 替换为 `[REDACTED]`。
- **离线 HTML 卫生**：导出的知识图谱使用深蓝灰主题（`#0f172a` / `#162033` / `#1e293b`），零纯黑 `#000000`、零外链资源、完整 XSS 转义。
- **设计溯源**：书签去噪思路受 `blue-idea/linkit` 启发，由纯 Python 3.12 标准库独立实现并扩展本地双向链接图谱与 BM25 检索。

## 目录结构与离线单测

```text
ClipVault/
├── .github/workflows/ci.yml  # Windows + Linux Python 3.12 离线 CI
├── tests/
│   └── test_clip_vault.py    # 合成占位符书签去噪、双链、BM25 与脱敏单测
├── CHANGELOG.md
├── clip_vault.py             # 单文件纯标准库引擎与 CLI（3,330 行）
├── LICENSE                   # MIT
└── README.md
```

运行字节编译与全量离线测试（测试全程使用合成占位符，不接触任何真实书签）：

```bash
python -B -m compileall -q clip_vault.py tests
python -B -m unittest discover -s tests -v
```

## 常见问题排障

| 现象 | 常见原因 | 处理方式 |
| :--- | :--- | :--- |
| 自动发现未找到书签 | 浏览器使用非默认配置文件或路径 | 显式传入 `--bookmarks-file <Bookmarks 路径>` |
| 相似文档告警偏多或偏少 | 阈值与笔记长度分布不匹配 | 调整 `--jaccard-threshold` 与 `--cosine-threshold` |
| 搜索结果混入书签与文档 | `--type` 默认为 `all` | 传入 `--type doc` 或 `--type bookmark` 限定范围 |
| 导出报告含敏感源路径 | 建议指定脱敏显示标签 | 传入 `--source-label "<workspace>/docs"` 等占位标签 |
| 浏览器正打开时导入书签 | 少数系统对活跃文件存在共享锁 | 仅执行只读打开；若遇占用可先复制一份 `Bookmarks` 副本再导入 |

## 开源协议

基于 [MIT License](LICENSE) 开源。

---

<details>
<summary>English Documentation</summary>

# ClipVault (v1.0.0)

**Repository:** <https://github.com/3090568928-hub/ClipVault>

Pure Python 3.12 standard-library offline bookmark denoiser, bidirectional Markdown knowledge graph builder, and CJK + English Okapi BM25 search vault.

## Highlights

- **Cross-Platform Bookmark Hygiene (`import-bookmarks`)**: Read-only discovery or explicit `--bookmarks-file` import for Chrome, Edge, and Brave; strips Basic Auth, tracking prefixes (`utm_*`, `hsa_*`, `pk_*`, `mtm_*`, `matomo_*`, `_ga`, `_gl`), and sensitive query tokens; deduplicates canonically and converts WebKit timestamps.
- **Offline Backlink Graph (`ingest-docs`)**: Extracts `[[WikiLinks]]`, relative links, and titles across Markdown, TXT, and offline HTML (`SafeOfflineHTMLParser`); flags orphan notes and high-overlap documents via Jaccard (`0.32`) and Cosine (`0.55`) thresholds.
- **Bilingual BM25 Search (`search`)**: CJK bigram + ASCII tokenization stored in SQLite WAL with `--type {all,doc,bookmark}` filtering.
- **Self-Contained Visualization (`export-html`)**: Deep blue-gray (`#0f172a` / `#162033` / `#1e293b`) interactive SVG graph with zero external CDNs and automatic PII/secret redaction.

## Quick Start & Tests

```bash
python -B clip_vault.py import-bookmarks --bookmarks-file ./Bookmarks --db ./state/vault.db
python -B clip_vault.py ingest-docs --dir ./docs --db ./state/vault.db
python -B clip_vault.py search "sqlite graph" --db ./state/vault.db --json
python -B clip_vault.py export-html --db ./state/vault.db --out ./state/knowledge-vault.html

python -B -m unittest discover -s tests -v
```

Design lineage inspired by `blue-idea/linkit`, rebuilt independently on Python 3.12 stdlib.

## License

[MIT](LICENSE)

</details>
