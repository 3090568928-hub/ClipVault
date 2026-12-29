# Changelog

All notable changes to **ClipVault** are documented in this file.

## [1.0.0] - 2026-12-29

### Added
- Pure Python 3.12 standard-library CLI (`clip_vault.py`) with zero external dependencies and zero network calls.
- Cross-platform read-only bookmark auto-discovery (Windows, macOS, Linux) for Microsoft Edge, Google Chrome, and Brave Browser, plus explicit `--bookmarks-file` (and `--path` alias).
- URL hygiene sanitization: strips Basic Auth credentials and tracking parameters (`utm_*`, `fbclid`, `gclid`, `spm`, etc.), redacts sensitive tokens, and deduplicates by canonical normalized URL.
- Offline PKM graph ingestion (`ingest-docs`) for Markdown, TXT, and HTML with script/style-safe extraction, bidirectional links (WikiLinks, relative links, filename/title references), orphan detection, and Jaccard/Cosine similarity overlap alerts.
- Unified CJK bigram + ASCII Okapi BM25 search (`search`) across bookmarks and local documents.
- Self-contained deep blue-gray (`#0f172a` / `#162033` / `#1e293b`) interactive HTML knowledge graph export (`export-html`) with global path/email/token redaction.
- UTF-8 console reconfiguration (`cp1252`-safe on Windows) and `os.path.realpath` handling for short paths.
- 22 offline unit tests (`tests/test_clip_vault.py`) and cross-platform GitHub Actions CI (`ubuntu-latest` + `windows-latest`).
