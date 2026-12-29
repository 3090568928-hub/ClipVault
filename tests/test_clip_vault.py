#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Offline Unit Test Suite for ClipVault (21 comprehensive tests, 0 network, 0 external deps).
Run with: python -B test_clip_vault.py
"""

import sys

sys.dont_write_bytecode = True

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest import mock

REPO_DIR = Path(os.path.realpath(__file__)).parent.parent
if str(REPO_DIR) not in sys.path:
    sys.path.insert(0, str(REPO_DIR))

import clip_vault as cv  # noqa: E402


def _fake_win_path(user: str, *parts: str) -> str:
    return "\\".join(("C:", "Users", user, *parts))


def _fake_win_uri(user: str, *parts: str) -> str:
    return "file:///" + "/".join(("C:", "Users", user, *parts))


def _make_synthetic_edge_bookmarks() -> dict:
    return {
        "checksum": "synthetic_checksum_001",
        "version": 1,
        "roots": {
            "bookmark_bar": {
                "type": "folder",
                "name": "收藏夹栏",
                "children": [
                    {
                        "type": "folder",
                        "name": "AI 与研发",
                        "children": [
                            {
                                "type": "url",
                                "guid": "bm-1",
                                "name": "Linkit Repo <script>alert('xss')</script>",
                                "date_added": "13379900000000000",
                                "url": "https://www.GitHub.com:443/blue-idea/linkit/?utm_source=twitter&utm_medium=social&spm=a21.99#readme",
                            },
                            {
                                "type": "url",
                                "guid": "bm-2",
                                "name": "Linkit Duplicate Copy",
                                "date_added": "13379950000000000",
                                "url": "https://github.com/blue-idea/linkit?fbclid=IwAR998877",
                            },
                            {
                                "type": "url",
                                "guid": "bm-3",
                                "name": "Private LLM Gateway (dev@example.org)",
                                "date_added": "13380000000000000",
                                "url": "https://admin:MyS3cr3tP@ss!@huggingface.co/api/models?token=hf_SUPER_SECRET_TOKEN_12345&key=API_KEY_999&code=OAUTH_CODE_777&page=1#access_token=FRAG_TOKEN_888",
                            },
                        ],
                    },
                    {
                        "type": "url",
                        "guid": "bm-4",
                        "name": f"淘宝商拍男装参考 {_fake_win_path('test_alice', 'Desktop', 'ref.png')}",
                        "date_added": "13380010000000000",
                        "url": "https://item.taobao.com/item.htm?id=889900&spm=a230r.1.14.16&utm_campaign=spring",
                    },
                ],
            },
            "other": {
                "type": "folder",
                "name": "其他收藏夹",
                "children": [
                    {
                        "type": "url",
                        "guid": "bm-5",
                        "name": "本地 ComfyUI 修图面板",
                        "date_added": "13380020000000000",
                        "url": "http://127.0.0.1:8188/?session_id=SESS_SECRET_321",
                    },
                    {
                        "type": "url",
                        "guid": "bm-6",
                        "name": "Python 标准库文档",
                        "date_added": "13380030000000000",
                        "url": "https://docs.python.org/3.12/library/sqlite3.html",
                    },
                    {
                        "type": "url",
                        "guid": "bm-7",
                        "name": "Malicious Bookmarklet \"><img src=x onerror=alert(9)>",
                        "date_added": "13380040000000000",
                        "url": "javascript:alert(document.cookie)",
                    },
                    {
                        "type": "url",
                        "guid": "bm-8",
                        "name": "Local File Reference",
                        "date_added": "13380050000000000",
                        "url": _fake_win_uri("SecretOwner", "Documents", "private.html"),
                    },
                ],
            },
            "synced": {"type": "folder", "name": "移动设备收藏夹", "children": []},
            "workspaces_v2": "non_dict_edge_metadata_value",
        },
    }


class TestClipVault(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="clipvault_test_")
        self.tmp_path = Path(self._tmp.name)
        self.db_path = self.tmp_path / "state" / "vault.db"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_01_sys_dont_write_bytecode(self) -> None:
        self.assertTrue(sys.dont_write_bytecode)
        head = (REPO_DIR / "clip_vault.py").read_text(encoding="utf-8")[:1500]
        self.assertIn("sys.dont_write_bytecode = True", head)

    def test_02_edge_bookmarks_import_and_readonly_preservation(self) -> None:
        bm_file = self.tmp_path / "Bookmarks"
        bm_file.write_text(json.dumps(_make_synthetic_edge_bookmarks(), ensure_ascii=False), encoding="utf-8")
        before_sha = hashlib.sha256(bm_file.read_bytes()).hexdigest()

        conn = cv.open_vault_db(self.db_path)
        try:
            rep = cv.import_bookmarks(conn, bm_file, source_label="Synthetic Edge")
            rows = conn.execute("SELECT * FROM bookmarks ORDER BY id ASC").fetchall()
        finally:
            conn.close()

        after_sha = hashlib.sha256(bm_file.read_bytes()).hexdigest()
        self.assertEqual(before_sha, after_sha, "Bookmarks source file must never be mutated!")
        self.assertEqual(rep["total_bookmarks"], 8)
        self.assertGreaterEqual(rep["total_folders"], 3)
        # Verify WebKit timestamp conversion to ISO UTC
        self.assertTrue(rows[0]["added_at"].startswith("202"), f"Unexpected ISO date: {rows[0]['added_at']}")
        self.assertEqual(rows[0]["folder_path"], "收藏夹栏/AI 与研发")

    def test_03_bookmark_basic_auth_and_sensitive_query_redaction(self) -> None:
        raw = (
            "https://admin:MyS3cr3tP@ss!@huggingface.co/api/models"
            "?token=hf_SUPER_SECRET_TOKEN_12345&key=API_KEY_999&code=OAUTH_CODE_777&page=1"
            "#access_token=FRAG_TOKEN_888"
        )
        res = cv.sanitize_url(raw)
        self.assertTrue(res.had_basic_auth)
        self.assertEqual(res.redacted_param_count, 4)
        for leak in (
            "admin:",
            "MyS3cr3tP@ss",
            "hf_SUPER_SECRET_TOKEN_12345",
            "API_KEY_999",
            "OAUTH_CODE_777",
            "FRAG_TOKEN_888",
        ):
            self.assertNotIn(leak, res.sanitized_url)
            self.assertNotIn(leak, res.normalized_url)
        self.assertIn("token=[REDACTED]", res.sanitized_url)
        self.assertIn("key=[REDACTED]", res.sanitized_url)
        self.assertIn("code=[REDACTED]", res.sanitized_url)
        self.assertIn("page=1", res.sanitized_url)

    def test_04_tracking_params_stripping_and_exact_deduplication(self) -> None:
        bm_file = self.tmp_path / "Bookmarks"
        bm_file.write_text(json.dumps(_make_synthetic_edge_bookmarks(), ensure_ascii=False), encoding="utf-8")
        conn = cv.open_vault_db(self.db_path)
        try:
            rep = cv.import_bookmarks(conn, bm_file)
        finally:
            conn.close()

        self.assertEqual(rep["duplicate_groups_count"], 1)
        self.assertEqual(rep["redundant_bookmarks_count"], 1)
        dup_grp = rep["duplicate_groups"][0]
        self.assertEqual(dup_grp["normalized_url"], "https://github.com/blue-idea/linkit")
        self.assertEqual(dup_grp["count"], 2)
        self.assertGreaterEqual(rep["sanitization"]["tracking_params_stripped"], 5)

    def test_05_unsafe_schemes_and_file_uri_blocking(self) -> None:
        for bad in (
            "javascript:alert(document.cookie)",
            "  JaVaScRiPt:\nalert(1)",
            "data:text/html,<script>alert(1)</script>",
            "vbscript:msgbox(1)",
        ):
            r = cv.sanitize_url(bad)
            self.assertTrue(r.unsafe_scheme)
            self.assertFalse(r.is_safe_http)
            self.assertNotIn("alert", r.sanitized_url)
            self.assertNotIn("<script>", r.sanitized_url)
            # Idempotency check
            r2 = cv.sanitize_url(r.sanitized_url)
            self.assertTrue(r2.unsafe_scheme)
            self.assertFalse(r2.is_safe_http)

        rf = cv.sanitize_url(_fake_win_uri("SecretOwner", "Documents", "private.html"))
        self.assertFalse(rf.is_safe_http)
        self.assertNotIn("SecretOwner", rf.sanitized_url)
        self.assertEqual(rf.sanitized_url, "file:///[REDACTED_PATH]")

    def test_06_domain_clustering_and_theme_auto_tagging(self) -> None:
        bm_file = self.tmp_path / "Bookmarks"
        bm_file.write_text(json.dumps(_make_synthetic_edge_bookmarks(), ensure_ascii=False), encoding="utf-8")
        conn = cv.open_vault_db(self.db_path)
        try:
            rep = cv.import_bookmarks(conn, bm_file)
        finally:
            conn.close()

        themes = rep["theme_distribution"]
        for expected_tag in ("GitHub", "AI工具", "电商", "本地服务", "文档"):
            self.assertIn(expected_tag, themes, f"Missing auto theme tag: {expected_tag}")
        # Multi-part TLD domain extraction check
        r_cn = cv.sanitize_url("https://shop.brand.com.cn/products?id=1")
        self.assertEqual(r_cn.domain, "brand.com.cn")

    def test_07_global_path_email_and_secret_redaction(self) -> None:
        win_bm = _fake_win_path("test_alice", "AppData", "Local", "SyntheticBrowser", "Default", "Bookmarks")
        fake_bearer = " ".join(["Bearer", "syn_demo_token_" + "0123456789abcdef"])
        fake_ghp = "ghp_" + "1234567890abcdefghij1234567890ab"
        dirty = (
            f"Owner alice.test+vip@example.com saved {win_bm} "
            "and /Users/test_bob/notes/private.key and \\\\DESKTOP-99\\Share\\secret.txt "
            f"以及紧邻中文无空格联系cjk_user@example.net获取令牌{fake_ghp}完毕 "
            f"and {fake_bearer} "
            "while visiting https://github.com/users/octocat/repos?api_key=MY_INLINE_KEY_777"
        )
        clean = cv.redact_sensitive_text(dirty)
        for forbidden in (
            "alice.test",
            "example.com",
            "cjk_user",
            "example.net",
            "test_alice",
            win_bm.split("\\AppData")[0],
            "/Users/test_bob",
            "\\\\DESKTOP-99",
            "ghp_1234567890",
            "syn_demo_token_",
            "MY_INLINE_KEY_777",
        ):
            self.assertNotIn(forbidden, clean)
        # Ensure legitimate URL path `/users/octocat/repos` was NOT corrupted by Unix home path regex
        self.assertIn("https://github.com/users/octocat/repos?api_key=[REDACTED]", clean)

    def test_08_html_script_style_stripping_and_xss_immunity(self) -> None:
        docs_dir = self.tmp_path / "docs"
        docs_dir.mkdir()
        (docs_dir / "page.html").write_text(
            """<!doctype html>
            <html>
            <head>
              <title>Offline Capability Portal</title>
              <style>body { background: black; content: "STYLE_SECRET_NOISE"; }</style>
              <SCRIPT>const tok = "JS_XSS_PAYLOAD_999"; alert(document.cookie);</SCRIPT>
            </head>
            <body>
              <h1>Ignored H1 Because Title Exists</h1>
              <h2>Core Architecture</h2>
              <p>Local-first SQLite knowledge engine linking to <a href="guide.md">Guide</a>.</p>
              <h3>Security Boundary</h3>
              <iframe src="https://evil.example/frame">IFRAME_NOISE</iframe>
              <script>unclosed_malicious_script_at_end()</script>
            </body>
            </html>""",
            encoding="utf-8",
        )
        (docs_dir / "guide.md").write_text("# Operations Guide\n\nDetails here.", encoding="utf-8")

        conn = cv.open_vault_db(self.db_path)
        try:
            cv.ingest_docs(conn, docs_dir)
            row = conn.execute("SELECT * FROM documents WHERE rel_path = 'page.html'").fetchone()
        finally:
            conn.close()

        self.assertIsNotNone(row)
        self.assertEqual(row["title"], "Offline Capability Portal")
        for forbidden in ("JS_XSS_PAYLOAD_999", "alert(", "STYLE_SECRET_NOISE", "IFRAME_NOISE", "unclosed_malicious"):
            self.assertNotIn(forbidden, row["plain_text"])
            self.assertNotIn(forbidden, row["excerpt"])
        outline = json.loads(row["outline_json"])
        self.assertEqual(
            outline,
            [{"level": 2, "text": "Core Architecture"}, {"level": 3, "text": "Security Boundary"}],
        )

    def test_09_markdown_frontmatter_outline_and_code_fence_safety(self) -> None:
        docs_dir = self.tmp_path / "docs"
        docs_dir.mkdir()
        (docs_dir / "arch.md").write_text(
            "---\ntitle: Dual Machine Sync Spec\ntags: [双机运维, 核心规范]\n---\n"
            "# Heading H1\n\n"
            "## Section Alpha\n"
            "```python\n"
            "# Not an H1 heading\n"
            "## Not an H2 heading inside code fence\n"
            "print('ok')\n"
            "```\n"
            "### Subsection Beta\n"
            "Body text.\n",
            encoding="utf-8",
        )
        conn = cv.open_vault_db(self.db_path)
        try:
            cv.ingest_docs(conn, docs_dir)
            row = conn.execute("SELECT * FROM documents WHERE rel_path = 'arch.md'").fetchone()
        finally:
            conn.close()

        self.assertEqual(row["title"], "Dual Machine Sync Spec")
        outline = json.loads(row["outline_json"])
        self.assertEqual(
            outline,
            [{"level": 2, "text": "Section Alpha"}, {"level": 3, "text": "Subsection Beta"}],
        )
        tags = json.loads(row["tags_json"])
        self.assertIn("双机运维", tags)

    def test_10_skip_sensitive_filenames_and_backups(self) -> None:
        docs_dir = self.tmp_path / "docs"
        docs_dir.mkdir()
        (docs_dir / "normal.md").write_text("# Clean Doc\nSafe text.", encoding="utf-8")
        (docs_dir / ".env").write_text("SECRET=123", encoding="utf-8")
        (docs_dir / "secrets.md").write_text("# Secret Doc\nhidden", encoding="utf-8")
        (docs_dir / "auth.token").write_text("tok123", encoding="utf-8")
        (docs_dir / "normal.md.bak-20261225").write_text("# Old Backup", encoding="utf-8")
        (docs_dir / "private.key").write_text("PRIVATE KEY", encoding="utf-8")

        conn = cv.open_vault_db(self.db_path)
        try:
            rep = cv.ingest_docs(conn, docs_dir)
            docs = [r["rel_path"] for r in conn.execute("SELECT rel_path FROM documents").fetchall()]
        finally:
            conn.close()

        self.assertEqual(docs, ["normal.md"])
        self.assertGreaterEqual(rep["skipped_sensitive_or_backup"], 5)

    def test_11_skip_symlinks_and_reparse_points(self) -> None:
        docs_dir = self.tmp_path / "docs"
        docs_dir.mkdir()
        (docs_dir / "real.md").write_text("# Real Doc\nHello.", encoding="utf-8")
        outside = self.tmp_path / "outside.md"
        outside.write_text("# Outside Secret\nDo not ingest.", encoding="utf-8")

        link_created = False
        link_path = docs_dir / "sym.md"
        try:
            os.symlink(outside, link_path)
            link_created = True
        except OSError:
            # Windows without Developer Mode symlink privilege: simulate Reparse Point detection on sym.md
            link_path.write_text("# Simulated Reparse Point", encoding="utf-8")

        conn = cv.open_vault_db(self.db_path)
        try:
            if link_created:
                rep = cv.ingest_docs(conn, docs_dir)
            else:
                orig_checker = cv._is_reparse_or_symlink
                with mock.patch.object(
                    cv,
                    "_is_reparse_or_symlink",
                    side_effect=lambda e: True if e.name == "sym.md" else orig_checker(e),
                ):
                    rep = cv.ingest_docs(conn, docs_dir)
            docs = [r["rel_path"] for r in conn.execute("SELECT rel_path FROM documents").fetchall()]
        finally:
            conn.close()

        self.assertEqual(docs, ["real.md"])
        self.assertEqual(rep["skipped_symlinks_or_reparse"], 1)

    def test_12_bidirectional_wikilinks_mdlinks_and_filename_refs(self) -> None:
        docs_dir = self.tmp_path / "docs"
        (docs_dir / "sub").mkdir(parents=True)
        (docs_dir / "alpha.md").write_text(
            "# Alpha Hub\nSee [[Beta Protocol|Beta]] and [Gamma](./sub/gamma.md#sec1) and check `delta-note.md`.",
            encoding="utf-8",
        )
        (docs_dir / "beta-protocol.md").write_text("# Beta Protocol\nBack to [[Alpha Hub]].", encoding="utf-8")
        (docs_dir / "sub" / "gamma.md").write_text("# Gamma Engine\nSubmodule details.", encoding="utf-8")
        (docs_dir / "delta-note.md").write_text("# Delta Note\nReferenced by filename.", encoding="utf-8")

        conn = cv.open_vault_db(self.db_path)
        try:
            cv.ingest_docs(conn, docs_dir)
            links = conn.execute("SELECT src_rel_path, dst_rel_path, link_type FROM doc_links").fetchall()
        finally:
            conn.close()

        edge_set = {(r["src_rel_path"], r["dst_rel_path"], r["link_type"]) for r in links}
        self.assertIn(("alpha.md", "beta-protocol.md", "wikilink"), edge_set)
        self.assertIn(("beta-protocol.md", "alpha.md", "wikilink"), edge_set)
        self.assertIn(("alpha.md", "sub/gamma.md", "md_link"), edge_set)
        self.assertIn(("alpha.md", "delta-note.md", "filename_ref"), edge_set)

    def test_13_title_mention_and_core_term_cooccurrence(self) -> None:
        docs_dir = self.tmp_path / "docs"
        docs_dir.mkdir()
        (docs_dir / "d1.md").write_text(
            "# PerAppProxy 网络分流架构\n本文深度结合 ProxyBridgeCore 与 SingBoxTun 和 ClashApi9090。",
            encoding="utf-8",
        )
        (docs_dir / "d2.md").write_text(
            "# 台式机代理排障日志\n排查 ProxyBridgeCore、SingBoxTun 与 ClashApi9090 的热重载状态，详见 PerAppProxy 网络分流架构。",
            encoding="utf-8",
        )
        (docs_dir / "d3.md").write_text(
            "# 笔记本网关巡检记录\n核对 ProxyBridgeCore、SingBoxTun 以及 ClashApi9090 的跨机连通性。",
            encoding="utf-8",
        )
        (docs_dir / "d4.md").write_text(
            "# 独立音频均衡器说明\n调节桌面低音炮频响曲线。",
            encoding="utf-8",
        )

        conn = cv.open_vault_db(self.db_path)
        try:
            cv.ingest_docs(conn, docs_dir)
            links = conn.execute("SELECT src_rel_path, dst_rel_path, link_type FROM doc_links").fetchall()
        finally:
            conn.close()

        types_by_pair = {(r["src_rel_path"], r["dst_rel_path"]): r["link_type"] for r in links}
        self.assertEqual(types_by_pair.get(("d2.md", "d1.md")), "title_mention")
        self.assertIn(("d1.md", "d3.md"), types_by_pair)
        self.assertEqual(types_by_pair[("d1.md", "d3.md")], "core_term")

    def test_14_orphan_island_document_detection(self) -> None:
        docs_dir = self.tmp_path / "docs"
        docs_dir.mkdir()
        (docs_dir / "connected_a.md").write_text("# Connected Alpha\nLinks to [[Connected Beta]].", encoding="utf-8")
        (docs_dir / "connected_b.md").write_text("# Connected Beta\nTarget node.", encoding="utf-8")
        (docs_dir / "island.md").write_text("# Botanical Tomato Watering\nCompletely isolated gardening note.", encoding="utf-8")

        conn = cv.open_vault_db(self.db_path)
        try:
            rep = cv.ingest_docs(conn, docs_dir)
        finally:
            conn.close()

        self.assertEqual(rep["orphan_docs"], ["island.md"])
        self.assertEqual(rep["orphan_docs_count"], 1)

    def test_15_jaccard_and_cosine_similarity_overlap_detection(self) -> None:
        docs_dir = self.tmp_path / "docs"
        docs_dir.mkdir()
        shared_body = (
            "ComfyUI 服装商拍精修流水线采用原像素保真合成与 BiRefNet 边缘抠图，"
            "配合显存互斥锁在 RTX3080 上稳定跑通批量白底出图与色差质检。"
        )
        (docs_dir / "retouch_v1.md").write_text(f"# 服装精修规范 v1\n{shared_body}\n附加说明一。", encoding="utf-8")
        (docs_dir / "retouch_v2.md").write_text(f"# 服装精修规范 v2\n{shared_body}\n附加说明二。", encoding="utf-8")
        (docs_dir / "unrelated.md").write_text("# 键盘固件升级指南\n使用 USB 2.4G 接收器配对步骤。", encoding="utf-8")

        conn = cv.open_vault_db(self.db_path)
        try:
            rep = cv.ingest_docs(conn, docs_dir)
        finally:
            conn.close()

        self.assertEqual(rep["similar_pairs_count"], 1)
        pair = rep["similar_pairs"][0]
        self.assertEqual({pair["doc_a"], pair["doc_b"]}, {"retouch_v1.md", "retouch_v2.md"})
        self.assertGreater(pair["jaccard"], 0.5)
        self.assertGreater(pair["cosine"], 0.7)

    def test_16_cjk_bigram_and_ascii_bm25_cross_vault_search(self) -> None:
        bm_file = self.tmp_path / "Bookmarks"
        bm_file.write_text(json.dumps(_make_synthetic_edge_bookmarks(), ensure_ascii=False), encoding="utf-8")
        docs_dir = self.tmp_path / "docs"
        docs_dir.mkdir()
        (docs_dir / "taobao-sop.md").write_text(
            "# 淘宝男装图库采集与视觉判重 SOP\n支持静默 CDP 采集与 ComfyUI 修图联动。",
            encoding="utf-8",
        )
        (docs_dir / "sqlite-vault.md").write_text(
            "# 本地离线书签金库架构\n使用 SQLite 存储双链图谱与 CJK 二元分词索引。",
            encoding="utf-8",
        )

        conn = cv.open_vault_db(self.db_path)
        try:
            cv.import_bookmarks(conn, bm_file)
            cv.ingest_docs(conn, docs_dir)

            # Cross-search hitting BOTH bookmark and doc on "ComfyUI 修图"
            res_cross = cv.search_vault(conn, "ComfyUI 修图", item_type="all", limit=10)
            types_hit = {r["item_type"] for r in res_cross["results"]}
            self.assertEqual(types_hit, {"doc", "bookmark"})
            self.assertLess(res_cross["elapsed_ms"], 500.0)

            # Pure CJK bigram query
            res_cjk = cv.search_vault(conn, "离线书签金库", item_type="doc", limit=5)
            self.assertGreaterEqual(res_cjk["total_hits"], 1)
            self.assertEqual(res_cjk["results"][0]["item_ref"], "sqlite-vault.md")

            # Single-character CJK fallback query
            res_1ch = cv.search_vault(conn, "淘", item_type="all", limit=5)
            self.assertGreaterEqual(res_1ch["total_hits"], 2)
        finally:
            conn.close()

    def test_17_export_html_deep_blue_gray_theme_no_pure_black(self) -> None:
        conn = cv.open_vault_db(self.db_path)
        out_html = self.tmp_path / "state" / "vault.html"
        try:
            cv.export_html(conn, out_html)
        finally:
            conn.close()

        content = out_html.read_text(encoding="utf-8")
        self.assertIn("#0f172a", content)
        self.assertIn("#162033", content)
        self.assertIn("#1e293b", content)
        # Strictly zero pure black (#000 / #000000 / rgb(0,0,0) / background: black)
        self.assertIsNone(re.search(r"#000(?:000)?\b", content, re.IGNORECASE))
        self.assertIsNone(re.search(r"rgba?\(\s*0\s*,\s*0\s*,\s*0", content, re.IGNORECASE))
        self.assertIsNone(re.search(r":\s*black\b", content, re.IGNORECASE))

    def test_18_export_html_zero_external_cdn_zero_setinterval_and_csp(self) -> None:
        bm_file = self.tmp_path / "Bookmarks"
        bm_file.write_text(json.dumps(_make_synthetic_edge_bookmarks(), ensure_ascii=False), encoding="utf-8")
        conn = cv.open_vault_db(self.db_path)
        out_html = self.tmp_path / "state" / "vault.html"
        try:
            cv.import_bookmarks(conn, bm_file)
            cv.export_html(conn, out_html)
        finally:
            conn.close()

        content = out_html.read_text(encoding="utf-8")
        self.assertIn("default-src 'none'", content)
        self.assertNotIn("setInterval", content)
        self.assertIsNone(re.search(r"<script[^>]+src\s*=", content, re.IGNORECASE))
        self.assertIsNone(re.search(r"<link[^>]+href\s*=\s*['\"]https?:", content, re.IGNORECASE))
        self.assertIsNone(re.search(r"<img[^>]+src\s*=\s*['\"]https?:", content, re.IGNORECASE))
        self.assertIsNone(re.search(r"@import\s+url\(", content, re.IGNORECASE))
        self.assertIsNone(re.search(r"\bfetch\s*\(", content))
        self.assertNotIn("XMLHttpRequest", content)

    def test_19_export_html_xss_escaping_and_script_breakout_defense(self) -> None:
        bm_file = self.tmp_path / "Bookmarks"
        bm_file.write_text(json.dumps(_make_synthetic_edge_bookmarks(), ensure_ascii=False), encoding="utf-8")
        docs_dir = self.tmp_path / "docs"
        docs_dir.mkdir()
        (docs_dir / "xss.md").write_text(
            "# </script><script>alert('DOC_XSS')</script>\n"
            "## \"><svg onload=alert(7)>\n"
            "Body with <img src=x onerror=alert(8)> payload.\n",
            encoding="utf-8",
        )

        conn = cv.open_vault_db(self.db_path)
        out_html = self.tmp_path / "state" / "vault.html"
        try:
            cv.import_bookmarks(conn, bm_file)
            cv.ingest_docs(conn, docs_dir)
            cv.export_html(conn, out_html, page_title="Vault <script>alert(0)</script>")
        finally:
            conn.close()

        content = out_html.read_text(encoding="utf-8")
        # Raw executable tags from user data must never appear unescaped in HTML
        self.assertNotIn("<script>alert", content)
        self.assertNotIn("</script><script>", content)
        self.assertNotIn("<svg onload=", content)
        self.assertNotIn("<img src=x onerror=", content)
        self.assertNotIn("javascript:alert", content)

        # Verify embedded JSON bundle parses cleanly without syntax break
        m = re.search(r'<script id="vault-bundle" type="application/json">(.*?)</script>', content, re.DOTALL)
        self.assertIsNotNone(m)
        parsed_bundle = json.loads(m.group(1))
        self.assertEqual(len(parsed_bundle["docs"]), 1)
        self.assertEqual(len(parsed_bundle["bookmarks"]), 8)

    def test_20_export_html_svg_graph_and_global_redaction(self) -> None:
        bm_file = self.tmp_path / "Bookmarks"
        bm_file.write_text(json.dumps(_make_synthetic_edge_bookmarks(), ensure_ascii=False), encoding="utf-8")
        docs_dir = self.tmp_path / "docs"
        docs_dir.mkdir()
        (docs_dir / "a.md").write_text(
            f"# Node A\nLinks to [[Node B]]. Secret path {_fake_win_path('test_alice', 'token.txt')} and user@example.com.",
            encoding="utf-8",
        )
        (docs_dir / "b.md").write_text("# Node B\nBacklink target with ?access_token=SHOULD_NOT_LEAK_555.", encoding="utf-8")

        conn = cv.open_vault_db(self.db_path)
        out_html = self.tmp_path / "state" / "vault.html"
        out_sum = self.tmp_path / "state" / "summary.json"
        try:
            cv.import_bookmarks(conn, bm_file, source_label="Edge Profile")
            cv.ingest_docs(conn, docs_dir, source_label="<workspace>/docs")
            res = cv.export_html(conn, out_html, summary_out_path=out_sum)
        finally:
            conn.close()

        self.assertEqual(res["svg_nodes"], 2)
        self.assertEqual(res["svg_edges"], 1)
        html_text = out_html.read_text(encoding="utf-8")
        sum_text = out_sum.read_text(encoding="utf-8")
        self.assertIn('<svg id="knowledge-svg"', html_text)

        for leak in (
            "test_alice",
            "SecretOwner",
            "user@example.com",
            "dev@example.org",
            "SHOULD_NOT_LEAK_555",
            "hf_SUPER_SECRET_TOKEN_12345",
            "MyS3cr3tP@ss",
            "SESS_SECRET_321",
        ):
            self.assertNotIn(leak, html_text)
            self.assertNotIn(leak, sum_text)

    def test_21_cli_subcommands_and_exit_codes(self) -> None:
        bm_file = self.tmp_path / "Bookmarks"
        bm_file.write_text(json.dumps(_make_synthetic_edge_bookmarks(), ensure_ascii=False), encoding="utf-8")
        docs_dir = self.tmp_path / "docs"
        docs_dir.mkdir()
        (docs_dir / "cli-doc.md").write_text("# CLI Verification\nTesting BM25 CLI search.", encoding="utf-8")
        out_html = self.tmp_path / "state" / "cli-vault.html"
        out_sum = self.tmp_path / "state" / "cli-summary.json"

        # 0 exit codes for valid workflow
        self.assertEqual(cv.main(["import-bookmarks", "--path", str(bm_file), "--db", str(self.db_path)]), 0)
        self.assertEqual(cv.main(["ingest-docs", "--dir", str(docs_dir), "--db", str(self.db_path)]), 0)
        self.assertEqual(cv.main(["search", "Verification", "--db", str(self.db_path), "--json"]), 0)
        self.assertEqual(
            cv.main([
                "export-html",
                "--db", str(self.db_path),
                "--out", str(out_html),
                "--summary-out", str(out_sum),
            ]),
            0,
        )
        self.assertEqual(cv.main(["stats", "--db", str(self.db_path)]), 0)

        # Error exit codes
        self.assertEqual(cv.main([]), 2)
        self.assertEqual(cv.main(["search", "   ", "--db", str(self.db_path)]), 2)
        self.assertEqual(cv.main(["import-bookmarks", "--path", str(self.tmp_path / "nonexistent.json"), "--db", str(self.db_path)]), 1)
        self.assertEqual(cv.main(["search", "hello", "--db", str(self.tmp_path / "missing.db")]), 1)

        # Subprocess -B check (ensuring zero __pycache__ creation)
        proc = subprocess.run(
            [sys.executable, "-B", str(REPO_DIR / "clip_vault.py"), "search", "BM25", "--db", str(self.db_path), "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["total_hits"], 1)

    def test_22_version_and_bookmarks_file_alias(self) -> None:
        self.assertEqual(cv.__version__, "1.0.0")
        proc = subprocess.run(
            [sys.executable, "-B", str(REPO_DIR / "clip_vault.py"), "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("1.0.0", proc.stdout + proc.stderr)

        bm_file = self.tmp_path / "Bookmarks"
        bm_file.write_text(json.dumps(_make_synthetic_edge_bookmarks(), ensure_ascii=False), encoding="utf-8")
        rc = cv.main(["import-bookmarks", "--bookmarks-file", str(bm_file), "--db", str(self.db_path)])
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
