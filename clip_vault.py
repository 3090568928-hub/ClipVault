#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ClipVault — 本地离线书签清洗与 Markdown 双链知识金库
Pure Python 3.12 Standard Library · Zero External Dependencies · Zero Network

Design lineage (read-only gh api distillation of blue-idea/linkit philosophy):
1. Local-first SQLite sovereignty: bookmarks + PKM notes live in one local SQLite DB.
2. Bookmark hygiene: strip Basic Auth & tracking params, redact sensitive query tokens,
   deduplicate by canonical normalized URL, and auto-cluster by domain & theme tags.
3. Offline PKM graph: read-only Markdown/TXT/HTML ingestion, script-safe HTML text
   extraction, bidirectional links (WikiLinks, relative links, filename/title/core-term
   references), orphan detection, and Jaccard/Cosine overlap alerts.
4. Unified sub-second search: CJK bigram + ASCII word Okapi BM25 across bookmarks & docs.
5. Self-contained deep blue-gray (#0f172a / #162033 / #1e293b) single-page HTML export.
"""

import sys

sys.dont_write_bytecode = True

import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import html
from html.parser import HTMLParser
import json
import math
import os
from pathlib import Path
import posixpath
import re
import sqlite3
import stat
import time
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


__version__ = "1.0.0"

SCRIPT_DIR = Path(os.path.realpath(__file__)).parent
DEFAULT_STATE_DIR = SCRIPT_DIR / "state"
DEFAULT_DB_PATH = DEFAULT_STATE_DIR / "vault.db"
DEFAULT_HTML_PATH = DEFAULT_STATE_DIR / "knowledge-vault.html"
DEFAULT_SUMMARY_PATH = DEFAULT_STATE_DIR / "vault-summary.json"

WEBKIT_EPOCH_OFFSET_SECONDS = 11644473600  # 1601-01-01 to 1970-01-01

# ---------------------------------------------------------------------------
# Security, Sanitization & Redaction Constants
# ---------------------------------------------------------------------------

TRACKING_PARAM_EXACT = frozenset({
    "spm", "scm", "spm_id_from", "from_spmid", "vd_source",
    "fbclid", "gclid", "dclid", "msclkid", "twclid", "ttclid",
    "igshid", "yclid", "zanpid", "mkt_tok", "oly_anon_id", "oly_enc_id",
    "vero_id", "_hsenc", "_hsmi", "mc_cid", "mc_eid", "rb_clickid",
    "s_kwcid", "wickedid", "ref_src", "ref_url",
})

TRACKING_PARAM_PREFIXES = (
    "utm_",
    "hsa_",
    "pk_",
    "mtm_",
    "matomo_",
    "_ga",
    "_gl",
)

SENSITIVE_PARAM_EXACT = frozenset({
    "token", "access_token", "refresh_token", "id_token", "auth_token",
    "csrf_token", "oauth_token", "session_token", "security_token",
    "x-amz-security-token", "x-amz-signature", "x-amz-credential",
    "key", "apikey", "api_key", "api-key", "appkey", "app_key", "client_key",
    "private_key", "secret_key", "access_key", "ak", "sk",
    "secret", "client_secret", "app_secret", "jwt", "bearer",
    "code", "auth_code", "authorization_code", "verify_code",
    "auth", "authorization", "credential", "credentials",
    "password", "passwd", "pwd", "pass",
    "sig", "signature", "sas", "cookie",
    "session", "session_id", "sessionid", "sid", "jsessionid", "phpsessid",
})

SENSITIVE_PARAM_SUBSTRINGS = (
    "token",
    "apikey",
    "api_key",
    "api-key",
    "secret",
    "passwd",
    "password",
    "signature",
    "credential",
    "private_key",
    "access_key",
)

UNSAFE_SCHEMES = frozenset({
    "javascript",
    "vbscript",
    "data",
    "jscript",
    "livescript",
    "mocha",
})

SAFE_CLICKABLE_SCHEMES = frozenset({"http", "https"})

SENSITIVE_FILENAME_PATTERNS = (
    re.compile(r"^\.env($|\.)", re.IGNORECASE),
    re.compile(r"\.(?:pem|key|pfx|p12|kdbx|jks|keystore)$", re.IGNORECASE),
    re.compile(r"^id_(?:rsa|ed25519|ecdsa|dsa)", re.IGNORECASE),
    re.compile(r"(?:^|[_.-])(?:secret|secrets|credential|credentials|password|passwords|auth\.token)(?:$|[_.-])", re.IGNORECASE),
    re.compile(r"^auth\.token$", re.IGNORECASE),
    re.compile(r"cookies\.sqlite", re.IGNORECASE),
)

SKIP_DIR_NAMES = frozenset({
    ".git", ".svn", ".hg", "__pycache__", "node_modules",
    ".venv", "venv", ".ssh", ".gnupg", ".aws", ".idea", ".vscode",
})

SUPPORTED_DOC_EXTENSIONS = frozenset({
    ".md", ".markdown", ".txt", ".html", ".htm",
})

MULTI_PART_TLDS = frozenset({
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
    "co.uk", "org.uk", "gov.uk", "ac.uk",
    "co.jp", "ne.jp", "or.jp",
    "com.hk", "com.tw", "com.sg", "com.au", "co.kr", "co.in",
})

# Precompiled global text redaction regexes (ASCII boundaries so CJK-adjacent text without spaces matches!)
RE_INLINE_URL = re.compile(r"(?<![A-Za-z0-9_+.-])https?://[^\s\"'<>()`\r\n，。；：！？、）\]}]+", re.IGNORECASE)
RE_ANY_PROTO_BASIC_AUTH = re.compile(
    r"(?<![A-Za-z0-9_+.-])([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s:@\"'<>]+:[^/\s@\"'<>]+@"
)
RE_FILE_URI = re.compile(
    r"(?<![A-Za-z0-9_])file://+[^\s\"'<>|?*()`\r\n，。；：！？、）\]}]+",
    re.IGNORECASE,
)
RE_WIN_ABS_PATH = re.compile(
    r"(?<![A-Za-z0-9_])([A-Za-z]:(?:\\\\|[\\/])"
    r"(?:Program Files(?: \(x86\))?|User Data|Application Data|Documents and Settings|"
    r"[^\s\"'<>|?*()`\r\n，。；：！？、）\]}])+)"
)
RE_UNC_PATH = re.compile(
    r"(\\\\[A-Za-z0-9._-]+\\[^\s\"'<>|?*()`\r\n，。；：！？、）\]}]+)"
)
RE_UNIX_HOME_PATH = re.compile(
    r"(?<![A-Za-z0-9_:/])(/(?:Users|home|root)/[A-Za-z0-9._\u4e00-\u9fff-]+(?:/[^\s\"'<>()`\r\n，。；：！？、）\]}]*)?)"
)
RE_EMAIL = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,15}(?![A-Za-z0-9])"
)
RE_QUERY_SECRET_INLINE = re.compile(
    r"([?&#](?:access_token|refresh_token|id_token|auth_token|api[_-]?key|client_secret|"
    r"app_secret|secret|token|key|code|password|passwd|pwd|sig|signature|jwt|"
    r"session(?:_?id)?)\s*=\s*)([^&\s\"'<>#)`]+)",
    re.IGNORECASE,
)
RE_KNOWN_SECRET_TOKENS = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    r"gh[pousr]_[A-Za-z0-9_]{20,}|"
    r"github_pat_[A-Za-z0-9_]{20,}|"
    r"sk-[A-Za-z0-9_-]{20,}|"
    r"AIza[0-9A-Za-z_-]{30,}|"
    r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r")(?![A-Za-z0-9_-])"
)
RE_BEARER_HEADER = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(Bearer)\s+[A-Za-z0-9._~+/=-]{16,}"
)
RE_KV_SECRET_ASSIGN = re.compile(
    r"(?i)(?<![A-Za-z0-9_])((?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd)"
    r"\s*[:=]\s*['\"]?)([A-Za-z0-9._~+/=-]{12,})(['\"]?)"
)
RE_ENV_USER_PATH = re.compile(
    r"(?i)%(?:USERPROFILE|LOCALAPPDATA|APPDATA|HOMEPATH)%[\\/][^\s\"'<>|?*()`\r\n，。；：！？、）\]}]*"
)
RE_TILDE_HOME_PATH = re.compile(
    r"(?<![A-Za-z0-9_~])~[\\/][^\s\"'<>|?*()`\r\n，。；：！？、）\]}]+"
)
RE_ROUTER_STOK = re.compile(r"(?i)(;stok=)[0-9a-fA-F]{12,}")


def _build_dynamic_username_pattern() -> re.Pattern[str] | None:
    candidates: set[str] = set()
    for env_key in ("USERNAME", "USER"):
        val = os.environ.get(env_key, "").strip()
        if len(val) >= 2 and val.lower() not in {"admin", "user", "root", "public", "default"}:
            candidates.add(val)
    try:
        home_name = Path.home().name.strip()
        if len(home_name) >= 2 and home_name.lower() not in {"admin", "user", "root", "public", "default"}:
            candidates.add(home_name)
    except Exception:
        pass
    if not candidates:
        return None
    escaped = sorted((re.escape(c) for c in candidates), key=len, reverse=True)
    return re.compile("|".join(escaped))


RE_OS_USERNAME = _build_dynamic_username_pattern()


# ---------------------------------------------------------------------------
# Theme Tagging Rules (Zero-Network Domain + Keyword Taxonomy)
# ---------------------------------------------------------------------------

THEME_RULES: list[tuple[str, tuple[str, ...], tuple[str, ...]]] = [
    (
        "GitHub",
        ("github.com", "gist.github.com", "github.io", "githubusercontent.com", "gitlab.com", "gitee.com", "codeberg.org"),
        ("github", "gitlab", "pull request", "开源仓", "repo"),
    ),
    (
        "本地服务",
        ("localhost", "127.0.0.1", "0.0.0.0", "192.168.", "10.", "172.16.", "172.17.", "172.18.", ".local", ".lan"),
        ("127.0.0.1", "192.168.", "localhost", ":8188", ":8796", ":8797", ":8798", ":8799", ":9090", ":18080", "本机服务", "局域网"),
    ),
    (
        "AI工具",
        (
            "openai.com", "chatgpt.com", "claude.ai", "anthropic.com", "deepseek.com",
            "huggingface.co", "civitai.com", "gemini.google.com", "aistudio.google.com",
            "ollama.com", "openrouter.ai", "perplexity.ai", "coze.com", "dify.ai", "replicate.com",
        ),
        (
            "llm", "agent", "comfyui", "qwen", "deepseek", "gemini", "claude", "openai",
            "chatgpt", "vlm", "asr", "prompt", "ollama", "mcp", "多模态", "大模型", "语音", "智能体", "ai",
        ),
    ),
    (
        "电商",
        (
            "taobao.com", "tmall.com", "1688.com", "jd.com", "pinduoduo.com",
            "xiaohongshu.com", "amazon.com", "shopify.com", "temu.com", "shopee.com", "lazada.com",
        ),
        ("淘宝", "天猫", "京东", "拼多多", "小红书", "电商", "商拍", "男装", "修图", "详情页", "主图", "抠图", "商品"),
    ),
    (
        "设计视觉",
        ("figma.com", "dribbble.com", "behance.net", "pinterest.com", "unsplash.com", "shadcn.com", "tailwindcss.com"),
        ("figma", "ui", "ux", "tailwind", "shadcn", "svg", "配色", "视觉", "图标", "设计", "前端"),
    ),
    (
        "开发运维",
        ("stackoverflow.com", "pypi.org", "npmjs.com", "docker.com", "cloudflare.com", "vercel.com", "rust-lang.org"),
        ("powershell", "winrm", "proxy", "sing-box", "perappproxy", "sqlite", "python", "代理", "运维", "双机", "沙箱", "逆向", "脚本"),
    ),
    (
        "文档",
        (
            "python.org", "mozilla.org", "learn.microsoft.com", "readthedocs.io",
            "notion.so", "feishu.cn", "yuque.com", "wikipedia.org", "w3.org",
        ),
        ("docs", "manual", "handbook", "guide", "reference", "spec", "wiki", "技术手册", "速查", "文档", "索引", "指南", "交接", "规范"),
    ),
    (
        "资讯社区",
        ("v2ex.com", "linux.do", "reddit.com", "news.ycombinator.com", "zhihu.com", "bilibili.com", "youtube.com", "x.com", "juejin.cn"),
        ("社区", "论坛", "博客", "周报", "日报", "复盘"),
    ),
]

ASCII_STOPWORDS = frozenset({
    "the", "and", "for", "that", "this", "with", "from", "are", "was", "were",
    "have", "has", "had", "not", "but", "you", "all", "can", "her", "his",
    "one", "our", "out", "use", "used", "using", "into", "only", "also", "more",
    "than", "then", "them", "they", "some", "what", "when", "where", "which",
    "who", "will", "would", "there", "their", "about", "after", "before", "other",
    "http", "https", "www", "com", "org", "net", "html", "htm", "true", "false",
    "null", "none", "file", "redacted", "redacted_path", "redacted_email", "path",
})

CJK_STOP_BIGRAMS = frozenset({
    "的是", "是在", "在的", "和与", "以及", "可以", "进行", "通过", "一个", "我们",
    "这个", "那个", "如果", "因为", "所以", "或者", "已经", "没有", "需要", "使用",
})

GENERIC_DOC_TITLES = frozenset({
    "readme", "index", "todo", "notes", "note", "untitled", "summary", "report",
    "test", "doc", "docs", "说明", "文档", "总结", "目录", "索引", "简介",
})


# ---------------------------------------------------------------------------
# URL Sanitization, Normalization & Text Redaction
# ---------------------------------------------------------------------------

@dataclass
class SanitizedURLResult:
    sanitized_url: str
    normalized_url: str
    domain: str
    host: str
    scheme: str
    is_safe_http: bool
    had_basic_auth: bool = False
    stripped_tracking_count: int = 0
    redacted_param_count: int = 0
    unsafe_scheme: bool = False


def _is_tracking_param(key: str) -> bool:
    lk = key.strip().lower()
    if not lk:
        return False
    if lk in TRACKING_PARAM_EXACT:
        return True
    return any(lk.startswith(pref) for pref in TRACKING_PARAM_PREFIXES)


def _is_sensitive_param(key: str) -> bool:
    lk = key.strip().lower()
    if not lk:
        return False
    if lk in SENSITIVE_PARAM_EXACT:
        return True
    return any(sub in lk for sub in SENSITIVE_PARAM_SUBSTRINGS)


def _extract_registrable_domain(host: str) -> str:
    h = host.strip().lower().strip(".")
    if not h:
        return "unknown"
    if h == "localhost" or h.endswith(".local") or h.endswith(".lan"):
        return h
    # IPv4 / IPv6 check
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", h) or ":" in h:
        return h
    if h.startswith("www.") and len(h) > 4:
        h = h[4:]
    parts = h.split(".")
    if len(parts) <= 2:
        return h
    last_two = ".".join(parts[-2:])
    if last_two in MULTI_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def _sanitize_fragment(fragment: str) -> tuple[str, int, int]:
    """Sanitize OAuth / query-like URL fragments such as #access_token=xyz&utm_source=a."""
    if not fragment:
        return "", 0, 0
    redacted_cnt = 0
    tracking_cnt = 0

    # Check SPA route with query e.g. #/login?token=secret
    if "?" in fragment and "=" in fragment:
        prefix, _, fquery = fragment.partition("?")
        clean_q, trk, red = _clean_query_string(fquery, sort_params=False)
        rebuilt = f"{prefix}?{clean_q}" if clean_q else prefix
        return redact_sensitive_text(rebuilt), trk, red

    if "=" in fragment:
        pairs = parse_qsl(fragment, keep_blank_values=True)
        if pairs:
            kept: list[tuple[str, str]] = []
            touched = False
            for k, v in pairs:
                if _is_tracking_param(k):
                    tracking_cnt += 1
                    touched = True
                    continue
                if _is_sensitive_param(k):
                    kept.append((k, "[REDACTED]"))
                    redacted_cnt += 1
                    touched = True
                else:
                    nv = redact_sensitive_text(v)
                    if nv != v:
                        touched = True
                    kept.append((k, nv))
            if touched:
                return urlencode(kept, doseq=True, safe="[]/:@"), tracking_cnt, redacted_cnt

    return redact_sensitive_text(fragment), tracking_cnt, redacted_cnt


def _clean_query_string(query: str, sort_params: bool = False) -> tuple[str, int, int]:
    if not query:
        return "", 0, 0
    pairs = parse_qsl(query, keep_blank_values=True)
    cleaned: list[tuple[str, str]] = []
    stripped_tracking = 0
    redacted_params = 0

    for k, v in pairs:
        if _is_tracking_param(k):
            stripped_tracking += 1
            continue
        if _is_sensitive_param(k):
            cleaned.append((k, "[REDACTED]"))
            redacted_params += 1
        else:
            # Also redact secret tokens or emails embedded in arbitrary param values
            sv = _redact_non_url_primitives(v)
            if sv != v:
                redacted_params += 1
            cleaned.append((k, sv))

    if sort_params:
        cleaned.sort(key=lambda kv: (kv[0].lower(), kv[1]))

    encoded = urlencode(cleaned, doseq=True, safe="[]")
    return encoded, stripped_tracking, redacted_params


def sanitize_url(raw_url: str) -> SanitizedURLResult:
    raw = (raw_url or "").strip()
    if not raw:
        return SanitizedURLResult(
            sanitized_url="",
            normalized_url="",
            domain="unknown",
            host="",
            scheme="",
            is_safe_http=False,
        )

    if raw.startswith("[REDACTED_UNSAFE_SCHEME:") and raw.endswith("]"):
        sch = raw[len("[REDACTED_UNSAFE_SCHEME:") : -1].lower() or "unsafe"
        return SanitizedURLResult(
            sanitized_url=raw,
            normalized_url=f"unsafe:{sch}",
            domain="unsafe-scheme",
            host="",
            scheme=sch,
            is_safe_http=False,
            unsafe_scheme=True,
        )

    # Check leading scheme before full urlsplit (handles javascript:alert(1) with whitespace/control chars)
    compact = re.sub(r"[\x00-\x20]+", "", raw)
    m_scheme = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*):", compact)
    scheme_lower = m_scheme.group(1).lower() if m_scheme else ""

    if scheme_lower in UNSAFE_SCHEMES:
        return SanitizedURLResult(
            sanitized_url=f"[REDACTED_UNSAFE_SCHEME:{scheme_lower}]",
            normalized_url=f"unsafe:{scheme_lower}",
            domain="unsafe-scheme",
            host="",
            scheme=scheme_lower,
            is_safe_http=False,
            unsafe_scheme=True,
        )

    if scheme_lower == "file":
        return SanitizedURLResult(
            sanitized_url="file:///[REDACTED_PATH]",
            normalized_url="file:///[REDACTED_PATH]",
            domain="本地文件",
            host="localhost",
            scheme="file",
            is_safe_http=False,
        )

    try:
        parts = urlsplit(raw)
    except ValueError:
        safe_fallback = _redact_non_url_primitives(raw)
        return SanitizedURLResult(
            sanitized_url=safe_fallback,
            normalized_url=safe_fallback.lower(),
            domain="unknown",
            host="",
            scheme=scheme_lower,
            is_safe_http=False,
        )

    scheme = (parts.scheme or scheme_lower).lower()
    if scheme in UNSAFE_SCHEMES:
        return SanitizedURLResult(
            sanitized_url=f"[REDACTED_UNSAFE_SCHEME:{scheme}]",
            normalized_url=f"unsafe:{scheme}",
            domain="unsafe-scheme",
            host="",
            scheme=scheme,
            is_safe_http=False,
            unsafe_scheme=True,
        )

    netloc = parts.netloc
    had_auth = False
    if "@" in netloc:
        _, _, hostport = netloc.rpartition("@")
        netloc = hostport
        had_auth = True

    # Separate host and port safely (respecting IPv6 [::1]:8080)
    host = ""
    port_str = ""
    if netloc.startswith("[") and "]" in netloc:
        end_bracket = netloc.index("]")
        host = netloc[: end_bracket + 1].lower()
        rest = netloc[end_bracket + 1 :]
        if rest.startswith(":"):
            port_str = rest[1:]
    elif ":" in netloc:
        h_part, _, p_part = netloc.rpartition(":")
        if p_part.isdigit():
            host = h_part.lower()
            port_str = p_part
        else:
            host = netloc.lower()
    else:
        host = netloc.lower()

    clean_netloc = f"{host}:{port_str}" if port_str else host

    # Sanitize path for embedded tokens or local paths
    clean_path = _redact_non_url_primitives(parts.path or "")
    clean_path = RE_ROUTER_STOK.sub(r"\1[REDACTED]", clean_path)
    # Collapse accidental path tokens like /token/<long_secret>
    clean_path = re.sub(
        r"(?i)(/(?:token|api[_-]?key|secret|auth)/)([A-Za-z0-9._~-]{12,})",
        r"\1[REDACTED]",
        clean_path,
    )

    clean_query, trk_q, red_q = _clean_query_string(parts.query, sort_params=False)
    clean_frag, trk_f, red_f = _sanitize_fragment(parts.fragment)

    sanitized = urlunsplit((scheme, clean_netloc, clean_path, clean_query, clean_frag))

    # Build canonical normalized URL for exact deduplication
    norm_port = port_str
    if (scheme == "http" and norm_port == "80") or (scheme == "https" and norm_port == "443"):
        norm_port = ""
    norm_host = host[4:] if (host.startswith("www.") and len(host) > 4) else host
    norm_netloc = f"{norm_host}:{norm_port}" if norm_port else norm_host

    norm_path = re.sub(r"/{2,}", "/", clean_path)
    if len(norm_path) > 1 and norm_path.endswith("/"):
        norm_path = norm_path.rstrip("/")
    if not norm_path and scheme in SAFE_CLICKABLE_SCHEMES:
        norm_path = "/"

    norm_query, _, _ = _clean_query_string(parts.query, sort_params=True)
    # Keep SPA route fragments (#/... or #!/...), drop regular anchor fragments
    norm_frag = clean_frag if clean_frag.startswith(("/", "!/")) else ""
    normalized = urlunsplit((scheme, norm_netloc, norm_path, norm_query, norm_frag))

    domain = _extract_registrable_domain(host.strip("[]")) if host else (scheme or "unknown")
    is_safe_http = scheme in SAFE_CLICKABLE_SCHEMES and bool(host)

    return SanitizedURLResult(
        sanitized_url=sanitized,
        normalized_url=normalized,
        domain=domain,
        host=host.strip("[]"),
        scheme=scheme,
        is_safe_http=is_safe_http,
        had_basic_auth=had_auth,
        stripped_tracking_count=trk_q + trk_f,
        redacted_param_count=red_q + red_f,
        unsafe_scheme=False,
    )


def _redact_non_url_primitives(text: str) -> str:
    if not text:
        return ""
    out = RE_FILE_URI.sub("file:///[REDACTED_PATH]", text)
    out = RE_ANY_PROTO_BASIC_AUTH.sub(r"\1", out)
    out = RE_QUERY_SECRET_INLINE.sub(r"\1[REDACTED]", out)
    out = RE_KNOWN_SECRET_TOKENS.sub("[REDACTED_SECRET]", out)
    out = RE_BEARER_HEADER.sub(r"\1 [REDACTED]", out)
    out = RE_KV_SECRET_ASSIGN.sub(r"\1[REDACTED]\3", out)
    out = RE_EMAIL.sub("[REDACTED_EMAIL]", out)
    out = RE_UNC_PATH.sub("[REDACTED_PATH]", out)
    out = RE_WIN_ABS_PATH.sub("[REDACTED_PATH]", out)
    out = RE_UNIX_HOME_PATH.sub("[REDACTED_PATH]", out)
    out = RE_ENV_USER_PATH.sub("[REDACTED_PATH]", out)
    out = RE_TILDE_HOME_PATH.sub("[REDACTED_PATH]", out)
    out = RE_ROUTER_STOK.sub(r"\1[REDACTED]", out)
    if RE_OS_USERNAME is not None:
        out = RE_OS_USERNAME.sub("[REDACTED_USER]", out)
    return out


def redact_sensitive_text(text: str) -> str:
    """Global sanitizer for titles, folders, document contents, outlines, and snippets."""
    if not text:
        return ""

    def _replace_inline_url(match: re.Match[str]) -> str:
        raw_u = match.group(0)
        trailing = ""
        while raw_u and raw_u[-1] in ".,;:!?)']\">":
            trailing = raw_u[-1] + trailing
            raw_u = raw_u[:-1]
        res = sanitize_url(raw_u)
        return res.sanitized_url + trailing

    out = RE_INLINE_URL.sub(_replace_inline_url, text)
    out = _redact_non_url_primitives(out)
    return out


# ---------------------------------------------------------------------------
# Theme Classification & CJK Bigram + ASCII Tokenizer
# ---------------------------------------------------------------------------

def classify_themes(
    *,
    domain: str = "",
    url: str = "",
    title: str = "",
    folder_or_outline: str = "",
    body_sample: str = "",
    max_tags: int = 3,
) -> list[str]:
    dom_l = (domain or "").lower()
    haystack_primary = f"{url} {title} {folder_or_outline}".lower()
    haystack_body = (body_sample[:1500] if body_sample else "").lower()

    scored: list[tuple[int, str]] = []
    for tag_name, domains, keywords in THEME_RULES:
        score = 0
        for d in domains:
            if dom_l == d or dom_l.endswith("." + d) or (d.endswith(".") and dom_l.startswith(d)):
                score += 6
                break
        if d_sub_check(dom_l, url.lower(), domains) and score == 0:
            score += 4
        for kw in keywords:
            if kw in haystack_primary:
                score += 3
            elif haystack_body and kw in haystack_body:
                score += 1
        if score > 0:
            scored.append((score, tag_name))

    scored.sort(key=lambda x: (-x[0], x[1]))
    tags = [name for _, name in scored[:max_tags]]
    if not tags:
        if dom_l and dom_l not in {"unknown", "unsafe-scheme"}:
            tags.append("网页收藏")
        else:
            tags.append("知识文档")
    return tags


def d_sub_check(dom_l: str, url_l: str, domains: tuple[str, ...]) -> bool:
    for d in domains:
        if d.endswith(".") and (dom_l.startswith(d) or f"://{d}" in url_l):
            return True
    return False


RE_TOKEN_CHUNK = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*|[\u4e00-\u9fff]+")


def tokenize_for_bm25(text: str) -> list[str]:
    """
    Hybrid CJK bigram + ASCII word tokenizer for sub-second Okapi BM25 search
    and document similarity analysis.
    """
    if not text:
        return []
    tokens: list[str] = []
    for match in RE_TOKEN_CHUNK.finditer(text):
        chunk = match.group(0)
        first_ch = chunk[0]
        if "\u4e00" <= first_ch <= "\u9fff":
            n = len(chunk)
            if n == 1:
                tokens.append(chunk)
            else:
                for i in range(n - 1):
                    tokens.append(chunk[i : i + 2])
        else:
            low = chunk.lower().strip("._-")
            if not low:
                continue
            tokens.append(low)
            # Also split dotted/hyphenated compound identifiers like v2.3 or clip-vault
            if any(sep in low for sep in (".", "-", "_")):
                for sub in re.split(r"[._-]+", low):
                    if len(sub) >= 2 and sub != low:
                        tokens.append(sub)
    return tokens


def distinctive_tokens(text: str, max_features: int = 400) -> Counter[str]:
    """Filter stopwords & trivial digits to build informative Jaccard/Cosine vectors."""
    raw = tokenize_for_bm25(text)
    counts: Counter[str] = Counter()
    for tok in raw:
        if "\u4e00" <= tok[0] <= "\u9fff":
            if len(tok) < 2 or tok in CJK_STOP_BIGRAMS:
                continue
            counts[tok] += 1
        else:
            if len(tok) < 2 or tok in ASCII_STOPWORDS or tok.isdigit():
                continue
            counts[tok] += 1
    if len(counts) > max_features:
        return Counter(dict(counts.most_common(max_features)))
    return counts


# ---------------------------------------------------------------------------
# Safe Offline HTML Parser (Strips <script>/<style> Completely)
# ---------------------------------------------------------------------------

class SafeOfflineHTMLParser(HTMLParser):
    IGNORE_TAGS = frozenset({
        "script", "style", "noscript", "template", "iframe", "object", "embed", "svg",
    })
    BLOCK_TAGS = frozenset({
        "p", "div", "section", "article", "header", "footer", "main", "aside",
        "li", "ul", "ol", "tr", "td", "th", "br", "hr", "blockquote", "pre",
        "h1", "h2", "h3", "h4", "h5", "h6", "dt", "dd",
    })

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._ignore_stack: list[str] = []
        self._in_title = False
        self._current_heading_level: int | None = None
        self._heading_buf: list[str] = []
        self.title_parts: list[str] = []
        self.h1_parts: list[str] = []
        self.outline: list[dict[str, Any]] = []
        self.links: list[tuple[str, str]] = []
        self._active_href: str | None = None
        self._anchor_buf: list[str] = []
        self.text_chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t in self.IGNORE_TAGS:
            self._ignore_stack.append(t)
            return
        if self._ignore_stack:
            return

        if t in self.BLOCK_TAGS:
            self.text_chunks.append("\n")

        if t == "title":
            self._in_title = True
        elif t in {"h1", "h2", "h3"}:
            self._current_heading_level = int(t[1])
            self._heading_buf = []
        elif t == "a":
            attr_map = {k.lower(): (v or "") for k, v in attrs if k}
            href = attr_map.get("href", "").strip()
            if href:
                self._active_href = href
                self._anchor_buf = []

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if self._ignore_stack or t in self.IGNORE_TAGS:
            return
        if t in self.BLOCK_TAGS:
            self.text_chunks.append("\n")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if self._ignore_stack:
            if t in self._ignore_stack:
                while self._ignore_stack:
                    popped = self._ignore_stack.pop()
                    if popped == t:
                        break
            return

        if t == "title":
            self._in_title = False
        elif t in {"h1", "h2", "h3"} and self._current_heading_level == int(t[1]):
            htext = re.sub(r"\s+", " ", "".join(self._heading_buf)).strip()
            if htext:
                if self._current_heading_level == 1:
                    self.h1_parts.append(htext)
                else:
                    self.outline.append({"level": self._current_heading_level, "text": htext})
            self._current_heading_level = None
            self._heading_buf = []
        elif t == "a" and self._active_href is not None:
            label = re.sub(r"\s+", " ", "".join(self._anchor_buf)).strip()
            self.links.append((label, self._active_href))
            self._active_href = None
            self._anchor_buf = []

        if t in self.BLOCK_TAGS:
            self.text_chunks.append("\n")

    def handle_data(self, data: str) -> None:
        if self._ignore_stack:
            return
        if self._in_title:
            self.title_parts.append(data)
            return
        if self._current_heading_level is not None:
            self._heading_buf.append(data)
        if self._active_href is not None:
            self._anchor_buf.append(data)
        self.text_chunks.append(data)

    def handle_comment(self, data: str) -> None:
        return


# ---------------------------------------------------------------------------
# SQLite Schema & Vault Storage
# ---------------------------------------------------------------------------

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS bookmarks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    guid TEXT NOT NULL,
    title TEXT NOT NULL,
    sanitized_url TEXT NOT NULL,
    normalized_url TEXT NOT NULL,
    domain TEXT NOT NULL,
    host TEXT NOT NULL,
    scheme TEXT NOT NULL,
    is_safe_http INTEGER NOT NULL DEFAULT 1,
    folder_path TEXT NOT NULL,
    added_at TEXT NOT NULL,
    tags_json TEXT NOT NULL,
    had_basic_auth INTEGER NOT NULL DEFAULT 0,
    stripped_tracking_count INTEGER NOT NULL DEFAULT 0,
    redacted_param_count INTEGER NOT NULL DEFAULT 0,
    unsafe_scheme INTEGER NOT NULL DEFAULT 0,
    is_duplicate INTEGER NOT NULL DEFAULT 0,
    dup_group_size INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_bookmarks_norm_url ON bookmarks(normalized_url);
CREATE INDEX IF NOT EXISTS idx_bookmarks_domain ON bookmarks(domain);

CREATE TABLE IF NOT EXISTS documents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rel_path TEXT NOT NULL UNIQUE,
    stem TEXT NOT NULL,
    ext TEXT NOT NULL,
    title TEXT NOT NULL,
    outline_json TEXT NOT NULL,
    excerpt TEXT NOT NULL,
    plain_text TEXT NOT NULL,
    char_count INTEGER NOT NULL,
    tags_json TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    is_orphan INTEGER NOT NULL DEFAULT 0,
    outlink_count INTEGER NOT NULL DEFAULT 0,
    inlink_count INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_documents_rel_path ON documents(rel_path);

CREATE TABLE IF NOT EXISTS doc_links (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    src_rel_path TEXT NOT NULL,
    dst_rel_path TEXT NOT NULL,
    link_type TEXT NOT NULL,
    anchor TEXT NOT NULL,
    UNIQUE(src_rel_path, dst_rel_path, link_type)
);

CREATE INDEX IF NOT EXISTS idx_doc_links_src ON doc_links(src_rel_path);
CREATE INDEX IF NOT EXISTS idx_doc_links_dst ON doc_links(dst_rel_path);

CREATE TABLE IF NOT EXISTS doc_similarities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    doc_a TEXT NOT NULL,
    doc_b TEXT NOT NULL,
    jaccard REAL NOT NULL,
    cosine REAL NOT NULL,
    shared_terms_json TEXT NOT NULL,
    UNIQUE(doc_a, doc_b)
);

CREATE TABLE IF NOT EXISTS search_items (
    doc_key TEXT PRIMARY KEY,
    item_type TEXT NOT NULL,
    item_ref TEXT NOT NULL,
    title TEXT NOT NULL,
    subtitle TEXT NOT NULL,
    snippet_source TEXT NOT NULL,
    tags_json TEXT NOT NULL,
    dl REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS search_postings (
    term TEXT NOT NULL,
    doc_key TEXT NOT NULL,
    tf REAL NOT NULL,
    PRIMARY KEY (term, doc_key)
);

CREATE INDEX IF NOT EXISTS idx_search_postings_term ON search_postings(term);
"""


def open_vault_db(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.executescript(SCHEMA_SQL)
    return conn


def _rebuild_search_index_for_type(
    conn: sqlite3.Connection,
    item_type: str,
    records: list[dict[str, Any]],
) -> None:
    """
    Index records of `item_type` ('bookmark' or 'doc') into Okapi BM25 tables
    with field weights: title=3.5, meta/tags/outline=2.0, body/url=1.0.
    """
    existing_keys = [
        row["doc_key"]
        for row in conn.execute(
            "SELECT doc_key FROM search_items WHERE item_type = ?",
            (item_type,),
        ).fetchall()
    ]
    if existing_keys:
        conn.executemany(
            "DELETE FROM search_postings WHERE doc_key = ?",
            [(k,) for k in existing_keys],
        )
        conn.execute("DELETE FROM search_items WHERE item_type = ?", (item_type,))

    item_rows: list[tuple[Any, ...]] = []
    posting_rows: list[tuple[str, str, float]] = []

    for rec in records:
        doc_key = rec["doc_key"]
        title_tokens = tokenize_for_bm25(rec.get("title", ""))
        meta_tokens = tokenize_for_bm25(rec.get("meta_text", ""))
        body_tokens = tokenize_for_bm25(rec.get("body_text", ""))

        tf_map: Counter[str] = Counter()
        for t in title_tokens:
            tf_map[t] += 3.5
        for t in meta_tokens:
            tf_map[t] += 2.0
        for t in body_tokens:
            tf_map[t] += 1.0

        dl = float(sum(tf_map.values())) or 1.0
        item_rows.append((
            doc_key,
            item_type,
            rec["item_ref"],
            rec["title"],
            rec.get("subtitle", ""),
            rec.get("snippet_source", "")[:2000],
            json.dumps(rec.get("tags", []), ensure_ascii=False),
            dl,
        ))
        for term, weighted_tf in tf_map.items():
            posting_rows.append((term, doc_key, round(weighted_tf, 3)))

    conn.executemany(
        """
        INSERT OR REPLACE INTO search_items
            (doc_key, item_type, item_ref, title, subtitle, snippet_source, tags_json, dl)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        item_rows,
    )
    conn.executemany(
        "INSERT OR REPLACE INTO search_postings (term, doc_key, tf) VALUES (?, ?, ?)",
        posting_rows,
    )


# ---------------------------------------------------------------------------
# Feature 1: Chromium / Edge Bookmarks Read-Only Import & Smart Cleaning
# ---------------------------------------------------------------------------

def webkit_timestamp_to_iso(raw_ts: Any) -> str:
    if raw_ts is None:
        return ""
    try:
        val = int(str(raw_ts).strip())
    except (ValueError, TypeError):
        return ""
    if val <= 0:
        return ""
    try:
        if val > 10_000_000_000_000:
            epoch_sec = (val / 1_000_000.0) - WEBKIT_EPOCH_OFFSET_SECONDS
        elif val > 10_000_000_000:
            epoch_sec = val / 1_000.0
        else:
            epoch_sec = float(val)
        if epoch_sec < 0 or epoch_sec > 4_102_444_800:  # 1970..2100 sanity range
            return ""
        dt = datetime.fromtimestamp(epoch_sec, tz=timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return ""


def discover_browser_bookmarks_readonly() -> list[tuple[str, Path]]:
    """Auto-locate local Edge / Chrome / Brave Bookmarks files across OSes without writing or locking."""
    search_roots: list[tuple[str, Path]] = []
    home = Path.home()

    # Windows (%LOCALAPPDATA%)
    local_app_data = os.environ.get("LOCALAPPDATA", "")
    if local_app_data:
        base = Path(os.path.realpath(local_app_data))
        search_roots.extend([
            ("Microsoft Edge", base / "Microsoft" / "Edge" / "User Data"),
            ("Google Chrome", base / "Google" / "Chrome" / "User Data"),
            ("Brave Browser", base / "BraveSoftware" / "Brave-Browser" / "User Data"),
        ])

    # macOS (~/Library/Application Support)
    mac_support = home / "Library" / "Application Support"
    if mac_support.is_dir():
        search_roots.extend([
            ("Microsoft Edge", mac_support / "Microsoft Edge"),
            ("Google Chrome", mac_support / "Google" / "Chrome"),
            ("Brave Browser", mac_support / "BraveSoftware" / "Brave-Browser"),
        ])

    # Linux (~/.config)
    linux_config = Path(os.environ.get("XDG_CONFIG_HOME") or (home / ".config"))
    if linux_config.is_dir():
        search_roots.extend([
            ("Microsoft Edge", linux_config / "microsoft-edge"),
            ("Google Chrome", linux_config / "google-chrome"),
            ("Brave Browser", linux_config / "BraveSoftware" / "Brave-Browser"),
        ])

    seen: set[str] = set()
    candidates: list[tuple[str, Path]] = []
    for label, user_data_dir in search_roots:
        if not user_data_dir.is_dir():
            continue
        default_bm = user_data_dir / "Default" / "Bookmarks"
        if default_bm.is_file():
            real_p = Path(os.path.realpath(default_bm))
            key = os.path.normcase(str(real_p))
            if key not in seen:
                seen.add(key)
                candidates.append((f"{label} (Default)", real_p))
        try:
            for sub in sorted(user_data_dir.iterdir()):
                if sub.is_dir() and sub.name.lower().startswith("profile "):
                    p_bm = sub / "Bookmarks"
                    if p_bm.is_file():
                        real_p = Path(os.path.realpath(p_bm))
                        key = os.path.normcase(str(real_p))
                        if key not in seen:
                            seen.add(key)
                            candidates.append((f"{label} ({sub.name})", real_p))
        except OSError:
            continue
    return candidates


ROOT_DISPLAY_NAMES = {
    "bookmark_bar": "收藏夹栏",
    "other": "其他收藏夹",
    "synced": "同步收藏夹",
    "workspaces_v2": "工作区",
}


def import_bookmarks(
    conn: sqlite3.Connection,
    bookmarks_path: Path | None = None,
    source_label: str | None = None,
) -> dict[str, Any]:
    t0 = time.perf_counter()

    if bookmarks_path is None:
        found = discover_browser_bookmarks_readonly()
        if not found:
            raise FileNotFoundError(
                "未自动检测到本机 Chrome/Edge/Brave Bookmarks 文件，请通过 --bookmarks-file 或 --path 指定。"
            )
        source_label, bookmarks_path = found[0]
    else:
        bookmarks_path = Path(os.path.realpath(bookmarks_path))
        if not bookmarks_path.is_file():
            raise FileNotFoundError("指定的 Bookmarks 文件不存在或不可读。")
        if source_label is None:
            source_label = f"<bookmarks>/{bookmarks_path.name}"

    # Strictly read-only open
    with open(bookmarks_path, "r", encoding="utf-8", errors="replace") as fh:
        payload = json.load(fh)

    if not isinstance(payload, dict) or "roots" not in payload or not isinstance(payload["roots"], dict):
        raise ValueError("无效的 Chromium/Edge Bookmarks JSON 结构（缺少 roots 对象）。")

    extracted: list[dict[str, Any]] = []
    folder_paths: set[str] = set()

    def _walk_node(node: Any, parent_folder: str) -> None:
        if not isinstance(node, dict):
            return
        ntype = node.get("type", "")
        raw_name = str(node.get("name", "") or "").strip()
        safe_name = redact_sensitive_text(raw_name)

        if ntype == "url" or ("url" in node and "children" not in node):
            raw_url = str(node.get("url", "") or "").strip()
            if not raw_url:
                return
            cleaned = sanitize_url(raw_url)
            title = safe_name or cleaned.domain or "未命名书签"
            added_iso = webkit_timestamp_to_iso(node.get("date_added"))
            tags = classify_themes(
                domain=cleaned.domain,
                url=cleaned.sanitized_url,
                title=title,
                folder_or_outline=parent_folder,
            )
            guid = str(node.get("guid") or node.get("id") or hashlib.sha1(
                f"{parent_folder}|{title}|{cleaned.sanitized_url}".encode("utf-8")
            ).hexdigest()[:16])
            extracted.append({
                "guid": redact_sensitive_text(guid),
                "title": title,
                "sanitized_url": cleaned.sanitized_url,
                "normalized_url": cleaned.normalized_url,
                "domain": cleaned.domain,
                "host": cleaned.host,
                "scheme": cleaned.scheme,
                "is_safe_http": int(cleaned.is_safe_http),
                "folder_path": parent_folder or "未分组",
                "added_at": added_iso,
                "tags": tags,
                "had_basic_auth": int(cleaned.had_basic_auth),
                "stripped_tracking_count": cleaned.stripped_tracking_count,
                "redacted_param_count": cleaned.redacted_param_count,
                "unsafe_scheme": int(cleaned.unsafe_scheme),
            })
        elif ntype == "folder" or isinstance(node.get("children"), list):
            next_folder = f"{parent_folder}/{safe_name}".strip("/") if safe_name else parent_folder
            if next_folder:
                folder_paths.add(next_folder)
            for child in node.get("children", []):
                _walk_node(child, next_folder)

    for root_key, root_node in payload["roots"].items():
        if not isinstance(root_node, dict):
            continue
        root_title = redact_sensitive_text(str(root_node.get("name", "") or "").strip())
        if not root_title:
            root_title = ROOT_DISPLAY_NAMES.get(root_key, redact_sensitive_text(root_key))
        folder_paths.add(root_title)
        for child in root_node.get("children", []):
            _walk_node(child, root_title)

    # Deduplication grouping by exact normalized URL
    groups_by_norm: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in extracted:
        groups_by_norm[item["normalized_url"]].append(item)

    duplicate_groups: list[dict[str, Any]] = []
    redundant_count = 0
    for norm_url, members in sorted(groups_by_norm.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        gsize = len(members)
        is_dup = 1 if gsize > 1 else 0
        for m in members:
            m["is_duplicate"] = is_dup
            m["dup_group_size"] = gsize
        if gsize > 1:
            redundant_count += gsize - 1
            duplicate_groups.append({
                "normalized_url": norm_url,
                "domain": members[0]["domain"],
                "count": gsize,
                "folders": sorted({m["folder_path"] for m in members}),
                "items": [
                    {
                        "title": m["title"],
                        "folder_path": m["folder_path"],
                        "sanitized_url": m["sanitized_url"],
                        "added_at": m["added_at"],
                    }
                    for m in members
                ],
            })

    # Persist snapshot to SQLite
    conn.execute("DELETE FROM bookmarks")
    conn.executemany(
        """
        INSERT INTO bookmarks (
            guid, title, sanitized_url, normalized_url, domain, host, scheme,
            is_safe_http, folder_path, added_at, tags_json, had_basic_auth,
            stripped_tracking_count, redacted_param_count, unsafe_scheme,
            is_duplicate, dup_group_size
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (
                m["guid"], m["title"], m["sanitized_url"], m["normalized_url"],
                m["domain"], m["host"], m["scheme"], m["is_safe_http"],
                m["folder_path"], m["added_at"], json.dumps(m["tags"], ensure_ascii=False),
                m["had_basic_auth"], m["stripped_tracking_count"],
                m["redacted_param_count"], m["unsafe_scheme"],
                m["is_duplicate"], m["dup_group_size"],
            )
            for m in extracted
        ],
    )

    # Build BM25 index entries for bookmarks
    bm_search_records = []
    for idx, m in enumerate(extracted, start=1):
        bm_search_records.append({
            "doc_key": f"bm:{idx}",
            "item_ref": m["sanitized_url"],
            "title": m["title"],
            "subtitle": f"{m['folder_path']} · {m['domain']}",
            "meta_text": f"{m['folder_path']} {' '.join(m['tags'])} {m['domain']}",
            "body_text": f"{m['sanitized_url']} {m['host']}",
            "snippet_source": f"[{m['folder_path']}] {m['title']} — {m['sanitized_url']}",
            "tags": m["tags"],
        })
    _rebuild_search_index_for_type(conn, "bookmark", bm_search_records)

    domain_counts = Counter(m["domain"] for m in extracted)
    tag_counts: Counter[str] = Counter()
    for m in extracted:
        for t in m["tags"]:
            tag_counts[t] += 1

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    report = {
        "source_label": redact_sensitive_text(source_label),
        "total_bookmarks": len(extracted),
        "total_folders": len(folder_paths),
        "unique_urls": len(groups_by_norm),
        "duplicate_groups_count": len(duplicate_groups),
        "redundant_bookmarks_count": redundant_count,
        "sanitization": {
            "basic_auth_stripped": sum(m["had_basic_auth"] for m in extracted),
            "tracking_params_stripped": sum(m["stripped_tracking_count"] for m in extracted),
            "sensitive_params_redacted": sum(m["redacted_param_count"] for m in extracted),
            "unsafe_schemes_blocked": sum(m["unsafe_scheme"] for m in extracted),
            "plain_http_non_local": sum(
                1
                for m in extracted
                if m["scheme"] == "http"
                and "本地服务" not in m["tags"]
            ),
        },
        "top_domains": [
            {"domain": dom, "count": cnt}
            for dom, cnt in domain_counts.most_common(15)
        ],
        "theme_distribution": dict(tag_counts.most_common()),
        "duplicate_groups": duplicate_groups,
        "elapsed_ms": elapsed_ms,
    }

    conn.execute(
        "INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)",
        ("bookmarks_report", json.dumps(report, ensure_ascii=False)),
    )
    conn.commit()
    return report


# ---------------------------------------------------------------------------
# Feature 2: Markdown / HTML Offline Knowledge Ingestion & Backlink Graph
# ---------------------------------------------------------------------------

def _is_reparse_or_symlink(entry: os.DirEntry[str]) -> bool:
    try:
        if entry.is_symlink():
            return True
        st = entry.stat(follow_symlinks=False)
        file_attrs = getattr(st, "st_file_attributes", 0)
        if file_attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400):
            return True
    except OSError:
        return True
    return False


def _is_sensitive_filename(filename: str) -> bool:
    low = filename.lower()
    if ".bak" in low:
        return True
    return any(pat.search(filename) for pat in SENSITIVE_FILENAME_PATTERNS)


RE_FRONTMATTER = re.compile(r"\A---\r?\n(.*?)\r?\n---\r?\n", re.DOTALL)
RE_FENCED_CODE = re.compile(r"^(?:```|~~~)", re.MULTILINE)
RE_WIKILINK = re.compile(r"\[\[([^\[\]\r\n]+)\]\]")
RE_MD_LINK = re.compile(r"(?<!!)\[([^\[\]\r\n]*)\]\(([^()\r\n]+)\)")
RE_FILENAME_MENTION = re.compile(r"(?<![A-Za-z0-9_/\\])([A-Za-z0-9_\u4e00-\u9fff][A-Za-z0-9_\u4e00-\u9fff.-]{1,80}\.(?:md|markdown|html|htm))(?![A-Za-z0-9_])", re.IGNORECASE)
RE_CORE_ASCII_ENTITY = re.compile(
    r"(?<![A-Za-z0-9_])(?:[A-Z][a-z0-9]+[A-Z][A-Za-z0-9]*|[A-Z]{2,}[A-Za-z0-9_-]{2,}|[a-zA-Z]{3,}[0-9][a-zA-Z0-9._-]*|[a-z]{4,}-[a-z0-9-]{3,})(?![A-Za-z0-9_])"
)


def _parse_markdown_or_text(raw_text: str, fallback_stem: str) -> dict[str, Any]:
    body = raw_text
    fm_title = ""
    fm_tags: list[str] = []

    m_fm = RE_FRONTMATTER.match(body)
    if m_fm:
        fm_block = m_fm.group(1)
        body = body[m_fm.end() :]
        for line in fm_block.splitlines():
            if ":" not in line:
                continue
            k, _, v = line.partition(":")
            kl = k.strip().lower()
            vv = v.strip().strip("'\"")
            if kl == "title" and vv:
                fm_title = vv
            elif kl == "tags" and vv:
                cleaned_v = vv.strip("[]")
                fm_tags.extend(t.strip().strip("'\"") for t in cleaned_v.split(",") if t.strip())

    h1_title = ""
    outline: list[dict[str, Any]] = []
    wikilinks: list[str] = []
    md_links: list[tuple[str, str]] = []
    clean_lines: list[str] = []

    in_fence = False
    fence_marker = ""
    for line in body.splitlines():
        stripped = line.strip()
        if stripped.startswith(("```", "~~~")):
            marker = stripped[:3]
            if not in_fence:
                in_fence = True
                fence_marker = marker
            elif stripped.startswith(fence_marker):
                in_fence = False
                fence_marker = ""
            continue

        if not in_fence:
            m_head = re.match(r"^(#{1,3})\s+(.+?)\s*#*$", stripped)
            if m_head:
                lvl = len(m_head.group(1))
                htext = redact_sensitive_text(m_head.group(2).strip())
                if lvl == 1 and not h1_title:
                    h1_title = htext
                elif lvl in (2, 3) and htext:
                    outline.append({"level": lvl, "text": htext})

            for wm in RE_WIKILINK.finditer(line):
                wikilinks.append(wm.group(1).strip())
            for mm in RE_MD_LINK.finditer(line):
                md_links.append((mm.group(1).strip(), mm.group(2).strip()))

        clean_lines.append(line)

    plain = "\n".join(clean_lines)
    # Strip HTML comments and convert markdown link syntax to readable text
    plain = re.sub(r"<!--.*?-->", " ", plain, flags=re.DOTALL)
    plain = RE_WIKILINK.sub(lambda m: m.group(1).split("|")[-1].split("#")[0], plain)
    plain = RE_MD_LINK.sub(lambda m: m.group(1) or m.group(2), plain)
    plain = re.sub(r"[#*_`>]+", " ", plain)
    plain = redact_sensitive_text(plain)
    plain = plain.replace("~", " ")
    plain_collapsed = re.sub(r"\s+", " ", plain).strip()

    raw_title = fm_title or h1_title or fallback_stem
    title = redact_sensitive_text(raw_title).strip() or redact_sensitive_text(fallback_stem)

    return {
        "title": title,
        "outline": outline,
        "plain_text": plain_collapsed,
        "wikilinks": wikilinks,
        "md_links": md_links,
        "frontmatter_tags": [redact_sensitive_text(t) for t in fm_tags if t],
    }


def _parse_offline_html(raw_html: str, fallback_stem: str) -> dict[str, Any]:
    parser = SafeOfflineHTMLParser()
    parser.feed(raw_html)
    parser.close()

    doc_title = re.sub(r"\s+", " ", "".join(parser.title_parts)).strip()
    if not doc_title and parser.h1_parts:
        doc_title = parser.h1_parts[0]
    if not doc_title:
        doc_title = fallback_stem

    title = redact_sensitive_text(doc_title).strip() or redact_sensitive_text(fallback_stem)
    outline = [
        {"level": item["level"], "text": redact_sensitive_text(item["text"])}
        for item in parser.outline
        if item.get("text")
    ]
    raw_plain = "".join(parser.text_chunks)
    wikilinks = [m.group(1).strip() for m in RE_WIKILINK.finditer(raw_plain)]
    plain = redact_sensitive_text(raw_plain)
    plain_collapsed = re.sub(r"\s+", " ", plain).strip()

    return {
        "title": title,
        "outline": outline,
        "plain_text": plain_collapsed,
        "wikilinks": wikilinks,
        "md_links": parser.links,
        "frontmatter_tags": [],
    }


def _normalize_lookup_key(s: str) -> str:
    return re.sub(r"[\s_-]+", "", s.strip().lower())


def ingest_docs(
    conn: sqlite3.Connection,
    docs_dir: Path,
    jaccard_threshold: float = 0.32,
    cosine_threshold: float = 0.55,
    source_label: str = "<workspace>/docs",
) -> dict[str, Any]:
    t0 = time.perf_counter()
    root = Path(docs_dir)
    if not root.is_dir():
        raise FileNotFoundError("指定的文档目录不存在或不可读。")

    skipped_symlinks = 0
    skipped_sensitive = 0
    raw_docs: list[dict[str, Any]] = []

    def _scan_dir(current: Path, rel_prefix: str) -> None:
        nonlocal skipped_symlinks, skipped_sensitive
        try:
            entries = sorted(os.scandir(current), key=lambda e: e.name.lower())
        except OSError:
            return

        for entry in entries:
            if _is_reparse_or_symlink(entry):
                skipped_symlinks += 1
                continue
            name = entry.name
            if entry.is_dir(follow_symlinks=False):
                if name in SKIP_DIR_NAMES or name.startswith("."):
                    continue
                next_rel = f"{rel_prefix}/{name}".strip("/")
                _scan_dir(Path(entry.path), next_rel)
            elif entry.is_file(follow_symlinks=False):
                if _is_sensitive_filename(name):
                    skipped_sensitive += 1
                    continue
                ext = Path(name).suffix.lower()
                if ext not in SUPPORTED_DOC_EXTENSIONS:
                    continue
                rel_path = f"{rel_prefix}/{name}".strip("/")
                safe_rel_path = redact_sensitive_text(rel_path)
                try:
                    raw_bytes = Path(entry.path).read_bytes()
                except OSError:
                    continue
                file_sha256 = hashlib.sha256(raw_bytes).hexdigest()
                text_content = raw_bytes.decode("utf-8", errors="replace")
                stem = Path(name).stem

                if ext in {".html", ".htm"}:
                    parsed = _parse_offline_html(text_content, stem)
                else:
                    parsed = _parse_markdown_or_text(text_content, stem)

                outline_text = " ".join(h["text"] for h in parsed["outline"])
                auto_tags = classify_themes(
                    domain="",
                    url=safe_rel_path,
                    title=parsed["title"],
                    folder_or_outline=f"{rel_prefix} {outline_text}",
                    body_sample=parsed["plain_text"],
                    max_tags=3,
                )
                merged_tags: list[str] = []
                for t in parsed["frontmatter_tags"] + auto_tags:
                    if t and t not in merged_tags:
                        merged_tags.append(t)

                excerpt = parsed["plain_text"][:360]
                if len(parsed["plain_text"]) > 360:
                    excerpt += "…"

                raw_docs.append({
                    "rel_path": safe_rel_path,
                    "stem": redact_sensitive_text(stem),
                    "ext": ext,
                    "title": parsed["title"],
                    "outline": parsed["outline"],
                    "excerpt": excerpt,
                    "plain_text": parsed["plain_text"],
                    "char_count": len(parsed["plain_text"]),
                    "tags": merged_tags[:5],
                    "sha256": file_sha256,
                    "raw_wikilinks": parsed["wikilinks"],
                    "raw_md_links": parsed["md_links"],
                })

    _scan_dir(root, "")

    # Build lookup indexes for cross-document link resolution
    by_rel_lower: dict[str, str] = {}
    by_rel_no_ext: dict[str, str] = {}
    by_filename: dict[str, list[str]] = defaultdict(list)
    by_stem_norm: dict[str, list[str]] = defaultdict(list)
    by_title_norm: dict[str, list[str]] = defaultdict(list)

    for d in raw_docs:
        rp = d["rel_path"]
        rpl = rp.lower()
        by_rel_lower[rpl] = rp
        no_ext = posixpath.splitext(rpl)[0]
        by_rel_no_ext[no_ext] = rp
        fname = posixpath.basename(rpl)
        by_filename[fname].append(rp)
        sn = _normalize_lookup_key(d["stem"])
        if sn:
            by_stem_norm[sn].append(rp)
        tn = _normalize_lookup_key(d["title"])
        if tn:
            by_title_norm[tn].append(rp)

    def _pick_unique_or_closest(candidates: list[str], src_dir: str) -> str | None:
        if not candidates:
            return None
        if len(candidates) == 1:
            return candidates[0]
        for c in candidates:
            if posixpath.dirname(c).lower() == src_dir.lower():
                return c
        return candidates[0]

    def _resolve_target(raw_target: str, src_rel_path: str) -> str | None:
        t = raw_target.strip()
        if not t:
            return None
        # Strip WikiLink alias and heading anchor
        t = t.split("|", 1)[0].split("#", 1)[0].split("?", 1)[0].strip()
        if not t:
            return None
        tl = t.lower().replace("\\", "/")
        if tl.startswith(("http://", "https://", "mailto:", "javascript:", "data:", "tel:")):
            return None

        src_dir = posixpath.dirname(src_rel_path)
        joined = posixpath.normpath(posixpath.join(src_dir, tl)) if src_dir else posixpath.normpath(tl)
        joined = joined.lstrip("./")

        if joined in by_rel_lower:
            return by_rel_lower[joined]
        if joined in by_rel_no_ext:
            return by_rel_no_ext[joined]
        if tl in by_rel_lower:
            return by_rel_lower[tl]
        if tl in by_rel_no_ext:
            return by_rel_no_ext[tl]

        base = posixpath.basename(tl)
        if base in by_filename:
            return _pick_unique_or_closest(by_filename[base], src_dir)

        norm_key = _normalize_lookup_key(posixpath.splitext(base)[0] or base)
        if norm_key in by_stem_norm:
            return _pick_unique_or_closest(by_stem_norm[norm_key], src_dir)
        if norm_key in by_title_norm:
            return _pick_unique_or_closest(by_title_norm[norm_key], src_dir)
        return None

    edges: dict[tuple[str, str, str], str] = {}
    directed_pairs: set[tuple[str, str]] = set()

    def _add_edge(src: str, dst: str, ltype: str, anchor: str) -> None:
        if not dst or src == dst:
            return
        key = (src, dst, ltype)
        if key not in edges:
            edges[key] = redact_sensitive_text(anchor)[:120]
        directed_pairs.add((src, dst))

    # 1) Explicit WikiLinks, relative MD/HTML links, and filename mentions
    for d in raw_docs:
        src = d["rel_path"]
        for wl in d["raw_wikilinks"]:
            dst = _resolve_target(wl, src)
            if dst:
                _add_edge(src, dst, "wikilink", wl)

        for label, href in d["raw_md_links"]:
            dst = _resolve_target(href, src)
            if dst:
                _add_edge(src, dst, "md_link", label or href)

        for fm in RE_FILENAME_MENTION.finditer(d["plain_text"]):
            fname = fm.group(1)
            dst = _resolve_target(fname, src)
            if dst:
                _add_edge(src, dst, "filename_ref", fname)

    # 2) Distinct title mentions across documents
    distinct_title_targets: list[tuple[str, str, str]] = []
    for d in raw_docs:
        t_clean = d["title"].strip()
        t_low = t_clean.lower()
        if t_low in GENERIC_DOC_TITLES or _normalize_lookup_key(t_low) in GENERIC_DOC_TITLES:
            continue
        # Require meaningful length so short words don't create noisy edges
        has_cjk = any("\u4e00" <= ch <= "\u9fff" for ch in t_clean)
        if (has_cjk and len(t_clean) >= 4) or (not has_cjk and len(t_clean) >= 6):
            if len(by_title_norm.get(_normalize_lookup_key(t_clean), [])) == 1:
                distinct_title_targets.append((d["rel_path"], t_clean, t_low))

    for d in raw_docs:
        src = d["rel_path"]
        body_low = d["plain_text"].lower()
        for dst_rp, orig_title, title_low in distinct_title_targets:
            if dst_rp == src or (src, dst_rp) in directed_pairs:
                continue
            if title_low in body_low:
                _add_edge(src, dst_rp, "title_mention", orig_title)

    # 3) High-specificity Core-Term Co-occurrence (title/heading entities + CamelCase/technical IDs)
    num_docs = len(raw_docs)
    if num_docs >= 4:
        doc_core_entities: dict[str, set[str]] = {}
        entity_df: Counter[str] = Counter()
        for d in raw_docs:
            header_zone = f"{d['title']} " + " ".join(h["text"] for h in d["outline"][:15])
            entities: set[str] = set()
            for m in RE_CORE_ASCII_ENTITY.finditer(header_zone + " " + d["plain_text"][:4000]):
                ent = m.group(0).lower()
                if ent not in ASCII_STOPWORDS and len(ent) >= 4:
                    entities.add(ent)
            # Extract 3..6 char CJK technical phrases from title & H2/H3 headings
            for cjk_run in re.findall(r"[\u4e00-\u9fff]{3,6}", header_zone):
                if cjk_run not in GENERIC_DOC_TITLES:
                    entities.add(cjk_run)
            doc_core_entities[d["rel_path"]] = entities
            for e in entities:
                entity_df[e] += 1

        if num_docs <= 10:
            max_entity_df = max(2, num_docs - 1)
        else:
            max_entity_df = max(3, int(num_docs * 0.30))
        rare_entities = {e for e, df in entity_df.items() if 2 <= df <= max_entity_df}

        filtered_entities = {
            rp: (ents & rare_entities)
            for rp, ents in doc_core_entities.items()
        }
        for i in range(num_docs):
            rp_a = raw_docs[i]["rel_path"]
            ents_a = filtered_entities[rp_a]
            if len(ents_a) < 3:
                continue
            candidates_co: list[tuple[int, str, list[str]]] = []
            for j in range(num_docs):
                if i == j:
                    continue
                rp_b = raw_docs[j]["rel_path"]
                if (rp_a, rp_b) in directed_pairs or (rp_b, rp_a) in directed_pairs:
                    continue
                shared = sorted(ents_a & filtered_entities[rp_b])
                if len(shared) >= 3:
                    candidates_co.append((len(shared), rp_b, shared[:5]))
            candidates_co.sort(key=lambda x: (-x[0], x[1]))
            for _, rp_b, top_shared in candidates_co[:2]:
                anchor = ", ".join(top_shared)
                _add_edge(rp_a, rp_b, "core_term", anchor)
                _add_edge(rp_b, rp_a, "core_term", anchor)

    # Compute outlink / inlink counts and orphan status
    out_map: dict[str, set[str]] = defaultdict(set)
    in_map: dict[str, set[str]] = defaultdict(set)
    for (src, dst, _), _ in edges.items():
        out_map[src].add(dst)
        in_map[dst].add(src)

    orphan_docs: list[str] = []
    for d in raw_docs:
        rp = d["rel_path"]
        out_c = len(out_map.get(rp, set()))
        in_c = len(in_map.get(rp, set()))
        d["outlink_count"] = out_c
        d["inlink_count"] = in_c
        d["is_orphan"] = 1 if (out_c == 0 and in_c == 0) else 0
        if d["is_orphan"]:
            orphan_docs.append(rp)

    # 4) Pairwise Jaccard & TF-IDF Cosine Similarity Detection
    doc_features: list[Counter[str]] = []
    global_df: Counter[str] = Counter()
    for d in raw_docs:
        sample_text = f"{d['title']} " + " ".join(h["text"] for h in d["outline"]) + " " + d["plain_text"][:25000]
        feats = distinctive_tokens(sample_text, max_features=350)
        doc_features.append(feats)
        for term in feats:
            global_df[term] += 1

    tfidf_vecs: list[tuple[dict[str, float], float, set[str]]] = []
    total_n = max(1, len(raw_docs))
    for feats in doc_features:
        vec: dict[str, float] = {}
        norm_sq = 0.0
        for term, tf in feats.items():
            idf = math.log(1.0 + (total_n - global_df[term] + 0.5) / (global_df[term] + 0.5))
            w = (1.0 + math.log(tf)) * max(0.05, idf)
            vec[term] = w
            norm_sq += w * w
        tfidf_vecs.append((vec, math.sqrt(norm_sq) or 1.0, set(feats.keys())))

    similar_pairs: list[dict[str, Any]] = []
    for i in range(len(raw_docs)):
        vec_a, norm_a, set_a = tfidf_vecs[i]
        if not set_a:
            continue
        for j in range(i + 1, len(raw_docs)):
            vec_b, norm_b, set_b = tfidf_vecs[j]
            if not set_b:
                continue
            inter = set_a & set_b
            if not inter:
                continue
            union_len = len(set_a) + len(set_b) - len(inter)
            jaccard = len(inter) / union_len if union_len else 0.0
            dot = sum(vec_a[t] * vec_b[t] for t in inter)
            cosine = dot / (norm_a * norm_b)
            if jaccard >= jaccard_threshold or cosine >= cosine_threshold:
                top_terms = sorted(inter, key=lambda t: -(vec_a[t] + vec_b[t]))[:8]
                similar_pairs.append({
                    "doc_a": raw_docs[i]["rel_path"],
                    "doc_b": raw_docs[j]["rel_path"],
                    "jaccard": round(jaccard, 4),
                    "cosine": round(cosine, 4),
                    "shared_terms": top_terms,
                })

    similar_pairs.sort(key=lambda x: (-(x["cosine"] + x["jaccard"]), x["doc_a"], x["doc_b"]))

    # Persist to SQLite
    conn.execute("DELETE FROM documents")
    conn.execute("DELETE FROM doc_links")
    conn.execute("DELETE FROM doc_similarities")

    conn.executemany(
        """
        INSERT INTO documents (
            rel_path, stem, ext, title, outline_json, excerpt, plain_text,
            char_count, tags_json, sha256, is_orphan, outlink_count, inlink_count
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (
                d["rel_path"],
                d["stem"],
                d["ext"],
                d["title"],
                json.dumps(d["outline"], ensure_ascii=False),
                d["excerpt"],
                d["plain_text"][:150000],
                d["char_count"],
                json.dumps(d["tags"], ensure_ascii=False),
                d["sha256"],
                d["is_orphan"],
                d["outlink_count"],
                d["inlink_count"],
            )
            for d in raw_docs
        ],
    )

    conn.executemany(
        "INSERT OR IGNORE INTO doc_links (src_rel_path, dst_rel_path, link_type, anchor) VALUES (?, ?, ?, ?)",
        [(src, dst, ltype, anchor) for (src, dst, ltype), anchor in edges.items()],
    )

    conn.executemany(
        """
        INSERT OR REPLACE INTO doc_similarities (doc_a, doc_b, jaccard, cosine, shared_terms_json)
        VALUES (?, ?, ?, ?, ?)
        """,
        [
            (
                p["doc_a"],
                p["doc_b"],
                p["jaccard"],
                p["cosine"],
                json.dumps(p["shared_terms"], ensure_ascii=False),
            )
            for p in similar_pairs
        ],
    )

    # Build BM25 index entries for documents
    doc_search_records = []
    for d in raw_docs:
        outline_str = " · ".join(h["text"] for h in d["outline"][:20])
        doc_search_records.append({
            "doc_key": f"doc:{d['rel_path']}",
            "item_ref": d["rel_path"],
            "title": d["title"],
            "subtitle": f"{d['rel_path']} ({d['ext']})",
            "meta_text": f"{d['rel_path']} {' '.join(d['tags'])} {outline_str}",
            "body_text": d["plain_text"][:60000],
            "snippet_source": d["plain_text"][:2000] or d["title"],
            "tags": d["tags"],
        })
    _rebuild_search_index_for_type(conn, "doc", doc_search_records)

    link_type_counts = Counter(ltype for (_, _, ltype) in edges.keys())
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    report = {
        "source_label": redact_sensitive_text(source_label),
        "total_docs": len(raw_docs),
        "by_extension": dict(Counter(d["ext"] for d in raw_docs)),
        "skipped_symlinks_or_reparse": skipped_symlinks,
        "skipped_sensitive_or_backup": skipped_sensitive,
        "total_links": len(edges),
        "links_by_type": dict(link_type_counts),
        "orphan_docs_count": len(orphan_docs),
        "orphan_docs": orphan_docs,
        "similar_pairs_count": len(similar_pairs),
        "similar_pairs": similar_pairs[:30],
        "elapsed_ms": elapsed_ms,
    }
    conn.execute(
        "INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)",
        ("docs_report", json.dumps(report, ensure_ascii=False)),
    )
    conn.commit()
    return report


# ---------------------------------------------------------------------------
# Unified CJK Bigram + ASCII Okapi BM25 Search Engine
# ---------------------------------------------------------------------------

def _build_snippet(source: str, query: str, max_len: int = 160) -> str:
    if not source:
        return ""
    q_clean = query.strip()
    low_src = source.lower()
    pos = low_src.find(q_clean.lower())
    if pos < 0:
        for tok in tokenize_for_bm25(q_clean):
            pos = low_src.find(tok.lower())
            if pos >= 0:
                break
    if pos < 0:
        snippet = source[:max_len]
        return snippet + ("…" if len(source) > max_len else "")
    start = max(0, pos - 40)
    end = min(len(source), start + max_len)
    prefix = "…" if start > 0 else ""
    suffix = "…" if end < len(source) else ""
    return f"{prefix}{source[start:end]}{suffix}"


def search_vault(
    conn: sqlite3.Connection,
    query: str,
    item_type: str = "all",
    limit: int = 10,
    k1: float = 1.5,
    b: float = 0.75,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    q_raw = (query or "").strip()
    if not q_raw:
        raise ValueError("检索关键词不能为空。")

    q_tokens = tokenize_for_bm25(q_raw)
    if not q_tokens:
        return {"query": redact_sensitive_text(q_raw), "total_hits": 0, "elapsed_ms": 0.0, "results": []}

    row_stats = conn.execute("SELECT COUNT(*) AS n, COALESCE(AVG(dl), 1.0) AS avgdl FROM search_items").fetchone()
    total_n = int(row_stats["n"]) if row_stats else 0
    avgdl = float(row_stats["avgdl"]) if (row_stats and row_stats["avgdl"]) else 1.0
    if total_n == 0:
        return {"query": redact_sensitive_text(q_raw), "total_hits": 0, "elapsed_ms": 0.0, "results": []}

    exact_terms = [t for t in dict.fromkeys(q_tokens) if not (len(t) == 1 and "\u4e00" <= t <= "\u9fff")]
    single_cjk = [t for t in dict.fromkeys(q_tokens) if len(t) == 1 and "\u4e00" <= t <= "\u9fff"]

    postings_by_term: dict[str, list[tuple[str, float]]] = defaultdict(list)
    if exact_terms:
        placeholders = ",".join("?" for _ in exact_terms)
        rows = conn.execute(
            f"SELECT term, doc_key, tf FROM search_postings WHERE term IN ({placeholders})",
            exact_terms,
        ).fetchall()
        for r in rows:
            postings_by_term[r["term"]].append((r["doc_key"], float(r["tf"])))

    for ch in single_cjk:
        rows = conn.execute(
            "SELECT doc_key, SUM(tf) AS tf_sum FROM search_postings WHERE term LIKE ? GROUP BY doc_key",
            (f"%{ch}%",),
        ).fetchall()
        for r in rows:
            postings_by_term[ch].append((r["doc_key"], float(r["tf_sum"])))

    if not postings_by_term:
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {"query": redact_sensitive_text(q_raw), "total_hits": 0, "elapsed_ms": elapsed_ms, "results": []}

    candidate_keys = list({dk for plist in postings_by_term.values() for dk, _ in plist})
    item_meta: dict[str, sqlite3.Row] = {}
    for chunk_start in range(0, len(candidate_keys), 400):
        chunk = candidate_keys[chunk_start : chunk_start + 400]
        ph = ",".join("?" for _ in chunk)
        for r in conn.execute(f"SELECT * FROM search_items WHERE doc_key IN ({ph})", chunk).fetchall():
            if item_type == "all" or r["item_type"] == item_type:
                item_meta[r["doc_key"]] = r

    scores: Counter[str] = Counter()
    for term, plist in postings_by_term.items():
        df = len(plist)
        idf = math.log(1.0 + (total_n - df + 0.5) / (df + 0.5))
        for dk, tf in plist:
            meta = item_meta.get(dk)
            if meta is None:
                continue
            dl = float(meta["dl"]) or 1.0
            denom = tf + k1 * (1.0 - b + b * (dl / avgdl))
            scores[dk] += idf * ((tf * (k1 + 1.0)) / denom)

    # Exact substring phrase boost on title / snippet
    q_low = q_raw.lower()
    for dk in list(scores.keys()):
        meta = item_meta[dk]
        if q_low in meta["title"].lower():
            scores[dk] += 3.0
        elif q_low in meta["snippet_source"].lower():
            scores[dk] += 1.2

    ranked = scores.most_common(max(1, limit))
    results = []
    for dk, sc in ranked:
        meta = item_meta[dk]
        results.append({
            "item_type": meta["item_type"],
            "item_ref": meta["item_ref"],
            "title": meta["title"],
            "subtitle": meta["subtitle"],
            "tags": json.loads(meta["tags_json"]),
            "score": round(sc, 4),
            "snippet": _build_snippet(meta["snippet_source"], q_raw),
        })

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "query": redact_sensitive_text(q_raw),
        "total_hits": len(scores),
        "elapsed_ms": elapsed_ms,
        "results": results,
    }


# ---------------------------------------------------------------------------
# Feature 3: Self-Contained Deep Blue-Gray Single-Page HTML Knowledge Panorama
# ---------------------------------------------------------------------------

GRAPH_PALETTE = {
    "GitHub": "#38bdf8",
    "AI工具": "#a78bfa",
    "电商": "#fb923c",
    "设计视觉": "#f472b6",
    "开发运维": "#34d399",
    "本地服务": "#2dd4bf",
    "文档": "#60a5fa",
    "资讯社区": "#fbbf24",
    "知识文档": "#818cf8",
}


def _safe_json_for_inline_script(data: Any) -> str:
    """
    Serialize JSON and escape `<`, `>`, `&`, U+2028, U+2029 so embedded
    script tags or HTML entities can NEVER break out into executable DOM.
    """
    raw = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    return (
        raw.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _compute_svg_graph_layout(
    docs: list[dict[str, Any]],
    links: list[dict[str, Any]],
    width: int = 960,
    height: int = 440,
) -> dict[str, Any]:
    """
    Deterministic clustered radial + spring relaxation layout in pure Python.
    Zero client-side timers, zero jitter, crisp SVG coordinates.
    """
    if not docs:
        return {"width": width, "height": height, "nodes": [], "edges": []}

    # Cap graph nodes to top 60 most connected + representative docs if corpus is very large
    sorted_docs = sorted(
        docs,
        key=lambda d: (-(d["inlink_count"] + d["outlink_count"]), d["is_orphan"], d["rel_path"]),
    )
    selected = sorted_docs[:64]
    sel_ids = {d["rel_path"] for d in selected}

    # Group by primary tag to assign angular sectors
    tag_groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for d in selected:
        ptag = d["tags"][0] if d["tags"] else "知识文档"
        tag_groups[ptag].append(d)

    cx, cy = width / 2.0, height / 2.0
    rx, ry = width * 0.39, height * 0.37

    pos: dict[str, list[float]] = {}
    group_keys = sorted(tag_groups.keys())
    total_count = len(selected)
    idx_running = 0
    for gk in group_keys:
        members = tag_groups[gk]
        for local_i, d in enumerate(members):
            angle = (2.0 * math.pi * idx_running / max(1, total_count)) - (math.pi / 2.0)
            deg = d["inlink_count"] + d["outlink_count"]
            # Higher degree sits closer to center hub; orphans sit on outer ring
            if d["is_orphan"]:
                tier = 1.02
            elif deg >= 6:
                tier = 0.36 + (local_i % 3) * 0.12
            elif deg >= 2:
                tier = 0.64 + (local_i % 3) * 0.10
            else:
                tier = 0.86
            x = cx + rx * tier * math.cos(angle)
            y = cy + ry * tier * math.sin(angle)
            pos[d["rel_path"]] = [x, y]
            idx_running += 1

    # Filtered edges within selected nodes
    active_edges: list[dict[str, Any]] = []
    seen_undirected: set[tuple[str, str, str]] = set()
    for lk in links:
        s, t = lk["src"], lk["dst"]
        if s in sel_ids and t in sel_ids and s != t:
            kind = "explicit" if lk["type"] in {"wikilink", "md_link", "filename_ref"} else "implicit"
            ukey = (min(s, t), max(s, t), kind)
            if ukey not in seen_undirected:
                seen_undirected.add(ukey)
                active_edges.append({"src": s, "dst": t, "kind": kind, "type": lk["type"]})

    # Light deterministic repulsion + spring relaxation (25 iterations)
    node_keys = [d["rel_path"] for d in selected]
    for _ in range(25):
        disp = {k: [0.0, 0.0] for k in node_keys}
        for i in range(len(node_keys)):
            ka = node_keys[i]
            xa, ya = pos[ka]
            for j in range(i + 1, len(node_keys)):
                kb = node_keys[j]
                xb, yb = pos[kb]
                dx = xa - xb
                dy = ya - yb
                dist_sq = dx * dx + dy * dy + 1.0
                if dist_sq < 4200.0:
                    force = 1100.0 / dist_sq
                    disp[ka][0] += dx * force
                    disp[ka][1] += dy * force
                    disp[kb][0] -= dx * force
                    disp[kb][1] -= dy * force
        for ed in active_edges:
            ka, kb = ed["src"], ed["dst"]
            dx = pos[kb][0] - pos[ka][0]
            dy = pos[kb][1] - pos[ka][1]
            dist = math.sqrt(dx * dx + dy * dy) or 1.0
            if dist > 150.0:
                pull = (dist - 150.0) * 0.025
                ux, uy = dx / dist, dy / dist
                disp[ka][0] += ux * pull
                disp[ka][1] += uy * pull
                disp[kb][0] -= ux * pull
                disp[kb][1] -= uy * pull
        for k in node_keys:
            pos[k][0] = min(width - 56.0, max(56.0, pos[k][0] + max(-12.0, min(12.0, disp[k][0]))))
            pos[k][1] = min(height - 34.0, max(34.0, pos[k][1] + max(-12.0, min(12.0, disp[k][1]))))

    svg_nodes = []
    for d in selected:
        rp = d["rel_path"]
        deg = d["inlink_count"] + d["outlink_count"]
        ptag = d["tags"][0] if d["tags"] else "知识文档"
        color = "#64748b" if d["is_orphan"] else GRAPH_PALETTE.get(ptag, "#38bdf8")
        radius = min(13.0, 5.5 + math.sqrt(deg) * 1.9)
        short_label = d["title"][:16] + ("…" if len(d["title"]) > 16 else "")
        svg_nodes.append({
            "id": rp,
            "label": short_label,
            "full_title": d["title"],
            "tag": ptag,
            "x": round(pos[rp][0], 1),
            "y": round(pos[rp][1], 1),
            "r": round(radius, 1),
            "color": color,
            "degree": deg,
            "is_orphan": bool(d["is_orphan"]),
        })

    svg_edges = []
    for ed in active_edges:
        x1, y1 = pos[ed["src"]]
        x2, y2 = pos[ed["dst"]]
        svg_edges.append({
            "src": ed["src"],
            "dst": ed["dst"],
            "kind": ed["kind"],
            "type": ed["type"],
            "x1": round(x1, 1),
            "y1": round(y1, 1),
            "x2": round(x2, 1),
            "y2": round(y2, 1),
        })

    return {"width": width, "height": height, "nodes": svg_nodes, "edges": svg_edges}


def build_vault_summary(conn: sqlite3.Connection) -> dict[str, Any]:
    bm_rows = conn.execute("SELECT * FROM bookmarks ORDER BY is_duplicate DESC, domain ASC, id ASC").fetchall()
    doc_rows = conn.execute("SELECT * FROM documents ORDER BY (inlink_count + outlink_count) DESC, rel_path ASC").fetchall()
    link_rows = conn.execute("SELECT * FROM doc_links ORDER BY id ASC").fetchall()
    sim_rows = conn.execute("SELECT * FROM doc_similarities ORDER BY (cosine + jaccard) DESC").fetchall()

    meta_map = {
        r["key"]: json.loads(r["value"])
        for r in conn.execute("SELECT key, value FROM meta").fetchall()
    }

    dup_groups_count = len({r["normalized_url"] for r in bm_rows if r["is_duplicate"]})
    redundant_bm = sum(1 for r in bm_rows if r["is_duplicate"]) - dup_groups_count
    orphan_list = [r["rel_path"] for r in doc_rows if r["is_orphan"]]

    tag_counter: Counter[str] = Counter()
    for r in bm_rows:
        for t in json.loads(r["tags_json"]):
            tag_counter[t] += 1
    for r in doc_rows:
        for t in json.loads(r["tags_json"]):
            tag_counter[t] += 1

    return {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "bookmarks": {
            "total": len(bm_rows),
            "unique_urls": len({r["normalized_url"] for r in bm_rows}),
            "duplicate_groups": dup_groups_count,
            "redundant_items": max(0, redundant_bm),
            "basic_auth_stripped": sum(r["had_basic_auth"] for r in bm_rows),
            "tracking_params_stripped": sum(r["stripped_tracking_count"] for r in bm_rows),
            "sensitive_params_redacted": sum(r["redacted_param_count"] for r in bm_rows),
            "unsafe_schemes_blocked": sum(r["unsafe_scheme"] for r in bm_rows),
            "top_domains": [
                {"domain": d, "count": c}
                for d, c in Counter(r["domain"] for r in bm_rows).most_common(12)
            ],
        },
        "documents": {
            "total": len(doc_rows),
            "total_chars": sum(r["char_count"] for r in doc_rows),
            "total_links": len(link_rows),
            "links_by_type": dict(Counter(r["link_type"] for r in link_rows)),
            "orphan_count": len(orphan_list),
            "orphan_docs": orphan_list,
            "similar_pairs_count": len(sim_rows),
            "similar_pairs": [
                {
                    "doc_a": r["doc_a"],
                    "doc_b": r["doc_b"],
                    "jaccard": r["jaccard"],
                    "cosine": r["cosine"],
                    "shared_terms": json.loads(r["shared_terms_json"]),
                }
                for r in sim_rows[:25]
            ],
        },
        "tags_distribution": dict(tag_counter.most_common()),
        "ingest_meta": {
            "bookmarks_source": meta_map.get("bookmarks_report", {}).get("source_label", "none"),
            "docs_source": meta_map.get("docs_report", {}).get("source_label", "none"),
        },
    }


def export_html(
    conn: sqlite3.Connection,
    out_html_path: Path,
    summary_out_path: Path | None = None,
    page_title: str = "ClipVault · 本地离线书签与双链知识金库",
) -> dict[str, Any]:
    t0 = time.perf_counter()
    out_html_path.parent.mkdir(parents=True, exist_ok=True)

    bm_rows = conn.execute("SELECT * FROM bookmarks ORDER BY is_duplicate DESC, domain ASC, id ASC").fetchall()
    doc_rows = conn.execute("SELECT * FROM documents ORDER BY (inlink_count + outlink_count) DESC, rel_path ASC").fetchall()
    link_rows = conn.execute("SELECT * FROM doc_links ORDER BY id ASC").fetchall()
    sim_rows = conn.execute("SELECT * FROM doc_similarities ORDER BY (cosine + jaccard) DESC").fetchall()

    outlinks_by_doc: dict[str, list[dict[str, str]]] = defaultdict(list)
    inlinks_by_doc: dict[str, list[dict[str, str]]] = defaultdict(list)
    raw_links_list: list[dict[str, str]] = []

    for r in link_rows:
        src = redact_sensitive_text(r["src_rel_path"])
        dst = redact_sensitive_text(r["dst_rel_path"])
        ltype = r["link_type"]
        anchor = redact_sensitive_text(r["anchor"])
        outlinks_by_doc[src].append({"target": dst, "type": ltype, "anchor": anchor})
        inlinks_by_doc[dst].append({"source": src, "type": ltype, "anchor": anchor})
        raw_links_list.append({"src": src, "dst": dst, "type": ltype})

    docs_payload: list[dict[str, Any]] = []
    for r in doc_rows:
        rp = redact_sensitive_text(r["rel_path"])
        tags = [redact_sensitive_text(t) for t in json.loads(r["tags_json"])]
        outline = [
            {"level": int(h.get("level", 2)), "text": redact_sensitive_text(str(h.get("text", "")))}
            for h in json.loads(r["outline_json"])[:25]
        ]
        docs_payload.append({
            "rel_path": rp,
            "ext": r["ext"],
            "title": redact_sensitive_text(r["title"]),
            "outline": outline,
            "excerpt": redact_sensitive_text(r["excerpt"]),
            "char_count": int(r["char_count"]),
            "tags": tags,
            "is_orphan": bool(r["is_orphan"]),
            "outlink_count": int(r["outlink_count"]),
            "inlink_count": int(r["inlink_count"]),
            "outlinks": outlinks_by_doc.get(rp, [])[:30],
            "inlinks": inlinks_by_doc.get(rp, [])[:30],
        })

    bookmarks_payload: list[dict[str, Any]] = []
    dup_map: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in bm_rows:
        s_res = sanitize_url(r["sanitized_url"])
        b_item = {
            "id": int(r["id"]),
            "title": redact_sensitive_text(r["title"]),
            "url": s_res.sanitized_url,
            "normalized_url": s_res.normalized_url,
            "domain": redact_sensitive_text(r["domain"]),
            "scheme": s_res.scheme,
            "is_safe_http": bool(s_res.is_safe_http),
            "folder": redact_sensitive_text(r["folder_path"]),
            "added_at": r["added_at"],
            "tags": [redact_sensitive_text(t) for t in json.loads(r["tags_json"])],
            "had_basic_auth": bool(r["had_basic_auth"]),
            "stripped_tracking": int(r["stripped_tracking_count"]),
            "redacted_params": int(r["redacted_param_count"]),
            "unsafe_scheme": bool(r["unsafe_scheme"]),
            "is_duplicate": bool(r["is_duplicate"]),
            "dup_group_size": int(r["dup_group_size"]),
        }
        bookmarks_payload.append(b_item)
        if b_item["is_duplicate"]:
            dup_map[b_item["normalized_url"]].append(b_item)

    dup_groups_payload = [
        {
            "normalized_url": norm_u,
            "domain": items[0]["domain"],
            "count": len(items),
            "items": [
                {
                    "title": it["title"],
                    "folder": it["folder"],
                    "url": it["url"],
                    "added_at": it["added_at"],
                }
                for it in items
            ],
        }
        for norm_u, items in sorted(dup_map.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    ]

    similar_payload = [
        {
            "doc_a": redact_sensitive_text(r["doc_a"]),
            "doc_b": redact_sensitive_text(r["doc_b"]),
            "jaccard": float(r["jaccard"]),
            "cosine": float(r["cosine"]),
            "shared_terms": [redact_sensitive_text(t) for t in json.loads(r["shared_terms_json"])],
        }
        for r in sim_rows[:40]
    ]

    graph_layout = _compute_svg_graph_layout(docs_payload, raw_links_list)
    summary = build_vault_summary(conn)

    if summary_out_path is not None:
        summary_out_path.parent.mkdir(parents=True, exist_ok=True)
        summary_out_path.write_text(
            json.dumps(summary, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    # Render inline SVG securely on the server side + interactive attributes
    svg_parts: list[str] = [
        f'<svg id="knowledge-svg" viewBox="0 0 {graph_layout["width"]} {graph_layout["height"]}" '
        f'role="img" aria-label="文档主题与双链关系图谱">'
    ]
    for ed in graph_layout["edges"]:
        stroke = "#38bdf8" if ed["kind"] == "explicit" else "#475569"
        opacity = "0.62" if ed["kind"] == "explicit" else "0.35"
        dash = "" if ed["kind"] == "explicit" else ' stroke-dasharray="4 3"'
        s_esc = html.escape(ed["src"], quote=True)
        t_esc = html.escape(ed["dst"], quote=True)
        svg_parts.append(
            f'<line class="g-edge" data-src="{s_esc}" data-dst="{t_esc}" '
            f'x1="{ed["x1"]}" y1="{ed["y1"]}" x2="{ed["x2"]}" y2="{ed["y2"]}" '
            f'stroke="{stroke}" stroke-opacity="{opacity}" stroke-width="1.35"{dash} />'
        )
    for nd in graph_layout["nodes"]:
        nid = html.escape(nd["id"], quote=True)
        lbl = html.escape(nd["label"], quote=True)
        ftitle = html.escape(f'{nd["full_title"]} ({nd["tag"]} · 连接度 {nd["degree"]})', quote=True)
        svg_parts.append(
            f'<g class="g-node" data-doc="{nid}" tabindex="0">'
            f'<title>{ftitle}</title>'
            f'<circle cx="{nd["x"]}" cy="{nd["y"]}" r="{nd["r"]}" fill="{nd["color"]}" '
            f'stroke="#0f172a" stroke-width="2" />'
            f'<text x="{nd["x"]}" y="{round(nd["y"] + nd["r"] + 12.0, 1)}" '
            f'text-anchor="middle" fill="#cbd5e1" font-size="10.5">{lbl}</text>'
            f'</g>'
        )
    svg_parts.append("</svg>")
    inline_svg_markup = "".join(svg_parts)

    client_bundle = {
        "summary": summary,
        "docs": docs_payload,
        "bookmarks": bookmarks_payload,
        "duplicates": dup_groups_payload,
        "similarities": similar_payload,
    }
    escaped_json_bundle = _safe_json_for_inline_script(client_bundle)
    safe_page_title = html.escape(redact_sensitive_text(page_title), quote=True)

    html_doc = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;">
<meta name="referrer" content="no-referrer">
<title>{safe_page_title}</title>
<style>
  :root {{
    --bg-canvas: #0f172a;
    --bg-panel: #162033;
    --bg-card: #1e293b;
    --bg-card-hover: #253449;
    --bg-chip: #243247;
    --border-subtle: #2b3b52;
    --border-focus: #38bdf8;
    --text-primary: #f1f5f9;
    --text-secondary: #cbd5e1;
    --text-muted: #94a3b8;
    --accent-sky: #38bdf8;
    --accent-blue: #60a5fa;
    --accent-emerald: #34d399;
    --accent-amber: #fbbf24;
    --accent-rose: #fb7185;
    --accent-violet: #a78bfa;
    --shadow-elevated: 0 10px 26px -6px rgba(15, 23, 42, 0.65);
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    background-color: var(--bg-canvas);
    color: var(--text-primary);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
    line-height: 1.55;
    min-height: 100vh;
    padding: 24px 28px 56px;
  }}
  .container {{ max-width: 1380px; margin: 0 auto; }}
  .topbar {{
    background: var(--bg-panel);
    border: 1px solid var(--border-subtle);
    border-radius: 14px;
    padding: 20px 24px;
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 16px;
    box-shadow: var(--shadow-elevated);
  }}
  .brand-title {{ font-size: 20px; font-weight: 700; letter-spacing: 0.2px; color: var(--text-primary); }}
  .brand-sub {{ font-size: 12.5px; color: var(--text-muted); margin-top: 4px; }}
  .kpi-strip {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(155px, 1fr));
    gap: 12px;
    margin-top: 16px;
  }}
  .kpi-card {{
    background: var(--bg-panel);
    border: 1px solid var(--border-subtle);
    border-radius: 12px;
    padding: 14px 16px;
  }}
  .kpi-val {{ font-size: 22px; font-weight: 700; color: var(--accent-sky); font-variant-numeric: tabular-nums; }}
  .kpi-val.warn {{ color: var(--accent-amber); }}
  .kpi-val.ok {{ color: var(--accent-emerald); }}
  .kpi-label {{ font-size: 12px; color: var(--text-muted); margin-top: 3px; }}
  .controls-panel {{
    background: var(--bg-panel);
    border: 1px solid var(--border-subtle);
    border-radius: 14px;
    padding: 16px 20px;
    margin-top: 16px;
  }}
  .search-row {{
    display: flex;
    flex-wrap: wrap;
    gap: 12px;
    align-items: center;
  }}
  .search-input-wrap {{ flex: 1; min-width: 260px; position: relative; }}
  .search-input {{
    width: 100%;
    background: var(--bg-card);
    color: var(--text-primary);
    border: 1px solid var(--border-subtle);
    border-radius: 10px;
    padding: 10px 14px;
    font-size: 14px;
    outline: none;
    transition: border-color 0.15s ease;
  }}
  .search-input:focus {{ border-color: var(--border-focus); }}
  .tabs {{ display: flex; flex-wrap: wrap; gap: 8px; }}
  .tab-btn {{
    background: var(--bg-card);
    color: var(--text-secondary);
    border: 1px solid var(--border-subtle);
    border-radius: 9px;
    padding: 8px 14px;
    font-size: 13px;
    font-weight: 500;
    cursor: pointer;
    transition: background-color 0.15s ease, border-color 0.15s ease;
  }}
  .tab-btn:hover {{ background: var(--bg-card-hover); }}
  .tab-btn.active {{
    background: #1d3557;
    color: var(--accent-sky);
    border-color: var(--accent-sky);
  }}
  .tag-bar {{
    display: flex;
    flex-wrap: wrap;
    gap: 7px;
    margin-top: 13px;
    padding-top: 12px;
    border-top: 1px solid var(--border-subtle);
  }}
  .tag-chip {{
    background: var(--bg-chip);
    color: var(--text-secondary);
    border: 1px solid var(--border-subtle);
    border-radius: 999px;
    padding: 4px 11px;
    font-size: 12px;
    cursor: pointer;
  }}
  .tag-chip.active {{
    background: #1e3a5f;
    color: var(--accent-sky);
    border-color: var(--accent-sky);
  }}
  .graph-section {{
    background: var(--bg-panel);
    border: 1px solid var(--border-subtle);
    border-radius: 14px;
    padding: 16px 20px;
    margin-top: 18px;
  }}
  .section-head {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 10px;
    flex-wrap: wrap;
    gap: 8px;
  }}
  .section-title {{ font-size: 15px; font-weight: 600; color: var(--text-primary); }}
  .section-hint {{ font-size: 12px; color: var(--text-muted); }}
  .svg-frame {{
    background: var(--bg-canvas);
    border: 1px solid var(--border-subtle);
    border-radius: 10px;
    overflow: hidden;
  }}
  #knowledge-svg {{ width: 100%; height: auto; max-height: 440px; display: block; }}
  .g-node {{ cursor: pointer; transition: opacity 0.15s ease; }}
  .g-node.dimmed {{ opacity: 0.2; }}
  .g-edge.dimmed {{ opacity: 0.08; }}
  .g-edge.highlight {{ stroke: #38bdf8; stroke-opacity: 0.95; stroke-width: 2.2; }}
  .cards-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(390px, 1fr));
    gap: 14px;
    margin-top: 18px;
  }}
  .vault-card {{
    background: var(--bg-card);
    border: 1px solid var(--border-subtle);
    border-radius: 12px;
    padding: 15px 17px;
    cursor: pointer;
    transition: border-color 0.15s ease, background-color 0.15s ease;
  }}
  .vault-card:hover {{
    background: var(--bg-card-hover);
    border-color: #3b5275;
  }}
  .vault-card.focused {{
    border-color: var(--accent-sky);
    box-shadow: 0 0 0 1px var(--accent-sky);
  }}
  .card-head {{ display: flex; justify-content: space-between; align-items: flex-start; gap: 10px; }}
  .card-title {{ font-size: 14.5px; font-weight: 600; color: var(--text-primary); word-break: break-word; }}
  .badge {{
    font-size: 11px;
    padding: 2px 8px;
    border-radius: 6px;
    white-space: nowrap;
    font-weight: 500;
    background: var(--bg-panel);
    color: var(--accent-sky);
    border: 1px solid var(--border-subtle);
  }}
  .badge.bm {{ color: var(--accent-emerald); }}
  .badge.dup {{ color: var(--accent-amber); border-color: #785c1c; }}
  .badge.orphan {{ color: var(--accent-rose); border-color: #7a2e43; }}
  .card-sub {{ font-size: 12px; color: var(--text-muted); margin-top: 5px; word-break: break-all; }}
  .card-excerpt {{ font-size: 12.8px; color: var(--text-secondary); margin-top: 9px; }}
  .pill-row {{ display: flex; flex-wrap: wrap; gap: 6px; margin-top: 10px; }}
  .mini-pill {{
    font-size: 11px;
    padding: 2px 8px;
    border-radius: 999px;
    background: var(--bg-panel);
    color: var(--text-secondary);
    border: 1px solid var(--border-subtle);
  }}
  .card-details {{
    display: none;
    margin-top: 13px;
    padding-top: 12px;
    border-top: 1px solid var(--border-subtle);
    font-size: 12.5px;
    color: var(--text-secondary);
  }}
  .vault-card.expanded .card-details {{ display: block; }}
  .detail-block {{ margin-top: 8px; }}
  .detail-label {{ font-weight: 600; color: var(--accent-blue); margin-bottom: 4px; font-size: 12px; }}
  .outline-list {{ list-style: none; padding-left: 4px; }}
  .outline-list li {{ padding: 2px 0; color: var(--text-secondary); }}
  .outline-list li.h3 {{ padding-left: 14px; color: var(--text-muted); }}
  .link-jump {{
    display: inline-block;
    margin: 3px 5px 3px 0;
    padding: 2px 8px;
    background: var(--bg-panel);
    border: 1px solid var(--border-subtle);
    border-radius: 6px;
    color: var(--accent-sky);
    font-size: 11.5px;
    cursor: pointer;
  }}
  .link-jump:hover {{ border-color: var(--accent-sky); }}
  .url-box {{
    background: var(--bg-panel);
    border: 1px solid var(--border-subtle);
    border-radius: 7px;
    padding: 7px 10px;
    font-family: Consolas, "Cascadia Mono", monospace;
    font-size: 11.8px;
    color: var(--text-secondary);
    word-break: break-all;
    margin-top: 6px;
  }}
  .safe-open-link {{
    display: inline-block;
    margin-top: 7px;
    color: var(--accent-sky);
    text-decoration: none;
    font-size: 12px;
  }}
  .safe-open-link:hover {{ text-decoration: underline; }}
  .audit-table-wrap {{
    background: var(--bg-panel);
    border: 1px solid var(--border-subtle);
    border-radius: 12px;
    padding: 16px;
    margin-top: 16px;
    overflow-x: auto;
  }}
  table.audit-table {{ width: 100%; border-collapse: collapse; font-size: 12.5px; }}
  table.audit-table th, table.audit-table td {{
    text-align: left;
    padding: 9px 11px;
    border-bottom: 1px solid var(--border-subtle);
    vertical-align: top;
  }}
  table.audit-table th {{ color: var(--text-muted); font-weight: 600; background: var(--bg-card); }}
  .empty-tip {{
    background: var(--bg-panel);
    border: 1px solid var(--border-subtle);
    border-radius: 12px;
    padding: 28px;
    text-align: center;
    color: var(--text-muted);
    margin-top: 18px;
  }}
</style>
</head>
<body>
<div class="container">
  <header class="topbar">
    <div>
      <div class="brand-title">{safe_page_title}</div>
      <div class="brand-sub">零外链 · 零遥测 · 全域敏感参数与本机路径脱敏 · 点击任意卡片展开大纲与双链详情</div>
    </div>
    <div class="brand-sub" id="gen-time"></div>
  </header>

  <section class="kpi-strip" id="kpi-strip"></section>

  <section class="controls-panel">
    <div class="search-row">
      <div class="search-input-wrap">
        <input id="search-box" class="search-input" type="search" placeholder="即时检索书签、文档标题、H2/H3 大纲、双链或域名 (快捷键 Ctrl/Cmd + K)..." autocomplete="off">
      </div>
      <div class="tabs" id="view-tabs">
        <button type="button" class="tab-btn active" data-tab="all">全景总览</button>
        <button type="button" class="tab-btn" data-tab="docs">知识文档 &amp; 双链</button>
        <button type="button" class="tab-btn" data-tab="bookmarks">书签资产库</button>
        <button type="button" class="tab-btn" data-tab="duplicates">重复书签清理清单</button>
        <button type="button" class="tab-btn" data-tab="audit">孤岛与相似度体检</button>
      </div>
    </div>
    <div class="tag-bar" id="tag-bar"></div>
  </section>

  <section class="graph-section" id="graph-panel">
    <div class="section-head">
      <div class="section-title">文档主题与双向引用图谱 (Inline SVG)</div>
      <div class="section-hint">实线 = WikiLink / 相对链接 / 文件引用 · 虚线 = 标题与核心术语共现 · 点击节点联动定位文档卡片</div>
    </div>
    <div class="svg-frame">{inline_svg_markup}</div>
  </section>

  <main id="content-area"></main>
</div>

<script id="vault-bundle" type="application/json">{escaped_json_bundle}</script>
<script>
(function() {{
  "use strict";
  const rawJson = document.getElementById("vault-bundle").textContent;
  const DATA = JSON.parse(rawJson);
  const state = {{
    tab: "all",
    tag: "ALL",
    query: "",
    focusedDoc: null
  }};

  function el(tag, className, text) {{
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }}

  function renderKPIs() {{
    const s = DATA.summary;
    document.getElementById("gen-time").textContent = "快照时间: " + (s.generated_at || "");
    const strip = document.getElementById("kpi-strip");
    strip.replaceChildren();
    const redactedTotal = (s.bookmarks.basic_auth_stripped || 0) +
                          (s.bookmarks.sensitive_params_redacted || 0) +
                          (s.bookmarks.tracking_params_stripped || 0);
    const items = [
      {{ val: s.documents.total, label: "离线知识文档", cls: "" }},
      {{ val: s.documents.total_links, label: "跨文档双向连接", cls: "ok" }},
      {{ val: s.documents.orphan_count, label: "孤岛文档待串联", cls: s.documents.orphan_count > 0 ? "warn" : "ok" }},
      {{ val: s.documents.similar_pairs_count, label: "高相似重叠文档对", cls: s.documents.similar_pairs_count > 0 ? "warn" : "ok" }},
      {{ val: s.bookmarks.total, label: "导入书签总数", cls: "" }},
      {{ val: s.bookmarks.duplicate_groups, label: "重复书签组", cls: s.bookmarks.duplicate_groups > 0 ? "warn" : "ok" }},
      {{ val: redactedTotal, label: "已清洗追踪/敏感参数", cls: "ok" }}
    ];
    items.forEach(function(it) {{
      const card = el("div", "kpi-card");
      card.appendChild(el("div", "kpi-val " + it.cls, it.val));
      card.appendChild(el("div", "kpi-label", it.label));
      strip.appendChild(card);
    }});
  }}

  function renderTagChips() {{
    const bar = document.getElementById("tag-bar");
    bar.replaceChildren();
    const dist = DATA.summary.tags_distribution || {{}};
    const allBtn = el("button", "tag-chip" + (state.tag === "ALL" ? " active" : ""), "全部主题");
    allBtn.type = "button";
    allBtn.addEventListener("click", function() {{ state.tag = "ALL"; renderTagChips(); renderMain(); }});
    bar.appendChild(allBtn);

    Object.keys(dist).forEach(function(tag) {{
      const btn = el("button", "tag-chip" + (state.tag === tag ? " active" : ""), tag + " (" + dist[tag] + ")");
      btn.type = "button";
      btn.addEventListener("click", function() {{
        state.tag = (state.tag === tag) ? "ALL" : tag;
        renderTagChips();
        renderMain();
      }});
      bar.appendChild(btn);
    }});
  }}

  function matchesFilter(tags, textFields) {{
    if (state.tag !== "ALL" && (!tags || tags.indexOf(state.tag) === -1)) {{
      return false;
    }}
    if (!state.query) return true;
    const terms = state.query.toLowerCase().split(/\\s+/).filter(Boolean);
    const hay = textFields.join(" ").toLowerCase();
    return terms.every(function(t) {{ return hay.indexOf(t) !== -1; }});
  }}

  function buildDocCard(d) {{
    const card = el("article", "vault-card" + (state.focusedDoc === d.rel_path ? " focused expanded" : ""));
    card.dataset.docId = d.rel_path;

    const head = el("div", "card-head");
    head.appendChild(el("div", "card-title", d.title));
    const badgeText = d.is_orphan ? "孤岛文档" : ("出链 " + d.outlink_count + " · 入链 " + d.inlink_count);
    head.appendChild(el("span", "badge" + (d.is_orphan ? " orphan" : ""), badgeText));
    card.appendChild(head);

    card.appendChild(el("div", "card-sub", d.rel_path + " · " + d.char_count + " 字"));
    if (d.excerpt) {{
      card.appendChild(el("div", "card-excerpt", d.excerpt));
    }}

    const pills = el("div", "pill-row");
    (d.tags || []).forEach(function(t) {{ pills.appendChild(el("span", "mini-pill", t)); }});
    card.appendChild(pills);

    const details = el("div", "card-details");
    if (d.outline && d.outline.length > 0) {{
      const ob = el("div", "detail-block");
      ob.appendChild(el("div", "detail-label", "H2 / H3 章节大纲 (" + d.outline.length + ")"));
      const ul = el("ul", "outline-list");
      d.outline.forEach(function(h) {{
        ul.appendChild(el("li", h.level === 3 ? "h3" : "h2", (h.level === 3 ? "└ " : "• ") + h.text));
      }});
      ob.appendChild(ul);
      details.appendChild(ob);
    }}

    function appendLinkSection(titleText, arr, keyName) {{
      const lb = el("div", "detail-block");
      lb.appendChild(el("div", "detail-label", titleText + " (" + arr.length + ")"));
      if (arr.length === 0) {{
        lb.appendChild(el("div", "section-hint", "暂无连接"));
      }} else {{
        arr.forEach(function(lk) {{
          const targetPath = lk[keyName];
          const chip = el("span", "link-jump", targetPath + " [" + lk.type + "]");
          chip.addEventListener("click", function(ev) {{
            ev.stopPropagation();
            focusDocCard(targetPath);
          }});
          lb.appendChild(chip);
        }});
      }}
      details.appendChild(lb);
    }}

    appendLinkSection("出链 (Outlinks)", d.outlinks || [], "target");
    appendLinkSection("入链 (Backlinks)", d.inlinks || [], "source");
    card.appendChild(details);

    card.addEventListener("click", function() {{
      card.classList.toggle("expanded");
    }});
    return card;
  }}

  function buildBookmarkCard(b) {{
    const card = el("article", "vault-card");
    const head = el("div", "card-head");
    head.appendChild(el("div", "card-title", b.title));
    head.appendChild(el("span", "badge " + (b.is_duplicate ? "dup" : "bm"),
      b.is_duplicate ? ("重复 x" + b.dup_group_size) : b.domain));
    card.appendChild(head);

    card.appendChild(el("div", "card-sub", "收藏夹: " + b.folder + (b.added_at ? (" · " + b.added_at.slice(0, 10)) : "")));
    card.appendChild(el("div", "url-box", b.url));

    const pills = el("div", "pill-row");
    (b.tags || []).forEach(function(t) {{ pills.appendChild(el("span", "mini-pill", t)); }});
    if (b.had_basic_auth) pills.appendChild(el("span", "mini-pill", "已剥离BasicAuth"));
    if (b.stripped_tracking > 0) pills.appendChild(el("span", "mini-pill", "已剥离追踪参数x" + b.stripped_tracking));
    if (b.redacted_params > 0) pills.appendChild(el("span", "mini-pill", "已脱敏敏感参数x" + b.redacted_params));
    card.appendChild(pills);

    const details = el("div", "card-details");
    const nb = el("div", "detail-block");
    nb.appendChild(el("div", "detail-label", "规范化去重键 (Normalized URL)"));
    nb.appendChild(el("div", "url-box", b.normalized_url));
    if (b.is_safe_http && (b.url.indexOf("https://") === 0 || b.url.indexOf("http://") === 0)) {{
      const a = el("a", "safe-open-link", "在新标签页安全打开链接 ↗");
      a.href = b.url;
      a.target = "_blank";
      a.rel = "noopener noreferrer nofollow";
      a.addEventListener("click", function(ev) {{ ev.stopPropagation(); }});
      nb.appendChild(a);
    }}
    details.appendChild(nb);
    card.appendChild(details);

    card.addEventListener("click", function() {{
      card.classList.toggle("expanded");
    }});
    return card;
  }}

  function renderDuplicatesView(area) {{
    if (!DATA.duplicates || DATA.duplicates.length === 0) {{
      area.appendChild(el("div", "empty-tip", "当前书签库零重复 URL，非常干净！"));
      return;
    }}
    const wrap = el("div", "audit-table-wrap");
    const tbl = el("table", "audit-table");
    const thead = el("thead");
    const hr = el("tr");
    ["规范化 URL", "主域名", "重复数", "所在文件夹与标题清单"].forEach(function(h) {{
      hr.appendChild(el("th", "", h));
    }});
    thead.appendChild(hr);
    tbl.appendChild(thead);

    const tbody = el("tbody");
    DATA.duplicates.forEach(function(g) {{
      if (!matchesFilter([], [g.normalized_url, g.domain, JSON.stringify(g.items)])) return;
      const tr = el("tr");
      tr.appendChild(el("td", "", g.normalized_url));
      tr.appendChild(el("td", "", g.domain));
      tr.appendChild(el("td", "", String(g.count)));
      const listTd = el("td");
      g.items.forEach(function(it) {{
        listTd.appendChild(el("div", "", "[" + it.folder + "] " + it.title));
      }});
      tr.appendChild(listTd);
      tbody.appendChild(tr);
    }});
    tbl.appendChild(tbody);
    wrap.appendChild(tbl);
    area.appendChild(wrap);
  }}

  function renderAuditView(area) {{
    const simWrap = el("div", "audit-table-wrap");
    simWrap.appendChild(el("div", "section-title", "高相似 / 内容重叠文档对 (Jaccard & Cosine)"));
    if (!DATA.similarities || DATA.similarities.length === 0) {{
      simWrap.appendChild(el("div", "section-hint", "未检出高度重叠的重复文档对。"));
    }} else {{
      const tbl = el("table", "audit-table");
      const thead = el("thead");
      const hr = el("tr");
      ["文档 A", "文档 B", "Jaccard", "Cosine", "共享核心词"].forEach(function(h) {{ hr.appendChild(el("th", "", h)); }});
      thead.appendChild(hr);
      tbl.appendChild(thead);
      const tbody = el("tbody");
      DATA.similarities.forEach(function(p) {{
        if (!matchesFilter([], [p.doc_a, p.doc_b, (p.shared_terms || []).join(" ")])) return;
        const tr = el("tr");
        tr.appendChild(el("td", "", p.doc_a));
        tr.appendChild(el("td", "", p.doc_b));
        tr.appendChild(el("td", "", p.jaccard.toFixed(3)));
        tr.appendChild(el("td", "", p.cosine.toFixed(3)));
        tr.appendChild(el("td", "", (p.shared_terms || []).join(", ")));
        tbody.appendChild(tr);
      }});
      tbl.appendChild(tbody);
      simWrap.appendChild(tbl);
    }}
    area.appendChild(simWrap);

    const orphans = (DATA.docs || []).filter(function(d) {{ return d.is_orphan; }});
    const orpWrap = el("div", "audit-table-wrap");
    orpWrap.appendChild(el("div", "section-title", "孤岛文档清单 (0 出链 & 0 入链: " + orphans.length + " 篇)"));
    const pills = el("div", "pill-row");
    if (orphans.length === 0) {{
      pills.appendChild(el("span", "section-hint", "全部文档均已织入双链网络！"));
    }} else {{
      orphans.forEach(function(d) {{
        const chip = el("span", "link-jump", d.rel_path + " · " + d.title);
        chip.addEventListener("click", function() {{ focusDocCard(d.rel_path); }});
        pills.appendChild(chip);
      }});
    }}
    orpWrap.appendChild(pills);
    area.appendChild(orpWrap);
  }}

  function renderMain() {{
    const area = document.getElementById("content-area");
    area.replaceChildren();
    document.getElementById("graph-panel").style.display =
      (state.tab === "bookmarks" || state.tab === "duplicates") ? "none" : "block";

    if (state.tab === "duplicates") {{
      renderDuplicatesView(area);
      return;
    }}
    if (state.tab === "audit") {{
      renderAuditView(area);
      return;
    }}

    const grid = el("div", "cards-grid");
    let count = 0;

    if (state.tab === "all" || state.tab === "docs") {{
      (DATA.docs || []).forEach(function(d) {{
        const outlineStr = (d.outline || []).map(function(h) {{ return h.text; }}).join(" ");
        if (matchesFilter(d.tags, [d.title, d.rel_path, d.excerpt, outlineStr, (d.tags || []).join(" ")])) {{
          grid.appendChild(buildDocCard(d));
          count += 1;
        }}
      }});
    }}

    if (state.tab === "all" || state.tab === "bookmarks") {{
      (DATA.bookmarks || []).forEach(function(b) {{
        if (matchesFilter(b.tags, [b.title, b.url, b.domain, b.folder, (b.tags || []).join(" ")])) {{
          grid.appendChild(buildBookmarkCard(b));
          count += 1;
        }}
      }});
    }}

    if (count === 0) {{
      area.appendChild(el("div", "empty-tip", "没有匹配的卡片，请尝试切换主题标签或清空搜索词。"));
    }} else {{
      area.appendChild(grid);
    }}
  }}

  function highlightSvgNode(docId) {{
    const nodes = document.querySelectorAll(".g-node");
    const edges = document.querySelectorAll(".g-edge");
    if (!docId) {{
      nodes.forEach(function(n) {{ n.classList.remove("dimmed"); }});
      edges.forEach(function(e) {{ e.classList.remove("dimmed", "highlight"); }});
      return;
    }}
    const neighbors = new Set([docId]);
    edges.forEach(function(e) {{
      const s = e.getAttribute("data-src");
      const t = e.getAttribute("data-dst");
      if (s === docId || t === docId) {{
        neighbors.add(s);
        neighbors.add(t);
        e.classList.add("highlight");
        e.classList.remove("dimmed");
      }} else {{
        e.classList.remove("highlight");
        e.classList.add("dimmed");
      }}
    }});
    nodes.forEach(function(n) {{
      if (neighbors.has(n.getAttribute("data-doc"))) {{
        n.classList.remove("dimmed");
      }} else {{
        n.classList.add("dimmed");
      }}
    }});
  }}

  function focusDocCard(docId) {{
    state.focusedDoc = docId;
    if (state.tab !== "all" && state.tab !== "docs") {{
      state.tab = "docs";
      document.querySelectorAll(".tab-btn").forEach(function(b) {{
        b.classList.toggle("active", b.dataset.tab === "docs");
      }});
    }}
    state.tag = "ALL";
    state.query = "";
    document.getElementById("search-box").value = "";
    renderTagChips();
    renderMain();
    highlightSvgNode(docId);
    let targetEl = null;
    document.querySelectorAll(".vault-card").forEach(function(c) {{
      if (c.dataset.docId === docId) targetEl = c;
    }});
    if (targetEl) {{
      targetEl.scrollIntoView({{ behavior: "smooth", block: "center" }});
    }}
  }}

  document.getElementById("view-tabs").addEventListener("click", function(ev) {{
    const btn = ev.target.closest(".tab-btn");
    if (!btn) return;
    state.tab = btn.dataset.tab;
    document.querySelectorAll(".tab-btn").forEach(function(b) {{
      b.classList.toggle("active", b === btn);
    }});
    renderMain();
  }});

  const searchBox = document.getElementById("search-box");
  searchBox.addEventListener("input", function() {{
    state.query = searchBox.value.trim();
    renderMain();
  }});

  document.addEventListener("keydown", function(ev) {{
    if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k") {{
      ev.preventDefault();
      searchBox.focus();
      searchBox.select();
    }} else if (ev.key === "Escape") {{
      state.focusedDoc = null;
      highlightSvgNode(null);
    }}
  }});

  document.querySelectorAll(".g-node").forEach(function(node) {{
    node.addEventListener("click", function() {{
      const docId = node.getAttribute("data-doc");
      if (state.focusedDoc === docId) {{
        state.focusedDoc = null;
        highlightSvgNode(null);
      }} else {{
        focusDocCard(docId);
      }}
    }});
  }});

  renderKPIs();
  renderTagChips();
  renderMain();
}})();
</script>
</body>
</html>
"""
    out_html_path.write_text(html_doc, encoding="utf-8")
    sha256_html = hashlib.sha256(out_html_path.read_bytes()).hexdigest()
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "html_size_bytes": out_html_path.stat().st_size,
        "html_sha256": sha256_html,
        "docs_exported": len(docs_payload),
        "bookmarks_exported": len(bookmarks_payload),
        "svg_nodes": len(graph_layout["nodes"]),
        "svg_edges": len(graph_layout["edges"]),
        "elapsed_ms": elapsed_ms,
        "summary": summary,
    }


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="clip_vault.py",
        description="ClipVault — 本地离线书签清洗与 Markdown 双链知识金库 (Python 3.12 纯标准库)",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command")

    p_bm = sub.add_parser("import-bookmarks", help="只读导入并清洗 Chrome/Edge/Brave Bookmarks JSON")
    p_bm.add_argument("--bookmarks-file", type=str, default="", help="Bookmarks JSON 文件路径（推荐参数，省略则自动只读发现）")
    p_bm.add_argument("--path", type=str, default="", help="--bookmarks-file 的兼容别名")
    p_bm.add_argument("--db", type=str, default=str(DEFAULT_DB_PATH), help="SQLite 金库路径")
    p_bm.add_argument("--source-label", type=str, default="", help="脱敏数据源标签")
    p_bm.add_argument("--json-out", type=str, default="", help="输出体检报告 JSON 文件路径")
    p_bm.add_argument("--json", action="store_true", help="终端输出 JSON 格式")

    p_doc = sub.add_parser("ingest-docs", help="只读扫描本地 Markdown/TXT/离线 HTML 并构建双链图谱")
    p_doc.add_argument("--dir", type=str, required=True, help="要只读扫描的本地文档目录")
    p_doc.add_argument("--db", type=str, default=str(DEFAULT_DB_PATH), help="SQLite 金库路径")
    p_doc.add_argument("--jaccard-threshold", type=float, default=0.32, help="高相似告警 Jaccard 阈值")
    p_doc.add_argument("--cosine-threshold", type=float, default=0.55, help="高相似告警 Cosine 阈值")
    p_doc.add_argument("--source-label", type=str, default="<workspace>/docs", help="脱敏目录标签")
    p_doc.add_argument("--json-out", type=str, default="", help="输出入库报告 JSON 文件路径")
    p_doc.add_argument("--json", action="store_true", help="终端输出 JSON 格式")

    p_srch = sub.add_parser("search", help="跨书签与离线文档执行 CJK 二元分词 + ASCII BM25 秒级检索")
    p_srch.add_argument("query", type=str, help="检索关键词")
    p_srch.add_argument("--db", type=str, default=str(DEFAULT_DB_PATH), help="SQLite 金库路径")
    p_srch.add_argument("--type", choices=["all", "doc", "bookmark"], default="all", help="过滤条目类型")
    p_srch.add_argument("--limit", type=int, default=10, help="最大返回条数")
    p_srch.add_argument("--json", action="store_true", help="终端输出 JSON 格式")

    p_exp = sub.add_parser("export-html", help="导出深蓝灰单页离线交互知识全景 HTML")
    p_exp.add_argument("--db", type=str, default=str(DEFAULT_DB_PATH), help="SQLite 金库路径")
    p_exp.add_argument("--out", type=str, default=str(DEFAULT_HTML_PATH), help="输出 HTML 路径")
    p_exp.add_argument("--summary-out", type=str, default="", help="可选：输出全局脱敏摘要 JSON 路径")
    p_exp.add_argument("--title", type=str, default="ClipVault · 本地离线书签与双链知识金库", help="页面标题")
    p_exp.add_argument("--json", action="store_true", help="终端输出 JSON 格式")

    p_st = sub.add_parser("stats", help="查看当前知识金库统计摘要")
    p_st.add_argument("--db", type=str, default=str(DEFAULT_DB_PATH), help="SQLite 金库路径")
    p_st.add_argument("--json", action="store_true", help="终端输出 JSON 格式")

    return parser


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass

    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if not args.command:
        parser.print_help()
        return 2

    try:
        if args.command == "import-bookmarks":
            conn = open_vault_db(Path(args.db))
            try:
                raw_bm = args.bookmarks_file or args.path
                bm_path = Path(raw_bm) if raw_bm else None
                lbl = args.source_label or None
                rep = import_bookmarks(conn, bm_path, source_label=lbl)
            finally:
                conn.close()

            if args.json_out:
                out_p = Path(args.json_out)
                out_p.parent.mkdir(parents=True, exist_ok=True)
                out_p.write_text(json.dumps(rep, ensure_ascii=False, indent=2), encoding="utf-8")

            if args.json:
                print(json.dumps(rep, ensure_ascii=False, indent=2))
            else:
                s = rep["sanitization"]
                print(
                    f"[ClipVault] 书签导入完成: 共 {rep['total_bookmarks']} 条 "
                    f"(唯一 URL {rep['unique_urls']}, 重复组 {rep['duplicate_groups_count']}, "
                    f"冗余项 {rep['redundant_bookmarks_count']}) | "
                    f"清洗: BasicAuth={s['basic_auth_stripped']}, "
                    f"追踪参数={s['tracking_params_stripped']}, "
                    f"敏感参数={s['sensitive_params_redacted']} | "
                    f"耗时 {rep['elapsed_ms']} ms"
                )
            return 0

        if args.command == "ingest-docs":
            conn = open_vault_db(Path(args.db))
            try:
                rep = ingest_docs(
                    conn,
                    Path(args.dir),
                    jaccard_threshold=args.jaccard_threshold,
                    cosine_threshold=args.cosine_threshold,
                    source_label=args.source_label,
                )
            finally:
                conn.close()

            if args.json_out:
                out_p = Path(args.json_out)
                out_p.parent.mkdir(parents=True, exist_ok=True)
                out_p.write_text(json.dumps(rep, ensure_ascii=False, indent=2), encoding="utf-8")

            if args.json:
                print(json.dumps(rep, ensure_ascii=False, indent=2))
            else:
                print(
                    f"[ClipVault] 知识入库完成: 文档 {rep['total_docs']} 篇 | "
                    f"双链边 {rep['total_links']} 条 | "
                    f"孤岛文档 {rep['orphan_docs_count']} 篇 | "
                    f"高相似重叠对 {rep['similar_pairs_count']} 组 | "
                    f"耗时 {rep['elapsed_ms']} ms"
                )
            return 0

        if args.command == "search":
            q = args.query.strip()
            if not q:
                print("错误: 检索词不能为空。", file=sys.stderr)
                return 2
            db_p = Path(args.db)
            if not db_p.is_file():
                print("错误: 数据库文件不存在，请先导入书签或文档。", file=sys.stderr)
                return 1
            conn = open_vault_db(db_p)
            try:
                res = search_vault(conn, q, item_type=args.type, limit=args.limit)
            finally:
                conn.close()

            if args.json:
                print(json.dumps(res, ensure_ascii=False, indent=2))
            else:
                print(
                    f"[ClipVault] 检索 \"{res['query']}\" -> 命中 {res['total_hits']} 条 "
                    f"(展示前 {len(res['results'])} 条, 耗时 {res['elapsed_ms']} ms)"
                )
                for idx, item in enumerate(res["results"], start=1):
                    kind = "文档" if item["item_type"] == "doc" else "书签"
                    tags_s = ", ".join(item["tags"])
                    print(f"  {idx}. [{kind} | BM25={item['score']}] {item['title']} ({item['item_ref']})")
                    if tags_s:
                        print(f"     标签: {tags_s}")
                    if item["snippet"]:
                        print(f"     摘要: {item['snippet']}")
            return 0

        if args.command == "export-html":
            db_p = Path(args.db)
            if not db_p.is_file():
                print("错误: 数据库文件不存在，请先导入书签或文档。", file=sys.stderr)
                return 1
            conn = open_vault_db(db_p)
            try:
                sum_p = Path(args.summary_out) if args.summary_out else None
                res = export_html(conn, Path(args.out), summary_out_path=sum_p, page_title=args.title)
            finally:
                conn.close()

            if args.json:
                print(json.dumps(res, ensure_ascii=False, indent=2))
            else:
                print(
                    f"[ClipVault] 单页知识全景导出完成: 大小 {res['html_size_bytes']} bytes | "
                    f"SHA256={res['html_sha256']} | "
                    f"文档 {res['docs_exported']} 篇, 书签 {res['bookmarks_exported']} 条, "
                    f"图谱节点 {res['svg_nodes']} / 边 {res['svg_edges']} | "
                    f"耗时 {res['elapsed_ms']} ms"
                )
            return 0

        if args.command == "stats":
            db_p = Path(args.db)
            if not db_p.is_file():
                print("错误: 数据库文件不存在。", file=sys.stderr)
                return 1
            conn = open_vault_db(db_p)
            try:
                summary = build_vault_summary(conn)
            finally:
                conn.close()
            print(json.dumps(summary, ensure_ascii=False, indent=2))
            return 0

        parser.print_help()
        return 2

    except ValueError as exc:
        print(f"错误: {redact_sensitive_text(str(exc))}", file=sys.stderr)
        return 2
    except FileNotFoundError as exc:
        print(f"错误: {redact_sensitive_text(str(exc))}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"运行异常: {redact_sensitive_text(str(exc))}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
