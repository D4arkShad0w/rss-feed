"""
RSS Security News Bot - v11.4
=============================
Based on v10 (Persian prompts, filters, RTL fix, model fail-over are unchanged).

What's new in v11.4 (duplicate-post fixes, round 2)
---------------------------------------------------
* URL story identifiers: the talk/event id (e.g. "40c3-3445"), YouTube video id, arXiv id
  and CVE ids are now extracted from the LINK (not only the title) and stored as
  claim/seen keys — the same story uploaded per language/format (different GUID + URL)
  can no longer be posted twice.
* Entity-level fuzzy matching: >= 3 shared "strong" tokens (proper nouns, numbers/IDs,
  long words) now count as the same story even when the overall Jaccard similarity is
  far below the old threshold. Catches e.g. "hacker stole gemini 4 hydrogen and carbon
  code ..." vs "google says attacker copied gemini 4 hydrogen and carbon code".
* Dedup on the AI-generated (Persian) title: new state map `recent_fa_titles` (TTL 14
  days, capped). The same story arriving with a different feed title produced almost the
  same Persian post — it is now detected after the analysis and skipped. Persian/English
  cross-language reposts (e.g. a Chinese feed + an English feed) are caught this way too,
  because the Persian titles share the entity names.
* Telegram sendMessage failures are no longer released for retry: a timeout is ambiguous
  (Telegram may have already posted the message), so the claim is kept and promoted to
  "sent" by the next run. No more exact duplicate posts after a timed-out send.

What's new in v11.2 (duplicate-post fixes)
------------------------------------------
* Cross-source dedup: the same story arriving from several feeds with different URLs and
  slightly different titles (reposts, syndication, WeChat advisory copies ...) is now caught
  via 1) aggressive title normalization + exact match, 2) story identifiers (CVE / GHSA /
  CNNVD / CNVD / QVD extracted from the title), 3) fuzzy token similarity (Jaccard).
* New state keys `recent_titles` / `recent_ids` (TTL 14 days, capped) — old state files stay
  compatible, nothing has to be deleted.
* Seeding a new feed (/add, /import, default feeds) now also records normalized titles and
  story identifiers, so later copies of those posts are deduped too.
* sendMessage timeout raised 10s → 30s: on a timeout Telegram may have actually posted the
  message, but the entry stayed pending and was analyzed and POSTED AGAIN on the next run.

What's new in v11.1
-------------------
* Fetching is a superset of v10 again: requests -> curl_cffi (chrome, chrome120, safari,
  edge, firefox ...) -> verify=False -> optional FETCH_FALLBACK_TEMPLATE proxy. WAF block
  pages served with HTTP 200 are detected and retried. The last HTTP status is logged.
* /import  (send an OPML / txt file with caption /import, reply to a file, or /import <url>)
  and  python script.py import <file>.   Add "all" to also process recent posts.
* Built-in default feeds (hnrss.kakwalab.ovh and Business Insider) are added once
  automatically; disable with DEFAULT_FEEDS_ENABLED=0.
* /diag <url>  shows what the runner really receives from a URL.

What's new in v11
-----------------
* Feed management from Telegram (processed at the start of every run):
    /list                 show all feeds (numbered)
    /add <url> [all]      add a feed (page URLs are auto-discovered)
    /remove <n|url|word>  delete a feed
    /export [opml|txt]    receive the feed list as a file
  ...and the same from the command line:  python script.py add|remove|list|export
* Bug fixes: failed feeds were reported as "successful" and variants never tried,
  deferred / retry entries were lost behind HTTP 304, Telegram HTML cut in the middle
  of a tag, Markdown status message broken by "_" in URLs, global socket timeout,
  corrupt-state flood protection, bot token redaction in logs, and more.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import ipaddress
import json
import logging
import os
import re
import sys
import subprocess
import threading
import time
import warnings
from concurrent.futures import ThreadPoolExecutor, as_completed
from concurrent.futures import TimeoutError as FuturesTimeout
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import quote, urlparse, urljoin

import feedparser
import listparser
import requests
import urllib3
from bs4 import BeautifulSoup
from lxml import etree
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

warnings.filterwarnings("ignore", message="Unverified HTTPS request")
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

try:
    from google import genai
    from google.genai import types
    GENAI_AVAILABLE = True
except ImportError:
    genai = None  # type: ignore
    types = None  # type: ignore
    GENAI_AVAILABLE = False

try:
    from groq import Groq
    GROQ_AVAILABLE = True
except ImportError:
    GROQ_AVAILABLE = False

try:
    from curl_cffi import requests as cffi_requests
    CFFI_AVAILABLE = True
except ImportError:
    cffi_requests = None  # type: ignore
    CFFI_AVAILABLE = False

# ============================================================
# CONFIG
# ============================================================

def _env_int(name: str, default: int) -> int:
    try:
        return int((os.getenv(name) or "").strip() or default)
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float((os.getenv(name) or "").strip() or default)
    except ValueError:
        return default


BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
CHAT_ID = os.getenv("CHAT_ID", "").strip()
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
GROQ_API_KEY = os.getenv("GROQ_API_KEY", "").strip()

# Optional: comma separated Telegram user ids allowed to run /add /remove.
# Empty = anyone who can write in CHAT_ID (fine for a private chat / your own channel).
ADMIN_USER_IDS: Set[int] = {
    int(x) for x in re.split(r"[,\s]+", os.getenv("ADMIN_USER_IDS", ""))
    if x.strip().lstrip("-").isdigit()
}
# Only for local testing / self-hosted feeds (RSSHub on localhost ...)
ALLOW_PRIVATE_HOSTS = os.getenv("ALLOW_PRIVATE_HOSTS", "").strip().lower() in ("1", "true", "yes")

OPML_FILE = os.getenv("OPML_FILE", "feeds.opml")
STATE_FILE = os.getenv("STATE_FILE", "seen_ids.json")
CLAIMS_FILE = os.getenv("CLAIMS_FILE", "telegram_claims.jsonl")

MAX_WORKERS = 8
POSTS_PER_FEED = _env_int("POSTS_PER_FEED", 100)
MAX_UNDATED_ENTRIES_PER_FEED = 3     # برای RSS عادی
MAX_UNDATED_ENTRIES_HTML_FEED = 1    # برای HTML feeds (Digital Whisper)
MAX_AGE_DAYS = _env_int("MAX_AGE_DAYS", 7)
FUTURE_TOLERANCE = timedelta(hours=6)
MAX_RETRIES = _env_int("MAX_RETRIES", 5)
MAX_ENTRIES_PER_RUN = _env_int("MAX_ENTRIES_PER_RUN", 100)

FEED_TIMEOUT = 15
ARTICLE_TIMEOUT = 20
TELEGRAM_TIMEOUT = 10
GEMINI_DELAY = _env_float("GEMINI_DELAY", 5.0)
MODEL_COOLDOWN_SECONDS = 1800
TRANSIENT_COOLDOWN_SECONDS = 300
QUOTA_COOLDOWN_SECONDS = 6 * 3600     # daily quota exhausted -> skip model for the rest of the run
TELEGRAM_MAX_LEN = 4096

MAX_URL_VARIANTS = 10
MAX_DISCOVERED_FEEDS = 5
MAX_STATE_SIZE = 50000
MAX_PENDING = 1000                    # deferred / to-retry entries kept between runs
MIN_TITLE_DEDUP_LEN = 12              # shorter titles ("Update", "News") are not used for dedupe
MIN_FUZZY_TITLE_LEN = 8               # normalized titles shorter than this skip fuzzy dedupe
FUZZY_TITLE_THRESHOLD = 0.70          # token-Jaccard similarity treated as the same story
FUZZY_MIN_SHARED_TOKENS = 4           # and at least this many shared (non-stopword) tokens
RECENT_TITLE_TTL_DAYS = 14            # how long normalized titles / story IDs stay in state
MAX_RECENT_TITLES = 3000
MAX_RECENT_IDS = 1500
VARIANT_SKIP_AFTER_FAILS = 3          # stop trying URL variants for feeds failing this many runs
HEALTH_WARN_AFTER_FAILS = 5           # warn in the status message after this many failed runs

# ==================== v11.3 anti-duplicate ====================
SENT_TTL_DAYS = _env_int("SENT_TTL_DAYS", 45)
INFLIGHT_TTL_SECONDS = _env_int("INFLIGHT_TTL_SECONDS", 6 * 3600)
MAX_SENT_KEYS = _env_int("MAX_SENT_KEYS", 120000)
RUN_TIME_BUDGET = _env_int("RUN_TIME_BUDGET", 70 * 60)   # seconds per run (GitHub kills at 90)

# containment: one copy has an extra suffix -> Jaccard drops, containment stays high
FUZZY_CONTAINMENT_THRESHOLD = 0.85
FUZZY_CONTAINMENT_MIN_TOKENS = 3
FUZZY_CONTAINMENT_MIN_SHARED = 3
FUZZY_STRONG_SHARED = 3                # v11.4: >=3 shared strong tokens (entities/numbers) = same story

# dynamic suffixes a source adds on every crawl: "(40c3)", "（12）", "[1/3]", "| Site", " - Site"
_DYNAMIC_ID_SUFFIX_RE = re.compile(
    r"\s*[\(\[（【]\s*(?:[0-9a-f]{3,12}|\d{1,6})\s*[\)\]）】]\s*$", re.IGNORECASE)
_TRAILING_DASH_SOURCE_RE = re.compile(r"\s+[-–—:：]\s+[^\s].{0,40}$")
_EMOJI_RE = re.compile("[\U0001F000-\U0001FAFF\u2600-\u27BF\u2B00-\u2BFF\uFE0F\u200d]")
_FOLD_PUNCT_RE = re.compile(r"[^\w\u0600-\u06FF\u3400-\u9fff]+")

# query parameters that change on every crawl / share and never identify the article
_VOLATILE_QUERY = {
    "chksm", "scene", "srcid", "sharer_sharetime", "sharer_shareid", "isappinstalled",
    "exportkey", "poc_token", "mpshare", "pass_ticket", "spm", "share_token", "from",
    "_hsenc", "_hsmi", "utm_source", "utm_medium", "utm_campaign", "fbclid", "gclid", "ref",
}
# ==============================================================


AUTO_DELETE_DELAY = _env_int("AUTO_DELETE_DELAY", 120)   # 0 = keep status messages
SEED_NEW_FEEDS = os.getenv("SEED_NEW_FEEDS", "1").strip() != "0"

# Time budget (seconds) for ONE fetch_url() call, all fallback methods together.
FETCH_BUDGET = _env_int("FETCH_BUDGET", 60)
QUICK_FETCH_BUDGET = 20               # used for URL variants / discovery / import seeding
# Optional last resort for sites that block GitHub's IPs completely (Cloudflare "managed challenge").
# A URL template containing {url} (or {quoted_url}) of a fetch-proxy you trust, e.g.
#   FETCH_FALLBACK_TEMPLATE="https://your-proxy.example/raw?url={quoted_url}"
# Empty (default) = never send feed URLs to a third party.
FETCH_FALLBACK_TEMPLATE = os.getenv("FETCH_FALLBACK_TEMPLATE", "").strip()

MAX_IMPORT_FEEDS = _env_int("MAX_IMPORT_FEEDS", 1000)
IMPORT_SEED_BUDGET = 150              # seconds spent downloading feeds to "seed" an import

# Feeds that are added once to feeds.opml (if missing). After that you can /remove them freely:
# the bot remembers it already added them and will not add them again.
DEFAULT_FEEDS_ENABLED = os.getenv("DEFAULT_FEEDS_ENABLED", "1").strip() != "0"
DEFAULT_FEEDS: List[str] = [
    "https://hnrss.kakwalab.ovh/newest?points=300&count=100",
    "https://feeds.businessinsider.com/custom/all",
]

# ✅ RTL Fix
RLM = "\u200f"  # Right-to-Left Mark
RTL_PATTERN = re.compile(r'[\u0600-\u06FF\u0750-\u077F\u08A0-\u08FF\uFB50-\uFDFF\uFE70-\uFEFF]')

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
)

# ============================================================
# LOGGING (the bot token is never printed)
# ============================================================

class _RedactFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if BOT_TOKEN:
            try:
                msg = record.getMessage()
            except Exception:
                return True
            if BOT_TOKEN in msg:
                record.msg = msg.replace(BOT_TOKEN, "***")
                record.args = ()
        return True


logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s", datefmt="%H:%M:%S")
logger = logging.getLogger("rss_security_bot")
for _h in logging.getLogger().handlers:
    _h.addFilter(_RedactFilter())

# ============================================================
# MODEL CONFIGURATION
# ============================================================

FILTER_MODELS = [
    {"provider": "groq", "model": "openai/gpt-oss-20b"},
    {"provider": "gemini", "model": "gemini-3.5-flash-lite"},
    {"provider": "groq", "model": "qwen/qwen3.6-27b"},
    {"provider": "gemini", "model": "gemini-3.1-flash-lite"},
    {"provider": "groq", "model": "groq/compound-mini"},
]

ANALYSIS_MODELS = [
    {"provider": "groq", "model": "openai/gpt-oss-120b"},
    {"provider": "gemini", "model": "gemini-3.5-flash-lite"},
    {"provider": "groq", "model": "qwen/qwen3.8-27b"},
    {"provider": "gemini", "model": "gemini-3.1-flash-lite"},
    {"provider": "groq", "model": "groq/compound"},
    {"provider": "groq", "model": "openai/gpt-oss-20b"},
]

# ============================================================
# MODEL COOLDOWN + USAGE TRACKING
# ============================================================

class NoModelsAvailable(RuntimeError):
    pass

model_error_state: Dict[str, Tuple[float, int]] = {}

# ✅ Tracking برای پیام پایان
model_usage: Dict[str, int] = {}          # {model_key: count}
models_cooldown_run: Set[str] = set()     # مدل‌هایی که این run در cooldown رفتند

def is_transient_error(reason: str) -> bool:
    r = reason.lower()
    return ("connection" in r or "429" in reason or "timeout" in r or "rate limit" in r)

def is_quota_exhausted(reason: str) -> bool:
    """Daily quota (TPD/RPD) — retrying in 5 minutes is pointless."""
    r = reason.lower()
    return any(s in r for s in ("per day", "perday", "(tpd)", "(rpd)", "daily"))

def cooldown_for(reason: str) -> int:
    if "Invalid filter" in reason or "Empty analysis" in reason:
        return 0
    if is_quota_exhausted(reason):
        return QUOTA_COOLDOWN_SECONDS
    if is_transient_error(reason):
        return TRANSIENT_COOLDOWN_SECONDS
    return MODEL_COOLDOWN_SECONDS

def should_skip_model(model_key: str) -> bool:
    provider = model_key.split("/", 1)[0]
    for key in (model_key, f"__provider__/{provider}"):
        entry = model_error_state.get(key)
        if entry and (time.time() - entry[0]) < entry[1]:
            return True
    return False

def mark_model_error(model_key: str, reason: str = "") -> None:
    cooldown = cooldown_for(reason)
    if cooldown == 0:
        return
    # ✅ ثبت در cooldown های این run
    models_cooldown_run.add(model_key)
    model_error_state[model_key] = (time.time(), cooldown)
    if "connection" in reason.lower():
        provider = model_key.split("/", 1)[0]
        model_error_state[f"__provider__/{provider}"] = (time.time(), cooldown)
    logger.warning("[COOLDOWN] %s for %d min%s", model_key, cooldown // 60, f" — {reason[:300]}" if reason else "")

def record_model_usage(model_key: str) -> None:
    """ثبت موفقیت یک مدل برای آمار پایانی."""
    model_usage[model_key] = model_usage.get(model_key, 0) + 1


# ============================================================
# INTERESTS
# ============================================================

INTEREST_CATEGORIES: Dict[str, List[str]] = {
    "LOW-LEVEL SECURITY": ["Exploit Development", "Memory Corruption", "Use-After-Free", "Heap Exploitation", "Kernel Exploitation", "Privilege Escalation", "Sandbox Escape", "Mitigation Bypass", "PatchGuard Bypass", "Windows Defender / EDR Bypass", "0-day/1-day با تحلیل فنی"],
    "WINDOWS INTERNALS": ["Windows Internals", "Windows Kernel Security", "Driver Security", "Code Integrity", "PatchGuard", "PPL", "VBS", "Credential Guard", "ETW Security", "Security Mitigations"],
    "EDR / ENDPOINT": ["EDR Evasion", "EDR Bypass", "Detection Engineering", "Telemetry Evasion", "AMSI Bypass", "Security Product Internals"],
    "REVERSE ENGINEERING": ["Reverse Engineering", "Binary Analysis", "Malware Reverse Engineering", "Static/Dynamic Analysis", "Binary Instrumentation"],
    "FUZZING": ["Fuzzing", "Kernel Fuzzing", "Coverage-Guided Fuzzing", "Hybrid Fuzzing", "Automated Vulnerability Discovery"],
    "ROOTKIT / FIRMWARE": ["Rootkit", "Bootkit", "UEFI Security", "Firmware Security", "Secure Boot", "Hardware Root of Trust"],
    "MALWARE / ATTACK TECHNIQUES": ["Advanced Malware Analysis", "Malware Techniques", "Persistence Techniques", "Defense Evasion", "Living-off-the-Land"],
    "OS / LOW-LEVEL CS": ["Operating Systems Internals", "Computer Architecture", "Compiler Internals", "ELF/PE Internals", "Kernel Design"],
    "NETWORK / PROTOCOL SECURITY": ["Protocol Security", "Network Exploitation", "DNS Security", "SMB Security", "Authentication Protocol Security"],
    "ADVANCED CS": ["Computer Science Research", "Systems Research", "Programming Languages", "Computer Architecture", "Unusual CS Projects"],
    "MATHEMATICS": ["Pure Mathematics", "Applied Mathematics", "Number Theory", "Algebra", "Analysis", "Topology", "Geometry", "Discrete Mathematics", "Combinatorics", "Mathematical Logic", "Category Theory", "Graph Theory", "Mathematical Physics", "Dynamical Systems", "Mathematical Proofs", "Famous Mathematical Problems", "New Mathematical Discoveries"],
    "AI & MATHEMATICS": ["Mathematical Foundations of AI", "Mathematical Foundations of Machine Learning", "Learning Theory", "Optimization Theory", "Probability and Statistics for AI", "Information Theory", "Linear Algebra for AI", "Algebraic Geometry in ML", "Topological Data Analysis", "Geometric Deep Learning", "Mathematical AI Research", "Theoretical Computer Science and AI"],
    "AI SKEPTICISM / REALISM": ["AI Limitations", "LLM Limitations", "AI Hype Criticism", "AI Reality Check", "Skepticism about AGI", "AI Bubble Analysis", "Critical AI Analysis", "AI Overclaiming", "AI Evaluation Challenges", "AI Benchmark Limitations", "Empirical AI Analysis", "AI Scaling Laws Debate", "Rational AI Discourse"],
    "SECURITY CONFERENCES": ["Black Hat", "DEF CON", "USENIX Security", "NDSS", "IEEE S&P", "Pwn2Own", "Security Conference Research"],
    "THREAT INTEL / APT": ["APT", "Cyber Espionage", "State-Sponsored Cyber Operations", "Cyber Warfare", "APT Campaign Analysis", "TTP Analysis"],
    "IRAN": ["امنیت سایبری ایران", "حملات سایبری مرتبط با ایران", "گروه‌های تهدید ایرانی", "زیرساخت‌های حیاتی ایران", "تحریم‌های فناوری علیه ایران", "تحولات راهبردی ایران"],
    "CHINA": ["China Cyber Operations", "Chinese APT Groups", "China Semiconductor", "US-China Tech Competition", "China AI Strategy"],
    "MIDDLE EAST / ISRAEL": ["Middle East Cybersecurity", "Israel Cyber Operations", "Iran-Israel Cyber Conflict", "Regional Strategic Security"],
    "US NATIONAL SECURITY": ["US Cybersecurity Policy", "CISA", "Technology Export Controls", "Semiconductor Sanctions", "AI Regulation"],
    "STRATEGIC TECH": ["Semiconductor Industry", "Chip Design/Manufacturing", "AI Hardware", "GPU Architecture", "Geopolitical Technology Competition"],
    "CYBERSECURITY INDUSTRY": ["Cybersecurity Startups", "EDR/XDR Products", "Security Research Companies", "Vulnerability Research Companies", "Security Funding"],
    "DEEP TECHNICAL CONTENT": ["Technical Deep Dive", "Post-Mortem Attacks", "Root Cause Analysis", "Unusual Security Techniques", "Creative Systems Projects"],
    "HARDWARE / SDR / IOT": ["Hardware Hacking", "Software Defined Radio", "SDR", "Radiosonde Tracking", "SondeHub", "ADS-B", "RFID Security", "NFC Hacking", "Wireless Security", "IoT Security", "Embedded Systems Security", "Signals Intelligence", "SIGINT", "Radio Frequency Security", "RF Security", "Satellite Communications", "Satellite Tracking", "GPS Spoofing", "Wireless Protocols"],
    "WARFARE & MILITARY": ["Modern Warfare", "Cyber Warfare", "Military Strategy", "Defense Technology", "Military Innovation", "Drone Warfare", "Autonomous Weapons", "Electronic Warfare", "Information Warfare", "Military AI", "Defense Industry", "Arms Control", "Nuclear Strategy", "Naval Warfare", "Air Warfare", "Space Warfare", "Military Exercises", "Military Modernization", "Defense Procurement", "Military Alliances", "Asymmetric Warfare", "Hybrid Warfare", "Covert Operations", "Special Operations", "Military Intelligence", "War Analysis", "Conflict Studies", "Defense Strategy", "Munitions", "Weapons Systems", "Battlefield Technology", "Combat Systems"],
    "GOVERNANCE & STATECRAFT": ["Governance", "Statecraft", "Public Policy", "Regulatory Frameworks", "Government Technology", "Digital Government", "E-Governance", "Policy Analysis", "Institutional Reform", "Public Administration", "Civic Technology", "GovTech", "Smart Cities", "Digital Transformation", "Government Innovation", "Rule of Law", "Institutional Design", "Sovereignty", "National Resilience", "Crisis Management", "Emergency Response", "National Security Strategy", "State Capability", "Bureaucracy", "Administrative Reform"],
    "STRATEGIC AFFAIRS": ["Grand Strategy", "Geopolitical Strategy", "Strategic Competition", "Great Power Competition", "Strategic Posture", "Deterrence Theory", "Balance of Power", "Strategic Stability", "Arms Race Dynamics", "Strategic Partnerships", "Strategic Autonomy", "National Power", "Strategic Resources", "Global Order", "International System", "Multipolarity", "Strategic Realism", "Geopolitics", "Geostrategy", "Sphere of Influence", "Containment Strategy", "Power Projection", "Strategic Dilemmas", "Threat Assessment", "Strategic Forecasting", "Military Doctrine", "National Security Doctrine"],
    "FUTUROLOGY & LONG-TERM VISION": ["Futurology", "Long-term Forecasting", "Strategic Foresight", "Civilizational Analysis", "Demographic Trends", "Technological Singularity", "Post-Scarcity Economics", "Climate Geopolitics", "Resource Futures", "Space Exploration", "Mars Colonization", "Transhumanism", "AI Convergence", "Digital Sovereignty", "Technological Sovereignty", "Long-term Risk Assessment", "Existential Risk", "Civilizational Resilience", "Future of Warfare", "Technological Disruption", "Paradigm Shifts", "Long-wave Theory", "Historical Cycles", "Clash of Civilizations", "End of History", "Post-human Future", "Kardashev Scale", "Great Filter", "Fermi Paradox"],
}

def build_interests_prompt() -> str:
    return "\n".join(f"{cat}: {', '.join(ints)}" for cat, ints in INTEREST_CATEGORIES.items())

INTERESTS_PROMPT = build_interests_prompt()

# ============================================================
# HTTP SESSION (Thread-Local)
# ============================================================

def build_session() -> requests.Session:
    session = requests.Session()
    session.headers.update({
        "User-Agent": USER_AGENT,
        "Accept": "*/*",
        "Accept-Language": "en-US,en;q=0.9",
    })
    # POST is intentionally NOT retried: a retried sendMessage could post twice.
    # raise_on_status=False: after the retry the 5xx response itself is returned, so fetch_url()
    # sees the status and falls back to curl_cffi. (With the default True a persistent 503 raised
    # RetryError, which v11.0 treated as "give up" -> Cloudflare-protected feeds were lost.)
    retry = Retry(total=1, connect=1, read=1, backoff_factor=0.3,
                  status_forcelist=[500, 502, 503, 504],
                  allowed_methods=frozenset(["GET"]), raise_on_status=False)
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session

_thread_local = threading.local()

def get_http() -> requests.Session:
    if not hasattr(_thread_local, 'http'):
        _thread_local.http = build_session()
    return _thread_local.http

def is_safe_url(url: Optional[str]) -> bool:
    """http(s) only, and no localhost / private / link-local IP literals (SSRF guard)."""
    if not url:
        return False
    try:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return False
        if ALLOW_PRIVATE_HOSTS:
            return True
        host = (parsed.hostname or "").lower()
        if not host or host == "localhost" or host.endswith((".localhost", ".local", ".internal")):
            return False
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return True  # a normal hostname
        return not (ip.is_private or ip.is_loopback or ip.is_link_local
                    or ip.is_reserved or ip.is_multicast or ip.is_unspecified)
    except Exception:
        return False

_TRACKING_PARAMS = {"fbclid", "gclid", "ref", "ref_src", "alt", "mc_cid", "mc_eid"}

def normalize_url(url: str) -> str:
    try:
        parsed = urlparse(url)
        scheme = parsed.scheme or "https"
        netloc = parsed.netloc.lower().rstrip("/")
        if netloc.startswith("www."):
            netloc = netloc[4:]
        path = parsed.path.rstrip("/") or "/"
        query = ""
        if parsed.query:
            params = []
            for p in parsed.query.split("&"):
                name = p.split("=")[0].lower()
                if name.startswith("utm_") or name in _TRACKING_PARAMS:
                    continue
                params.append(p)
            if params:
                query = "?" + "&".join(params)
        return f"{scheme}://{netloc}{path}{query}"
    except Exception:
        return url

_DNS_ERROR_HINTS = ("name or service not known", "nodename nor servname", "failed to resolve",
                    "name resolution", "getaddrinfo", "could not resolve")

# Browser profiles for curl_cffi, most useful first. chrome120 stays right after "chrome": v10
# succeeded on some Cloudflare sites with it. Names this curl_cffi version doesn't know just raise
# and are skipped.
_IMPERSONATE_FULL = ("chrome", "chrome120", "chrome124", "chrome131", "safari", "safari17_0",
                     "edge", "firefox")
_IMPERSONATE_QUICK = ("chrome120", "chrome")

FEED_ACCEPT = ("application/rss+xml, application/atom+xml, application/xml;q=0.9, "
               "text/xml;q=0.8, text/html;q=0.6, */*;q=0.5")


def _ok(response: Any, allow_304: bool) -> bool:
    return response.status_code == 200 or (allow_304 and response.status_code == 304)


def fetch_url(url: str, timeout: int, extra_headers: Optional[Dict] = None,
              allow_304: bool = False, quick: bool = False,
              skip_requests: bool = False) -> Optional[requests.Response]:
    """Fetch a URL as persistently as v10 did, but with a time budget.

    1. requests
    2. curl_cffi with several browser TLS fingerprints (after ANY failure, incl. 403/404/5xx and
       timeouts — sites that block GitHub's IPs often answer a Chrome-like client)
    3. requests with verify=False (broken certificates)
    4. optional FETCH_FALLBACK_TEMPLATE proxy
    DNS failures return immediately. quick=True (variants / discovery / imports) uses fewer profiles
    and a smaller budget."""
    http = get_http()
    budget = QUICK_FETCH_BUDGET if quick else FETCH_BUDGET
    deadline = time.time() + budget
    kwargs: Dict[str, Any] = {"timeout": timeout, "allow_redirects": True}
    if extra_headers:
        kwargs["headers"] = extra_headers
    last_status: Optional[int] = None
    if not skip_requests:
        try:
            response = http.get(url, **kwargs)
            if _ok(response, allow_304):
                return response
            last_status = response.status_code
            logger.info("  [HTTP] HTTP %d → fallback: %s", response.status_code, url)
        except requests.exceptions.ConnectionError as e:
            if any(h in str(e).lower() for h in _DNS_ERROR_HINTS):
                logger.info("  [HTTP] DNS failure: %s", url)
                return None
            logger.info("  [HTTP] connection error → fallback: %s | %s", url, str(e)[:80])
        except Exception as e:   # SSL, timeout, RetryError, ...: every one of them gets the fallbacks
            logger.info("  [HTTP] requests failed → fallback: %s | %s", url, str(e)[:80])

    if CFFI_AVAILABLE:
        for imp in (_IMPERSONATE_QUICK if quick else _IMPERSONATE_FULL):
            if time.time() > deadline:
                logger.info("  [HTTP] time budget used up: %s", url)
                break
            try:
                ckw: Dict[str, Any] = {"impersonate": imp, "timeout": timeout, "allow_redirects": True}
                if extra_headers:
                    ckw["headers"] = extra_headers
                response = cffi_requests.get(url, **ckw)
                if _ok(response, allow_304):
                    logger.info("  [HTTP] ✅ curl_cffi/%s: %s", imp, url)
                    return response
                last_status = response.status_code
            except Exception:
                continue

    if time.time() <= deadline:
        try:
            response = http.get(url, verify=False, **kwargs)
            if _ok(response, allow_304):
                logger.info("  [HTTP] ✅ verify=False: %s", url)
                return response
            last_status = response.status_code
        except Exception:
            pass

    if FETCH_FALLBACK_TEMPLATE and "{" in FETCH_FALLBACK_TEMPLATE and not quick:
        try:
            proxied = FETCH_FALLBACK_TEMPLATE.replace("{quoted_url}", quote(url, safe="")).replace("{url}", url)
            response = http.get(proxied, timeout=max(timeout, 25))
            if response.status_code == 200:
                logger.info("  [HTTP] ✅ fallback proxy: %s", url)
                return response
        except Exception as e:
            logger.info("  [HTTP] fallback proxy failed: %s | %s", url, str(e)[:80])

    logger.warning("[FETCH] %s | all methods failed (last HTTP status: %s)", url, last_status)
    return None

# ============================================================
# CLIENT INITIALIZATION
# ============================================================

gemini_client = None
groq_client = None

if GEMINI_API_KEY and GENAI_AVAILABLE:
    try:
        gemini_client = genai.Client(api_key=GEMINI_API_KEY)
        logger.info("Gemini initialized.")
    except Exception as e:
        logger.error("Gemini init failed: %s", e)
else:
    logger.warning("GEMINI_API_KEY missing or google-genai not installed.")

if GROQ_AVAILABLE and GROQ_API_KEY:
    try:
        groq_client = Groq(api_key=GROQ_API_KEY)
        logger.info("Groq initialized via official Groq SDK.")
    except Exception as e:
        logger.error("Groq init failed: %s", e)
        groq_client = None
else:
    logger.warning("GROQ_API_KEY missing or groq package not installed.")

# ============================================================
# STATE
# ============================================================

class StateCorrupt(RuntimeError):
    pass


class StateCheckpointError(RuntimeError):
    """A durable claim could not be committed; do not send the Telegram post."""


def _persist_durable_claim(keys: Set[str], fa_title: str, when: float) -> None:
    """Append one small claim record and push it before calling Telegram.

    The large seen_ids.json is deliberately NOT committed per post. Only this
    append-only JSONL ledger is checkpointed, keeping each commit small.
    """
    if os.getenv("STATE_CHECKPOINT_GIT_PUSH", "") != "1":
        return
    if os.getenv("GITHUB_ACTIONS", "").lower() != "true":
        raise StateCheckpointError("Checkpoint push is enabled outside GitHub Actions")

    branch = (os.getenv("GITHUB_REF_NAME") or "").strip()
    if not branch:
        raise StateCheckpointError("GITHUB_REF_NAME is missing")

    record = {
        "ts": float(when),
        "keys": sorted(str(k) for k in keys if k),
        "fa_title": str(fa_title or "").strip(),
    }
    if not record["keys"]:
        raise StateCheckpointError("Refusing to persist an empty article claim")

    try:
        root = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            check=True, capture_output=True, text=True,
        ).stdout.strip()
        ledger_abs = os.path.abspath(CLAIMS_FILE)
        rel = os.path.relpath(ledger_abs, root)
        if rel == ".." or rel.startswith(".." + os.sep):
            raise StateCheckpointError("Claims ledger is outside the Git repository")

        with open(ledger_abs, "a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")
            f.flush()
            os.fsync(f.fileno())

        subprocess.run(
            ["git", "add", "--", rel], cwd=root,
            check=True, capture_output=True, text=True,
        )
        changed = subprocess.run(
            ["git", "diff", "--cached", "--quiet", "--", rel],
            cwd=root, capture_output=True, text=True,
        )
        if changed.returncode == 0:
            raise StateCheckpointError("Claim ledger did not produce a Git change")
        if changed.returncode != 1:
            raise StateCheckpointError("Could not inspect staged claim ledger")

        subprocess.run(
            [
                "git", "-c", "user.name=github-actions[bot]",
                "-c", "user.email=41898282+github-actions[bot]@users.noreply.github.com",
                "commit", "--only", "-m", "chore: checkpoint Telegram claim [skip ci]",
                "--", rel,
            ],
            cwd=root, check=True, capture_output=True, text=True,
        )
        subprocess.run(
            ["git", "push", "origin", f"HEAD:refs/heads/{branch}"],
            cwd=root, check=True, capture_output=True, text=True,
        )
        logger.info("[STATE] Durable claim pushed (%d keys)", len(record["keys"]))
    except StateCheckpointError:
        raise
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or str(exc)).strip()
        raise StateCheckpointError(
            f"Git claim checkpoint failed (exit {exc.returncode}): {detail[-1200:]}"
        ) from exc
    except Exception as exc:
        raise StateCheckpointError(f"Could not persist article claim: {exc}") from exc


def _load_durable_claim_ledger(state) -> None:
    """Load claims left by an interrupted runner and treat them as already posted."""
    if not os.path.isfile(CLAIMS_FILE):
        return
    cutoff = time.time() - SENT_TTL_DAYS * 86400
    loaded = 0
    try:
        with open(CLAIMS_FILE, "r", encoding="utf-8") as f:
            for line_no, line in enumerate(f, 1):
                if not line.strip():
                    continue
                try:
                    item = json.loads(line)
                    ts = float(item.get("ts", 0))
                    if ts < cutoff:
                        continue
                    for key in item.get("keys", []):
                        if key:
                            state.seen_keys.setdefault(str(key), ts)
                    fa_title = str(item.get("fa_title") or "").strip()
                    if fa_title:
                        state.mark_fa_title(fa_title, ts)
                    loaded += 1
                except Exception as exc:
                    raise StateCheckpointError(
                        f"Invalid {CLAIMS_FILE} record on line {line_no}: {exc}"
                    ) from exc
    except StateCheckpointError:
        raise
    except Exception as exc:
        raise StateCheckpointError(f"Could not read {CLAIMS_FILE}: {exc}") from exc
    if loaded:
        logger.info("[STATE] Loaded %d durable claim record(s)", loaded)


def title_hash_of(title: str) -> str:
    t = (title or "").lower().strip()
    if len(t) < MIN_TITLE_DEDUP_LEN:
        return ""
    return hashlib.sha256(t.encode("utf-8")).hexdigest()


# ============================================================
# CROSS-SOURCE DEDUP (v11.2)
# The same story often arrives from several feeds with different URLs and slightly
# different titles (reposts, syndication, WeChat advisory copies ...). Exact GUID/URL/
# title-hash checks miss those, so we add: normalized-title exact match, story
# identifiers (CVE/GHSA/CNNVD/CNVD/QVD) and fuzzy token similarity.
# ============================================================

_DIACRITICS_RE = re.compile(r"[\u064b-\u065f\u0670\u0640]")          # Arabic diacritics + tatweel
_INVISIBLE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff]")   # zero-width / bidi marks
_WS_RE = re.compile(r"\s+")
_TRAILING_SOURCE_RE = re.compile(r"\s+[|｜]\s*[^|｜]{2,40}$")        # "Title | SiteName" suffix

_ARABIC_MAP = str.maketrans({"ي": "ی", "ك": "ک", "أ": "ا", "إ": "ا", "آ": "ا", "ة": "ه"})

_STORY_ID_RES = [re.compile(p, re.IGNORECASE) for p in (
    r"\bCVE-\d{4}-\d{4,7}\b",
    r"\bGHSA(?:-[a-z0-9]{4}){3}",
    r"\bCNNVD-\d{6,}-\d{2,}",
    r"\bCNVD-\d{4}-\d{4,}",
    r"\bQVD-\d{4}-\d{4,}",
)]
_MAX_IDS_PER_TITLE = 5

_EN_STOPWORDS = {"the", "a", "an", "of", "in", "on", "for", "to", "by", "with", "and", "or",
                 "is", "are", "was", "were", "be", "been", "as", "at", "from", "this", "that",
                 "it", "its", "new", "into", "over", "after", "amid", "via", "up", "out",
                 "no", "not", "but", "how", "why", "what", "when", "vs"}
_FA_STOPWORDS = {"از", "به", "با", "در", "که", "این", "برای", "است", "های", "یک", "تا", "و",
                 "روی", "را", "هم", "شد", "شده", "می", "نیز", "ها"}
_STOPWORDS = _EN_STOPWORDS | _FA_STOPWORDS


def normalize_title(title: str) -> str:
    """Aggressive normalization for duplicate detection (NOT for display): unescape HTML,
    unify Arabic/Persian letters, drop diacritics / invisible marks / emojis, strip the dynamic
    suffixes a source adds on every crawl ("(40c3)", "| SiteName", " - SiteName", "【...】"),
    casefold and fold punctuation."""
    t = clean_html(title or "")
    if not t:
        return ""
    t = _DIACRITICS_RE.sub("", t)
    t = t.translate(_ARABIC_MAP)
    t = _INVISIBLE_RE.sub("", t)
    t = _EMOJI_RE.sub(" ", t)
    for _ in range(4):
        before = t
        t = _DYNAMIC_ID_SUFFIX_RE.sub("", t)               # «(40c3)», «（12）», «[1/3]»
        t = _TRAILING_SOURCE_RE.sub("", t)                 # «| SiteName»
        m = _TRAILING_DASH_SOURCE_RE.search(t)             # « - SiteName»
        if m and len(m.group(0).split()) <= 3 and not re.search(r"\d", m.group(0)):
            t = t[:m.start()]
        t = re.sub(r"【[^】]{0,40}】", " ", t)
        t = re.sub(r"\[[^\]]{0,40}\]", " ", t)
        if t == before:
            break
    t = (t.replace("「", " ").replace("」", " ")
          .replace("《", " ").replace("》", " "))
    t = t.casefold()
    t = _FOLD_PUNCT_RE.sub(" ", t)
    return _WS_RE.sub(" ", t).strip()


def canonical_link(url: str) -> str:
    """Stable form of a URL for duplicate detection: keeps the parameters that identify the
    article, drops the ones that change on every crawl / share (WeChat, Sogou, utm_*, ...)."""
    if not url:
        return ""
    n = normalize_url(url)
    try:
        p = urlparse(n)
    except Exception:
        return n
    host = (p.hostname or "").lower()
    query = []
    for item in (p.query or "").split("&"):
        if not item:
            continue
        k, _sep, _v = item.partition("=")
        if not k:
            query.append(item)
            continue
        if host.endswith("mp.weixin.qq.com"):
            if k in ("__biz", "mid", "idx", "sn"):
                query.append(item)
            continue
        if "sogou.com" in host:
            continue
        if k.lower() not in _VOLATILE_QUERY:
            query.append(item)
    base = f"{p.scheme}://{p.netloc}{p.path}"
    if "sogou.com" in host:
        return base
    return base + ("?" + "&".join(query) if query else "")


def _needs_canonical_key(url: str) -> bool:
    """Only URLs whose normalized form is not enough (session tokens / mirrors) get a stored key."""
    low = (url or "").lower()
    return "mp.weixin.qq.com" in low or "sogou.com" in low


def story_fingerprint(title: str) -> str:
    """Stable fingerprint of the STORY: independent of "(40c3)", the site name, emojis and the
    feed GUID. 16 hex chars — small enough to keep 100k of them in the state file."""
    nt = normalize_title(title)
    if len(nt) < MIN_TITLE_DEDUP_LEN:
        return ""
    return hashlib.sha1(nt.encode("utf-8")).hexdigest()[:16]


def story_keys(entry_id: str, link: str, title: str,
               extra_links: Tuple[str, ...] = ()) -> Set[str]:
    """Canonical identity keys of one entry, used by the claim / posted map.
    v11.4: also includes story identifiers extracted from the URLs (talk/event id,
    YouTube video id, arXiv id, CVE), so the same story published per language/format
    (different GUID + URL, same id) is recognised as one story."""
    keys: Set[str] = set()
    if entry_id:
        guid = str(entry_id).strip()
        if guid:
            keys.add("guid:" + hashlib.sha256(guid.encode("utf-8")).hexdigest()[:32])
    fp = story_fingerprint(title)
    if fp:
        keys.add("fp:" + fp)
    for l in (link, *extra_links):
        if not l:
            continue
        c = canonical_link(l)
        if c:
            # Hash every canonical URL so ordinary sites also participate in
            # durable cross-feed deduplication without storing raw URLs.
            url_hash = hashlib.sha256(c.encode("utf-8")).hexdigest()
            keys.add("url:" + url_hash)
            # Keep the legacy WeChat/Sogou key for compatibility with existing
            # seen_keys entries written by earlier versions.
            if _needs_canonical_key(l):
                keys.add("u:" + c)
        keys |= extract_url_identifiers(l)
    return keys


def title_tokens(norm_title: str) -> Set[str]:
    """Tokens for fuzzy matching: unicode words (minus stopwords), number groups and
    CJK character bigrams (Chinese titles have no spaces)."""
    toks: Set[str] = set()
    for w in re.findall(r"[^\W\d_]{2,}", norm_title, re.UNICODE):
        toks.add(w)
    for num in re.findall(r"\d{2,}", norm_title):
        toks.add(num)
    for run in re.findall(r"[\u3400-\u9fff\uf900-\ufaff]+", norm_title):
        if len(run) == 1:
            toks.add(run)
        else:
            toks.update(run[i:i + 2] for i in range(len(run) - 1))
    return toks - _STOPWORDS


def extract_identifiers(title: str) -> Set[str]:
    """Story identifiers that pin down one specific vulnerability/story, e.g. the same
    WeChat advisory republished by 20 accounts under 20 different titles."""
    if not title:
        return set()
    out: Set[str] = set()
    for rx in _STORY_ID_RES:
        for m in rx.finditer(title):
            out.add(m.group(0).upper())
            if len(out) >= _MAX_IDS_PER_TITLE:
                return out
    return out


# ---- v11.4: story identifiers that live in the URL, not in the title -----------------
_URL_TALK_ID_RE = re.compile(r"(?<![\w-])([a-z0-9]{2,12}-\d{2,6})(?!\d)", re.IGNORECASE)
_URL_YT_RE = re.compile(
    r"(?:youtu\.be/|youtube\.com/(?:watch\?(?:[^#]*&)?v=|shorts/|embed/|live/))([\w-]{11})",
    re.IGNORECASE)
_URL_ARXIV_RE = re.compile(r"arxiv\.org/(?:abs|pdf)/([0-9]{4}\.[0-9]{4,5})(?:v\d+)?", re.IGNORECASE)
_URL_CVE_RE = re.compile(r"(CVE-\d{4}-\d{4,8})", re.IGNORECASE)


def extract_url_identifiers(url: str) -> Set[str]:
    """Identifiers of the STORY hidden in the link: e.g. media.ccc.de uploads the same talk
    as several files (…40c3-3445-eng…, …40c3-3445-fra…) with different GUIDs/URLs — the
    talk id "40c3-3445" is shared by all of them. Talk ids are only honoured on ccc.de
    hosts to avoid false merges on other sites."""
    out: Set[str] = set()
    if not url:
        return out
    try:
        host = (urlparse(url).hostname or "").lower()
    except Exception:
        return out
    if host.endswith("ccc.de"):
        for m in _URL_TALK_ID_RE.finditer(urlparse(url).path):
            out.add("tid:" + m.group(1).lower())
    m = _URL_YT_RE.search(url)
    if m:
        out.add("yt:" + m.group(1).lower())
    m = _URL_ARXIV_RE.search(url)
    if m:
        out.add("arxiv:" + m.group(1))
    for m in _URL_CVE_RE.finditer(url):
        out.add(m.group(1).upper())
    return out


def _strong_tokens(toks: Set[str]) -> Set[str]:
    """Tokens that carry identity: entities, long words, numbers/IDs. Short filler words
    ("bug", "says", "new") are excluded, so two headlines about the same story match on
    the names that matter while unrelated headlines do not."""
    return {t for t in toks if any(c.isdigit() for c in t) or len(t) >= 4}


class TitleIndex:
    """In-memory token index over normalized titles for fast fuzzy duplicate lookup."""

    MIN_TOKENS = 2                       # was 3: short Persian/Chinese titles were never matched

    def __init__(self) -> None:
        self._tokens: Dict[str, Set[str]] = {}
        self._strong: Dict[str, Set[str]] = {}
        self._inv: Dict[str, Set[str]] = {}

    def add(self, norm_title: str) -> None:
        if not norm_title or norm_title in self._tokens:
            return
        toks = title_tokens(norm_title)
        if len(toks) < self.MIN_TOKENS:
            return
        self._tokens[norm_title] = toks
        self._strong[norm_title] = _strong_tokens(toks)
        for t in toks:
            self._inv.setdefault(t, set()).add(norm_title)

    def find_duplicate(self, norm_title: str) -> Optional[str]:
        toks = title_tokens(norm_title)
        if len(toks) < self.MIN_TOKENS:
            return None
        counts: Dict[str, int] = {}
        for t in toks:
            for key in self._inv.get(t, ()):
                counts[key] = counts.get(key, 0) + 1
        strong = _strong_tokens(toks)
        for key, shared in counts.items():
            other = self._tokens.get(key)
            if not other:
                continue
            union = len(toks) + len(other) - shared
            if not union:
                continue
            jaccard = shared / union
            containment = shared / min(len(toks), len(other))
            if shared >= FUZZY_MIN_SHARED_TOKENS and jaccard >= FUZZY_TITLE_THRESHOLD:
                return key
            if (shared >= FUZZY_CONTAINMENT_MIN_SHARED
                    and len(toks) >= FUZZY_CONTAINMENT_MIN_TOKENS
                    and len(other) >= FUZZY_CONTAINMENT_MIN_TOKENS
                    and containment >= FUZZY_CONTAINMENT_THRESHOLD):
                return key
            # v11.4: entity-level match — the same story reworded by another source keeps
            # its proper nouns / numbers / ids ("gemini", "google", "hydrogen", CVE-…)
            s_other = self._strong.get(key)
            if s_other and len(strong & s_other) >= FUZZY_STRONG_SHARED:
                return key
        return None


@dataclass
class State:
    seen: Dict[str, float] = field(default_factory=dict)
    retries: Dict[str, int] = field(default_factory=dict)
    seen_urls: Dict[str, float] = field(default_factory=dict)
    seen_titles: Dict[str, float] = field(default_factory=dict)
    etags: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    pending: Dict[str, Dict[str, Any]] = field(default_factory=dict)       # deferred / to-retry entries
    feed_health: Dict[str, Dict[str, Any]] = field(default_factory=dict)   # {url: {fails, last_ok}}
    tg_offset: int = 0                                                      # last handled Telegram update_id
    feed_alias: Dict[str, str] = field(default_factory=dict)               # feed url -> variant URL that worked
    defaults_applied: Dict[str, float] = field(default_factory=dict)       # DEFAULT_FEEDS already offered
    recent_titles: Dict[str, float] = field(default_factory=dict)          # normalized title -> ts (v11.2)
    recent_fa_titles: Dict[str, float] = field(default_factory=dict)       # v11.4: normalized AI (Persian) title -> ts
    recent_ids: Dict[str, float] = field(default_factory=dict)             # CVE/GHSA/... -> ts (v11.2)
    fa_index: TitleIndex = field(default_factory=TitleIndex, init=False, repr=False, compare=False)  # v11.4
    seen_keys: Dict[str, float] = field(default_factory=dict)              # "fp:..." / "u:..." -> ts (v11.3)
    inflight: Dict[str, float] = field(default_factory=dict)               # claimed right before send (v11.3)

    @staticmethod
    def _as_dict(value: Any) -> Dict:
        if isinstance(value, list):
            return {k: 0.0 for k in value}
        return value if isinstance(value, dict) else {}

    @classmethod
    def load(cls, path: str = STATE_FILE) -> "State":
        if not os.path.exists(path):
            return cls()
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception as e:
            # An empty state would re-send every article of the last week, so stop instead.
            raise StateCorrupt(f"{path} cannot be read: {e}") from e
        if not isinstance(data, dict):
            raise StateCorrupt(f"{path} has an unexpected format")
        return cls(
            seen=cls._as_dict(data.get("seen")),
            retries=cls._as_dict(data.get("retries")),
            seen_urls=cls._as_dict(data.get("seen_urls")),
            seen_titles=cls._as_dict(data.get("seen_titles")),
            etags=cls._as_dict(data.get("etags")),
            pending=cls._as_dict(data.get("pending")),
            feed_health=cls._as_dict(data.get("feed_health")),
            tg_offset=int(data.get("tg_offset") or 0),
            feed_alias=cls._as_dict(data.get("feed_alias")),
            defaults_applied=cls._as_dict(data.get("defaults_applied")),
            recent_titles=cls._as_dict(data.get("recent_titles")),
            recent_fa_titles=cls._as_dict(data.get("recent_fa_titles")),
            recent_ids=cls._as_dict(data.get("recent_ids")),
            seen_keys=cls._as_dict(data.get("seen_keys")),
            inflight=cls._as_dict(data.get("inflight")),
        )

    def save(self, path: str = STATE_FILE) -> None:
        try:
            def ints(d: Dict) -> Dict:
                return {k: int(v) for k, v in d.items()}
            payload = {
                "seen": ints(self.seen), "retries": self.retries,
                "seen_urls": ints(self.seen_urls), "seen_titles": ints(self.seen_titles),
                "etags": self.etags, "pending": self.pending,
                "feed_health": self.feed_health, "tg_offset": self.tg_offset,
                "feed_alias": self.feed_alias, "defaults_applied": ints(self.defaults_applied),
                "recent_titles": self.recent_titles, "recent_ids": self.recent_ids,
                "recent_fa_titles": ints(self.recent_fa_titles),
                "seen_keys": ints(self.seen_keys), "inflight": ints(self.inflight),
            }
            temp = path + ".tmp"
            with open(temp, "w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False, separators=(",", ":"))
            os.replace(temp, path)
        except Exception as e:
            logger.error("State save error: %s", e)
            if os.getenv("STATE_CHECKPOINT_GIT_PUSH", "") == "1":
                raise StateCheckpointError(f"Could not save {path}: {e}") from e

    # ---------- v11.3: claim  →  sendMessage  →  confirm ----------

    def is_posted(self, keys: Set[str]) -> Optional[str]:
        for k in keys:
            if k in self.seen_keys:
                return "sent:" + k
            if k in self.inflight:
                return "inflight:" + k
        return None

    def claim(self, keys: Set[str], fa_title: str = "") -> bool:
        """Persist a compact claim to GitHub BEFORE sending the Telegram message."""
        hit = self.is_posted(keys)
        if hit:
            logger.info("[CLAIM] skip — already %s", hit)
            return False
        now = time.time()
        for k in keys:
            self.inflight[k] = now
        if fa_title:
            self.mark_fa_title(fa_title, now)
        self.save()
        _persist_durable_claim(keys, fa_title, now)
        return True

    def confirm(self, keys: Set[str]) -> None:
        now = time.time()
        for k in keys:
            self.inflight.pop(k, None)
            self.seen_keys[k] = now
        self.save()

    def release(self, keys: Set[str]) -> None:
        """Send clearly failed -> let the next run try again."""
        for k in keys:
            self.inflight.pop(k, None)
        self.save()

    def mark_seen(self, entry_id: str, link: str, title: str,
                  summary: str = "", when: Optional[float] = None,
                  extra_links: Tuple[str, ...] = ()) -> None:
        when = when or time.time()
        if entry_id:
            self.seen[entry_id] = when
        for l in (link, *extra_links):
            if not l:
                continue
            self.seen_urls[normalize_url(l)] = when
            c = canonical_link(l)
            if c:
                self.seen_urls[c] = when
        th = title_hash_of(title)
        if th:
            self.seen_titles[th] = when
        nt = normalize_title(title)
        if len(nt) >= MIN_FUZZY_TITLE_LEN:
            self.recent_titles[nt] = when
        for sid in extract_identifiers(title):
            self.recent_ids[sid] = when
        for k in story_keys(entry_id, link, title, extra_links):
            self.seen_keys[k] = when

    # ---------- v11.4: dedup on the AI-generated (Persian) title ----------
    def rebuild_fa_index(self) -> None:
        idx = TitleIndex()
        for t in self.recent_fa_titles:
            idx.add(t)
        self.fa_index = idx

    def __post_init__(self) -> None:
        self.rebuild_fa_index()

    def mark_fa_title(self, fa_title: str, when: Optional[float] = None) -> None:
        """Record the Persian title the bot actually posted (plus its CVE/GHSA ids), so the
        same story republished by another feed under a different title is skipped after
        analysis instead of being posted again."""
        when = when or time.time()
        nt = normalize_title(fa_title)
        if len(nt) >= MIN_FUZZY_TITLE_LEN:
            self.recent_fa_titles[nt] = when
            self.fa_index.add(nt)
        for sid in extract_identifiers(fa_title):
            self.recent_ids[sid] = when

    def fa_dup_of(self, fa_title: str) -> Optional[str]:
        nt = normalize_title(fa_title)
        if len(nt) < MIN_FUZZY_TITLE_LEN:
            return None
        if nt in self.recent_fa_titles:
            return nt
        return self.fa_index.find_duplicate(nt)

    def cleanup(self) -> None:
        # v11.3: an entry still "claimed" when a NEW run starts means the previous run died
        # between claim() and confirm()/release(). Telegram most likely already has the message,
        # so promote it to "sent" instead of posting it a second time.
        if self.inflight:
            promoted = 0
            for k, ts in self.inflight.items():
                self.seen_keys.setdefault(k, ts)
                promoted += 1
            logger.info("[CLEANUP] inflight: %d leftover claim(s) promoted to sent", promoted)
            self.inflight = {}

        def cap(d: Dict, name: str) -> Dict:
            if len(d) > MAX_STATE_SIZE:
                items = sorted(d.items(), key=lambda x: x[1], reverse=True)
                d = dict(items[:MAX_STATE_SIZE])
                logger.info("[CLEANUP] %s: capped to %d", name, MAX_STATE_SIZE)
            return d
        self.seen = cap(self.seen, "seen")
        self.seen_urls = cap(self.seen_urls, "seen_urls")
        self.seen_titles = cap(self.seen_titles, "seen_titles")
        cutoff = time.time() - RECENT_TITLE_TTL_DAYS * 86400
        for name in ("recent_titles", "recent_fa_titles", "recent_ids"):
            d: Dict[str, float] = getattr(self, name)
            expired = {k: v for k, v in d.items() if v > cutoff}
            if len(expired) < len(d):
                logger.info("[CLEANUP] %s: expired %d (TTL %d days)", name, len(d) - len(expired),
                            RECENT_TITLE_TTL_DAYS)
            limit = MAX_RECENT_IDS if name == "recent_ids" else MAX_RECENT_TITLES
            if len(expired) > limit:
                newest = sorted(expired.items(), key=lambda x: x[1], reverse=True)
                expired = dict(newest[:limit])
            setattr(self, name, expired)
        # --- v11.3: story fingerprints ---
        cutoff_keys = time.time() - SENT_TTL_DAYS * 86400
        self.seen_keys = {k: v for k, v in self.seen_keys.items() if v > cutoff_keys}
        if len(self.seen_keys) > MAX_SENT_KEYS:
            newest = sorted(self.seen_keys.items(), key=lambda x: x[1], reverse=True)
            self.seen_keys = dict(newest[:MAX_SENT_KEYS])
            logger.info("[CLEANUP] seen_keys: capped to %d", MAX_SENT_KEYS)
        now = time.time()
        old = [k for k, v in self.etags.items() if now - (v or {}).get("last_fetch", 0) > 30 * 86400]
        for k in old:
            del self.etags[k]
        if old:
            logger.info("[CLEANUP] etags: removed %d stale (kept %d)", len(old), len(self.etags))
        if len(self.retries) > 500:
            top = sorted(self.retries.items(), key=lambda x: x[1], reverse=True)
            self.retries = dict(top[:200])
        if len(self.pending) > MAX_PENDING:
            newest = sorted(self.pending.items(), key=lambda kv: kv[1].get("pub") or [0], reverse=True)
            self.pending = dict(newest[:MAX_PENDING])
        self.rebuild_fa_index()   # v11.4: pruned lists -> rebuild the in-memory index


# live state, handed to process_entry() so it can claim an entry BEFORE sending (v11.3)
_STATE: Optional["State"] = None

# ============================================================
# TEXT CLEANING + MARKDOWN → HTML + RTL
# ============================================================

def clean_html(text: Any) -> str:
    if not text:
        return ""
    try:
        text = html.unescape(str(text))
        soup = BeautifulSoup(text, "html.parser")
        text = soup.get_text(" ", strip=True)
        return re.sub(r"\s+", " ", text).strip()
    except Exception:
        return str(text).strip()

def escape_html_text(text: Any) -> str:
    if not text:
        return ""
    return html.escape(str(text), quote=False)

def markdown_to_html(text: str) -> str:
    if not text:
        return ""
    text = re.sub(r"```[\w]*\n?(.*?)```", r"<pre>\1</pre>", text, flags=re.DOTALL)
    text = re.sub(r"`([^`]+)`", r"<code>\1</code>", text)
    text = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", text, flags=re.DOTALL)
    text = re.sub(r"__(.+?)__", r"<b>\1</b>", text, flags=re.DOTALL)
    text = re.sub(r"(?<!\*)\*(?!\s)(.+?)(?<!\s)\*(?!\*)", r"<i>\1</i>", text, flags=re.DOTALL)
    text = re.sub(r"(?<!\w)_(?!\s)(.+?)(?<!\s)_(?!\w)", r"<i>\1</i>", text, flags=re.DOTALL)
    text = re.sub(r"^#{1,6}\s+(.+)$", r"<b>\1</b>", text, flags=re.MULTILINE)
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    text = text.replace("**", "")
    text = re.sub(r"(?<!\w)\*(?!\d)", "", text)
    return text.strip()

def strip_markdown(text: str) -> str:
    if not text:
        return ""
    text = re.sub(r"```[\w]*\n?(.*?)```", r"\1", text, flags=re.DOTALL)
    text = re.sub(r"`([^`]+)`", r"\1", text)
    text = re.sub(r"\*\*(.+?)\*\*", r"\1", text, flags=re.DOTALL)
    text = re.sub(r"__(.+?)__", r"\1", text, flags=re.DOTALL)
    text = re.sub(r"(?<!\*)\*(?!\s)(.+?)(?<!\s)\*(?!\*)", r"\1", text, flags=re.DOTALL)
    text = re.sub(r"(?<!\w)_(?!\s)(.+?)(?<!\s)_(?!\w)", r"\1", text, flags=re.DOTALL)
    text = re.sub(r"^#{1,6}\s+", "", text, flags=re.MULTILINE)
    text = text.replace("**", "")
    return text.strip()

# ✅ RTL Fix — RLM (U+200F) در ابتدای خطوط دارای متن فارسی
def apply_rtl_marks(text: str) -> str:
    """هر خطی که حاوی حروف فارسی/عربی است را با RLM شروع کن.
    این کار direction پاراگراف را RTL قفل می‌کند و کلمات انگلیسی
    (مثل Docker یا EDR) که ابتدای خط می‌آیند، جابجا نمی‌شوند."""
    if not text:
        return text
    lines = text.split("\n")
    fixed = []
    for line in lines:
        if line and not line.startswith(RLM) and RTL_PATTERN.search(line):
            line = RLM + line
        fixed.append(line)
    return "\n".join(fixed)

# ============================================================
# TELEGRAM (API wrapper, status messages, article messages)
# ============================================================

def tg_api(method: str, payload: Optional[Dict[str, Any]] = None,
           files: Optional[Dict[str, Any]] = None,
           timeout: int = TELEGRAM_TIMEOUT) -> Tuple[bool, Dict[str, Any]]:
    """Call a Bot API method. Returns (ok, json). Honors 429 retry_after once."""
    if not BOT_TOKEN:
        return False, {"description": "BOT_TOKEN missing"}
    url = f"https://api.telegram.org/bot{BOT_TOKEN}/{method}"
    for attempt in range(2):
        try:
            if files:
                resp = get_http().post(url, data=payload, files=files, timeout=max(timeout, 30))
            else:
                resp = get_http().post(url, json=payload, timeout=timeout)
            try:
                data = resp.json()
            except ValueError:
                data = {"description": resp.text[:300]}
            if resp.ok and data.get("ok", True):
                return True, data
            if resp.status_code == 429 and attempt == 0:
                wait = min(int((data.get("parameters") or {}).get("retry_after", 5)) + 1, 60)
                logger.warning("Telegram 429 on %s → waiting %ds", method, wait)
                time.sleep(wait)
                continue
            logger.error("Telegram %s error: %s %s", method, resp.status_code, str(data.get("description", ""))[:300])
            return False, data
        except Exception as e:
            logger.error("Telegram %s exception: %s", method, e)
            return False, {"description": str(e)}
    return False, {}


def _strip_tags(text: str) -> str:
    return html.unescape(re.sub(r"<[^>]+>", "", text))


def tg_send_html(text: str, *, disable_notification: bool = False,
                 link_preview: Optional[Dict[str, Any]] = None,
                 plain_fallback: Optional[str] = None) -> Tuple[bool, Dict[str, Any]]:
    """Send HTML; if Telegram can't parse it, resend as plain text instead of losing the message."""
    if not BOT_TOKEN or not CHAT_ID:
        return False, {}
    payload: Dict[str, Any] = {"chat_id": CHAT_ID, "text": text, "parse_mode": "HTML"}
    if disable_notification:
        payload["disable_notification"] = True
    if link_preview is not None:
        payload["link_preview_options"] = link_preview
    # v11.2: 30s instead of 10s. A timeout is ambiguous — Telegram may have actually
    # posted the message while we saw a failure; the entry then stayed pending and was
    # posted AGAIN on the next run. The longer timeout makes that much less likely.
    ok, data = tg_api("sendMessage", payload, timeout=30)
    if not ok and "parse entities" in str(data.get("description", "")).lower():
        logger.warning("Telegram rejected the HTML → resending as plain text")
        payload.pop("parse_mode", None)
        payload["text"] = (plain_fallback if plain_fallback is not None else _strip_tags(text))[:TELEGRAM_MAX_LEN]
        ok, data = tg_api("sendMessage", payload, timeout=30)
    return ok, data


_status_messages: List[Tuple[int, float]] = []   # (message_id, sent_at)


def send_status_message(text: str) -> bool:
    """Silent status message; deleted automatically by cleanup_status_messages()."""
    if len(text) > 4000:
        text = text[:3990] + "\n…"
    ok, data = tg_send_html(text, disable_notification=True, link_preview={"is_disabled": True})
    if ok and AUTO_DELETE_DELAY > 0:
        mid = (data.get("result") or {}).get("message_id")
        if mid:
            _status_messages.append((mid, time.time()))
    return ok


def cleanup_status_messages(wait: bool = True) -> None:
    """Delete status messages once each is AUTO_DELETE_DELAY seconds old (sleeps only for the remainder)."""
    if not _status_messages:
        return
    if wait:
        newest = max(t for _, t in _status_messages)
        remaining = AUTO_DELETE_DELAY - (time.time() - newest)
        if remaining > 0:
            time.sleep(remaining)
    for mid, _ in _status_messages:
        ok, _data = tg_api("deleteMessage", {"chat_id": CHAT_ID, "message_id": mid})
        if ok:
            logger.info("Auto-deleted status message %d", mid)
    _status_messages.clear()


_TAG_RE = re.compile(r"<(/?)(b|i|code|pre|a)(\s[^>]*)?>")


def fix_html_nesting(text: str) -> str:
    """Make b/i/code/pre/a tags well-nested: drop stray closers, close what is left open."""
    out: List[str] = []
    stack: List[Tuple[str, str]] = []
    pos = 0
    for m in _TAG_RE.finditer(text):
        out.append(text[pos:m.start()])
        pos = m.end()
        closing, name = m.group(1) == "/", m.group(2)
        if not closing:
            out.append(m.group(0))
            stack.append((name, m.group(0)))
            continue
        idx = next((i for i in range(len(stack) - 1, -1, -1) if stack[i][0] == name), None)
        if idx is None:
            continue  # stray closing tag
        reopen = stack[idx + 1:]
        for n, _ in reversed(reopen):
            out.append(f"</{n}>")
        out.append(f"</{name}>")
        for _, open_tag in reopen:
            out.append(open_tag)
        stack = stack[:idx] + reopen
    out.append(text[pos:])
    for n, _ in reversed(stack):
        out.append(f"</{n}>")
    return "".join(out)


def _cut_partial_markup(fragment: str) -> str:
    """After slicing HTML, remove a half-cut tag ('<b') or entity ('&am') at the end."""
    lt, gt = fragment.rfind("<"), fragment.rfind(">")
    if lt > gt:
        fragment = fragment[:lt]
    amp, semi = fragment.rfind("&"), fragment.rfind(";")
    if amp > semi:
        fragment = fragment[:amp]
    return fragment


def send_telegram(title: str, analysis: str, link: str, source: str = "") -> bool:
    if not BOT_TOKEN or not CHAT_ID:
        return False
    title_clean = strip_markdown(title)
    title_e = escape_html_text(title_clean)
    source_e = escape_html_text(source)
    link_ok = is_safe_url(link)
    link_e = html.escape(link, quote=True) if link_ok else ""
    analysis_html = fix_html_nesting(markdown_to_html(escape_html_text(analysis)))

    def build(analysis_text: str) -> str:
        source_line = f"🌐 <b>منبع:</b> {source_e}\n\n" if source_e else ""
        link_line = f"\n\n🔗 <a href=\"{link_e}\">مطالعه مطلب اصلی</a>" if link_ok else ""
        # ✅ RTL Fix — RLM در ابتدای خطوط فارسی
        return apply_rtl_marks(f"🔹 <b>{title_e}</b>\n\n{source_line}{analysis_text}{link_line}")

    text = build(analysis_html)
    if len(text) > TELEGRAM_MAX_LEN:
        budget = TELEGRAM_MAX_LEN - len(build("…")) - 40
        cut = _cut_partial_markup(analysis_html[:max(0, budget)])
        text = build(fix_html_nesting(cut) + "…")

    def build_plain() -> str:
        head = f"🔹 {title_clean}\n\n" + (f"🌐 منبع: {source}\n\n" if source else "")
        tail = f"\n\n🔗 {link}" if link_ok else ""
        room = TELEGRAM_MAX_LEN - len(head) - len(tail) - 5
        body = strip_markdown(analysis)
        if len(body) > room:
            body = body[:max(0, room)] + "…"
        return apply_rtl_marks(head + body + tail)

    ok, _data = tg_send_html(
        text,
        link_preview={"is_disabled": False, "prefer_large_media": True, "show_above_text": False},
        plain_fallback=build_plain(),
    )
    if ok:
        logger.info("Telegram message sent.")
    return ok

# ============================================================
# FEED MANAGEMENT (OPML) — used by Telegram commands and the CLI
# ============================================================

def _xml_parser() -> "etree.XMLParser":
    return etree.XMLParser(resolve_entities=False, no_network=True, remove_blank_text=False)


def opml_load(path: str = OPML_FILE) -> "etree._ElementTree":
    if os.path.exists(path):
        return etree.parse(path, _xml_parser())
    root = etree.fromstring(
        b'<?xml version="1.0" encoding="UTF-8"?>\n<opml version="1.0">\n  <head>\n'
        b'    <title>RSS feeds</title>\n  </head>\n  <body>\n  </body>\n</opml>\n', _xml_parser())
    return etree.ElementTree(root)


def opml_feed_nodes(tree: "etree._ElementTree") -> List["etree._Element"]:
    return [n for n in tree.getroot().iter("outline") if n.get("xmlUrl")]


def opml_save(tree: "etree._ElementTree", path: str = OPML_FILE) -> None:
    data = etree.tostring(tree, encoding="UTF-8", xml_declaration=True)
    if not data.endswith(b"\n"):
        data += b"\n"
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


def opml_add(tree: "etree._ElementTree", url: str, title: str, html_url: str = "") -> None:
    root = tree.getroot()
    body = root.find("body")
    if body is None:
        body = etree.SubElement(root, "body")
    node = etree.SubElement(body, "outline")
    node.set("text", title)
    node.set("title", title)
    node.set("type", "rss")
    node.set("xmlUrl", url)
    if html_url:
        node.set("htmlUrl", html_url)
    # keep the file tidy: same indentation as the existing outlines
    if len(body) > 1:
        prev = body[-2]
        node.tail = prev.tail
        prev.tail = "\n    "
    else:
        body.text = "\n    "
        node.tail = "\n  "


def opml_remove(node: "etree._Element") -> None:
    parent = node.getparent()
    if parent is None:
        return
    if node.getnext() is None:
        prev = node.getprevious()
        if prev is not None:
            prev.tail = node.tail
    parent.remove(node)


def opml_rows() -> List[Dict[str, str]]:
    tree = opml_load()
    rows = []
    for n in opml_feed_nodes(tree):
        url = n.get("xmlUrl", "")
        rows.append({"title": (n.get("title") or n.get("text") or url).strip(), "url": url})
    return rows


def resolve_feed(url: str) -> Tuple[Optional[str], str, str, List[Any], str]:
    """Validate a URL. Returns (feed_url, title, site_url, entries, error).
    Accepts a feed URL or a normal web page (auto-discovers its RSS/Atom link)."""
    if not is_safe_url(url):
        return None, "", "", [], "آدرس نامعتبر یا غیرمجاز است."
    response = fetch_url(url, FEED_TIMEOUT)
    if not response:
        return None, "", "", [], "دانلود آدرس ناموفق بود (timeout / مسدود / 404)."
    parsed = feedparser.parse(response.content)
    if not (parsed.entries or parsed.get("version")) and looks_like_block_page(response):
        retry_resp = fetch_url(url, FEED_TIMEOUT, skip_requests=True)
        if retry_resp:
            response = retry_resp
            parsed = feedparser.parse(response.content)
    if parsed.entries or parsed.get("version"):
        host = urlparse(url).netloc
        title = clean_html(parsed.feed.get("title", "")) or host
        site = parsed.feed.get("link") or f"{urlparse(url).scheme}://{host}"
        return url, title, site, list(parsed.entries), ""
    for cand in discover_rss_feeds(response.text, url):
        if normalize_url(cand) == normalize_url(url) or not is_safe_url(cand):
            continue
        r2 = fetch_url(cand, FEED_TIMEOUT)
        if not r2:
            continue
        p2 = feedparser.parse(r2.content)
        if p2.entries or p2.get("version"):
            host = urlparse(cand).netloc
            title = clean_html(p2.feed.get("title", "")) or host
            site = p2.feed.get("link") or f"{urlparse(cand).scheme}://{host}"
            return cand, title, site, list(p2.entries), ""
    return None, "", "", [], "هیچ فید RSS/Atom معتبری در این آدرس پیدا نشد."


def seed_entries(state: State, entries: List[Any]) -> int:
    """Mark the feed's current posts as seen so a newly added feed doesn't flood the chat.
    (v11.2: also records normalized titles + story IDs, so copies of these posts that
    arrive later via OTHER feeds are deduped too.)"""
    n = 0
    for e in entries:
        eid = get_entry_id(e)
        if not eid:
            continue
        state.mark_seen(eid, e.get("link", ""), clean_html(e.get("title", "")),
                        str(e.get("summary") or e.get("description") or "")[:3000])
        n += 1
    return n


def _e(text: Any) -> str:
    return html.escape(str(text), quote=False)


def feed_add(url: str, state: State, include_recent: bool = False) -> Tuple[bool, str]:
    url = url.strip().strip("<>")
    tree = opml_load()
    existing = {normalize_url(n.get("xmlUrl", "")): n for n in opml_feed_nodes(tree)}
    if normalize_url(url) in existing:
        return False, f"ℹ️ این فید از قبل در لیست هست:\n{_e(url)}"
    feed_url, title, site, entries, err = resolve_feed(url)
    if not feed_url:
        return False, f"❌ افزودن ناموفق: {_e(err)}\n{_e(url)}"
    if normalize_url(feed_url) in existing:
        return False, f"ℹ️ این فید از قبل در لیست هست:\n{_e(feed_url)}"
    opml_add(tree, feed_url, title, site)
    opml_save(tree)
    if include_recent or not SEED_NEW_FEEDS:
        note = f"مطالب ۷ روز اخیر ({len(entries)} مطلب) در همین اجرا بررسی می‌شوند."
    else:
        seeded = seed_entries(state, entries)
        note = f"{seeded} مطلب موجود به‌عنوان دیده‌شده ثبت شد؛ فقط مطالب جدید ارسال می‌شود."
    shown = f"\n(آدرس فید: {_e(feed_url)})" if normalize_url(feed_url) != normalize_url(url) else ""
    return True, f"✅ فید اضافه شد\n<b>{_e(title)}</b>\n{_e(feed_url)}{shown}\n{note}"


def feed_remove(target: str, state: State) -> Tuple[bool, str]:
    target = target.strip().strip("<>")
    if not target:
        return False, "استفاده: /remove شماره | آدرس | بخشی از نام"
    tree = opml_load()
    nodes = opml_feed_nodes(tree)
    matches: List[Tuple[int, "etree._Element"]] = []
    if target.isdigit():
        idx = int(target)
        if not 1 <= idx <= len(nodes):
            return False, f"❌ شماره باید بین 1 و {len(nodes)} باشد."
        matches = [(idx, nodes[idx - 1])]
    else:
        if target.lower().startswith("http"):
            nt = normalize_url(target)
            matches = [(i + 1, n) for i, n in enumerate(nodes) if normalize_url(n.get("xmlUrl", "")) == nt]
        if not matches:
            tl = target.lower()
            matches = [(i + 1, n) for i, n in enumerate(nodes)
                       if tl in f'{n.get("xmlUrl", "")} {n.get("title") or n.get("text") or ""}'.lower()]
    if not matches:
        return False, f"❌ فیدی با این مشخصات پیدا نشد: {_e(target)}"
    if len(matches) > 1:
        lines = [f"{i}. {_e(n.get('title') or n.get('text') or '')}\n{_e(n.get('xmlUrl'))}" for i, n in matches[:10]]
        return False, ("⚠️ چند فید پیدا شد، با شماره یا آدرس دقیق حذف کن:\n\n" + "\n".join(lines))
    idx, node = matches[0]
    url = node.get("xmlUrl", "")
    title = node.get("title") or node.get("text") or url
    opml_remove(node)
    opml_save(tree)
    state.etags.pop(url, None)
    state.feed_health.pop(url, None)
    state.feed_alias.pop(url, None)
    return True, f"🗑 حذف شد: <b>{_e(title)}</b>\n{_e(url)}"


def format_feed_list(state: State) -> List[str]:
    rows = opml_rows()
    if not rows:
        return ["لیست فیدها خالی است. با /add اضافه کن."]
    pages: List[str] = []
    current = f"📚 <b>فیدها ({len(rows)})</b>\n\n"
    for i, r in enumerate(rows, start=1):
        fails = (state.feed_health.get(r["url"]) or {}).get("fails", 0)
        warn = f" ⚠️ {fails} اجرای ناموفق" if fails >= HEALTH_WARN_AFTER_FAILS else ""
        block = f"{i}. {_e(r['title'])}{warn}\n{_e(r['url'])}\n\n"
        if len(current) + len(block) > 3600:
            pages.append(current.rstrip())
            current = ""
        current += block
    if current.strip():
        pages.append(current.rstrip())
    return pages


def export_feeds(fmt: str = "opml") -> Tuple[str, bytes]:
    if fmt == "txt":
        text = "\n".join(r["url"] for r in opml_rows()) + "\n"
        return "feeds.txt", text.encode("utf-8")
    if os.path.exists(OPML_FILE):
        with open(OPML_FILE, "rb") as f:
            return "feeds.opml", f.read()
    tree = opml_load()
    return "feeds.opml", etree.tostring(tree, encoding="UTF-8", xml_declaration=True)

# ============================================================
# IMPORT (OPML file / plain URL list), DEFAULT FEEDS, DIAGNOSTICS
# ============================================================

def parse_import_data(data: bytes) -> List[Tuple[str, str, str]]:
    """OPML (any nesting, any outline with xmlUrl) or a plain text list of URLs.
    Returns [(feed_url, title, site_url)]."""
    head = data[:4096].lstrip(b"\xef\xbb\xbf \t\r\n")
    items: List[Tuple[str, str, str]] = []
    if head.startswith(b"<"):
        root = etree.fromstring(data, _xml_parser())
        for node in root.iter("outline"):
            attrs = {str(k).lower(): str(v) for k, v in node.attrib.items()}
            url = attrs.get("xmlurl", "").strip()
            if url:
                items.append((url, (attrs.get("title") or attrs.get("text") or "").strip()[:200],
                              attrs.get("htmlurl", "").strip()))
    else:
        for line in data.decode("utf-8", "replace").splitlines():
            line = line.strip()
            if line.lower().startswith(("http://", "https://")):
                items.append((line.split()[0], "", ""))
    return items


def _seed_fetch(url: str) -> Tuple[str, List[Any], bool]:
    """Download one feed to mark its current posts as seen. Returns (url, entries, downloaded_ok)."""
    try:
        resp = fetch_url(url, FEED_TIMEOUT, extra_headers={"Accept": FEED_ACCEPT}, quick=True)
        if resp is None:
            return url, [], False
        return url, list(feedparser.parse(resp.content).entries), True
    except Exception:
        return url, [], False


def import_feeds(data: bytes, state: State, include_recent: bool = False) -> Tuple[bool, str]:
    try:
        items = parse_import_data(data)
    except Exception as e:
        return False, "❌ فایل OPML معتبر نیست: " + _e(str(e)[:150])
    if not items:
        return False, "❌ هیچ فیدی در فایل پیدا نشد (outline با xmlUrl یا خط‌هایی که با http شروع شوند)."

    tree = opml_load()
    known = {normalize_url(n.get("xmlUrl", "")) for n in opml_feed_nodes(tree)}
    new_items: List[Tuple[str, str, str]] = []
    duplicate = invalid = over_limit = 0
    for url, title, site in items:
        if not is_safe_url(url):
            invalid += 1
            continue
        key = normalize_url(url)
        if key in known:
            duplicate += 1
            continue
        if len(new_items) >= MAX_IMPORT_FEEDS:
            over_limit += 1
            continue
        known.add(key)
        new_items.append((url, title or urlparse(url).netloc, site))

    summary = (f"▫️ در فایل: {len(items)}\n▫️ جدید: {len(new_items)}\n▫️ تکراری: {duplicate}\n"
               f"▫️ نامعتبر: {invalid}")
    if over_limit:
        summary += f"\n▫️ نادیده (بیش از سقف {MAX_IMPORT_FEEDS}): {over_limit}"
    if not new_items:
        return False, "ℹ️ چیزی برای اضافه کردن نبود.\n" + summary

    for url, title, site in new_items:
        opml_add(tree, url, title, site)
    opml_save(tree)

    if include_recent or not SEED_NEW_FEEDS:
        note = "مطالب ۷ روز اخیر فیدهای جدید در اجراهای بعدی بررسی می‌شوند (حداکثر MAX_ENTRIES_PER_RUN در هر اجرا)."
    else:
        seeded = unreachable = 0
        pool = ThreadPoolExecutor(max_workers=MAX_WORKERS)
        futures = [pool.submit(_seed_fetch, u) for u, _, _ in new_items]
        try:
            for fut in as_completed(futures, timeout=IMPORT_SEED_BUDGET):
                _url, entries, ok = fut.result()
                if ok:
                    seeded += seed_entries(state, entries)
                else:
                    unreachable += 1
        except FuturesTimeout:
            unreachable += sum(1 for f in futures if not f.done())
        finally:
            pool.shutdown(wait=False, cancel_futures=True)
        note = f"{seeded} مطلب موجود به‌عنوان دیده‌شده ثبت شد؛ فقط مطالب جدید ارسال می‌شود."
        if unreachable:
            note += (f"\n⚠️ {unreachable} فید الان دریافت نشد؛ مطالب اخیرشان هر وقت دریافت شوند "
                     "یک‌جا بررسی می‌شوند.")
    return True, f"✅ ایمپورت انجام شد\n{summary}\n{note}"


def tg_download_file(file_id: str) -> Optional[bytes]:
    ok, data = tg_api("getFile", {"file_id": file_id})
    path = (data.get("result") or {}).get("file_path") if ok else None
    if not path:
        return None
    try:
        resp = get_http().get(f"https://api.telegram.org/file/bot{BOT_TOKEN}/{path}", timeout=30)
        return resp.content if resp.ok else None
    except Exception as e:
        logger.error("Telegram file download failed: %s", e)
        return None


MAX_IMPORT_FILE_BYTES = 5 * 1024 * 1024


def handle_import(arg: str, msg: Optional[Dict[str, Any]], state: State) -> Tuple[bool, str]:
    """/import  — as caption of an OPML/TXT file, as a reply to such a file, or with an OPML URL."""
    tokens = arg.split()
    include_recent = any(t.lower() in ("all", "--all") for t in tokens)
    url = next((t.strip("<>") for t in tokens if t.lower().startswith(("http://", "https://"))), "")
    msg = msg or {}
    doc = msg.get("document") or (msg.get("reply_to_message") or {}).get("document")
    data: Optional[bytes] = None
    if url:
        if not is_safe_url(url):
            return False, "❌ آدرس نامعتبر یا غیرمجاز است."
        resp = fetch_url(url, FEED_TIMEOUT, quick=True)
        if resp is None:
            return False, "❌ دانلود فایل OPML ناموفق بود."
        data = resp.content
    elif doc:
        if int(doc.get("file_size") or 0) > MAX_IMPORT_FILE_BYTES:
            return False, "❌ فایل بزرگ‌تر از ۵ مگابایت است."
        data = tg_download_file(doc.get("file_id", ""))
        if data is None:
            return False, "❌ دریافت فایل از تلگرام ناموفق بود (فایل را دوباره بفرست)."
    else:
        return False, ("استفاده:\n• فایل OPML (یا txt با یک آدرس در هر خط) را بفرست و در کپشن بنویس /import\n"
                       "• یا روی فایل ریپلای کن و بنویس /import\n• یا /import &lt;آدرس فایل OPML&gt;\n"
                       "با <code>all</code> در آخر، مطالب ۷ روز اخیر هم بررسی می‌شوند.")
    if len(data) > MAX_IMPORT_FILE_BYTES:
        return False, "❌ فایل بزرگ‌تر از ۵ مگابایت است."
    return import_feeds(data, state, include_recent=include_recent)


def apply_default_feeds(state: State) -> List[str]:
    """Add DEFAULT_FEEDS once. Returns the URLs that could not be added yet (retried next run)."""
    not_added: List[str] = []
    for url in DEFAULT_FEEDS:
        key = normalize_url(url)
        if key in state.defaults_applied:
            continue
        tree = opml_load()
        if any(normalize_url(n.get("xmlUrl", "")) == key for n in opml_feed_nodes(tree)):
            state.defaults_applied[key] = time.time()
            continue
        ok, msg = feed_add(url, state)
        if ok:
            state.defaults_applied[key] = time.time()
            logger.info("[DEFAULT] added %s", url)
            _reply("➕ فید پیش‌فرض اضافه شد\n" + msg.split("\n", 1)[-1])
        else:
            logger.warning("[DEFAULT] could not add %s yet: %s", url,
                           _strip_tags(msg).replace("\n", " ")[:200])
            not_added.append(url)
    return not_added


def diagnose_url(url: str) -> List[str]:
    """What does the machine that runs the bot (GitHub's runner) really get from this URL?"""
    url = url.strip().strip("<>")
    if not is_safe_url(url):
        return ["❌ آدرس نامعتبر یا غیرمجاز است."]
    headers = {"Accept": FEED_ACCEPT}
    lines = [f"🔍 {url}"]

    def describe(resp: Any, seconds: float) -> str:
        ct = (resp.headers.get("content-type") or "?").split(";")[0]
        extra = " [Cloudflare]" if resp.headers.get("cf-ray") else ""
        kind = ""
        if resp.status_code == 200:
            parsed = feedparser.parse(resp.content)
            if parsed.entries:
                kind = f" ✅ فید، {len(parsed.entries)} مطلب"
            elif looks_like_block_page(resp):
                kind = " 🚧 صفحه‌ی چک ربات / بلاک"
            else:
                kind = " ⚠️ فید نیست"
        return f"{resp.status_code} {ct} {len(resp.content)}B{kind}{extra} ({seconds:.1f}s)"

    t0 = time.time()
    try:
        r = get_http().get(url, timeout=FEED_TIMEOUT, headers=headers)
        lines.append("requests: " + describe(r, time.time() - t0))
    except Exception as e:
        lines.append(f"requests: ❌ {type(e).__name__}: {str(e)[:90]}")
    if not CFFI_AVAILABLE:
        lines.append("curl_cffi نصب نیست (requirements.txt را بررسی کن).")
        return lines
    for imp in _IMPERSONATE_FULL:
        t0 = time.time()
        try:
            r = cffi_requests.get(url, impersonate=imp, timeout=FEED_TIMEOUT, headers=headers,
                                  allow_redirects=True)
            lines.append(f"{imp}: " + describe(r, time.time() - t0))
        except Exception as e:
            lines.append(f"{imp}: ❌ {str(e)[:70]}")
    return lines

# ============================================================
# TELEGRAM COMMANDS  (polled with getUpdates at the start of each run)
# ============================================================

HELP_TEXT = (
    "🛠 <b>دستورات مدیریت فید</b>\n\n"
    "/list - نمایش همه فیدها (شماره‌دار)\n"
    "/add &lt;url&gt; - افزودن فید (آدرس سایت هم قبول است). فقط مطالب جدید ارسال می‌شود\n"
    "/add &lt;url&gt; all - افزودن همراه با مطالب ۷ روز اخیر\n"
    "/remove &lt;شماره | آدرس | بخشی از نام&gt; - حذف فید\n"
    "/export - دریافت فایل OPML\n"
    "/export txt - دریافت لیست آدرس‌ها\n"
    "/import - ایمپورت: فایل OPML (یا txt) را بفرست و در کپشن بنویس /import، "
    "یا روی فایل ریپلای کن، یا /import &lt;آدرس فایل&gt;. با <code>all</code> مطالب اخیر هم بررسی می‌شوند\n"
    "/diag &lt;url&gt; - بررسی اینکه سرور اجرا (GitHub) چه جوابی از این آدرس می‌گیرد\n\n"
    "ℹ️ دستورها هنگام اجرای بعدی ربات اعمال می‌شوند. بعد از هر حذف شماره‌ها تغییر می‌کنند؛ "
    "برای حذف مطمئن از آدرس استفاده کن."
)


def is_authorized(msg: Dict[str, Any]) -> bool:
    chat = msg.get("chat") or {}
    if CHAT_ID.startswith("@"):
        same_chat = (chat.get("username") or "").lower() == CHAT_ID[1:].lower()
    else:
        same_chat = str(chat.get("id")) == CHAT_ID
    if not same_chat:
        return False
    if ADMIN_USER_IDS:
        return (msg.get("from") or {}).get("id") in ADMIN_USER_IDS
    return True


def _reply(text: str) -> None:
    tg_send_html(text, link_preview={"is_disabled": True})


def handle_command(text: str, state: State, msg: Optional[Dict[str, Any]] = None) -> bool:
    """Run one /command. `msg` is the Telegram message (needed by /import for the attached file).
    Returns True if it was one of ours."""
    parts = text.split(None, 1)
    cmd = parts[0].lower().split("@")[0]
    arg = parts[1].strip() if len(parts) > 1 else ""
    if cmd in ("/start", "/help"):
        _reply(HELP_TEXT)
    elif cmd == "/list":
        for page in format_feed_list(state):
            _reply(page)
    elif cmd == "/add":
        tokens = arg.split()
        if not tokens:
            _reply("استفاده: /add آدرس_فید\nمثال: /add https://example.com/feed.xml")
            return True
        include_all = any(t.lower() in ("all", "--all") for t in tokens[1:])
        ok, reply = feed_add(tokens[0], state, include_recent=include_all)
        logger.info("[CMD] /add %s -> %s", tokens[0], "ok" if ok else "failed")
        _reply(reply)
    elif cmd in ("/remove", "/delete", "/del", "/rm"):
        ok, reply = feed_remove(arg, state)
        logger.info("[CMD] /remove %s -> %s", arg, "ok" if ok else "failed")
        _reply(reply)
    elif cmd == "/import":
        ok, reply = handle_import(arg, msg, state)
        logger.info("[CMD] /import -> %s", "ok" if ok else "failed")
        _reply(reply)
    elif cmd == "/diag":
        if not arg:
            _reply("استفاده: /diag آدرس_فید")
            return True
        _reply("<pre>" + _e("\n".join(diagnose_url(arg.split()[0]))) + "</pre>")
    elif cmd == "/export":
        fmt = (arg.split() or ["opml"])[0].lower()
        fmt = "txt" if fmt == "txt" else "opml"
        name, data = export_feeds(fmt)
        ok, _ = tg_api("sendDocument", {"chat_id": CHAT_ID, "caption": f"{len(opml_rows())} feeds"},
                       files={"document": (name, data)})
        if not ok:
            _reply("❌ ارسال فایل ناموفق بود.")
    else:
        return False
    return True


def process_telegram_commands(state: State) -> int:
    """Handle pending /commands from CHAT_ID. Returns how many were executed."""
    if not BOT_TOKEN or not CHAT_ID:
        return 0
    handled = 0
    for _ in range(5):  # up to 500 updates per run
        payload: Dict[str, Any] = {"timeout": 0, "limit": 100, "allowed_updates": ["message", "channel_post"]}
        if state.tg_offset:
            payload["offset"] = state.tg_offset + 1
        ok, data = tg_api("getUpdates", payload)
        if not ok:
            if "webhook" in str(data.get("description", "")).lower():
                logger.warning("Commands disabled: a webhook is set on this bot (use deleteWebhook).")
            return handled
        updates = data.get("result") or []
        if not updates:
            break
        for upd in updates:
            state.tg_offset = max(state.tg_offset, int(upd.get("update_id", 0)))
            msg = upd.get("message") or upd.get("channel_post")
            if not msg:
                continue
            text = (msg.get("text") or msg.get("caption") or "").strip()   # caption: /import + file
            if not text.startswith("/"):
                continue
            if not is_authorized(msg):
                logger.info("[CMD] ignored command from unauthorized chat/user")
                continue
            try:
                if handle_command(text, state, msg):
                    handled += 1
            except Exception as e:
                logger.exception("[CMD] failed: %s", e)
                _reply("❌ خطا در اجرای دستور: " + _e(str(e)[:200]))
        if len(updates) < 100:
            break
    return handled

# ============================================================
# SMART URL VARIANTS
# ============================================================

def generate_url_variants(url: str) -> List[str]:
    variants: List[str] = []
    parsed = urlparse(url)
    base = f"{parsed.scheme}://{parsed.netloc}"
    path = parsed.path.rstrip("/")
    if "sympoium" in url:
        variants.append(url.replace("sympoium", "symposium"))
    if "rsshub.app" in url:
        for alt in ["rsshub.rssforever.com", "rss.shab.fun"]:
            variants.append(url.replace("rsshub.app", alt))
    if "wordpress.com" in parsed.netloc or path.endswith(".php"):
        for p in ["?format=xml", "?feed=rss2"]:
            sep = "&" if "?" in url else "?"
            variants.append(url + (p.replace("?", sep) if sep == "&" else p))
    if "alt=rss" in url:
        variants.append(url.replace("?alt=rss", "").replace("&alt=rss", "").rstrip("?"))
    if not path.endswith("/feed") and not path.endswith(".xml"):
        variants.append(base + path + "/feed/")
    if path in ["", "/", "/index.php", "/blog"]:
        for p in ["/feed", "/rss", "/rss.xml", "/atom.xml", "/index.xml", "/?feed=rss2"]:
            variants.append(base + p)
    if parsed.scheme == "https":
        variants.append(url.replace("https://", "http://", 1))
    if not parsed.netloc.startswith("www."):
        variants.append(url.replace(f"://{parsed.netloc}", f"://www.{parsed.netloc}", 1))
    if parsed.netloc.startswith("www."):
        variants.append(url.replace("://www.", "://", 1))
    if path.endswith(".xml"):
        variants.append(base + path[:-4])
    seen = set()
    unique = []
    for v in variants:
        nv = normalize_url(v)
        if nv not in seen and nv != normalize_url(url):
            seen.add(nv)
            unique.append(v)
    return unique[:MAX_URL_VARIANTS]

# ============================================================
# RSS DISCOVERY + SITE SCRAPING
# ============================================================

def discover_rss_feeds(html_text: str, base_url: str) -> List[str]:
    feeds = []
    try:
        soup = BeautifulSoup(html_text, "html.parser")
        for link in soup.find_all("link", attrs={"rel": "alternate"}):
            lt = link.get("type", "")
            href = link.get("href", "")
            if href and ("rss" in lt or "atom" in lt):
                if href.startswith("/"):
                    p = urlparse(base_url)
                    href = f"{p.scheme}://{p.netloc}{href}"
                elif not href.startswith("http"):
                    href = urljoin(base_url, href)
                feeds.append(href)
        p = urlparse(base_url)
        b = f"{p.scheme}://{p.netloc}"
        for path in ["/feed", "/rss", "/rss.xml", "/atom.xml", "/index.xml", "/feed/"]:
            feeds.append(f"{b}{path}")
    except Exception:
        pass
    return feeds[:MAX_DISCOVERED_FEEDS]

def scrape_site_articles(html_text: str, base_url: str) -> List[Dict[str, Any]]:
    entries = []
    try:
        soup = BeautifulSoup(html_text, "html.parser")
        seen_links: Set[str] = set()
        selectors = [
            "article h2 a", "article h3 a", "article a[href]",
            ".post-title a", ".entry-title a", "h2.title a", "h3.title a",
            ".post h2 a", ".post h3 a", "main h2 a", "main h3 a",
        ]
        for sel in selectors:
            try:
                for link in soup.select(sel):
                    href = link.get("href", "")
                    title = clean_html(link.get_text(" ", strip=True))
                    if not href or not title or len(title) < 10:
                        continue
                    if href.startswith("/"):
                        p = urlparse(base_url)
                        href = f"{p.scheme}://{p.netloc}{href}"
                    elif not href.startswith("http"):
                        href = urljoin(base_url, href)
                    href = normalize_url(href)
                    if href in seen_links or not is_safe_url(href):
                        continue
                    skip = ["facebook.com", "twitter.com", "linkedin.com", "youtube.com", "#", "mailto:"]
                    if any(s in href.lower() for s in skip):
                        continue
                    seen_links.add(href)
                    entries.append({"title": title, "link": href, "summary": "",
                                   "description": "", "id": href,
                                   "published_parsed": None, "updated_parsed": None})
            except Exception:
                pass
        if entries:
            logger.info("  [SCRAPE] Found %d articles from %s", len(entries), base_url)
    except Exception as e:
        logger.warning("Site scrape error: %s", e)
    return entries[:POSTS_PER_FEED]

# ============================================================
# FEED FETCH
# ============================================================

ARTICLE_SELECTORS = [
    "article", "main", "[role='main']", ".article", ".article-content",
    ".post-content", ".entry-content", ".content", "#content",
]
STRIP_TAGS = ["script", "style", "noscript", "svg", "nav", "footer", "header", "form", "aside"]

def filter_entries_by_date(entries: List[Any], max_undated: int = MAX_UNDATED_ENTRIES_PER_FEED) -> List[Any]:
    dated = []
    undated = []
    for e in entries:
        if e.get("published_parsed") or e.get("updated_parsed"):
            dated.append(e)
        else:
            undated.append(e)
    if len(undated) > max_undated:
        logger.info("  [FEED] Limiting %d undated → %d", len(undated), max_undated)
        undated = undated[:max_undated]
    return dated + undated

FEED_OK, FEED_NOT_MODIFIED, FEED_EMPTY, FEED_FAILED = "ok", "not_modified", "empty", "failed"


_BLOCK_MARKERS = ("just a moment", "cf-chl", "challenge-platform", "captcha", "access denied",
                  "attention required", "enable javascript", "are you a robot", "ddos protection",
                  "verify you are human", "checking your browser", "request blocked")


def looks_like_block_page(response: Any) -> bool:
    """HTML (not XML) that looks like a WAF / bot-check page."""
    try:
        head = response.text[:6000].lower()
    except Exception:
        return False
    if head.lstrip().startswith("<?xml") or "<rss" in head[:800] or "<feed" in head[:800]:
        return False
    return any(m in head for m in _BLOCK_MARKERS)


def try_fetch_feed_url(url: str, etags: Dict, quick: bool = False) -> Tuple[List[Any], str]:
    """Returns (entries, status) — status is one of FEED_OK / FEED_NOT_MODIFIED / FEED_EMPTY / FEED_FAILED.
    (v10 returned ([], False) for both '304' and 'failed', which made every failed feed look successful
    and meant URL variants were never tried.)"""
    etag_data = etags.get(url) or {}
    extra_headers: Dict[str, str] = {}
    if etag_data.get("etag"):
        extra_headers["If-None-Match"] = etag_data["etag"]
    if etag_data.get("last_modified"):
        extra_headers["If-Modified-Since"] = etag_data["last_modified"]

    extra_headers.setdefault("Accept", FEED_ACCEPT)
    response = fetch_url(url, FEED_TIMEOUT, extra_headers=extra_headers, allow_304=True, quick=quick)
    if not response:
        return [], FEED_FAILED

    if response.status_code == 304:
        logger.info("  [FEED] 304 Not Modified: %s", url)
        if url in etags:
            etags[url]["last_fetch"] = time.time()
        return [], FEED_NOT_MODIFIED

    parsed_feed = feedparser.parse(response.content)

    # Some WAFs answer plain `requests` with HTTP 200 and a "Just a moment..." / captcha page.
    # That is not a feed: ask again through the browser-fingerprint clients.
    if not parsed_feed.entries and looks_like_block_page(response):
        logger.info("  [FEED] block page instead of a feed → retrying with curl_cffi: %s", url)
        retry_resp = fetch_url(url, FEED_TIMEOUT, extra_headers=extra_headers, allow_304=True,
                               quick=quick, skip_requests=True)
        if retry_resp and retry_resp.status_code == 200:
            response = retry_resp
            parsed_feed = feedparser.parse(response.content)

    def remember_etag() -> None:
        etags[url] = {"etag": response.headers.get("ETag"),
                      "last_modified": response.headers.get("Last-Modified"),
                      "last_fetch": time.time()}

    ct = response.headers.get("content-type", "").lower()
    is_html = "text/html" in ct or "application/xhtml" in ct

    if parsed_feed.entries:
        max_undated = MAX_UNDATED_ENTRIES_HTML_FEED if is_html else MAX_UNDATED_ENTRIES_PER_FEED
        entries = filter_entries_by_date(parsed_feed.entries[:POSTS_PER_FEED], max_undated)
        logger.info("  [FEED] ✅ feedparser: %d entries (%s): %s",
                    len(entries), "HTML" if is_html else "XML", url)
        remember_etag()
        return entries, FEED_OK

    content_preview = response.text[:500].strip()
    is_xml = any(tag in content_preview.lower() for tag in ["<?xml", "<rss", "<feed", "<channel", "<entry"])
    if is_xml:
        remember_etag()
        return [], FEED_EMPTY   # valid feed that simply has no items right now

    discovered = discover_rss_feeds(response.text, url)
    for rss_url in discovered:
        if normalize_url(rss_url) == normalize_url(url) or not is_safe_url(rss_url):
            continue
        rss_response = fetch_url(rss_url, FEED_TIMEOUT, allow_304=True, quick=True)
        if rss_response and rss_response.status_code == 200:
            rss_parsed = feedparser.parse(rss_response.content)
            if rss_parsed.entries:
                logger.info("  [DISCOVERY] ✅ Found RSS: %s", rss_url)
                entries = filter_entries_by_date(rss_parsed.entries[:POSTS_PER_FEED],
                                                 MAX_UNDATED_ENTRIES_PER_FEED)
                return entries, FEED_OK

    scraped = scrape_site_articles(response.text, url)
    if scraped:
        entries = filter_entries_by_date(scraped[:POSTS_PER_FEED], MAX_UNDATED_ENTRIES_HTML_FEED)
        return entries, FEED_OK

    return [], FEED_FAILED


def fetch_single_feed(feed: Any, etags: Dict, health: Dict,
                      aliases: Optional[Dict[str, str]] = None) -> Tuple[List[Any], str]:
    feed_url = feed.get("url") if isinstance(feed, dict) else getattr(feed, "url", None)
    if not feed_url or not is_safe_url(feed_url):
        return [], FEED_FAILED
    aliases = aliases if aliases is not None else {}
    try:
        # A variant that worked before (https→http, www., /feed/, mirror ...) is tried first.
        alias = aliases.get(feed_url)
        if alias and is_safe_url(alias):
            a_entries, a_status = try_fetch_feed_url(alias, etags)
            if a_status in (FEED_OK, FEED_NOT_MODIFIED, FEED_EMPTY):
                return a_entries[:POSTS_PER_FEED], a_status
            aliases.pop(feed_url, None)   # stopped working

        entries, status = try_fetch_feed_url(feed_url, etags)
        if status == FEED_FAILED:
            logger.info("  [FEED] Retry in 2s: %s", feed_url)
            time.sleep(2)
            entries, status = try_fetch_feed_url(feed_url, etags)
        if status == FEED_FAILED and (health.get(feed_url) or {}).get("fails", 0) < VARIANT_SKIP_AFTER_FAILS:
            for variant_url in generate_url_variants(feed_url):
                if not is_safe_url(variant_url):
                    continue
                v_entries, v_status = try_fetch_feed_url(variant_url, etags, quick=True)
                if v_status in (FEED_OK, FEED_NOT_MODIFIED):
                    logger.info("  [FEED] ✅ Variant: %s", variant_url)
                    aliases[feed_url] = variant_url
                    return v_entries[:POSTS_PER_FEED], v_status
        return entries[:POSTS_PER_FEED], status
    except Exception as e:
        logger.warning("Feed error %s: %s", feed_url, e)
        return [], FEED_FAILED


def fetch_raw_html(url: str) -> Optional[str]:
    if not url or not is_safe_url(url):
        return None
    try:
        response = fetch_url(url, ARTICLE_TIMEOUT)
        if not response:
            return None
        return response.text
    except Exception as e:
        logger.warning("Article fetch error for %s: %s", url, e)
        return None

def extract_article_text(raw_html: Optional[str]) -> Optional[str]:
    if not raw_html:
        return None
    try:
        soup = BeautifulSoup(raw_html, "html.parser")
        for tag in soup(STRIP_TAGS):
            tag.decompose()
        candidates = []
        for selector in ARTICLE_SELECTORS:
            try:
                for node in soup.select(selector):
                    text = clean_html(node.get_text(" ", strip=True))
                    if len(text) > 300:
                        candidates.append(text)
            except Exception:
                pass
        if not candidates and soup.body:
            candidates.append(clean_html(soup.body.get_text(" ", strip=True)))
        if not candidates:
            return None
        text = max(candidates, key=len)
        if len(text) > 20000:
            text = text[:20000]
        if len(text) < 300:
            return None
        return text
    except Exception as e:
        logger.warning("Article parse error: %s", e)
        return None

# ============================================================
# SOURCE / WECHAT
# ============================================================

def detect_source(entry: Any) -> str:
    raw = " ".join([str(entry.get("title", "")), str(entry.get("summary", "")), str(entry.get("description", "")), str(entry.get("source", ""))])
    raw_lower = raw.lower()
    if "mp.weixin.qq.com" in raw_lower or "微信公众号" in raw or "微信" in raw or "wechat" in raw_lower:
        return "WeChat"
    return ""

# Only real article URLs: /s/XXXX or /s?__biz=...
WECHAT_ARTICLE_RE = re.compile(
    r'https?://mp\.weixin\.qq\.com/s(?:/[A-Za-z0-9_\-]+|\?[^\s"\'<>\\]+)',
    re.IGNORECASE,
)

def extract_original_link(fallback_url: str, *html_sources: Optional[str]) -> str:
    # The link is already a WeChat article: keep it
    if fallback_url and WECHAT_ARTICLE_RE.match(fallback_url):
        return fallback_url
    for source_html in html_sources:
        if not source_html:
            continue
        match = WECHAT_ARTICLE_RE.search(source_html)
        if match:
            return html.unescape(match.group(0)).rstrip(".,);]")
    return fallback_url

# ============================================================
# ENTRY ID & DATE
# ============================================================

def get_entry_id(entry: Any) -> Optional[str]:
    value = entry.get("id") or entry.get("guid") or entry.get("link")
    if value:
        return str(value).strip()
    title = clean_html(entry.get("title", ""))
    link = entry.get("link", "")
    raw = f"{title}|{link}"
    if raw != "|":
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()
    return None

def is_recent(entry: Any, max_age_days: int = MAX_AGE_DAYS) -> bool:
    parsed = entry.get("published_parsed") or entry.get("updated_parsed")
    if not parsed:
        return True
    try:
        date = datetime(*parsed[:6], tzinfo=timezone.utc)
        age = datetime.now(timezone.utc) - date
        return -FUTURE_TOLERANCE <= age <= timedelta(days=max_age_days)
    except Exception:
        return True

def entry_sort_key(entry: Any) -> datetime:
    p = entry.get("published_parsed") or entry.get("updated_parsed")
    return datetime(*p[:6], tzinfo=timezone.utc) if p else datetime.min.replace(tzinfo=timezone.utc)

# ============================================================
# GROQ / GEMINI CALLS
# ============================================================

def call_groq(model_name: str, prompt: str, max_tokens: int = 700) -> str:
    if not groq_client:
        raise RuntimeError("Groq client unavailable")
    kwargs: Dict[str, Any] = {"max_tokens": max(max_tokens, 512)}
    if "gpt-oss" in model_name:
        kwargs["reasoning_effort"] = "low"
    response = groq_client.chat.completions.create(
        model=model_name,
        messages=[
            {"role": "system", "content": "You are a senior cybersecurity and computer science analyst."},
            {"role": "user", "content": prompt},
        ],
        temperature=0.2,
        **kwargs,
    )
    if not response or not response.choices:
        raise RuntimeError("Empty Groq response")
    content = response.choices[0].message.content
    if not content:
        raise RuntimeError("Empty Groq content")
    return content.strip()

def call_gemini(model_name: str, prompt: str, max_tokens: int = 700) -> str:
    if not gemini_client:
        raise RuntimeError("Gemini client unavailable")
    kwargs: Dict[str, Any] = {"max_output_tokens": max(max_tokens, 512)}
    if model_name.startswith("gemini-3"):
        kwargs["thinking_config"] = types.ThinkingConfig(thinking_level="low")
    else:
        kwargs["temperature"] = 0.2
    response = gemini_client.models.generate_content(
        model=model_name, contents=prompt,
        config=types.GenerateContentConfig(**kwargs),
    )
    text = getattr(response, "text", None)
    if not text:
        cand = (getattr(response, "candidates", None) or [None])[0]
        reason = getattr(cand, "finish_reason", "UNKNOWN")
        raise RuntimeError(f"Empty Gemini response (finish_reason={reason})")
    return text.strip()

def call_model(provider: str, model: str, prompt: str, max_tokens: int = 700) -> str:
    if provider == "groq":
        return call_groq(model, prompt, max_tokens)
    if provider == "gemini":
        return call_gemini(model, prompt, max_tokens)
    raise RuntimeError(f"Unknown provider: {provider}")

# ============================================================
# FILTER & ANALYSIS LOGIC
# ============================================================

def build_filter_prompt(title: str, summary: str, source: str = "") -> str:
    return f"""
تو وظیفه فیلتر کردن یک فید خبری تخصصی را داری.

حوزه‌های مورد علاقه کاربر:

{INTERESTS_PROMPT}

خبر:

TITLE:
{title}

SUMMARY:
{summary}

SOURCE:
{source}

فقط مشخص کن که خبر برای این کاربر ارزش پیگیری دارد یا نه.

RELEVANT: اگر ارتباط واقعی و معنادار با یکی از حوزه‌های بالا دارد.
اخبار مهم راهبردی، نظامی، ژئوپلیتیک و حکمرانی هم RELEVANT است، حتی اگر هیچ جنبه‌ی سایبری نداشته باشد.
REJECT: اگر عمومی، بی‌ربط، تبلیغاتی یا کم‌ارزش است.

فقط یکی از این دو کلمه را خروجی بده: RELEVANT یا REJECT
هیچ توضیح دیگری ننویس.
"""

def parse_filter_result(result: Optional[str]) -> Optional[bool]:
    if not result:
        return None
    text = re.sub(r"```", "", result).strip().upper()
    stripped = text.strip(" .!\n\t")
    if stripped == "RELEVANT":
        return True
    if stripped == "REJECT":
        return False
    match = re.search(r"\b(RELEVANT|REJECT)\b", text)
    if match:
        return match.group(1) == "RELEVANT"
    return None

def filter_article(title: str, summary: str, source: str) -> Optional[bool]:
    prompt = build_filter_prompt(title, summary, source)
    attempted_any = False
    for item in FILTER_MODELS:
        provider, model = item["provider"], item["model"]
        key = f"{provider}/{model}"
        if should_skip_model(key):
            continue
        attempted_any = True
        try:
            logger.info("  [FILTER] trying %s", key)
            result = call_model(provider, model, prompt, max_tokens=50)
            decision = parse_filter_result(result)
            if decision is None:
                raise RuntimeError(f"Invalid filter output: {result[:200]}")
            # ✅ ثبت موفقیت مدل
            record_model_usage(key)
            logger.info("  [FILTER] %s -> %s", key, "RELEVANT" if decision else "REJECT")
            return decision
        except Exception as e:
            logger.warning("  [FILTER ERROR] %s: %s", key, e)
            mark_model_error(key, str(e))
            continue
    if not attempted_any:
        raise NoModelsAvailable("No models available for filtering")
    return None

def build_analysis_prompt(title: str, article_text: str, link: str, source: str) -> str:
    if len(article_text) > 18000:
        article_text = article_text[:18000]
    return f"""
تو یک تحلیلگر ارشد امنیت سایبری، Reverse Engineering، Windows Internals، Computer Science و فناوری هستی.

مطلب زیر قبلاً توسط فیلتر تایید شده است.

وظایف:

۱. ابتدا عنوان این مطلب را به فارسی ترجمه کن.

قوانین ترجمه عنوان (مطلقاً رعایت کن):
- نام کنفرانس‌ها و رویدادها را مطلقاً ترجمه نکن:
  * Black Hat → Black Hat (نه کلاه سیاه!)
  * DEF CON → DEF CON (نه دف کان!)
  * USENIX Security → USENIX Security
  * NDSS → NDSS
  * IEEE S&P → IEEE S&P
  * Pwn2Own → Pwn2Own
- نام شرکت‌ها و محصولات را مطلقاً ترجمه نکن:
  * Windows → Windows (نه ویندوز!)
  * Linux → Linux
  * Google → Google
  * Microsoft → Microsoft
  * Intel → Intel
  * CrowdStrike → CrowdStrike
  * SentinelOne → SentinelOne
- نام افراد را مطلقاً ترجمه نکن:
  * Schneier → Schneier
  * Halvar Flake → Halvar Flake
- لغات تخصصی امنیتی را مطلقاً ترجمه نکن:
  * Exploit → Exploit (نه سوءاستفاده!)
  * Payload → Payload
  * Shellcode → Shellcode
  * Buffer Overflow → Buffer Overflow
  * Use-After-Free → Use-After-Free
  * Heap Spraying → Heap Spraying
  * Kernel Mode → Kernel Mode
  * EDR Bypass → EDR Bypass
  * Zero-Day → Zero-Day
  * RCE → RCE
  * Privilege Escalation → Privilege Escalation
- اصطلاحات امنیتی چینی را تحت‌اللفظی ترجمه نکن:
  * 复现 / 漏洞复现 → بازتولید آسیب‌پذیری (نه "تکرار شد")
  * 在野利用 → Exploit در حملات واقعی
  * 未授权 → بدون احراز هویت
  * 远程命令执行 → RCE
  * 风险通告 / 预警 → هشدار امنیتی
- فقط کلمات عمومی فارسی را ترجمه کن: the, is, using, new, analysis, etc.

۲. سپس تحلیل ۱۰ تا ۱۵ خطی فارسی بنویس.

فرمت دقیق خروجی:

TITLE_FA: [عنوان ترجمه‌شده به فارسی]

---

[تحلیل فارسی]

در تحلیل این موارد را پوشش بده:
- موضوع اصلی مطلب
- مسئله‌ای که نویسنده بررسی کرده
- یافته یا ادعای اصلی
- نکات فنی مهم
- تکنیک یا روش مورد استفاده
- اگر مربوط به حمله است: مهاجم، هدف و تکنیک
- اگر مربوط به آسیب‌پذیری است: علت فنی و impact
- اگر مقاله پژوهشی است: contribution اصلی
- تفاوت یا اهمیت آن نسبت به وضعیت قبلی
- نتیجه‌ای که از مطلب می‌توان گرفت
- چرا برای کاربر ارزش خواندن دارد

قوانین مهم:
1. چیزی را که در متن نیست اختراع نکن.
2. اطلاعات عمومی خودت را به جای محتوای مقاله قرار نده.
3. اگر متن ناقص است، صریحاً بگو.
4. عنوان انگلیسی را دوباره کپی نکن — فقط نسخه‌ی ترجمه‌شده بده.
5. خروجی فقط فارسی باشد (به جز لغات تخصصی و نام‌های خاص انگلیسی).
6. حدود ۱۰ تا ۱۵ خط بنویس.
7- . فقط اصطلاحاتی را بیاور که در متن مقاله هست.
8 - . اگر متن ناقص است، بگو. بخشی را که اطلاعاتی ندارد حذف کن.
9 - اصطلاح انگلیسی را فقط وقتی به کار ببر که معادل فارسی رایج ندارد، و جمله را با آن شروع نکن.


قوانین قالب‌بندی (بسیار مهم):
1. از Markdown استاندارد استفاده کن — این Markdown در تلگرام به HTML تبدیل می‌شود و زیبا نمایش داده می‌شود.
2. برای تأکید و لغات تخصصی از **bold** استفاده کن. مثلاً:
   - **EDR Bypass** و **Zero-Day** و **Heap Overflow** و **Kernel Mode**
3. برای نام فایل، تابع، کلاس، دستور، متغیر از `inline code` استفاده کن. مثلاً:
   - `maxJsonLength` و `ArrayList` و `C:\\\\Windows\\\\System32` و `NtCreateFile`
4. برای بلوک‌های کد طولانی از ``` استفاده کن.
5. برای تأکید ملایم و اصطلاحات فرعی از *italic* استفاده کن. مثلاً:
   - *به نظر می‌رسد* و *احتمالاً* و *مهاجم*
6. متن را به پاراگراف‌های کوتاه ۲-۳ جمله‌ای تقسیم کن.
7. بین هر پاراگراف یک خط خالی بگذار.
8. از bullet point (-) و شماره‌گذاری استفاده نکن — متن پیوسته تحلیلی بنویس.
9. از علامت‌های « » استفاده نکن — از " " استفاده کن.
10. از — استفاده نکن — از - استفاده کن.
11. لغات تخصصی انگلیسی و نام‌های خاص را داخل **bold** بگذار تا متمایز شوند. مثلاً **Black Hat** و **Use-After-Free**.

TITLE:
{title}

SOURCE:
{source}

URL:
{link}

ARTICLE:
{article_text}
"""

def parse_analysis_response(response: str) -> Tuple[str, str]:
    title_fa = ""
    analysis = response.strip()
    match = re.search(r'TITLE_FA:\s*(.+?)(?:\n---|\n\n|\nANALYSIS:)', response, re.DOTALL | re.IGNORECASE)
    if match:
        title_fa = match.group(1).strip()
        remaining = response[match.end():].strip()
        analysis = re.sub(r'^[-=*\s\n]+', '', remaining).strip()
        analysis = re.sub(r'^ANALYSIS:\s*', '', analysis, flags=re.IGNORECASE).strip()
    else:
        lines = response.strip().split('\n')
        if lines and lines[0].strip().startswith('TITLE_FA:'):
            title_fa = lines[0].replace('TITLE_FA:', '').strip()
            analysis = '\n'.join(lines[1:]).strip()
    return title_fa, analysis

def deep_analyze(title: str, article_text: str, link: str, source: str) -> Optional[Tuple[str, str]]:
    prompt = build_analysis_prompt(title, article_text, link, source)
    attempted_any = False
    for item in ANALYSIS_MODELS:
        provider, model = item["provider"], item["model"]
        key = f"{provider}/{model}"
        if should_skip_model(key):
            continue
        attempted_any = True
        try:
            logger.info("  [ANALYSIS] trying %s", key)
            result = call_model(provider, model, prompt, max_tokens=1500)
            if not result:
                raise RuntimeError("Empty analysis")
            title_fa, analysis = parse_analysis_response(result)
            if not analysis:
                analysis = result
            # ✅ ثبت موفقیت مدل
            record_model_usage(key)
            logger.info("  [ANALYSIS] success: %s | title_fa: %s", key, title_fa[:60] if title_fa else "(none)")
            return (title_fa, analysis)
        except Exception as e:
            logger.warning("  [ANALYSIS ERROR] %s: %s", key, e)
            mark_model_error(key, str(e))
            continue
    if not attempted_any:
        raise NoModelsAvailable("No models available for deep analysis")
    return None

# ============================================================
# PROCESS ENTRY
# ============================================================

def process_entry(entry: Any, index: int, total: int) -> Dict[str, str]:
    title = clean_html(entry.get("title", ""))
    raw_summary_html = entry.get("summary") or entry.get("description") or ""
    rss_summary = clean_html(raw_summary_html)
    link = entry.get("link", "")

    logger.info("=" * 70)
    logger.info("[%d/%d] %s", index, total, title[:100])
    logger.info("URL: %s", link)

    source = detect_source(entry)
    raw_html = None
    article_text = None

    if is_safe_url(link):
        logger.info("  [ARTICLE] Fetching full article...")
        raw_html = fetch_raw_html(link)
        article_text = extract_article_text(raw_html)

    if article_text:
        content_for_filter = article_text[:6000]
        logger.info("  [ARTICLE] Full text: %d chars", len(article_text))
    else:
        content_for_filter = rss_summary[:5000]
        logger.info("  [ARTICLE] Using RSS summary.")

    is_wechat = bool(
        source or "weixin" in str(link).lower() or "wechat" in str(link).lower()
        or "微信" in title or "微信" in content_for_filter
    )
    if is_wechat:
        source = source or "WeChat"
        original_link = extract_original_link(link, raw_html, raw_summary_html)
        if original_link and original_link != link and is_safe_url(original_link):
            logger.info("  [SOURCE] Recovered original WeChat link.")
            link = original_link

    decision = filter_article(title, content_for_filter, source)
    if decision is None:
        logger.info("  [RESULT] FILTER FAILED")
        return {"status": "retry"}
    if decision is False:
        logger.info("  [RESULT] REJECT")
        return {"status": "rejected"}

    logger.info("  [RESULT] RELEVANT")
    if not article_text:
        article_text = rss_summary
    if not article_text:
        logger.info("  [RESULT] No article text available.")
        return {"status": "retry"}

    result = deep_analyze(title, article_text, link, source)
    if not result:
        logger.info("  [RESULT] DEEP ANALYSIS FAILED")
        return {"status": "retry"}

    title_fa, analysis = result
    final_title = title_fa if title_fa else title
    st = _STATE

    # ---- v11.4: dedup on the AI (Persian) title. The same story republished by another
    # source under a different feed title produces almost the same Persian post — skip it. ----
    if st is not None and title_fa:
        fa_dup = st.fa_dup_of(title_fa)
        if fa_dup:
            logger.info("  [DEDUP-FA] '%s' ≈ '%s' — same story, skipping",
                        title_fa[:70], fa_dup[:70])
            return {"status": "dup_fa", "fa_title": title_fa}

    # ---- v11.3: claim BEFORE sendMessage so a killed run can never post it twice ----
    entry_id = get_entry_id(entry) or ""
    final_keys = (story_keys(entry_id, entry.get("link", ""), title)
                  | story_keys(entry_id, link, title))   # link may already be the recovered WeChat URL
    if st is not None and not st.claim(final_keys, fa_title=title_fa):
        logger.info("  [RESULT] duplicate — already posted/claimed, skipping")
        return {"status": "sent", "fa_title": title_fa}  # treated as resolved
    success = send_telegram(title=final_title, analysis=analysis, link=link, source=source)
    if not success:
        # v11.4: do NOT release the claim. A failed sendMessage is ambiguous — Telegram may
        # have actually posted the message, and posting it again is worse than losing it.
        # The claim is promoted to "sent" by the next run's cleanup().
        logger.info("  [RESULT] Telegram failed — assuming delivered, not reposting.")
        return {"status": "send_failed", "fa_title": final_title}
    if st is not None:
        st.confirm(final_keys)
    return {"status": "sent", "fa_title": final_title}


# ============================================================
# PENDING QUEUE (deferred / failed entries survive until the next run)
# ============================================================

def serialize_entry(entry_id: str, entry: Any) -> Dict[str, Any]:
    p = entry.get("published_parsed") or entry.get("updated_parsed")
    return {
        "id": entry_id,
        "title": clean_html(entry.get("title", "")),
        "link": entry.get("link", ""),
        "summary": str(entry.get("summary") or entry.get("description") or "")[:3000],
        "pub": [int(x) for x in list(p)[:6]] if p else None,
    }


def deserialize_entry(d: Dict[str, Any]) -> Dict[str, Any]:
    pub = tuple(d["pub"]) if d.get("pub") else None
    return {"id": d.get("id"), "title": d.get("title", ""), "link": d.get("link", ""),
            "summary": d.get("summary", ""), "description": "",
            "published_parsed": pub, "updated_parsed": None}


def dedupe_entries(all_entries: List[Any], state: State) -> Tuple[List[Tuple[str, Any]], Dict[str, int]]:
    """v11.3: drop entries that are already seen or already posted (story fingerprint, claim map,
    GUID, canonical + normalized URL, title hash, normalized title, story identifier), duplicates
    of another entry in this batch, or too old.  Returns (candidates, skip-counts)."""
    title_index = TitleIndex()
    for nt in state.recent_titles:
        title_index.add(nt)
    current_ids: Set[str] = set()
    current_urls: Set[str] = set()
    current_titles: Set[str] = set()
    current_norm_titles: Set[str] = set()
    current_identifiers: Set[str] = set()
    current_keys: Set[str] = set()                       # v11.3
    candidates: List[Tuple[str, Any]] = []
    counts = {"seen": 0, "old": 0, "dup": 0}

    for entry in all_entries:
        entry_id = get_entry_id(entry)
        if not entry_id:
            continue
        if entry_id in state.seen:
            counts["seen"] += 1
            continue
        link = entry.get("link", "")
        title = clean_html(entry.get("title", ""))

        # --- v11.3: strongest gate first: story fingerprint + claimed/sent map ---
        keys = story_keys(entry_id, link, title)
        hit = state.is_posted(keys)
        if hit:
            counts["dup"] += 1
            logger.info("  [DEDUP] %s already posted/claimed: %s", hit, title[:70])
            continue
        if keys & current_keys:
            counts["dup"] += 1
            logger.info("  [DEDUP] same story twice in this batch: %s", title[:70])
            continue

        if entry_id in current_ids:
            counts["dup"] += 1
            continue
        norm_link = normalize_url(link) if link else ""
        can_link = canonical_link(link) if link else ""
        if norm_link:
            if (norm_link in state.seen_urls or norm_link in current_urls
                    or (can_link and (can_link in state.seen_urls or can_link in current_urls))):
                counts["dup"] += 1
                continue
            current_urls.add(norm_link)
            if can_link:
                current_urls.add(can_link)
        title_hash = title_hash_of(title)
        if title_hash:
            if title_hash in state.seen_titles or title_hash in current_titles:
                counts["dup"] += 1
                continue
            current_titles.add(title_hash)
        norm_title = normalize_title(title)
        fuzzy_candidate = len(norm_title) >= MIN_FUZZY_TITLE_LEN
        if fuzzy_candidate and (norm_title in state.recent_titles
                                or norm_title in current_norm_titles):
            counts["dup"] += 1
            continue
        ids = extract_identifiers(title)
        if ids and ((ids & state.recent_ids.keys()) or (ids & current_identifiers)):
            counts["dup"] += 1
            continue
        if fuzzy_candidate:
            dup_of = title_index.find_duplicate(norm_title)
            if dup_of:
                counts["dup"] += 1
                logger.info("  [DEDUP] fuzzy: '%s' ≈ '%s'", norm_title[:70], dup_of[:70])
                continue
        if not is_recent(entry):
            counts["old"] += 1
            state.seen[entry_id] = time.time()
            state.retries.pop(entry_id, None)
            continue
        current_ids.add(entry_id)
        current_keys |= keys                              # v11.3
        if fuzzy_candidate:
            current_norm_titles.add(norm_title)
            title_index.add(norm_title)
        current_identifiers |= ids
        candidates.append((entry_id, entry))
    return candidates, counts


# ============================================================
# MAIN
# ============================================================

def main() -> None:
    start = time.time()

    # ✅ Reset آمار مدل‌ها برای این run
    model_usage.clear()
    models_cooldown_run.clear()

    logger.info("=" * 70)
    logger.info("RSS SECURITY NEWS BOT (v11.4)")
    logger.info("=" * 70)
    logger.info("BOT_TOKEN: %s", "OK" if BOT_TOKEN else "MISSING")
    logger.info("GROQ_API_KEY: %s", "OK" if GROQ_API_KEY else "MISSING")
    logger.info("GEMINI_API_KEY: %s", "OK" if GEMINI_API_KEY else "MISSING")

    try:
        state = State.load()
    except StateCorrupt as e:
        logger.error("%s — aborting to avoid re-sending old articles.", e)
        tg_send_html("❌ " + _e(str(e)) + "\nاجرا برای جلوگیری از ارسال تکراری متوقف شد.")
        raise SystemExit(1)
    _load_durable_claim_ledger(state)
    state.cleanup()
    state.save()  # persist recovered claims before any early-return path

    # v11.3: hand the live state to process_entry() so it can claim BEFORE sending
    global _STATE
    _STATE = state

    # 1) Telegram commands (/add /remove /list /export) — before fetching, so new feeds count immediately
    if BOT_TOKEN and CHAT_ID:
        try:
            n_cmd = process_telegram_commands(state)
            if n_cmd:
                logger.info("Telegram commands handled: %d", n_cmd)
        except Exception as e:
            logger.exception("Command processing failed: %s", e)
        state.save()  # persist offset + changes right away so a crash can't replay commands

    # 2) Built-in default feeds (added once; afterwards you can /remove them)
    default_warnings: List[str] = []
    if DEFAULT_FEEDS_ENABLED and DEFAULT_FEEDS:
        try:
            default_warnings = apply_default_feeds(state)
        except Exception as e:
            logger.exception("Default feeds failed: %s", e)
        state.save()

    if not gemini_client and not groq_client:
        logger.error("No AI provider configured.")
        return

    if not os.path.exists(OPML_FILE):
        logger.error("%s not found.", OPML_FILE)
        return

    try:
        with open(OPML_FILE, "r", encoding="utf-8") as f:
            opml = f.read()
        parsed = listparser.parse(opml)
    except Exception as e:
        logger.error("OPML error: %s", e)
        return

    feeds: List[Any] = []
    _seen_feed_urls: Set[str] = set()
    for feed in parsed.feeds:
        u = feed.get("url") if isinstance(feed, dict) else getattr(feed, "url", None)
        if not u or normalize_url(u) in _seen_feed_urls:
            continue
        _seen_feed_urls.add(normalize_url(u))
        feeds.append(feed)
    logger.info("Feeds loaded: %d", len(feeds))

    logger.info("State: %d IDs | %d URLs | %d titles | %d etags | %d retries | %d pending",
                len(state.seen), len(state.seen_urls), len(state.seen_titles),
                len(state.etags), len(state.retries), len(state.pending))

    fetched: List[Any] = []
    successful_feeds = 0
    failed_urls: List[str] = []
    now_ts = time.time()

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = {executor.submit(fetch_single_feed, feed, state.etags, state.feed_health,
                                   state.feed_alias): feed
                   for feed in feeds}
        for future in as_completed(futures):
            feed = futures[future]
            feed_url = feed.get("url") if isinstance(feed, dict) else getattr(feed, "url", None)
            try:
                entries, status = future.result()
            except Exception as e:
                logger.error("Feed worker error: %s", e)
                entries, status = [], FEED_FAILED
            health = state.feed_health.setdefault(feed_url, {"fails": 0, "last_ok": 0})
            if status == FEED_FAILED:
                health["fails"] = int(health.get("fails", 0)) + 1
                failed_urls.append(feed_url)
            else:
                successful_feeds += 1
                health["fails"] = 0
                health["last_ok"] = int(now_ts)
                fetched.extend(entries)
    # forget health records of feeds that are no longer in the OPML
    for url in [u for u in state.feed_health if normalize_url(u) not in _seen_feed_urls]:
        state.feed_health.pop(url, None)
    for url in [u for u in state.feed_alias if normalize_url(u) not in _seen_feed_urls]:
        state.feed_alias.pop(url, None)

    fetch_time = round(time.time() - start, 1)
    logger.info("Successful feeds: %d/%d (fetch: %ss)", successful_feeds, len(feeds), fetch_time)
    logger.info("Downloaded entries: %d", len(fetched))

    # entries kept from previous runs (deferred by the per-run cap, or failed and waiting for a retry)
    pending_entries = [deserialize_entry(d) for d in state.pending.values()]
    pending_count = len(pending_entries)
    all_entries: List[Any] = pending_entries + fetched

    candidates, skip_counts = dedupe_entries(all_entries, state)
    skipped_seen = skip_counts["seen"]
    skipped_old = skip_counts["old"]
    skipped_duplicate = skip_counts["dup"]

    logger.info("Candidates: %d | Seen: %d | Old: %d | Dup: %d", len(candidates), skipped_seen, skipped_old, skipped_duplicate)

    candidates.sort(key=lambda pair: entry_sort_key(pair[1]), reverse=True)
    deferred = candidates[MAX_ENTRIES_PER_RUN:]
    candidates = candidates[:MAX_ENTRIES_PER_RUN]
    queue = candidates + deferred       # everything not resolved by the end of the run goes to `pending`
    resolved: Set[str] = set()

    def flush() -> None:
        state.pending = {eid: serialize_entry(eid, e) for eid, e in queue if eid not in resolved}
        state.save()

    flush()  # crash-safe: from now on nothing that was downloaded can be lost

    failed_str = "\n".join(_e(u) for u in failed_urls[:15]) if failed_urls else "None"
    if len(failed_urls) > 15:
        failed_str += f"\n… +{len(failed_urls) - 15}"
    chronic = [u for u, h in state.feed_health.items() if int(h.get("fails", 0)) >= HEALTH_WARN_AFTER_FAILS]
    chronic_str = ""
    if chronic:
        chronic_str = (f"\n\n⚠️ <b>فیدهای مشکل‌دار (بیش از {HEALTH_WARN_AFTER_FAILS} اجرا):</b>\n"
                       + "\n".join(_e(u) for u in chronic[:10]) + "\nبا /remove حذف کن.")
    if default_warnings:
        chronic_str += ("\n\n⚠️ <b>فید پیش‌فرض هنوز اضافه نشد:</b>\n"
                        + "\n".join(_e(w) for w in default_warnings[:5]))
    status_msg = (
        f"📥 <b>RSS دریافت شد</b> ({fetch_time}s)\n\n"
        f"▫️ فیدهای موفق: {successful_feeds}/{len(feeds)}\n"
        f"▫️ مطالب جدید: {len(candidates)} (+{len(deferred)} در صف)\n"
        f"▫️ از اجرای قبل: {pending_count}\n"
        f"▫️ قدیمی: {skipped_old}\n"
        f"▫️ تکراری: {skipped_seen + skipped_duplicate}\n\n"
        f"❌ <b>ناموفق:</b>\n{failed_str}{chronic_str}"
    )
    send_status_message(status_msg)

    sent = rejected = failed = 0
    dup_fa = send_failed = 0
    total = len(candidates)

    def resolve(entry_id: str, entry: Any, fa_title: str = "") -> None:
        state.mark_seen(entry_id, entry.get("link", ""), clean_html(entry.get("title", "")),
                        str(entry.get("summary") or entry.get("description") or "")[:3000])
        if fa_title:
            state.mark_fa_title(fa_title)   # v11.4: remember what we actually posted
        state.retries.pop(entry_id, None)
        resolved.add(entry_id)
        flush()          # v11.3: persist after every resolved item (was: only every 10)

    def register_failure(entry_id: str, entry: Any) -> None:
        count = state.retries.get(entry_id, 0) + 1
        if count >= MAX_RETRIES:
            logger.warning("Giving up on %s after %d attempts", entry_id, count)
            resolve(entry_id, entry)
        else:
            state.retries[entry_id] = count

    for index, (entry_id, entry) in enumerate(candidates, start=1):
        # v11.3: stop before GitHub kills the job — remaining entries stay queued
        if RUN_TIME_BUDGET and (time.time() - start) > RUN_TIME_BUDGET:
            logger.warning("Time budget (%ds) reached — remaining entries stay queued.",
                           RUN_TIME_BUDGET)
            break
        try:
            result = process_entry(entry, index, total)
            status = result.get("status")
            if status in ("sent", "rejected", "dup_fa", "send_failed"):
                if status == "sent":
                    sent += 1
                elif status == "rejected":
                    rejected += 1
                elif status == "dup_fa":
                    dup_fa += 1
                else:
                    send_failed += 1
                resolve(entry_id, entry, result.get("fa_title", ""))
            else:
                failed += 1
                register_failure(entry_id, entry)
        except NoModelsAvailable:
            logger.error("All providers unavailable — aborting (remaining entries stay queued).")
            break
        except StateCheckpointError:
            logger.exception("[FATAL] Durable claim could not be pushed; aborting before Telegram send.")
            raise
        except Exception as e:
            logger.error("[FATAL] %s", e)
            failed += 1
            register_failure(entry_id, entry)

        if index % 10 == 0:
            flush()

        if index < total:
            time.sleep(GEMINI_DELAY)

    flush()

    elapsed = round(time.time() - start, 1)
    logger.info("=" * 70)
    logger.info("Finished in %ss | Sent: %d | Rejected: %d | FA-dup: %d | Send-failed: %d | Failed: %d",
                elapsed, sent, rejected, dup_fa, send_failed, failed)
    logger.info("Model usage: %s", model_usage)
    logger.info("Cooldown models (this run): %s", models_cooldown_run)
    logger.info("Queued for next run: %d | State: %d IDs | %d etags", len(state.pending), len(state.seen), len(state.etags))
    logger.info("=" * 70)

    # ✅ آمار مدل‌ها برای پیام پایان
    usage_lines = "\n".join(f"  • {_e(k)} ({v}x)" for k, v in model_usage.items()) if model_usage else "  None"
    cooldown_lines = "\n".join(f"  • {_e(k)}" for k in sorted(models_cooldown_run)) if models_cooldown_run else "  None"

    finish_msg = (
        f"✅ <b>پایان</b>\n\n"
        f"▫️ زمان: {elapsed}s\n"
        f"▫️ بررسی‌شده: {total}\n"
        f"▫️ ارسال: {sent}\n"
        f"▫️ رد: {rejected}\n"
        f"▫️ تکراری (عنوان فارسی): {dup_fa}\n"
        f"▫️ ناموفق: {failed}\n"
        f"▫️ در صف اجرای بعد: {len(state.pending)}\n\n"
        f"🤖 <b>مدل‌های AI استفاده‌شده:</b>\n{usage_lines}\n\n"
        f"❄️ <b>مدل‌های cooldown:</b>\n{cooldown_lines}"
    )
    send_status_message(finish_msg)
    cleanup_status_messages(wait=True)

# ============================================================
# COMMAND LINE  (python script.py [run|list|add|remove|export])
# ============================================================

def cli(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(prog="script.py", description="RSS → Telegram bot")
    sub = parser.add_subparsers(dest="cmd")
    sub.add_parser("run", help="fetch feeds and send new articles (default)")
    sub.add_parser("list", help="list feeds")
    p_add = sub.add_parser("add", help="add a feed (feed URL or website URL)")
    p_add.add_argument("url")
    p_add.add_argument("--all", action="store_true", help="also process posts of the last MAX_AGE_DAYS days")
    p_rm = sub.add_parser("remove", help="remove a feed by number, URL or part of its name")
    p_rm.add_argument("target")
    p_ex = sub.add_parser("export", help="export the feed list")
    p_ex.add_argument("--format", choices=["opml", "txt"], default="opml")
    p_ex.add_argument("-o", "--output", help="output file (default: stdout)")
    p_im = sub.add_parser("import", help="import feeds from an OPML file or a text list of URLs")
    p_im.add_argument("file")
    p_im.add_argument("--all", action="store_true", help="also process recent posts of imported feeds")
    p_dg = sub.add_parser("diag", help="diagnose how a URL is fetched from this machine")
    p_dg.add_argument("url")
    args = parser.parse_args(argv)

    if args.cmd in (None, "run"):
        main()
        return 0

    if args.cmd == "list":
        for i, r in enumerate(opml_rows(), start=1):
            print(f"{i:>3}. {r['title']}\n     {r['url']}")
        return 0

    if args.cmd == "export":
        name, data = export_feeds(args.format)
        if args.output:
            with open(args.output, "wb") as f:
                f.write(data)
            print(f"Wrote {args.output} ({len(data)} bytes)")
        else:
            sys.stdout.write(data.decode("utf-8"))
        return 0

    if args.cmd == "diag":
        for line in diagnose_url(args.url):
            print(_strip_tags(line))
        return 0

    try:
        state = State.load()
    except StateCorrupt as e:
        print(f"State error: {e}", file=sys.stderr)
        return 1
    if args.cmd == "import":
        try:
            with open(args.file, "rb") as f:
                data = f.read(MAX_IMPORT_FILE_BYTES + 1)
        except OSError as e:
            print(f"Cannot read {args.file}: {e}", file=sys.stderr)
            return 1
        if len(data) > MAX_IMPORT_FILE_BYTES:
            print("File too large.", file=sys.stderr)
            return 1
        ok, msg = import_feeds(data, state, include_recent=args.all)
        state.save()
        print(_strip_tags(msg))
        return 0 if ok else 1
    if args.cmd == "add":
        ok, msg = feed_add(args.url, state, include_recent=args.all)
    else:
        ok, msg = feed_remove(args.target, state)
    state.save()
    print(_strip_tags(msg))
    return 0 if ok else 1

# ============================================================
# ENTRY POINT
# ============================================================

if __name__ == "__main__":
    try:
        sys.exit(cli(sys.argv[1:]))
    except KeyboardInterrupt:
        logger.warning("Interrupted.")
    except Exception as e:
        logger.exception("FATAL: %s", e)
        tg_send_html("❌ خطای Fatal:\n" + _e(str(e)[:500]))
        raise
