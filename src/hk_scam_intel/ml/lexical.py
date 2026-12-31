"""Lexical URL and bilingual social-engineering feature extraction.

Designed for 1:1 parity with the browser-side JavaScript threat scorer.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from urllib.parse import urlparse

from hk_scam_intel.config import load_banks
from hk_scam_intel.defang import refang_url

LEXICAL_FEATURE_NAMES: tuple[str, ...] = (
    "url_len",
    "host_len",
    "path_len",
    "subdomain_depth",
    "digit_ratio",
    "hyphen_count",
    "special_char_count",
    "shannon_entropy",
    "has_ip_host",
    "has_punycode",
    "has_at_symbol",
    "is_https",
    "suspicious_tld_score",
    "is_hk_trusted_tld",
    "brand_in_subdomain",
    "brand_in_path",
    "en_urgency_keyword_count",
    "zh_urgency_keyword_count",
)

SUSPICIOUS_TLDS: dict[str, float] = {
    "top": 1.0,
    "xyz": 1.0,
    "icu": 1.0,
    "vip": 1.0,
    "buzz": 1.0,
    "click": 1.0,
    "tk": 1.0,
    "ml": 1.0,
    "ga": 1.0,
    "cf": 1.0,
    "cc": 0.9,
    "club": 0.85,
    "shop": 0.85,
    "site": 0.8,
    "online": 0.8,
    "info": 0.75,
    "cn": 0.7,
    "live": 0.7,
    "pw": 0.95,
    "work": 0.8,
}

TRUSTED_HK_SUFFIXES: tuple[str, ...] = (
    ".com.hk",
    ".gov.hk",
    ".org.hk",
    ".edu.hk",
    ".hk",
    ".bank",
)

EN_URGENCY_KEYWORDS: tuple[str, ...] = (
    "verify",
    "suspend",
    "suspended",
    "urgent",
    "login",
    "signin",
    "ebanking",
    "ebank",
    "security",
    "unlock",
    "otp",
    "reward",
    "points",
    "redeem",
    "expire",
    "expiring",
    "alert",
    "confirm",
    "account",
    "update",
    "claim",
    "callback",
    "apk",
    "auth",
    "frozen",
)

ZH_URGENCY_KEYWORDS: tuple[str, ...] = (
    "驗證",
    "凍結",
    "緊急",
    "登入",
    "網上理財",
    "保安",
    "積分",
    "到期",
    "戶口",
    "退款",
    "領取",
    "停用",
    "異常",
    "點擊",
    "短訊",
    "密碼",
    "升級",
    "核實",
)

_URL_EXTRACT_RE = re.compile(r"(?:hxxps?|https?)://[^\s<>\"'()]+", re.IGNORECASE)
_DOMAIN_LIKE_RE = re.compile(
    r"\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{2,})+)\b",
    re.IGNORECASE,
)
_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def extract_first_url(text: str) -> str:
    """Extract the first URL or domain-like string from an input URL or SMS text."""
    cleaned = refang_url(text or "").strip()
    if not cleaned:
        return ""
    match = _URL_EXTRACT_RE.search(cleaned)
    if match:
        return match.group(0).rstrip(".,;:!?)")
    if " " not in cleaned and "." in cleaned:
        return cleaned if "://" in cleaned else f"https://{cleaned}"
    dom_match = _DOMAIN_LIKE_RE.search(cleaned)
    if dom_match:
        return f"https://{dom_match.group(1)}"
    return ""


def shannon_entropy(s: str) -> float:
    """Compute character-level Shannon entropy."""
    if not s:
        return 0.0
    counts = Counter(s)
    total = len(s)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def split_domain_parts(host: str) -> tuple[str, str, str]:
    """Split hostname into (subdomain, registered_domain, tld) handling .com.hk/.gov.hk."""
    clean_host = host.lower().split(":")[0].strip(".")
    if not clean_host:
        return "", "", ""
    parts = clean_host.split(".")
    if len(parts) <= 1:
        return "", clean_host, ""
    if len(parts) >= 3 and parts[-1] == "hk" and parts[-2] in {"com", "gov", "org", "edu", "net", "idv"}:
        tld = f"{parts[-2]}.{parts[-1]}"
        reg = f"{parts[-3]}.{tld}"
        sub = ".".join(parts[:-3])
        return sub, reg, tld
    tld = parts[-1]
    reg = f"{parts[-2]}.{parts[-1]}"
    sub = ".".join(parts[:-2])
    return sub, reg, tld


def _brand_tokens() -> tuple[str, ...]:
    tokens: set[str] = set()
    for b in load_banks():
        if b.bank_id == "other":
            continue
        tokens.add(b.bank_id)
        for alias in b.aliases:
            compact = alias.replace(" ", "")
            if len(compact) >= 3 and compact.isascii():
                tokens.add(compact)
    return tuple(sorted(tokens))


def safe_parse_url(url: str) -> tuple[str, str, str]:
    """Safely parse real-world malformed phishing URLs without raising ValueError on brackets."""
    if not url:
        return "", "", ""
    candidate = url if "://" in url else f"https://{url}"
    for attempt in (candidate, candidate.replace("[", "").replace("]", "")):
        try:
            parsed = urlparse(attempt)
            host = (parsed.hostname or "").lower()
            path_query = (parsed.path or "") + (f"?{parsed.query}" if parsed.query else "")
            return parsed.scheme.lower(), host, path_query
        except ValueError:
            continue
    return "", "", ""


def extract_lexical_features(raw_input: str) -> dict[str, float]:
    """Extract 18 deterministic lexical & social-engineering features from URL or SMS text."""
    refanged = refang_url(raw_input or "").strip()
    extracted_url = extract_first_url(refanged)
    lowered_full = refanged.lower()

    scheme, host, path_query = safe_parse_url(extracted_url)
    is_https = 1.0 if scheme == "https" else 0.0

    subdomain, reg_domain, tld = split_domain_parts(host)
    subdomain_depth = float(len([p for p in subdomain.split(".") if p])) if subdomain else 0.0

    target_str = extracted_url or refanged
    url_len = float(len(target_str))
    host_len = float(len(host))
    path_len = float(len(path_query))
    digit_count = sum(ch.isdigit() for ch in host)
    digit_ratio = float(digit_count / max(len(host), 1))
    hyphen_count = float(host.count("-"))
    special_char_count = float(sum(target_str.count(c) for c in ("@", "?", "=", "&", "%", "_", "~")))
    entropy = round(shannon_entropy(host or target_str), 4)
    has_ip_host = 1.0 if _IPV4_RE.match(host) else 0.0
    has_punycode = 1.0 if "xn--" in host else 0.0
    has_at_symbol = 1.0 if "@" in target_str else 0.0

    last_tld = tld.split(".")[-1] if tld else ""
    suspicious_tld_score = float(SUSPICIOUS_TLDS.get(last_tld, 0.0))
    is_hk_trusted_tld = 1.0 if any(host.endswith(suf) for suf in TRUSTED_HK_SUFFIXES) else 0.0

    brand_toks = _brand_tokens()
    brand_in_subdomain = 1.0 if any(tok in subdomain for tok in brand_toks) else 0.0
    path_lower = path_query.lower()
    brand_in_path = 1.0 if any(tok in path_lower for tok in brand_toks) else 0.0

    en_urgency = float(sum(1 for kw in EN_URGENCY_KEYWORDS if kw in lowered_full))
    zh_urgency = float(sum(1 for kw in ZH_URGENCY_KEYWORDS if kw in refanged))

    return {
        "url_len": url_len,
        "host_len": host_len,
        "path_len": path_len,
        "subdomain_depth": subdomain_depth,
        "digit_ratio": round(digit_ratio, 4),
        "hyphen_count": hyphen_count,
        "special_char_count": special_char_count,
        "shannon_entropy": entropy,
        "has_ip_host": has_ip_host,
        "has_punycode": has_punycode,
        "has_at_symbol": has_at_symbol,
        "is_https": is_https,
        "suspicious_tld_score": suspicious_tld_score,
        "is_hk_trusted_tld": is_hk_trusted_tld,
        "brand_in_subdomain": brand_in_subdomain,
        "brand_in_path": brand_in_path,
        "en_urgency_keyword_count": en_urgency,
        "zh_urgency_keyword_count": zh_urgency,
    }
