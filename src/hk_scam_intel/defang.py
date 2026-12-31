"""URL & IOC defanging utilities to guarantee malicious links are never clickable."""

from __future__ import annotations

import re

_SCHEME_RE = re.compile(r"^(https?)(://)", re.IGNORECASE)
_URL_IN_TEXT_RE = re.compile(r"https?://[^\s<>\"'()]+", re.IGNORECASE)
_SAFE_DOMAINS = (
    "hkma.gov.hk",
    "www.hkma.gov.hk",
    "apidocs.hkma.gov.hk",
    "data.gov.hk",
    "www.police.gov.hk",
    "cyberdefender.hk",
)


def _defang_single(url: str) -> str:
    cleaned = refang_url(url).strip()
    if not cleaned:
        return ""
    cleaned = cleaned.replace("<", "").replace(">", "").replace('"', "").replace("'", "")
    if _SCHEME_RE.match(cleaned):
        cleaned = _SCHEME_RE.sub(
            lambda m: ("hxxps" if m.group(1).lower() == "https" else "hxxp") + m.group(2),
            cleaned,
        )
    if "://" in cleaned:
        scheme, rest = cleaned.split("://", 1)
        if "/" in rest:
            host, path = rest.split("/", 1)
            return f"{scheme}://{host.replace('.', '[.]')}/{path}"
        return f"{scheme}://{rest.replace('.', '[.]')}"
    return cleaned.replace(".", "[.]")


def defang_url(url: str) -> str:
    """Idempotently defang a URL, domain, or semicolon-separated URL list (`https://` -> `hxxps://`, `.` -> `[.]`)."""
    raw = (url or "").strip()
    if not raw:
        return ""
    if ";" in raw:
        parts = [_defang_single(part) for part in raw.split(";") if part.strip()]
        return "; ".join(p for p in parts if p)
    return _defang_single(raw)


def refang_url(defanged: str) -> str:
    """Reverse defanging strictly for internal offline lexical feature extraction."""
    text = (defanged or "").strip()
    text = re.sub(r"^hxxps://", "https://", text, flags=re.IGNORECASE)
    text = re.sub(r"^hxxp://", "http://", text, flags=re.IGNORECASE)
    return text.replace("[.]", ".")


def defang_text(text: str) -> str:
    """Defang any embedded URLs inside free-form alert text while preserving safe gov URLs."""
    if not text:
        return ""

    def _replace(match: re.Match[str]) -> str:
        raw = match.group(0)
        lowered = raw.lower()
        if any(f"://{d}" in lowered for d in _SAFE_DOMAINS):
            return raw
        return defang_url(raw)

    return _URL_IN_TEXT_RE.sub(_replace, text)


def is_safe_press_release_url(url: str) -> bool:
    """Return True only if URL points to an official HKMA / HK government press release."""
    lowered = (url or "").strip().lower()
    return any(
        lowered.startswith(f"https://{d}/") or lowered.startswith(f"http://{d}/")
        for d in _SAFE_DOMAINS
    )
