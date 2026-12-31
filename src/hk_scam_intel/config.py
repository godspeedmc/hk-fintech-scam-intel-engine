"""Configuration loading and canonical HKMA-licensed institution registry."""

from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
CONFIG_DIR = REPO_ROOT / "config"
DATA_DIR = REPO_ROOT / "data"
RAW_DIR = DATA_DIR / "raw"
SNAPSHOT_DIR = DATA_DIR / "snapshots"
SQL_DIR = REPO_ROOT / "sql"
MODELS_DIR = REPO_ROOT / "models" / "artifacts"
EXPORTS_DIR = REPO_ROOT / "exports"
DOCS_DIR = REPO_ROOT / "docs"
DOCS_DATA_DIR = DOCS_DIR / "data"
WAREHOUSE_PATH = Path(os.environ.get("HK_SCAM_DUCKDB_PATH", str(DATA_DIR / "warehouse.duckdb")))


@dataclass(frozen=True)
class HKBank:
    """Canonical HKMA-licensed bank, virtual bank, SVF, or regulator."""

    bank_id: str
    name_en: str
    name_zh: str
    bank_type: str  # retail | virtual | svf | regulator | other
    official_domains: tuple[str, ...]
    aliases: tuple[str, ...]
    hq_lat: float
    hq_lon: float
    district_en: str
    district_zh: str
    region_en: str
    region_zh: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "bank_id": self.bank_id,
            "name_en": self.name_en,
            "name_zh": self.name_zh,
            "bank_type": self.bank_type,
            "official_domains": list(self.official_domains),
            "aliases": list(self.aliases),
            "hq_lat": self.hq_lat,
            "hq_lon": self.hq_lon,
            "district_en": self.district_en,
            "district_zh": self.district_zh,
            "region_en": self.region_en,
            "region_zh": self.region_zh,
        }


def _parse_banks_yaml_fallback(text: str) -> dict[str, Any]:
    """Minimal fallback parser for config/banks_hk.yaml if PyYAML is absent."""
    banks: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    active_list_key: str | None = None

    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        if not line or line.lstrip().startswith("#") or line.strip() == "banks:":
            continue
        stripped = line.strip()
        if line.startswith("  - "):
            if current is not None:
                banks.append(current)
            current = {}
            active_list_key = None
            k, v = stripped[2:].split(":", 1)
            current[k.strip()] = v.strip()
        elif line.startswith("      - ") and current is not None and active_list_key:
            current.setdefault(active_list_key, []).append(stripped[2:].strip())
        elif line.startswith("    ") and ":" in stripped and current is not None:
            k, v = stripped.split(":", 1)
            key = k.strip()
            val = v.strip()
            if val == "[]":
                current[key] = []
                active_list_key = None
            elif val == "":
                current[key] = []
                active_list_key = key
            else:
                active_list_key = None
                try:
                    current[key] = float(val) if "." in val else val
                except ValueError:
                    current[key] = val
    if current is not None:
        banks.append(current)
    return {"banks": banks}


@lru_cache(maxsize=1)
def load_banks(path: Path | None = None) -> tuple[HKBank, ...]:
    """Load canonical HK banks from config/banks_hk.yaml."""
    cfg_path = path or (CONFIG_DIR / "banks_hk.yaml")
    raw_text = cfg_path.read_text(encoding="utf-8")
    try:
        import yaml

        parsed = yaml.safe_load(raw_text)
    except ImportError:
        parsed = _parse_banks_yaml_fallback(raw_text)

    banks: list[HKBank] = []
    for item in parsed.get("banks", []):
        banks.append(
            HKBank(
                bank_id=str(item["bank_id"]),
                name_en=str(item["name_en"]),
                name_zh=str(item["name_zh"]),
                bank_type=str(item["bank_type"]),
                official_domains=tuple(str(d).lower() for d in item.get("official_domains", [])),
                aliases=tuple(str(a).lower() for a in item.get("aliases", [])),
                hq_lat=float(item["hq_lat"]),
                hq_lon=float(item["hq_lon"]),
                district_en=str(item["district_en"]),
                district_zh=str(item["district_zh"]),
                region_en=str(item["region_en"]),
                region_zh=str(item["region_zh"]),
            )
        )
    return tuple(banks)


def get_bank_map() -> dict[str, HKBank]:
    """Return bank_id -> HKBank mapping."""
    return {b.bank_id: b for b in load_banks()}


def match_bank_id(text: str) -> str:
    """Resolve an institution name, alert title, or URL to a canonical bank_id."""
    if not text:
        return "other"
    lowered = text.lower()
    # Check specific virtual banks and SVFs before broad keywords like "hsbc" vs "payme"
    ordered = sorted(
        load_banks(),
        key=lambda b: (0 if b.bank_id == "payme" else 1, -max((len(a) for a in b.aliases), default=0)),
    )
    for bank in ordered:
        if bank.bank_id == "other":
            continue
        for dom in bank.official_domains:
            if dom in lowered:
                return bank.bank_id
        for alias in bank.aliases:
            if alias and alias in lowered:
                return bank.bank_id
    return "other"


CANONICAL_SCAM_TYPES: dict[str, tuple[str, str]] = {
    "fraudulent_website": ("Fraudulent Website", "欺詐網站"),
    "phishing_sms": ("Phishing SMS", "偽冒短訊"),
    "phishing_email": ("Phishing Email", "偽冒電郵"),
    "bogus_call": ("Bogus Phone Call", "偽冒來電"),
    "social_media": ("Social Media Impersonation", "偽冒社交媒體專頁"),
    "fake_app": ("Fake Mobile App", "偽冒流動應用程式"),
    "other": ("Other Impersonation Scam", "其他偽冒詐騙"),
}


def normalize_scam_type(raw_type: str, context_text: str = "") -> str:
    """Map HKMA English/Chinese scam descriptions into canonical attack vector keys."""
    combined = f"{raw_type or ''} {context_text or ''}".lower()
    if any(k in combined for k in ("sms", "text message", "短訊", "手機訊息", "whatsapp")):
        return "phishing_sms"
    if any(k in combined for k in ("e-mail", "email", "電郵")):
        return "phishing_email"
    if any(k in combined for k in ("mobile app", "application", "apk", "應用程式", "手機程式")):
        return "fake_app"
    if any(k in combined for k in ("social media", "facebook", "instagram", "社交媒體", "專頁")):
        return "social_media"
    if any(k in combined for k in ("phone", "voice", "call", "hotline", "電話", "來電", "語音")):
        return "bogus_call"
    if any(k in combined for k in ("website", "internet banking", "portal", "http", "網站", "網上銀行", "網頁")):
        return "fraudulent_website"
    return "other"
