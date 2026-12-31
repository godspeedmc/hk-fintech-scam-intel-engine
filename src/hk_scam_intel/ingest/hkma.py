"""HKMA Fraudulent Bank Websites & Scam Alert API ingestion with snapshot fallback."""

from __future__ import annotations

import hashlib
import json
import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from hk_scam_intel.config import (
    CANONICAL_SCAM_TYPES,
    RAW_DIR,
    SNAPSHOT_DIR,
    match_bank_id,
    normalize_scam_type,
)
from hk_scam_intel.defang import defang_text, defang_url, is_safe_press_release_url

logger = logging.getLogger(__name__)

HKMA_FRAUD_SCAMS_URL = "https://api.hkma.gov.hk/public/bank-svf-info/fraudulent-bank-scams"
HKMA_SCAM_ALERT_URL = "https://api.hkma.gov.hk/public/scam-alert"


def _http_get_json(url: str, params: dict[str, Any], timeout: float = 20.0) -> dict[str, Any]:
    """Fetch JSON via httpx (preferred) with stdlib urllib fallback."""
    try:
        import httpx

        with httpx.Client(timeout=timeout, follow_redirects=True) as client:
            resp = client.get(url, params=params, headers={"User-Agent": "hk-scam-intel/0.1"})
            resp.raise_for_status()
            return dict(resp.json())
    except ImportError:
        import urllib.parse
        import urllib.request

        qs = urllib.parse.urlencode(params)
        req = urllib.request.Request(f"{url}?{qs}", headers={"User-Agent": "hk-scam-intel/0.1"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            return dict(json.loads(resp.read().decode("utf-8")))


def _paginate_hkma(
    base_url: str,
    lang: str = "en",
    pagesize: int = 100,
    max_pages: int = 15,
    timeout: float = 20.0,
) -> list[dict[str, Any]]:
    """Paginate an HKMA public JSON API endpoint."""
    records: list[dict[str, Any]] = []
    for page in range(max_pages):
        offset = page * pagesize
        payload = _http_get_json(
            base_url,
            params={"lang": lang, "pagesize": pagesize, "offset": offset},
            timeout=timeout,
        )
        result = payload.get("result", {})
        batch = result.get("records", [])
        if not batch:
            break
        records.extend(batch)
        if len(batch) < pagesize:
            break
    return records


def _record_id(parts: list[str]) -> str:
    digest = hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()
    return digest[:16]


def _parse_iso_date(raw: Any) -> str:
    """Parse HKMA date strings into strict YYYY-MM-DD or return empty string."""
    text = str(raw or "").strip()[:10]
    if not text:
        return ""
    for fmt in ("%Y-%m-%d", "%Y/%m/%d", "%d-%m-%Y", "%d/%m/%Y"):
        try:
            return datetime.strptime(text, fmt).strftime("%Y-%m-%d")
        except ValueError:
            continue
    return ""


def normalize_fraud_scam_records(
    en_records: list[dict[str, Any]],
    tc_records: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Normalize raw HKMA fraudulent-bank-scams records into canonical bilingual schema."""
    tc_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    for rec in tc_records or []:
        dt_tc = _parse_iso_date(rec.get("issue_date"))
        addr_tc = str(rec.get("fraud_website_address") or "").strip().splitlines()[0].strip().lower() if rec.get("fraud_website_address") else ""
        if dt_tc:
            tc_by_key[(dt_tc, addr_tc)] = rec

    normalized: list[dict[str, Any]] = []
    seen: set[str] = set()
    for rec in en_records:
        issue_date = _parse_iso_date(rec.get("issue_date"))
        if not issue_date:
            continue
        alleged_en = str(rec.get("alleged_name") or "").strip()
        scam_type_raw_en = str(rec.get("scam_type") or "").strip()
        raw_website_full = str(rec.get("fraud_website_address") or "").strip()
        raw_website = raw_website_full.splitlines()[0].strip() if raw_website_full else ""
        pr_url_raw = str(rec.get("pr_url") or "").strip()

        tc_match = tc_by_key.get((issue_date, raw_website.lower()), {})
        alleged_zh = str(rec.get("alleged_name_zh") or tc_match.get("alleged_name") or alleged_en).strip()

        scam_code = normalize_scam_type(scam_type_raw_en, f"{alleged_en} {raw_website}")
        scam_en, scam_zh = CANONICAL_SCAM_TYPES[scam_code]
        bank_id = match_bank_id(f"{alleged_en} {alleged_zh} {raw_website}")

        defanged_addr = defang_url(raw_website) if raw_website else ""
        safe_pr_url = pr_url_raw if is_safe_press_release_url(pr_url_raw) else ""

        rid = _record_id([issue_date, alleged_en.lower(), scam_code, defanged_addr.lower()])
        if rid in seen:
            continue
        seen.add(rid)

        normalized.append(
            {
                "alert_id": rid,
                "issue_date": issue_date,
                "bank_id": bank_id,
                "alleged_name_en": defang_text(alleged_en),
                "alleged_name_zh": defang_text(alleged_zh),
                "scam_type_code": scam_code,
                "scam_type_en": scam_en,
                "scam_type_zh": scam_zh,
                "scam_type_raw": scam_type_raw_en,
                "fraud_url_defanged": defanged_addr,
                "pr_url": safe_pr_url,
                "source": "hkma_fraud_scams",
            }
        )
    normalized.sort(key=lambda r: (r["issue_date"], r["alert_id"]), reverse=True)
    return normalized


def normalize_scam_alert_records(
    en_records: list[dict[str, Any]],
    tc_records: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Normalize HKMA general Scam Alert RSS-API records into canonical bilingual schema."""
    tc_by_date_idx: dict[str, list[dict[str, Any]]] = {}
    for rec in tc_records or []:
        dt = _parse_iso_date(rec.get("date"))
        if dt:
            tc_by_date_idx.setdefault(dt, []).append(rec)

    used_tc: dict[str, int] = {}
    normalized: list[dict[str, Any]] = []
    seen: set[str] = set()

    for rec in en_records:
        dt = _parse_iso_date(rec.get("date"))
        if not dt:
            continue
        title_en = str(rec.get("title") or "").strip()
        link_raw = str(rec.get("link") or "").strip()

        idx = used_tc.get(dt, 0)
        tc_candidates = tc_by_date_idx.get(dt, [])
        tc_rec = tc_candidates[idx] if idx < len(tc_candidates) else {}
        used_tc[dt] = idx + 1

        title_zh = str(rec.get("title_zh") or tc_rec.get("title") or title_en).strip()
        scam_code = normalize_scam_type("", f"{title_en} {title_zh}")
        scam_en, scam_zh = CANONICAL_SCAM_TYPES[scam_code]
        bank_id = match_bank_id(f"{title_en} {title_zh}")
        safe_link = link_raw if is_safe_press_release_url(link_raw) else ""

        rid = _record_id([dt, title_en.lower(), safe_link.lower()])
        if rid in seen:
            continue
        seen.add(rid)

        normalized.append(
            {
                "alert_id": rid,
                "issue_date": dt,
                "bank_id": bank_id,
                "title_en": defang_text(title_en),
                "title_zh": defang_text(title_zh),
                "scam_type_code": scam_code,
                "scam_type_en": scam_en,
                "scam_type_zh": scam_zh,
                "link": safe_link,
                "source": "hkma_scam_alert",
            }
        )
    normalized.sort(key=lambda r: (r["issue_date"], r["alert_id"]), reverse=True)
    return normalized


def _save_raw(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def fetch_hkma_fraud_scams(
    prefer_live: bool = True,
    max_pages: int = 12,
    snapshot_path: Path | None = None,
) -> tuple[list[dict[str, Any]], str]:
    """Fetch HKMA Fraudulent Bank Scams (EN & TC), falling back to committed snapshot."""
    snap = snapshot_path or (SNAPSHOT_DIR / "hkma_fraud_scams.json")
    if prefer_live:
        try:
            en_raw = _paginate_hkma(HKMA_FRAUD_SCAMS_URL, lang="en", max_pages=max_pages)
            try:
                tc_raw = _paginate_hkma(HKMA_FRAUD_SCAMS_URL, lang="tc", max_pages=max_pages)
            except Exception as exc:
                logger.warning("HKMA TC fraud scams fetch failed, proceeding with EN: %s", exc)
                tc_raw = []
            records = normalize_fraud_scam_records(en_raw, tc_raw)
            if records:
                _save_raw(
                    RAW_DIR / "hkma_fraud_scams.json",
                    {
                        "fetched_at_utc": datetime.now(UTC).isoformat(),
                        "mode": "live",
                        "record_count": len(records),
                        "records": records,
                    },
                )
                return records, "live"
        except Exception as exc:
            logger.warning("Live HKMA fraudulent-bank-scams API unavailable (%s); using snapshot.", exc)

    data = json.loads(snap.read_text(encoding="utf-8"))
    records = data.get("records", data) if isinstance(data, dict) else data
    # Ensure snapshot records are already normalized or normalize raw-shaped snapshots
    if records and "alert_id" not in records[0]:
        records = normalize_fraud_scam_records(records)
    return list(records), "snapshot"


def fetch_hkma_scam_alerts(
    prefer_live: bool = True,
    max_pages: int = 6,
    snapshot_path: Path | None = None,
) -> tuple[list[dict[str, Any]], str]:
    """Fetch HKMA Scam Alert RSS-API (EN & TC), falling back to committed snapshot."""
    snap = snapshot_path or (SNAPSHOT_DIR / "hkma_scam_alerts.json")
    if prefer_live:
        try:
            en_raw = _paginate_hkma(HKMA_SCAM_ALERT_URL, lang="en", max_pages=max_pages)
            try:
                tc_raw = _paginate_hkma(HKMA_SCAM_ALERT_URL, lang="tc", max_pages=max_pages)
            except Exception as exc:
                logger.warning("HKMA TC scam alerts fetch failed, proceeding with EN: %s", exc)
                tc_raw = []
            records = normalize_scam_alert_records(en_raw, tc_raw)
            if records:
                _save_raw(
                    RAW_DIR / "hkma_scam_alerts.json",
                    {
                        "fetched_at_utc": datetime.now(UTC).isoformat(),
                        "mode": "live",
                        "record_count": len(records),
                        "records": records,
                    },
                )
                return records, "live"
        except Exception as exc:
            logger.warning("Live HKMA scam-alert API unavailable (%s); using snapshot.", exc)

    data = json.loads(snap.read_text(encoding="utf-8"))
    records = data.get("records", data) if isinstance(data, dict) else data
    if records and "alert_id" not in records[0]:
        records = normalize_scam_alert_records(records)
    return list(records), "snapshot"
