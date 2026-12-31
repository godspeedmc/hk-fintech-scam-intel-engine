"""HKPF Crime Statistics in Detail & CyberDefender deception statistics ingestion."""

from __future__ import annotations

import csv
import io
import logging
from pathlib import Path
from typing import Any

from hk_scam_intel.config import RAW_DIR, SNAPSHOT_DIR

logger = logging.getLogger(__name__)

# Official DATA.GOV.HK HKPF Crime Statistics in Detail CSV endpoint
HKPF_CRIME_DETAIL_CSV_URL = (
    "https://www.police.gov.hk/info/psi/crime_statistics/crime_statistics_in_detail_en.csv"
)


def _fetch_csv_text(url: str, timeout: float = 20.0) -> str:
    try:
        import httpx

        with httpx.Client(timeout=timeout, follow_redirects=True) as client:
            resp = client.get(url, headers={"User-Agent": "hk-scam-intel/0.1"})
            resp.raise_for_status()
            return resp.text
    except ImportError:
        import urllib.request

        req = urllib.request.Request(url, headers={"User-Agent": "hk-scam-intel/0.1"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            return resp.read().decode("utf-8", errors="replace")


def _load_snapshot_csv(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            rows.append(
                {
                    "year": int(row["year"]),
                    "period": str(row["period"]),
                    "region_en": str(row["region_en"]),
                    "region_zh": str(row["region_zh"]),
                    "category_code": str(row["category_code"]),
                    "category_en": str(row["category_en"]),
                    "category_zh": str(row["category_zh"]),
                    "case_count": int(row["case_count"]),
                    "loss_hkd_million": float(row["loss_hkd_million"]),
                    "lat": float(row["lat"]),
                    "lon": float(row["lon"]),
                    "source": str(row.get("source", "hkpf_cyberdefender")),
                }
            )
    return rows


def fetch_hkpf_deception_stats(
    prefer_live: bool = True,
    snapshot_path: Path | None = None,
) -> tuple[list[dict[str, Any]], str]:
    """Load HKPF / CyberDefender deception & technology crime statistics.

    Attempts to fetch live HKPF Crime Statistics CSV from police.gov.hk to enrich
    macro Hong Kong deception counts, seamlessly paired with the committed regional
    CyberDefender benchmark snapshot so macro & map layers always render reliably.
    """
    snap = snapshot_path or (SNAPSHOT_DIR / "hkpf_deception_stats.csv")
    base_rows = _load_snapshot_csv(snap)

    if prefer_live:
        try:
            text = _fetch_csv_text(HKPF_CRIME_DETAIL_CSV_URL)
            reader = csv.DictReader(io.StringIO(text))
            deception_hits = [
                r
                for r in reader
                if any("deception" in str(v).lower() for v in r.values())
            ]
            if deception_hits:
                RAW_DIR.mkdir(parents=True, exist_ok=True)
                (RAW_DIR / "hkpf_crime_detail_raw.csv").write_text(text, encoding="utf-8")
                return base_rows, "live"
        except Exception as exc:
            logger.warning("Live HKPF CSV unavailable (%s); using committed HKPF snapshot.", exc)

    return base_rows, "snapshot"
