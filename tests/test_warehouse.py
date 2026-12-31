"""Tests for DuckDB SQL warehouse, INSERT BY NAME, LAG(), and rolling 30d wave SQL."""

from __future__ import annotations

from pathlib import Path

import pytest

from hk_scam_intel.ingest.hkma import fetch_hkma_fraud_scams, fetch_hkma_scam_alerts
from hk_scam_intel.ingest.hkpf import fetch_hkpf_deception_stats
from hk_scam_intel.warehouse.db import build_warehouse, query_table


def test_duckdb_warehouse_and_phishing_wave_windows(tmp_path: Path) -> None:
    pytest.importorskip("duckdb")
    pytest.importorskip("pandas")

    scams, _ = fetch_hkma_fraud_scams(prefer_live=False)
    alerts, _ = fetch_hkma_scam_alerts(prefer_live=False)
    hkpf, _ = fetch_hkpf_deception_stats(prefer_live=False)

    db_file = tmp_path / "test_warehouse.duckdb"
    summary = build_warehouse(scams, alerts, hkpf, db_path=db_file)
    assert summary["fraud_scams"] == len(scams)
    assert summary["wave_days"] > 300
    assert summary["coordinated_wave_days"] > 0

    cadence = query_table(
        "SELECT * FROM mart_bank_alert_cadence WHERE days_since_prev_bank_alert IS NOT NULL LIMIT 10",
        db_path=db_file,
    )
    assert len(cadence) > 0
    assert all(row["days_since_prev_bank_alert"] >= 0 for row in cadence)

    banks = query_table("SELECT * FROM mart_bank_threat_exposure", db_path=db_file)
    assert len(banks) >= 10
    assert banks[0]["total_alerts"] >= banks[-1]["total_alerts"]

    iocs = query_table("SELECT fraud_url_defanged FROM mart_defanged_ioc_feed", db_path=db_file)
    assert len(iocs) > 50
    for row in iocs:
        u = str(row["fraud_url_defanged"])
        assert not u.startswith("http://") and not u.startswith("https://")
