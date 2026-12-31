"""Tests for HKMA and HKPF ingestion, normalization, and snapshot fallback."""

from __future__ import annotations

import pytest

from hk_scam_intel.ingest.hkma import (
    HKMA_FRAUD_SCAMS_URL,
    HKMA_SCAM_ALERT_URL,
    fetch_hkma_fraud_scams,
    fetch_hkma_scam_alerts,
    normalize_fraud_scam_records,
)
from hk_scam_intel.ingest.hkpf import fetch_hkpf_deception_stats


def test_normalize_fraud_scam_records_defangs_and_matches_banks() -> None:
    en = [
        {
            "issue_date": "2026-11-15",
            "alleged_name": "HSBC Hong Kong",
            "scam_type": "Fraudulent website",
            "fraud_website_address": "https://hsbc-hk-verify.top/login",
            "pr_url": "https://www.hkma.gov.hk/eng/news-and-media/press-releases/2026/11/20261115-3/",
        },
        {
            "issue_date": "2026-11-16",
            "alleged_name": "ZA Bank",
            "scam_type": "Phishing SMS",
            "fraud_website_address": "https://zabank-points.xyz/redeem",
            "pr_url": "https://evil-redirect.top/not-hkma",
        },
    ]
    tc = [
        {
            "issue_date": "2026-11-15",
            "alleged_name": "香港上海滙豐銀行",
            "scam_type": "欺詐網站",
            "fraud_website_address": "https://hsbc-hk-verify.top/login",
        }
    ]
    rows = normalize_fraud_scam_records(en, tc)
    assert len(rows) == 2
    by_bank = {r["bank_id"]: r for r in rows}
    assert "hsbc" in by_bank and "zabank" in by_bank
    assert by_bank["hsbc"]["alleged_name_zh"] == "香港上海滙豐銀行"
    assert by_bank["hsbc"]["fraud_url_defanged"] == "hxxps://hsbc-hk-verify[.]top/login"
    assert by_bank["hsbc"]["pr_url"].startswith("https://www.hkma.gov.hk/")
    assert by_bank["zabank"]["pr_url"] == ""  # non-HKMA press link stripped
    assert by_bank["zabank"]["scam_type_code"] == "phishing_sms"


def test_snapshot_fallback_offline() -> None:
    scams, mode_s = fetch_hkma_fraud_scams(prefer_live=False)
    alerts, mode_a = fetch_hkma_scam_alerts(prefer_live=False)
    hkpf, mode_h = fetch_hkpf_deception_stats(prefer_live=False)
    assert mode_s == "snapshot" and len(scams) >= 100
    assert mode_a == "snapshot" and len(alerts) >= 20
    assert mode_h == "snapshot" and len(hkpf) >= 20
    for row in scams:
        assert not row["fraud_url_defanged"].startswith("http://")
        assert not row["fraud_url_defanged"].startswith("https://")


def test_live_hkma_mocked_via_respx() -> None:
    httpx = pytest.importorskip("httpx")
    respx = pytest.importorskip("respx")
    assert httpx is not None

    with respx.mock(assert_all_called=False) as mock:
        mock.get(HKMA_FRAUD_SCAMS_URL).respond(
            200,
            json={
                "result": {
                    "records": [
                        {
                            "issue_date": "2026-12-20",
                            "alleged_name": "Mox Bank",
                            "scam_type": "Phishing SMS",
                            "fraud_website_address": "https://m0x-hk-verify.icu/login",
                            "pr_url": "https://www.hkma.gov.hk/eng/news-and-media/press-releases/2026/12/20261220-4/",
                        }
                    ]
                }
            },
        )
        mock.get(HKMA_SCAM_ALERT_URL).respond(
            200,
            json={
                "result": {
                    "records": [
                        {
                            "date": "2026-12-20",
                            "title": "Alert on phishing SMS purporting to be Mox Bank",
                            "link": "https://www.hkma.gov.hk/eng/smart-consumers/beware-of-fraudsters/",
                        }
                    ]
                }
            },
        )
        scams, mode_s = fetch_hkma_fraud_scams(prefer_live=True, max_pages=1)
        alerts, mode_a = fetch_hkma_scam_alerts(prefer_live=True, max_pages=1)
        assert mode_s == "live" and len(scams) == 1 and scams[0]["bank_id"] == "mox"
        assert mode_a == "live" and len(alerts) == 1 and alerts[0]["bank_id"] == "mox"
