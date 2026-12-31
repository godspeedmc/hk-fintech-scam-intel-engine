"""Ingestion clients for HKMA and HKPF / CyberDefender open data sources."""

from hk_scam_intel.ingest.hkma import fetch_hkma_fraud_scams, fetch_hkma_scam_alerts
from hk_scam_intel.ingest.hkpf import fetch_hkpf_deception_stats

__all__ = [
    "fetch_hkma_fraud_scams",
    "fetch_hkma_scam_alerts",
    "fetch_hkpf_deception_stats",
]
