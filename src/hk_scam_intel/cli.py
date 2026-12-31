"""Command-line interface for the Hong Kong Financial Scam & Phishing Threat Intelligence Pipeline."""

from __future__ import annotations

import json
import logging
from typing import Any

import click

from hk_scam_intel.config import MODELS_DIR, RAW_DIR
from hk_scam_intel.export import export_defanged_iocs, export_pages_bundle
from hk_scam_intel.ingest.hkma import fetch_hkma_fraud_scams, fetch_hkma_scam_alerts
from hk_scam_intel.ingest.hkpf import fetch_hkpf_deception_stats
from hk_scam_intel.ml.classifier import FraudScorer, train_dual_head_models
from hk_scam_intel.ml.clustering import cluster_phishing_campaigns
from hk_scam_intel.warehouse.db import build_warehouse

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s — %(message)s")

STATE_PATH = RAW_DIR / "ingest_state.json"


def _load_staged_inputs() -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], dict[str, str]]:
    """Load latest ingested raw payloads or fall back to committed snapshots."""
    modes: dict[str, str] = {}
    if STATE_PATH.exists():
        modes = json.loads(STATE_PATH.read_text(encoding="utf-8")).get("modes", {})

    fraud_raw = RAW_DIR / "hkma_fraud_scams.json"
    if fraud_raw.exists():
        fraud_scams = json.loads(fraud_raw.read_text(encoding="utf-8"))["records"]
        modes.setdefault("hkma_fraud_scams", "live")
    else:
        fraud_scams, m = fetch_hkma_fraud_scams(prefer_live=False)
        modes["hkma_fraud_scams"] = m

    alerts_raw = RAW_DIR / "hkma_scam_alerts.json"
    if alerts_raw.exists():
        scam_alerts = json.loads(alerts_raw.read_text(encoding="utf-8"))["records"]
        modes.setdefault("hkma_scam_alerts", "live")
    else:
        scam_alerts, m = fetch_hkma_scam_alerts(prefer_live=False)
        modes["hkma_scam_alerts"] = m

    hkpf_stats, hkpf_mode = fetch_hkpf_deception_stats(prefer_live=False)
    modes.setdefault("hkpf", hkpf_mode)
    return fraud_scams, scam_alerts, hkpf_stats, modes


@click.group()
def cli() -> None:
    """Hong Kong Financial Scam & Phishing Threat Intelligence CLI."""


@cli.command()
@click.option("--source", default="all", type=click.Choice(["all", "hkma", "hkpf"]))
@click.option("--offline", is_flag=True, default=False, help="Skip network requests and use snapshots.")
def ingest(source: str, offline: bool) -> None:
    """Ingest live HKMA Scam APIs & HKPF deception stats with automatic snapshot fallback."""
    prefer_live = not offline
    modes: dict[str, str] = {}
    RAW_DIR.mkdir(parents=True, exist_ok=True)

    if source in ("all", "hkma"):
        scams, m1 = fetch_hkma_fraud_scams(prefer_live=prefer_live)
        alerts, m2 = fetch_hkma_scam_alerts(prefer_live=prefer_live)
        modes["hkma_fraud_scams"] = m1
        modes["hkma_scam_alerts"] = m2
        click.echo(f"HKMA Fraud Scams: {len(scams)} records ({m1})")
        click.echo(f"HKMA Scam Alerts: {len(alerts)} records ({m2})")
        if m1 == "snapshot":
            (RAW_DIR / "hkma_fraud_scams.json").write_text(
                json.dumps({"mode": "snapshot", "records": scams}, ensure_ascii=False),
                encoding="utf-8",
            )
        if m2 == "snapshot":
            (RAW_DIR / "hkma_scam_alerts.json").write_text(
                json.dumps({"mode": "snapshot", "records": alerts}, ensure_ascii=False),
                encoding="utf-8",
            )

    if source in ("all", "hkpf"):
        hkpf_rows, m3 = fetch_hkpf_deception_stats(prefer_live=prefer_live)
        modes["hkpf"] = m3
        click.echo(f"HKPF / CyberDefender Deception Stats: {len(hkpf_rows)} rows ({m3})")

    STATE_PATH.write_text(json.dumps({"modes": modes}, indent=2), encoding="utf-8")


@cli.command()
def transform() -> None:
    """Load staged feeds into DuckDB (BY NAME) and execute ANSI/PG phishing wave SQL marts."""
    scams, alerts, hkpf_stats, _ = _load_staged_inputs()
    summary = build_warehouse(scams, alerts, hkpf_stats)
    click.echo(f"DuckDB Warehouse rebuilt: {json.dumps(summary)}")


@cli.command()
def train() -> None:
    """Run TF-IDF + K-Means campaign clustering and Dual-Head ML classifier training."""
    scams, _, _, _ = _load_staged_inputs()
    MODELS_DIR.mkdir(parents=True, exist_ok=True)

    clusters = cluster_phishing_campaigns(scams)
    (MODELS_DIR / "campaign_clusters.json").write_text(
        json.dumps(clusters, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    model = train_dual_head_models(scams)
    bm = model["benchmarks"]
    click.echo(
        f"Clusters: k={clusters['optimal_k']} (silhouette={clusters['silhouette_score']}) | "
        f"LR ROC-AUC={bm['logistic_regression']['roc_auc']} | "
        f"LightGBM ROC-AUC={bm['lightgbm']['roc_auc']}"
    )


@cli.command("export-ioc")
def export_ioc() -> None:
    """Export strictly defanged SOC IOC CSV and JSON threat feeds."""
    cluster_file = MODELS_DIR / "campaign_clusters.json"
    cmap = (
        json.loads(cluster_file.read_text(encoding="utf-8")).get("alert_cluster_map", {})
        if cluster_file.exists()
        else {}
    )
    res = export_defanged_iocs(cluster_map=cmap)
    click.echo(f"Exported {res['count']} defanged IOCs -> {res['csv_path']} & {res['json_path']}")


@cli.command("export-pages")
def export_pages() -> None:
    """Export `docs/data/latest.json` with DuckDB marts, clusters, and ML weights for GitHub Pages."""
    _, _, _, modes = _load_staged_inputs()
    out = export_pages_bundle(source_modes=modes)
    click.echo(f"Exported GitHub Pages bundle -> {out} ({out.stat().st_size:,} bytes)")


@cli.command()
@click.argument("text")
def score(text: str) -> None:
    """Score a suspicious URL or SMS message using the trained FraudScorer."""
    scorer = FraudScorer.from_file()
    click.echo(json.dumps(scorer.score(text), ensure_ascii=False, indent=2))


@cli.command("all")
@click.option("--offline", is_flag=True, default=False)
@click.pass_context
def run_all(ctx: click.Context, offline: bool) -> None:
    """Run full pipeline: ingest -> transform -> train -> export-ioc -> export-pages."""
    ctx.invoke(ingest, source="all", offline=offline)
    ctx.invoke(transform)
    ctx.invoke(train)
    ctx.invoke(export_ioc)
    ctx.invoke(export_pages)


if __name__ == "__main__":
    cli()
