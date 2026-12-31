"""Export defanged SOC IOC feeds and the GitHub Pages JSON bundle (`docs/data/latest.json`)."""

from __future__ import annotations

import csv
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from hk_scam_intel.config import DOCS_DATA_DIR, EXPORTS_DIR, MODELS_DIR, WAREHOUSE_PATH
from hk_scam_intel.defang import defang_url
from hk_scam_intel.warehouse.db import query_table


def _count_wave_episodes(waves: list[dict[str, Any]]) -> int:
    """Count distinct contiguous coordinated phishing wave episodes."""
    episodes = 0
    in_wave = False
    for row in waves:
        is_wave = row.get("wave_status") == "coordinated_wave"
        if is_wave and not in_wave:
            episodes += 1
        in_wave = is_wave
    return episodes


def export_defanged_iocs(
    db_path: Path | None = None,
    output_dir: Path | None = None,
    cluster_map: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Export strictly defanged IOCs to CSV and JSON for SOC consumption."""
    target_dir = output_dir or EXPORTS_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    rows = query_table("SELECT * FROM mart_defanged_ioc_feed", db_path=db_path or WAREHOUSE_PATH)

    enriched: list[dict[str, Any]] = []
    for row in rows:
        raw_defanged = str(row.get("fraud_url_defanged", ""))
        safe_defanged = (
            raw_defanged
            if raw_defanged.startswith(("hxxp://", "hxxps://")) or "[.]" in raw_defanged
            else defang_url(raw_defanged)
        )
        enriched.append(
            {
                "alert_id": row["alert_id"],
                "alert_date": str(row["alert_date"])[:10],
                "bank_id": row["bank_id"],
                "bank_name_en": row["bank_name_en"],
                "bank_name_zh": row["bank_name_zh"],
                "bank_type": row["bank_type"],
                "scam_type_code": row["scam_type_code"],
                "scam_type_en": row["scam_type_en"],
                "scam_type_zh": row["scam_type_zh"],
                "fraud_url_defanged": safe_defanged,
                "pr_url": row["pr_url"],
                "cluster_id": (cluster_map or {}).get(str(row["alert_id"]), -1),
            }
        )

    csv_path = target_dir / "defanged_iocs.csv"
    if enriched:
        with csv_path.open("w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=list(enriched[0].keys()))
            writer.writeheader()
            writer.writerows(enriched)

    json_path = target_dir / "defanged_iocs.json"
    json_path.write_text(
        json.dumps(
            {
                "generated_at_utc": datetime.now(UTC).isoformat(),
                "defang_standard": "hxxp(s):// + [.] non-clickable IOC",
                "count": len(enriched),
                "iocs": enriched,
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    return {"csv_path": str(csv_path), "json_path": str(json_path), "count": len(enriched)}


def export_pages_bundle(
    db_path: Path | None = None,
    models_dir: Path | None = None,
    output_path: Path | None = None,
    source_modes: dict[str, str] | None = None,
) -> Path:
    """Compile the complete `docs/data/latest.json` payload for static GitHub Pages."""
    wpath = db_path or WAREHOUSE_PATH
    mdir = models_dir or MODELS_DIR
    out_file = output_path or (DOCS_DATA_DIR / "latest.json")
    out_file.parent.mkdir(parents=True, exist_ok=True)

    waves = query_table("SELECT * FROM mart_phishing_waves ORDER BY alert_date ASC", db_path=wpath)
    banks = query_table("SELECT * FROM mart_bank_threat_exposure", db_path=wpath)
    vector_trends = query_table("SELECT * FROM mart_attack_vector_trends", db_path=wpath)
    hkpf_regional = query_table("SELECT * FROM mart_hkpf_regional_deception", db_path=wpath)
    hkpf_annual = query_table(
        """
        SELECT
            year,
            category_code,
            category_en,
            category_zh,
            SUM(case_count) AS total_cases,
            ROUND(SUM(loss_hkd_million), 1) AS total_loss_hkd_million
        FROM stg_hkpf_deception_stats
        GROUP BY year, category_code, category_en, category_zh
        ORDER BY year ASC, total_cases DESC
        """,
        db_path=wpath,
    )
    iocs_raw = query_table(
        "SELECT * FROM mart_defanged_ioc_feed ORDER BY alert_date DESC LIMIT 200",
        db_path=wpath,
    )
    counts_row = query_table(
        """
        SELECT
            (SELECT COUNT(*) FROM stg_hkma_fraud_scams) AS fraud_cnt,
            (SELECT COUNT(*) FROM stg_hkma_scam_alerts) AS alert_cnt
        """,
        db_path=wpath,
    )[0]

    browser_model = json.loads((mdir / "browser_model.json").read_text(encoding="utf-8"))
    clustering = json.loads((mdir / "campaign_clusters.json").read_text(encoding="utf-8"))
    cluster_map: dict[str, int] = clustering.get("alert_cluster_map", {})
    cluster_names = {
        int(c["cluster_id"]): (c["name_en"], c["name_zh"])
        for c in clustering.get("clusters", [])
    }

    iocs: list[dict[str, Any]] = []
    for row in iocs_raw:
        cid = int(cluster_map.get(str(row["alert_id"]), -1))
        c_en, c_zh = cluster_names.get(cid, ("Unclustered", "未分群"))
        raw_defanged = str(row.get("fraud_url_defanged", ""))
        safe_defanged = (
            raw_defanged
            if raw_defanged.startswith(("hxxp://", "hxxps://")) or "[.]" in raw_defanged
            else defang_url(raw_defanged)
        )
        iocs.append(
            {
                "alert_id": row["alert_id"],
                "alert_date": str(row["alert_date"])[:10],
                "bank_id": row["bank_id"],
                "bank_name_en": row["bank_name_en"],
                "bank_name_zh": row["bank_name_zh"],
                "bank_type": row["bank_type"],
                "scam_type_code": row["scam_type_code"],
                "scam_type_en": row["scam_type_en"],
                "scam_type_zh": row["scam_type_zh"],
                "fraud_url_defanged": safe_defanged,
                "pr_url": row["pr_url"],
                "cluster_id": cid,
                "cluster_name_en": c_en,
                "cluster_name_zh": c_zh,
            }
        )

    latest_wave = waves[-1] if waves else {}
    named_banks = [b for b in banks if b.get("bank_id") != "other"]
    top_bank = named_banks[0] if named_banks else (banks[0] if banks else {})
    modes = source_modes or {"hkma_fraud_scams": "snapshot", "hkma_scam_alerts": "snapshot", "hkpf": "snapshot"}
    overall_mode = "live" if modes.get("hkma_fraud_scams") == "live" else "snapshot"

    # Stratified sample across all clusters so every campaign cluster appears in the 2D SVD scatter
    all_pts = clustering.get("points", [])
    sampled_pts: list[dict[str, Any]] = []
    per_cluster_counts: dict[int, int] = {}
    for pt in all_pts:
        cid = int(pt.get("cluster_id", -1))
        if per_cluster_counts.get(cid, 0) < 45:
            sampled_pts.append(pt)
            per_cluster_counts[cid] = per_cluster_counts.get(cid, 0) + 1
        if len(sampled_pts) >= 315:
            break

    payload: dict[str, Any] = {
        "meta": {
            "generated_at_utc": datetime.now(UTC).isoformat(),
            "data_source_mode": overall_mode,
            "source_modes": modes,
            "hkma_fraud_count": int(counts_row["fraud_cnt"]),
            "hkma_alert_count": int(counts_row["alert_cnt"]),
            "latest_alert_date": str(latest_wave.get("alert_date", ""))[:10],
        },
        "kpis": {
            "total_alerts": int(counts_row["fraud_cnt"]) + int(counts_row["alert_cnt"]),
            "fraud_scam_records": int(counts_row["fraud_cnt"]),
            "rolling_30d_alerts": int(latest_wave.get("rolling_30d_alerts", 0)),
            "latest_wave_status": str(latest_wave.get("wave_status", "normal")),
            "latest_wave_z_score": float(latest_wave.get("wave_z_score", 0.0)),
            "coordinated_waves_count": _count_wave_episodes(waves),
            "top_bank_id": str(top_bank.get("bank_id", "hsbc")),
            "top_bank_en": str(top_bank.get("name_en", "HSBC Hong Kong")),
            "top_bank_zh": str(top_bank.get("name_zh", "香港上海滙豐銀行")),
            "top_bank_alerts": int(top_bank.get("total_alerts", 0)),
            "lr_roc_auc": float(browser_model["benchmarks"]["logistic_regression"]["roc_auc"]),
            "lgbm_roc_auc": float(browser_model["benchmarks"]["lightgbm"]["roc_auc"]),
            "cluster_count": int(clustering.get("optimal_k", 0)),
            "silhouette_score": float(clustering.get("silhouette_score", 0.0)),
        },
        "waves": waves[-365:],
        "banks": banks,
        "vector_trends": vector_trends,
        "hkpf_regional": hkpf_regional,
        "hkpf_annual": hkpf_annual,
        "clusters": {
            "optimal_k": clustering.get("optimal_k", 0),
            "silhouette_score": clustering.get("silhouette_score", 0.0),
            "summary": clustering.get("clusters", []),
            "points": sampled_pts,
        },
        "iocs": iocs,
        "model": browser_model,
    }

    out_file.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return out_file
