"""DuckDB embedded warehouse loader using INSERT INTO ... BY NAME and ANSI SQL marts."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from hk_scam_intel.config import SQL_DIR, WAREHOUSE_PATH, load_banks


def _load_records_by_name(
    con: Any,
    table_name: str,
    ddl: str,
    rows: list[dict[str, Any]],
) -> int:
    """Create table and load records via DuckDB `INSERT INTO <table> BY NAME`."""
    import pandas as pd

    con.execute(f"DROP TABLE IF EXISTS {table_name}")
    con.execute(ddl)
    if not rows:
        return 0
    df = pd.DataFrame(rows)
    con.register("_tmp_stage_df", df)
    try:
        con.execute(f"INSERT INTO {table_name} BY NAME SELECT * FROM _tmp_stage_df")
    finally:
        con.unregister("_tmp_stage_df")
    return len(rows)


def build_warehouse(
    fraud_scams: list[dict[str, Any]],
    scam_alerts: list[dict[str, Any]],
    hkpf_stats: list[dict[str, Any]],
    db_path: Path | None = None,
    sql_dir: Path | None = None,
) -> dict[str, int]:
    """Populate DuckDB staging tables (BY NAME) and execute SQL transformation pipeline."""
    import duckdb

    target_db = db_path or WAREHOUSE_PATH
    target_db.parent.mkdir(parents=True, exist_ok=True)
    target_sql_dir = sql_dir or SQL_DIR

    bank_rows = [
        {
            "bank_id": b.bank_id,
            "name_en": b.name_en,
            "name_zh": b.name_zh,
            "bank_type": b.bank_type,
            "hq_lat": b.hq_lat,
            "hq_lon": b.hq_lon,
            "district_en": b.district_en,
            "district_zh": b.district_zh,
            "region_en": b.region_en,
            "region_zh": b.region_zh,
        }
        for b in load_banks()
    ]

    con = duckdb.connect(str(target_db))
    try:
        n_banks = _load_records_by_name(
            con,
            "dim_hk_banks",
            """
            CREATE TABLE dim_hk_banks (
                bank_id VARCHAR,
                name_en VARCHAR,
                name_zh VARCHAR,
                bank_type VARCHAR,
                hq_lat DOUBLE,
                hq_lon DOUBLE,
                district_en VARCHAR,
                district_zh VARCHAR,
                region_en VARCHAR,
                region_zh VARCHAR
            )
            """,
            bank_rows,
        )
        n_scams = _load_records_by_name(
            con,
            "stg_hkma_fraud_scams",
            """
            CREATE TABLE stg_hkma_fraud_scams (
                alert_id VARCHAR,
                issue_date VARCHAR,
                bank_id VARCHAR,
                alleged_name_en VARCHAR,
                alleged_name_zh VARCHAR,
                scam_type_code VARCHAR,
                scam_type_en VARCHAR,
                scam_type_zh VARCHAR,
                scam_type_raw VARCHAR,
                fraud_url_defanged VARCHAR,
                pr_url VARCHAR,
                source VARCHAR
            )
            """,
            fraud_scams,
        )
        n_alerts = _load_records_by_name(
            con,
            "stg_hkma_scam_alerts",
            """
            CREATE TABLE stg_hkma_scam_alerts (
                alert_id VARCHAR,
                issue_date VARCHAR,
                bank_id VARCHAR,
                title_en VARCHAR,
                title_zh VARCHAR,
                scam_type_code VARCHAR,
                scam_type_en VARCHAR,
                scam_type_zh VARCHAR,
                link VARCHAR,
                source VARCHAR
            )
            """,
            scam_alerts,
        )
        n_hkpf = _load_records_by_name(
            con,
            "stg_hkpf_deception_stats",
            """
            CREATE TABLE stg_hkpf_deception_stats (
                year INTEGER,
                period VARCHAR,
                region_en VARCHAR,
                region_zh VARCHAR,
                category_code VARCHAR,
                category_en VARCHAR,
                category_zh VARCHAR,
                case_count INTEGER,
                loss_hkd_million DOUBLE,
                lat DOUBLE,
                lon DOUBLE,
                source VARCHAR
            )
            """,
            hkpf_stats,
        )

        for sql_file in sorted(target_sql_dir.glob("*.sql")):
            sql_text = sql_file.read_text(encoding="utf-8")
            con.execute(sql_text)

        wave_row = con.execute("SELECT COUNT(*) FROM mart_phishing_waves").fetchone()
        wave_days = int(wave_row[0]) if wave_row else 0
        coord_row = con.execute(
            "SELECT COUNT(*) FROM mart_phishing_waves WHERE wave_status = 'coordinated_wave'"
        ).fetchone()
        coord_waves = int(coord_row[0]) if coord_row else 0
    finally:
        con.close()

    return {
        "banks": n_banks,
        "fraud_scams": n_scams,
        "scam_alerts": n_alerts,
        "hkpf_stats": n_hkpf,
        "wave_days": wave_days,
        "coordinated_wave_days": coord_waves,
    }


def query_table(sql: str, db_path: Path | None = None) -> list[dict[str, Any]]:
    """Run a read-only SQL query against the DuckDB warehouse and return list of dicts."""
    import duckdb

    target_db = db_path or WAREHOUSE_PATH
    con = duckdb.connect(str(target_db), read_only=True)
    try:
        rel = con.execute(sql)
        cols = [d[0] for d in rel.description]
        rows = rel.fetchall()
    finally:
        con.close()

    result: list[dict[str, Any]] = []
    for row in rows:
        item: dict[str, Any] = {}
        for col, val in zip(cols, row, strict=False):
            item[col] = val.isoformat() if hasattr(val, "isoformat") else val
        result.append(item)
    return result
