-- 01_staging.sql
-- Normalized staging schema (ANSI / PostgreSQL-compatible DuckDB DDL & views)
-- Base raw tables are loaded via `INSERT INTO <table> BY NAME` in Python.

CREATE OR REPLACE VIEW v_unified_alerts AS
SELECT
    s.alert_id,
    CAST(s.issue_date AS DATE) AS alert_date,
    s.bank_id,
    COALESCE(b.name_en, s.alleged_name_en) AS bank_name_en,
    COALESCE(b.name_zh, s.alleged_name_zh) AS bank_name_zh,
    COALESCE(b.bank_type, 'other') AS bank_type,
    s.scam_type_code,
    s.scam_type_en,
    s.scam_type_zh,
    s.fraud_url_defanged,
    s.pr_url,
    s.source
FROM stg_hkma_fraud_scams s
LEFT JOIN dim_hk_banks b
    ON s.bank_id = b.bank_id

UNION ALL

SELECT
    a.alert_id,
    CAST(a.issue_date AS DATE) AS alert_date,
    a.bank_id,
    COALESCE(b.name_en, 'Hong Kong Financial Sector') AS bank_name_en,
    COALESCE(b.name_zh, '香港金融業') AS bank_name_zh,
    COALESCE(b.bank_type, 'other') AS bank_type,
    a.scam_type_code,
    a.scam_type_en,
    a.scam_type_zh,
    '' AS fraud_url_defanged,
    a.link AS pr_url,
    a.source
FROM stg_hkma_scam_alerts a
LEFT JOIN dim_hk_banks b
    ON a.bank_id = b.bank_id;
