-- 03_threat_marts.sql
-- Executive & SOC Threat Intelligence Marts (ANSI / PostgreSQL-compatible SQL)

CREATE OR REPLACE TABLE mart_bank_threat_exposure AS
WITH anchor AS (
    SELECT MAX(alert_date) AS latest_date FROM v_unified_alerts
),
bank_vector_counts AS (
    SELECT
        bank_id,
        scam_type_code,
        scam_type_en,
        scam_type_zh,
        COUNT(*) AS vec_cnt,
        ROW_NUMBER() OVER (
            PARTITION BY bank_id
            ORDER BY COUNT(*) DESC, scam_type_code ASC
        ) AS rn
    FROM v_unified_alerts
    WHERE source = 'hkma_fraud_scams'
    GROUP BY bank_id, scam_type_code, scam_type_en, scam_type_zh
),
bank_agg AS (
    SELECT
        u.bank_id,
        COUNT(*) AS total_alerts,
        SUM(CASE WHEN u.alert_date >= a.latest_date - INTERVAL 29 DAY THEN 1 ELSE 0 END) AS alerts_30d,
        SUM(CASE WHEN u.alert_date >= a.latest_date - INTERVAL 89 DAY THEN 1 ELSE 0 END) AS alerts_90d,
        MAX(u.alert_date) AS latest_alert_date
    FROM v_unified_alerts u
    CROSS JOIN anchor a
    WHERE u.source = 'hkma_fraud_scams'
    GROUP BY u.bank_id
),
cadence_agg AS (
    SELECT
        bank_id,
        ROUND(AVG(CAST(days_since_prev_bank_alert AS DOUBLE)), 1) AS avg_days_between_alerts
    FROM mart_bank_alert_cadence
    WHERE days_since_prev_bank_alert IS NOT NULL
    GROUP BY bank_id
)
SELECT
    b.bank_id,
    b.name_en,
    b.name_zh,
    b.bank_type,
    b.hq_lat,
    b.hq_lon,
    b.district_en,
    b.district_zh,
    b.region_en,
    b.region_zh,
    COALESCE(agg.total_alerts, 0) AS total_alerts,
    COALESCE(agg.alerts_30d, 0) AS alerts_30d,
    COALESCE(agg.alerts_90d, 0) AS alerts_90d,
    ROUND(
        CASE
            WHEN COALESCE(agg.alerts_90d, 0) = 0 THEN 0.0
            ELSE (CAST(agg.alerts_30d AS DOUBLE) * 3.0) / CAST(agg.alerts_90d AS DOUBLE)
        END,
        2
    ) AS surge_velocity_30d,
    COALESCE(cad.avg_days_between_alerts, 0.0) AS avg_days_between_alerts,
    agg.latest_alert_date,
    COALESCE(v.scam_type_code, 'fraudulent_website') AS dominant_vector_code,
    COALESCE(v.scam_type_en, 'Fraudulent Website') AS dominant_vector_en,
    COALESCE(v.scam_type_zh, '欺詐網站') AS dominant_vector_zh,
    CASE
        WHEN COALESCE(agg.alerts_30d, 0) >= 5 OR COALESCE(agg.total_alerts, 0) >= 25 THEN 'critical'
        WHEN COALESCE(agg.alerts_30d, 0) >= 3 OR COALESCE(agg.total_alerts, 0) >= 12 THEN 'high'
        WHEN COALESCE(agg.total_alerts, 0) >= 4 THEN 'medium'
        ELSE 'low'
    END AS risk_tier
FROM dim_hk_banks b
LEFT JOIN bank_agg agg ON b.bank_id = agg.bank_id
LEFT JOIN cadence_agg cad ON b.bank_id = cad.bank_id
LEFT JOIN bank_vector_counts v ON b.bank_id = v.bank_id AND v.rn = 1
WHERE COALESCE(agg.total_alerts, 0) > 0
ORDER BY total_alerts DESC, alerts_30d DESC;


CREATE OR REPLACE TABLE mart_attack_vector_trends AS
SELECT
    STRFTIME(alert_date, '%Y-%m') AS month_ym,
    scam_type_code,
    scam_type_en,
    scam_type_zh,
    COUNT(*) AS alert_count
FROM v_unified_alerts
WHERE source = 'hkma_fraud_scams'
GROUP BY 1, 2, 3, 4
ORDER BY month_ym ASC, alert_count DESC;


CREATE OR REPLACE TABLE mart_hkpf_regional_deception AS
WITH latest_year AS (
    SELECT MAX(year) AS max_year FROM stg_hkpf_deception_stats
)
SELECT
    s.year,
    s.region_en,
    s.region_zh,
    AVG(s.lat) AS lat,
    AVG(s.lon) AS lon,
    SUM(s.case_count) AS total_deception_cases,
    SUM(CASE WHEN s.category_code IN ('phishing', 'ebanking_takeover') THEN s.case_count ELSE 0 END) AS phishing_ebanking_cases,
    ROUND(SUM(s.loss_hkd_million), 1) AS total_loss_hkd_million,
    ROUND(
        SUM(CASE WHEN s.category_code IN ('phishing', 'ebanking_takeover') THEN s.loss_hkd_million ELSE 0.0 END),
        1
    ) AS phishing_loss_hkd_million
FROM stg_hkpf_deception_stats s
INNER JOIN latest_year ly ON s.year = ly.max_year
GROUP BY s.year, s.region_en, s.region_zh
ORDER BY total_deception_cases DESC;


CREATE OR REPLACE TABLE mart_defanged_ioc_feed AS
SELECT
    u.alert_id,
    u.alert_date,
    u.bank_id,
    u.bank_name_en,
    u.bank_name_zh,
    u.bank_type,
    u.scam_type_code,
    u.scam_type_en,
    u.scam_type_zh,
    u.fraud_url_defanged,
    u.pr_url
FROM v_unified_alerts u
WHERE u.source = 'hkma_fraud_scams'
  AND u.fraud_url_defanged <> ''
ORDER BY u.alert_date DESC, u.alert_id ASC;
