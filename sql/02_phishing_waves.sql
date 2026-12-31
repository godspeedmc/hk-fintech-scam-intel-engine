-- 02_phishing_waves.sql
-- Coordinated Phishing Wave Detection using ANSI / PostgreSQL-compatible Window Functions
-- Uses LAG() inter-alert gaps, rolling 30-day alert counts, and 90-day z-score anomaly detection.

CREATE OR REPLACE TABLE mart_bank_alert_cadence AS
WITH ordered_bank_alerts AS (
    SELECT
        alert_id,
        alert_date,
        bank_id,
        bank_name_en,
        bank_name_zh,
        scam_type_code,
        LAG(alert_date) OVER (
            PARTITION BY bank_id
            ORDER BY alert_date, alert_id
        ) AS prev_bank_alert_date
    FROM v_unified_alerts
    WHERE source = 'hkma_fraud_scams'
)
SELECT
    alert_id,
    alert_date,
    bank_id,
    bank_name_en,
    bank_name_zh,
    scam_type_code,
    prev_bank_alert_date,
    CASE
        WHEN prev_bank_alert_date IS NULL THEN NULL
        ELSE CAST(alert_date - prev_bank_alert_date AS INTEGER)
    END AS days_since_prev_bank_alert
FROM ordered_bank_alerts;


CREATE OR REPLACE TABLE mart_phishing_waves AS
WITH calendar_spine AS (
    SELECT
        CAST(d AS DATE) AS alert_date
    FROM GENERATE_SERIES(
        (SELECT MIN(alert_date) FROM v_unified_alerts),
        (SELECT MAX(alert_date) FROM v_unified_alerts),
        INTERVAL 1 DAY
    ) AS t(d)
),
daily_counts AS (
    SELECT
        c.alert_date,
        COALESCE(COUNT(u.alert_id), 0) AS daily_alert_count,
        COALESCE(SUM(CASE WHEN u.source = 'hkma_fraud_scams' THEN 1 ELSE 0 END), 0) AS fraud_scam_count,
        COALESCE(SUM(CASE WHEN u.scam_type_code = 'phishing_sms' THEN 1 ELSE 0 END), 0) AS sms_phishing_count,
        COALESCE(COUNT(DISTINCT CASE WHEN u.bank_id <> 'other' THEN u.bank_id END), 0) AS distinct_banks_targeted
    FROM calendar_spine c
    LEFT JOIN v_unified_alerts u
        ON c.alert_date = u.alert_date
    GROUP BY c.alert_date
),
rolling_metrics AS (
    SELECT
        alert_date,
        daily_alert_count,
        fraud_scam_count,
        sms_phishing_count,
        distinct_banks_targeted,
        SUM(daily_alert_count) OVER (
            ORDER BY alert_date
            ROWS BETWEEN 6 PRECEDING AND CURRENT ROW
        ) AS rolling_7d_alerts,
        SUM(daily_alert_count) OVER (
            ORDER BY alert_date
            ROWS BETWEEN 29 PRECEDING AND CURRENT ROW
        ) AS rolling_30d_alerts,
        AVG(CAST(daily_alert_count AS DOUBLE)) OVER (
            ORDER BY alert_date
            ROWS BETWEEN 29 PRECEDING AND CURRENT ROW
        ) AS rolling_30d_daily_avg,
        LAG(daily_alert_count, 7, 0) OVER (ORDER BY alert_date) AS prev_week_daily_count
    FROM daily_counts
),
wave_scored AS (
    SELECT
        alert_date,
        daily_alert_count,
        fraud_scam_count,
        sms_phishing_count,
        distinct_banks_targeted,
        rolling_7d_alerts,
        rolling_30d_alerts,
        ROUND(rolling_30d_daily_avg, 3) AS rolling_30d_daily_avg,
        prev_week_daily_count,
        AVG(CAST(rolling_30d_alerts AS DOUBLE)) OVER (
            ORDER BY alert_date
            ROWS BETWEEN 89 PRECEDING AND CURRENT ROW
        ) AS baseline_90d_mean,
        STDDEV_POP(CAST(rolling_30d_alerts AS DOUBLE)) OVER (
            ORDER BY alert_date
            ROWS BETWEEN 89 PRECEDING AND CURRENT ROW
        ) AS baseline_90d_std
    FROM rolling_metrics
)
SELECT
    alert_date,
    daily_alert_count,
    fraud_scam_count,
    sms_phishing_count,
    distinct_banks_targeted,
    rolling_7d_alerts,
    rolling_30d_alerts,
    rolling_30d_daily_avg,
    prev_week_daily_count,
    ROUND(baseline_90d_mean, 2) AS baseline_90d_mean,
    ROUND(
        CASE
            WHEN COALESCE(baseline_90d_std, 0) < 0.5 THEN 0.0
            ELSE (rolling_30d_alerts - baseline_90d_mean) / baseline_90d_std
        END,
        3
    ) AS wave_z_score,
    CASE
        WHEN COALESCE(baseline_90d_std, 0) >= 0.5
             AND (rolling_30d_alerts - baseline_90d_mean) / baseline_90d_std >= 1.5
             AND rolling_30d_alerts >= 10 THEN 'coordinated_wave'
        WHEN COALESCE(baseline_90d_std, 0) >= 0.5
             AND (rolling_30d_alerts - baseline_90d_mean) / baseline_90d_std >= 0.75
             AND rolling_30d_alerts >= 6 THEN 'elevated'
        ELSE 'normal'
    END AS wave_status
FROM wave_scored
ORDER BY alert_date;
