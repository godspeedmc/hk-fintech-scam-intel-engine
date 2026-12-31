"""Hong Kong Financial Scam & Phishing Threat Intelligence — Bilingual Streamlit SOC Workbench."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from hk_scam_intel.config import DOCS_DATA_DIR
from hk_scam_intel.i18n import t
from hk_scam_intel.ml.classifier import FraudScorer

st.set_page_config(
    page_title="HK Financial Scam & Phishing Threat Intelligence",
    page_icon="🛡️",
    layout="wide",
)

if "lang" not in st.session_state:
    st.session_state["lang"] = "en"


@st.cache_data(ttl=300)
def load_bundle(path: Path) -> dict[str, Any]:
    return dict(json.loads(path.read_text(encoding="utf-8")))


# --- Top-of-Sidebar Mandatory Bilingual Switch (EN | 繁體中文) ---
with st.sidebar:
    st.markdown("### 🌐 " + t("lang_label", st.session_state["lang"]))
    lang_choice = st.radio(
        label="language_toggle",
        options=["en", "zh_HK"],
        format_func=lambda code: "English" if code == "en" else "繁體中文",
        index=0 if st.session_state["lang"] == "en" else 1,
        horizontal=True,
        label_visibility="collapsed",
    )
    st.session_state["lang"] = lang_choice

lang: str = st.session_state["lang"]
is_zh = lang == "zh_HK"

bundle_path = DOCS_DATA_DIR / "latest.json"
if not bundle_path.exists():
    st.error("Missing `docs/data/latest.json`. Run `make all` first to build the warehouse and ML models.")
    st.stop()

data = load_bundle(bundle_path)
kpis = data["kpis"]
meta = data["meta"]
scorer = FraudScorer(data["model"])

with st.sidebar:
    st.divider()
    mode_label = t("source_live", lang) if meta.get("data_source_mode") == "live" else t("source_snapshot", lang)
    st.caption(f"**{mode_label}** · {meta.get('latest_alert_date', '')}")
    bank_type_filter = st.selectbox(
        t("filter_bank_type", lang),
        options=["all", "retail", "virtual", "svf", "regulator"],
        format_func=lambda x: t(f"filter_{x}", lang),
    )

# --- Header & KPI Strip ---
st.title(t("app_title", lang))
st.caption(t("app_subtitle", lang))

c1, c2, c3, c4, c5 = st.columns(5)
c1.metric(t("kpi_total_alerts", lang), f"{kpis['total_alerts']:,}")
c2.metric(t("kpi_rolling_30d", lang), f"{kpis['rolling_30d_alerts']:,}", f"z={kpis['latest_wave_z_score']:.2f}")
c3.metric(t("kpi_waves_detected", lang), f"{kpis['coordinated_waves_count']}")
c4.metric(
    t("kpi_top_bank", lang),
    kpis["top_bank_zh"] if is_zh else kpis["top_bank_en"],
    f"{kpis['top_bank_alerts']}",
)
c5.metric(
    t("kpi_model_auc", lang),
    f"{kpis['lr_roc_auc'] * 100:.1f}%",
    f"LGBM {kpis['lgbm_roc_auc'] * 100:.1f}%",
)

tab_scorer, tab_waves, tab_map, tab_ioc = st.tabs(
    [
        t("tab_scorer", lang),
        t("tab_waves", lang),
        t("tab_map", lang),
        t("tab_ioc", lang),
    ]
)

# --- TAB 1: Real-Time Suspicious URL / SMS Threat Scorer ---
with tab_scorer:
    st.subheader(t("scorer_title", lang))
    st.caption(t("scorer_sub", lang))

    preset_cols = st.columns(3)
    presets = [
        ("HSBC Typosquat" if not is_zh else "偽冒滙豐登入", "https://personal.hsbc-hk-ebanking-login.top/auth/verify"),
        ("ZA Bank SMS Lure" if not is_zh else "眾安銀行積分短訊", "[ZA Bank] 積分即將到期 https://z4bank-reward-points-hk.xyz/sms/redeem"),
        ("Official HSBC HK" if not is_zh else "官方滙豐網站", "https://www.hsbc.com.hk/personal/"),
    ]
    if "scorer_text" not in st.session_state:
        st.session_state["scorer_text"] = presets[0][1]

    for col, (lbl, val) in zip(preset_cols, presets, strict=True):
        if col.button(lbl, use_container_width=True):
            st.session_state["scorer_text"] = val

    user_input = st.text_input(
        t("scorer_input_label", lang),
        value=st.session_state["scorer_text"],
        placeholder=t("scorer_placeholder", lang),
    )

    if user_input.strip():
        res = scorer.score(user_input)
        tier_key = f"risk_{res['risk_tier']}"
        r1, r2, r3, r4 = st.columns(4)
        r1.metric("Risk Score", f"{res['risk_score']:.1f} / 100", t(tier_key, lang))
        r2.metric(t("pred_bank", lang), res["target_bank_zh"] if is_zh else res["target_bank_en"])
        r3.metric(t("pred_vector", lang), res["predicted_vector_zh"] if is_zh else res["predicted_vector_en"])
        r4.metric(
            t("typosquat_sim", lang),
            f"{res['typosquat_similarity'] * 100:.0f}%",
            f"d={res['min_edit_distance']} · {res['closest_official_domain'] or '—'}",
        )
        st.code(res["input_defanged"], language=None)

        attr_df = pd.DataFrame(res["top_attributions"])
        if not attr_df.empty:
            fig_attr = px.bar(
                attr_df,
                x="contribution",
                y="feature",
                orientation="h",
                color=attr_df["contribution"].apply(lambda v: "Risk (+)" if v >= 0 else "Safe (-)"),
                color_discrete_map={"Risk (+)": "#ef4444", "Safe (-)": "#10b981"},
                title=t("red_flags", lang),
            )
            fig_attr.update_layout(yaxis={"categoryorder": "total ascending"}, height=300)
            st.plotly_chart(fig_attr, use_container_width=True)

    st.divider()
    bm = data["model"]["benchmarks"]
    bm_df = pd.DataFrame(
        [
            {"Model": "LogisticRegression", **bm["logistic_regression"]},
            {"Model": "LightGBM", **bm["lightgbm"]},
        ]
    )
    st.markdown(f"#### {t('model_compare_title', lang)}")
    st.dataframe(bm_df, use_container_width=True, hide_index=True)

# --- TAB 2: Phishing Wave Radar ---
with tab_waves:
    waves_df = pd.DataFrame(data["waves"])
    if not waves_df.empty:
        fig_w = go.Figure()
        fig_w.add_trace(
            go.Bar(
                x=waves_df["alert_date"],
                y=waves_df["daily_alert_count"],
                name="每日警報" if is_zh else "Daily Alerts",
                marker_color="rgba(56, 189, 248, 0.45)",
                yaxis="y2",
            )
        )
        fig_w.add_trace(
            go.Scatter(
                x=waves_df["alert_date"],
                y=waves_df["rolling_30d_alerts"],
                name="滾動30日警報" if is_zh else "Rolling 30d Alerts",
                line={"color": "#f59e0b", "width": 2.5},
            )
        )
        coord_df = waves_df[waves_df["wave_status"] == "coordinated_wave"]
        if not coord_df.empty:
            fig_w.add_trace(
                go.Scatter(
                    x=coord_df["alert_date"],
                    y=coord_df["rolling_30d_alerts"],
                    mode="markers",
                    name=t("wave_coordinated", lang),
                    marker={"color": "#ef4444", "size": 8, "symbol": "diamond"},
                )
            )
        fig_w.update_layout(
            title=t("wave_chart_title", lang),
            yaxis={"title": "Rolling 30d"},
            yaxis2={"title": "Daily", "overlaying": "y", "side": "right"},
            height=420,
        )
        st.plotly_chart(fig_w, use_container_width=True)

    banks_df = pd.DataFrame(data["banks"])
    if not banks_df.empty:
        if bank_type_filter != "all":
            banks_df = banks_df[banks_df["bank_type"] == bank_type_filter]
        name_col = "name_zh" if is_zh else "name_en"
        fig_b = px.bar(
            banks_df.head(14),
            x="total_alerts",
            y=name_col,
            color="bank_type",
            orientation="h",
            title=t("bank_chart_title", lang),
        )
        fig_b.update_layout(yaxis={"categoryorder": "total ascending"}, height=420)
        st.plotly_chart(fig_b, use_container_width=True)

# --- TAB 3: Zero-API-Key HK Threat Map & Campaign Clusters ---
with tab_map:
    st.subheader(t("map_title", lang))
    st.caption(t("map_sub", lang))

    map_df = pd.DataFrame(data["banks"])
    if not map_df.empty:
        if bank_type_filter != "all":
            map_df = map_df[map_df["bank_type"] == bank_type_filter]
        name_col = "name_zh" if is_zh else "name_en"
        vec_col = "dominant_vector_zh" if is_zh else "dominant_vector_en"
        fig_map = px.scatter_map(
            map_df,
            lat="hq_lat",
            lon="hq_lon",
            size="total_alerts",
            color="surge_velocity_30d",
            hover_name=name_col,
            hover_data={"alerts_30d": True, "total_alerts": True, vec_col: True, "hq_lat": False, "hq_lon": False},
            color_continuous_scale="YlOrRd",
            zoom=11.3,
            center={"lat": 22.295, "lon": 114.175},
            map_style="open-street-map",
            height=460,
        )
        st.plotly_chart(fig_map, use_container_width=True)

    pts_df = pd.DataFrame(data["clusters"]["points"])
    if not pts_df.empty:
        cname_col = "cluster_name_zh" if is_zh else "cluster_name_en"
        bname_col = "bank_zh" if is_zh else "bank_en"
        fig_cl = px.scatter(
            pts_df,
            x="x",
            y="y",
            color=cname_col,
            hover_data=[bname_col, "issue_date", "fraud_url_defanged"],
            title=t("cluster_chart_title", lang),
            height=400,
        )
        st.plotly_chart(fig_cl, use_container_width=True)

# --- TAB 4: Defanged IOC Threat Feed ---
with tab_ioc:
    st.subheader(t("ioc_title", lang))
    st.info(t("ioc_safety_note", lang))
    ioc_df = pd.DataFrame(data["iocs"])
    if not ioc_df.empty:
        cols = (
            ["alert_date", "bank_name_zh", "scam_type_zh", "cluster_name_zh", "fraud_url_defanged"]
            if is_zh
            else ["alert_date", "bank_name_en", "scam_type_en", "cluster_name_en", "fraud_url_defanged"]
        )
        st.dataframe(ioc_df[cols], use_container_width=True, hide_index=True)
        dl1, dl2 = st.columns(2)
        dl1.download_button(
            t("export_csv", lang),
            data=ioc_df.to_csv(index=False).encode("utf-8"),
            file_name="hk_defanged_iocs.csv",
            mime="text/csv",
        )
        dl2.download_button(
            t("export_json", lang),
            data=json.dumps(data["iocs"], ensure_ascii=False, indent=2).encode("utf-8"),
            file_name="hk_defanged_iocs.json",
            mime="application/json",
        )
