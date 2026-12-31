"""Mandatory portfolio regression guards (hk-portfolio-dashboard-standards).

Verifies:
1. Both `docs/index.html` and `app/streamlit_app.py` include the bilingual `繁體中文` toggle and translations.
2. Neither `docs/index.html` nor `app/streamlit_app.py` references CARTO basemaps.
3. DuckDB loader uses `INSERT INTO ... BY NAME`.
4. `docs/data/latest.json` (when present) contains defanged IOCs and exported ML weights.
"""

from __future__ import annotations

import json

from hk_scam_intel.config import DOCS_DATA_DIR, DOCS_DIR, REPO_ROOT

FORBIDDEN_CARTO_PATTERNS = (
    "cartocdn.com",
    "carto.com",
    "carto-positron",
    "carto-darkmatter",
)


def test_bilingual_toggle_present_in_both_dashboards() -> None:
    pages_html = (DOCS_DIR / "index.html").read_text(encoding="utf-8")
    streamlit_py = (REPO_ROOT / "app" / "streamlit_app.py").read_text(encoding="utf-8")
    i18n_py = (REPO_ROOT / "src" / "hk_scam_intel" / "i18n.py").read_text(encoding="utf-8")

    assert "繁體中文" in pages_html
    assert "zh-Hant-HK" in pages_html
    assert "localStorage" in pages_html
    assert "I18N" in pages_html
    assert "label/hk/${langSeg}/wgs84" in pages_html

    assert "繁體中文" in streamlit_py
    assert 'st.session_state["lang"]' in streamlit_py
    assert "zh_HK" in i18n_py


def test_no_carto_basemaps_anywhere_in_dashboards() -> None:
    pages_html = (DOCS_DIR / "index.html").read_text(encoding="utf-8").lower()
    streamlit_py = (REPO_ROOT / "app" / "streamlit_app.py").read_text(encoding="utf-8").lower()

    for forbidden in FORBIDDEN_CARTO_PATTERNS:
        assert forbidden not in pages_html, f"Forbidden CARTO reference in docs/index.html: {forbidden}"
        assert forbidden not in streamlit_py, f"Forbidden CARTO reference in app/streamlit_app.py: {forbidden}"

    # Verify required zero-API-key basemaps are configured
    assert "tile.openstreetmap.org" in pages_html
    assert "mapapi.geodata.gov.hk" in pages_html
    assert "server.arcgisonline.com" in pages_html
    assert 'map_style="open-street-map"' in streamlit_py


def test_duckdb_uses_insert_by_name() -> None:
    db_py = (REPO_ROOT / "src" / "hk_scam_intel" / "warehouse" / "db.py").read_text(encoding="utf-8")
    assert "INSERT INTO" in db_py and "BY NAME" in db_py


def test_pages_bundle_schema_and_defanged_iocs_when_present() -> None:
    bundle = DOCS_DATA_DIR / "latest.json"
    if not bundle.exists():
        return
    data = json.loads(bundle.read_text(encoding="utf-8"))
    for key in ("meta", "kpis", "waves", "banks", "hkpf_regional", "clusters", "iocs", "model"):
        assert key in data, f"Missing top-level key in latest.json: {key}"
    assert len(data["model"]["binary_lr"]["coef_numeric"]) == 22
    assert len(data["model"]["binary_lr"]["vocab"]) > 0
    for ioc in data["iocs"]:
        u = str(ioc["fraud_url_defanged"])
        assert not u.startswith("http://") and not u.startswith("https://")
