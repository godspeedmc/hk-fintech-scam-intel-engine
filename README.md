# Hong Kong Financial Scam & Phishing Threat Intelligence Pipeline (`hk-fintech-scam-intel-engine`)

An end-to-end **FinTech Fraud Pattern & Impersonation Intelligence Engine** built on official **Hong Kong Monetary Authority (HKMA)** open data APIs and **Hong Kong Police Force (HKPF) / CyberDefender** deception statistics, tailored for Hong Kong retail banks (HSBC, Hang Seng, BOC HK, Standard Chartered, BEA, DBS, Citibank), virtual banks (ZA Bank, Mox, WeLab, Livi), SVFs, and RegTech/SOC teams.

> **Live Bilingual Dashboard (`EN | 繁體中文`):** Hosted on GitHub Pages (`docs/index.html`) — includes a real-time client-side ML **Suspicious URL / SMS Threat Scorer**, **DuckDB Coordinated Phishing Wave Radar**, **Zero-API-Key HK Threat Map**, **TF-IDF + K-Means Campaign Explorer**, and **Defanged IOC Feed**.

---

## Architecture

```mermaid
flowchart LR
    HKMA["HKMA Fraudulent Bank Scams<br/>& Scam Alert APIs (EN + TC)"] --> Ingest["httpx Live Fetcher<br/>+ Snapshot Fallback"]
    HKPF["HKPF Crime Stats CSV<br/>& CyberDefender Stats"] --> Ingest
    Ingest --> DuckDB["DuckDB SQL Warehouse<br/>(INSERT BY NAME · LAG() · 30d Waves)"]
    DuckDB --> Features["18 Lexical + 4 Typosquatting Features<br/>(Levenshtein · Jaro-Winkler · Homoglyphs)"]
    Features --> Cluster["TF-IDF + K-Means<br/>Campaign Clustering"]
    Features --> DualML["Dual-Head Classifier<br/>(LR Browser Weights + LightGBM Benchmark)"]
    DuckDB & Cluster & DualML --> Pages["docs/data/latest.json<br/>-> Bilingual GitHub Pages + Streamlit"]
```

## Key Capabilities

1. **Dual-Language HKMA & HKPF Ingestion (`src/hk_scam_intel/ingest/`)**:
   - Polls HKMA's `fraudulent-bank-scams` and `scam-alert` public JSON APIs in both `lang=en` and `lang=tc`, paired with HKPF Crime Statistics in Detail / CyberDefender regional deception figures.
   - Automatic committed snapshot fallback (`data/snapshots/`) ensures CI and offline workbenches never break during upstream API outages.
   - **Strict IOC Defanging (`src/hk_scam_intel/defang.py`)**: Every malicious URL is automatically defanged (`https://` → `hxxps://`, `.` → `[.]`) and never rendered as a clickable link.
2. **ANSI / PostgreSQL-Compatible DuckDB SQL Analytics (`sql/`)**:
   - Loads staging tables safely via `INSERT INTO <table> BY NAME`.
   - `sql/02_phishing_waves.sql` uses `LAG()` inter-alert gaps, rolling 7d/30d window counts (`ROWS BETWEEN 29 PRECEDING AND CURRENT ROW`), and 90-day z-score baselines to detect **Coordinated Phishing Waves** (`z ≥ 1.5`).
   - `sql/03_threat_marts.sql` computes bank threat exposure, 30-day surge velocity, dominant attack vectors, HKPF regional deception overlays, and defanged SOC IOC feeds.
3. **Lexical, Typosquatting, Clustering & Dual-Head ML (`src/hk_scam_intel/ml/`)**:
   - **Lexical & Social Engineering**: Extracts 18 features (URL/host/path length, subdomain depth, Shannon entropy, suspicious TLD score, bilingual EN/繁體中文 urgency lures).
   - **Typosquatting & Homoglyphs**: Computes Levenshtein edit distance, Jaro-Winkler similarity, and leetspeak homoglyph normalization (`0`→`o`, `1`→`l`, `5`→`s`, `rn`→`m`) against all 23 HKMA-licensed retail/virtual bank & SVF official domains in `config/banks_hk.yaml`.
   - **TF-IDF + K-Means Campaign Clustering**: Auto-selects optimal cluster count `k` via silhouette score and computes 2D SVD coordinates.
   - **Dual-Head ML Classifier**: Binary phishing vs. official HK bank URL classifier (**Standardized LogisticRegression** benchmarked against **LightGBM**) + Multi-class Attack-Vector classifier. Exact LogisticRegression + TF-IDF weights are exported to `docs/data/latest.json` for **1:1 parity client-side browser inference**.
4. **Bilingual (`EN | 繁體中文`) Dashboards & Zero-API-Key Maps**:
   - **GitHub Pages (`docs/index.html`)**: Top-bar `EN | 繁體中文` toggle (`localStorage`), real-time browser ML Threat Scorer, Plotly charts, and a 3-basemap zero-API-key Leaflet map (Dark OSM, **HK Lands Dept Official** with language-synced `/label/hk/en/` & `/label/hk/tc/` overlay, and Esri Dark Gray).
   - **Streamlit Workbench (`app/streamlit_app.py`)**: Top-of-sidebar `EN | 繁體中文` toggle and zero-API-key `px.scatter_map(..., map_style="open-street-map")`.

---

## Quick Start

```bash
# Install with dev dependencies
make setup

# Run the complete pipeline (live HKMA/HKPF ingest with snapshot fallback -> DuckDB -> ML -> IOCs -> Pages JSON)
make all

# Score a suspicious URL or SMS from the CLI
hk-scam-intel score "https://personal.hsbc-hk-ebanking-login.top/auth/verify"

# Launch the bilingual Streamlit SOC Workbench
make dashboard

# Run lint, static typecheck, and regression tests
make lint
make typecheck
make test
```

## License

MIT License — Educational & Defensive Security / FinTech Portfolio Use. All indicators of compromise are defanged and sourced from public HKMA and HKPF disclosures.
