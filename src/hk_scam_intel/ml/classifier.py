"""Dual-Head Phishing & Impersonation Classifier + Browser-Parity FraudScorer.

Head 1 (Binary Risk): Standardized LogisticRegression (exported 1:1 to browser JS)
benchmarked against LightGBM on lexical + typosquatting + compact TF-IDF features.
Head 2 (Multi-Class): Predicts attack vector (`scam_type_code`) and targeted HK bank.
"""

from __future__ import annotations

import json
import math
import re
from pathlib import Path
from typing import Any

from hk_scam_intel.config import CANONICAL_SCAM_TYPES, MODELS_DIR, get_bank_map, load_banks
from hk_scam_intel.defang import defang_url, refang_url
from hk_scam_intel.ml.lexical import LEXICAL_FEATURE_NAMES, extract_lexical_features
from hk_scam_intel.ml.typosquat import TYPOSQUAT_FEATURE_NAMES, analyze_typosquatting

ALL_NUMERIC_FEATURES: tuple[str, ...] = LEXICAL_FEATURE_NAMES + TYPOSQUAT_FEATURE_NAMES
_TOKEN_RE = re.compile(r"[a-zA-Z0-9\u4e00-\u9fff]{2,}")

# Official HKMA-licensed banks, virtual banks, SVFs, and HK government URLs for benign negative class
BENIGN_HK_OFFICIAL_URLS: tuple[str, ...] = (
    "https://www.hsbc.com.hk/",
    "https://www.hsbc.com.hk/personal/",
    "https://www.hsbc.com.hk/security/",
    "https://www.hsbc.com.hk/credit-cards/",
    "https://www.hsbc.com.hk/ways-to-bank/internet/",
    "https://www.hsbc.com.hk/mortgages/",
    "https://www.hsbc.com.hk/help/contact/",
    "https://www.business.hsbc.com.hk/en-gb/",
    "https://payme.hsbc.com.hk/en",
    "https://payme.hsbc.com.hk/zh-hk",
    "https://www.hangseng.com/en-hk/home/",
    "https://www.hangseng.com/zh-hk/home/",
    "https://www.hangseng.com/en-hk/personal/banking/",
    "https://www.hangseng.com/en-hk/personal/cards/",
    "https://ebanking.hangseng.com/eBanking/login",
    "https://www.hangseng.com/en-hk/security-tips/",
    "https://www.bochk.com/en/home.html",
    "https://www.bochk.com/tc/home.html",
    "https://www.bochk.com/en/more/security.html",
    "https://www.bochk.com/en/creditcard.html",
    "https://www.bochk.com/en/investment.html",
    "https://its.bochk.com/login/index_en.html",
    "https://www.sc.com/hk/",
    "https://www.sc.com/hk/zh/",
    "https://www.sc.com/hk/bank-with-us/",
    "https://www.sc.com/hk/credit-cards/",
    "https://www.sc.com/hk/security-tips/",
    "https://ibank.standardchartered.com.hk/nfs/login.htm",
    "https://www.hkbea.com/html/en/index.html",
    "https://www.hkbea.com/html/tc/index.html",
    "https://www.hkbea.com/html/en/bea-personal-banking.html",
    "https://cyberbanking.hkbea.com/login",
    "https://www.dbs.com.hk/personal/default.page",
    "https://www.dbs.com.hk/personal-zh/default.page",
    "https://www.dbs.com.hk/personal/deposits/default.page",
    "https://www.dbs.com.hk/personal/cards/default.page",
    "https://www.dbs.com.hk/personal/security/default.page",
    "https://internet-banking.hk.dbs.com/",
    "https://www.citibank.com.hk/english/index.htm",
    "https://www.citibank.com.hk/chinese/index.htm",
    "https://www.citibank.com.hk/english/banking/index.htm",
    "https://www.citibank.com.hk/english/credit-cards/index.htm",
    "https://www.ocbc.com.hk/personal-banking/en/index.html",
    "https://www.ocbc.com.hk/personal-banking/zh-hk/index.html",
    "https://www.ocbc.com.hk/business-banking/en/index.html",
    "https://www.icbcasia.com/ICBC/Overseas/icbcasia/en/",
    "https://www.icbcasia.com/ICBC/Overseas/icbcasia/tc/",
    "https://myebank.icbcasia.com/perbank/index.jsp",
    "https://www.cmbwinglungbank.com/wlb_corporate/en/index.html",
    "https://www.cmbwinglungbank.com/wlb_corporate/hk/index.html",
    "https://net.cmbwinglungbank.com/pb/login",
    "https://www.dahsing.com/html/en/index.html",
    "https://www.dahsing.com/html/tc/index.html",
    "https://ebanking.dahsing.com/login",
    "https://www.chbank.com/en/personal/index.shtml",
    "https://www.chbank.com/tc/personal/index.shtml",
    "https://bank.za.group/en/",
    "https://bank.za.group/hk/",
    "https://bank.za.group/en/deposit",
    "https://bank.za.group/en/card",
    "https://bank.za.group/en/security",
    "https://mox.com/en/",
    "https://mox.com/zh/",
    "https://mox.com/en/features/mox-credit/",
    "https://mox.com/en/security/",
    "https://www.welab.bank/en/",
    "https://www.welab.bank/zh-hk/",
    "https://www.welab.bank/en/feature/goforeign/",
    "https://www.livibank.com/en/",
    "https://www.livibank.com/zh_HK/",
    "https://www.antbank.hk/en/",
    "https://www.antbank.hk/tc/",
    "https://www.fusionbank.com/en/",
    "https://www.fusionbank.com/tc/",
    "https://www.paob.com.hk/en/index.html",
    "https://www.paob.com.hk/tc/index.html",
    "https://www.alipayhk.com/en/shoppers/",
    "https://www.alipayhk.com/zh/shoppers/",
    "https://www.octopus.com.hk/en/consumer/index.html",
    "https://www.octopus.com.hk/tc/consumer/index.html",
    "https://www.octopus.com.hk/en/consumer/mobile-payment/index.html",
    "https://www.hkma.gov.hk/eng/",
    "https://www.hkma.gov.hk/chi/",
    "https://www.hkma.gov.hk/eng/smart-consumers/beware-of-fraudsters/",
    "https://www.hkma.gov.hk/chi/smart-consumers/beware-of-fraudsters/",
    "https://apidocs.hkma.gov.hk/documentation/",
    "https://fps.hkicl.com.hk/eng/fps/index.php",
    "https://fps.hkicl.com.hk/chi/fps/index.php",
    "https://www.police.gov.hk/ppp_en/04_crime_matters/adcc/",
    "https://www.police.gov.hk/ppp_tc/04_crime_matters/adcc/",
    "https://cyberdefender.hk/en-us/",
    "https://cyberdefender.hk/en-us/scameter/",
    "https://cyberdefender.hk/scameter/",
    "https://www.gov.hk/en/residents/",
    "https://www.gov.hk/tc/residents/",
    "https://data.gov.hk/en/",
    "https://data.gov.hk/tc/",
    "https://www.sfc.hk/en/",
    "https://www.sfc.hk/en/alert-list",
    "https://www.ia.org.hk/en/index.html",
    "https://www.mpfa.org.hk/en/home",
    "https://www.hkex.com.hk/?sc_lang=en",
    "https://www.hkex.com.hk/?sc_lang=zh-HK",
    "https://www.ird.gov.hk/eng/welcome.htm",
    "https://www.immd.gov.hk/eng/index.html",
    "https://www.td.gov.hk/en/home/index.html",
    "https://www.hongkongpost.hk/en/home/index.html",
    "https://www.mtr.com.hk/en/customer/main/index.html",
    "https://www.hko.gov.hk/en/index.html",
    "https://www.ha.org.hk/visitor/ha_index.asp",
    "https://www.pcpd.org.hk/english/index.html",
)

# Diverse legitimate global & HK non-bank URLs so the binary classifier learns genuine phishing
# signals (typosquatting, high-risk TLDs, urgency lures, brand spoofing) rather than flagging
# ordinary websites like github.com, google.com, or wikipedia.org.
BENIGN_GENERAL_WEB_URLS: tuple[str, ...] = (
    "https://github.com/",
    "https://github.com/explore",
    "https://github.com/godspeedmc?tab=repositories",
    "https://github.com/python/cpython",
    "https://github.com/duckdb/duckdb",
    "https://docs.github.com/en/actions",
    "https://gist.github.com/",
    "https://godspeedmc.github.io/",
    "https://www.google.com/",
    "https://www.google.com/search?q=hong+kong+fintech",
    "https://mail.google.com/",
    "https://drive.google.com/",
    "https://docs.google.com/spreadsheets/",
    "https://scholar.google.com/",
    "https://www.youtube.com/",
    "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
    "https://www.linkedin.com/",
    "https://www.linkedin.com/jobs/search/?location=Hong+Kong",
    "https://en.wikipedia.org/wiki/Hong_Kong",
    "https://zh.wikipedia.org/wiki/%E9%A6%99%E6%B8%AF",
    "https://stackoverflow.com/questions",
    "https://www.microsoft.com/en-hk/",
    "https://learn.microsoft.com/en-us/",
    "https://www.apple.com/hk/",
    "https://www.apple.com/hk/zh/",
    "https://developer.apple.com/documentation/",
    "https://www.amazon.com/",
    "https://aws.amazon.com/documentation/",
    "https://www.cloudflare.com/",
    "https://developers.cloudflare.com/",
    "https://www.python.org/downloads/",
    "https://pypi.org/project/duckdb/",
    "https://www.npmjs.com/package/react",
    "https://duckdb.org/docs/",
    "https://streamlit.io/gallery",
    "https://scikit-learn.org/stable/",
    "https://plotly.com/python/",
    "https://www.kaggle.com/datasets",
    "https://huggingface.co/models",
    "https://medium.com/",
    "https://substack.com/",
    "https://www.notion.so/",
    "https://www.figma.com/",
    "https://www.canva.com/",
    "https://vercel.com/docs",
    "https://www.netlify.com/",
    "https://www.supabase.com/docs",
    "https://www.docker.com/",
    "https://kubernetes.io/docs/home/",
    "https://www.reddit.com/r/HongKong/",
    "https://news.ycombinator.com/",
    "https://www.bloomberg.com/asia",
    "https://www.reuters.com/world/asia-pacific/",
    "https://www.ft.com/",
    "https://www.wsj.com/",
    "https://www.nytimes.com/",
    "https://www.bbc.com/news",
    "https://www.economist.com/",
    "https://www.scmp.com/news/hong-kong",
    "https://www.thestandard.com.hk/",
    "https://www.hk01.com/",
    "https://news.rthk.hk/rthk/en/",
    "https://www.hktvmall.com/",
    "https://www.openrice.com/en/hongkong",
    "https://www.cathaypacific.com/cx/en_HK.html",
    "https://www.hongkongairport.com/en/",
    "https://www.hku.hk/",
    "https://www.cuhk.edu.hk/english/index.html",
    "https://hkust.edu.hk/",
    "https://www.polyu.edu.hk/en/",
    "https://www.cityu.edu.hk/",
    "https://www.hkbu.edu.hk/",
    "https://www.stripe.com/en-hk",
    "https://www.paypal.com/hk/home",
    "https://www.visa.com.hk/en_HK",
    "https://www.mastercard.com.hk/en-hk.html",
    "https://www.dropbox.com/",
    "https://slack.com/",
    "https://zoom.us/",
    "https://www.atlassian.com/software/jira",
    "https://gitlab.com/explore",
    "https://bitbucket.org/",
    "https://www.npmjs.com/",
    "https://nodejs.org/en",
    "https://tailwindcss.com/docs",
    "https://leafletjs.com/",
    "https://www.openstreetmap.org/",
    "https://www.iana.org/domains",
    "https://www.w3.org/",
    "https://developer.mozilla.org/en-US/docs/Web",
)


def tokenize_for_tfidf(text: str) -> list[str]:
    """Deterministic tokenizer shared by Python and browser JS TF-IDF."""
    cleaned = refang_url(text or "").lower()
    return _TOKEN_RE.findall(cleaned)


def build_numeric_vector(raw_input: str) -> tuple[list[float], dict[str, float], dict[str, Any]]:
    """Build ordered 22-dim feature vector (18 lexical + 4 typosquatting)."""
    lex = extract_lexical_features(raw_input)
    typo = analyze_typosquatting(raw_input)
    merged = {**lex, **typo.to_feature_dict()}
    vec = [float(merged[name]) for name in ALL_NUMERIC_FEATURES]
    return vec, merged, {
        "closest_bank_id": typo.closest_bank_id,
        "closest_bank_en": typo.closest_bank_en,
        "closest_bank_zh": typo.closest_bank_zh,
        "closest_official_domain": typo.closest_official_domain,
        "min_edit_distance": typo.min_edit_distance,
        "max_similarity": typo.max_similarity,
        "is_exact_official_domain": typo.is_exact_official_domain,
        "has_homoglyph_swap": typo.has_homoglyph_swap,
    }


def _compute_tfidf_vector_from_vocab(text: str, vocab: dict[str, int], idf: list[float]) -> list[float]:
    """Compute L2-normalized sublinear-free TF-IDF matching sklearn TfidfVectorizer(norm='l2')."""
    tokens = tokenize_for_tfidf(text)
    counts: dict[int, float] = {}
    for tok in tokens:
        idx = vocab.get(tok)
        if idx is not None:
            counts[idx] = counts.get(idx, 0.0) + 1.0
    vec = [0.0] * len(idf)
    norm_sq = 0.0
    for idx, tf in counts.items():
        val = tf * idf[idx]
        vec[idx] = val
        norm_sq += val * val
    if norm_sq > 0.0:
        inv = 1.0 / math.sqrt(norm_sq)
        for idx in counts:
            vec[idx] *= inv
    return vec


def train_dual_head_models(
    fraud_scams: list[dict[str, Any]],
    output_dir: Path | None = None,
    random_state: int = 42,
) -> dict[str, Any]:
    """Train Head 1 (Binary Phishing LR + LightGBM benchmark) & Head 2 (Attack Vector)."""
    import lightgbm as lgb
    import numpy as np
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import (
        average_precision_score,
        f1_score,
        precision_score,
        recall_score,
        roc_auc_score,
    )
    from sklearn.model_selection import train_test_split
    from sklearn.preprocessing import StandardScaler

    # --- Head 1: Binary Phishing vs Official HK Benign + General Legitimate Web URLs ---
    seen_pos: set[str] = set()
    pos_texts: list[str] = []
    for r in fraud_scams:
        cand = refang_url(str(r.get("fraud_url_defanged", "")))
        if cand and cand not in seen_pos:
            seen_pos.add(cand)
            pos_texts.append(cand)
        if len(pos_texts) >= 600:
            break
    if len(pos_texts) < 20:
        from hk_scam_intel.config import SNAPSHOT_DIR

        snap_file = SNAPSHOT_DIR / "hkma_fraud_scams.json"
        if snap_file.exists():
            snap_data = json.loads(snap_file.read_text(encoding="utf-8"))
            for r in snap_data.get("records", []):
                cand = refang_url(str(r.get("fraud_url_defanged", "")))
                if cand and cand not in seen_pos:
                    seen_pos.add(cand)
                    pos_texts.append(cand)
                if len(pos_texts) >= 200:
                    break
    neg_texts = list(BENIGN_HK_OFFICIAL_URLS) + list(BENIGN_GENERAL_WEB_URLS)

    all_texts = pos_texts + neg_texts
    y_bin = np.array([1] * len(pos_texts) + [0] * len(neg_texts), dtype=int)

    num_rows = [build_numeric_vector(txt)[0] for txt in all_texts]
    X_num = np.array(num_rows, dtype=float)

    tfidf = TfidfVectorizer(
        tokenizer=tokenize_for_tfidf,
        token_pattern=None,
        lowercase=False,
        max_features=120,
        min_df=2,
        norm="l2",
        smooth_idf=True,
        sublinear_tf=False,
    )
    X_tfidf_all = tfidf.fit_transform(all_texts).toarray()

    idx_train, idx_test = train_test_split(
        np.arange(len(all_texts)),
        test_size=0.25,
        random_state=random_state,
        stratify=y_bin,
    )

    scaler = StandardScaler()
    X_num_train_s = scaler.fit_transform(X_num[idx_train])
    X_num_test_s = scaler.transform(X_num[idx_test])

    X_train = np.hstack([X_num_train_s, X_tfidf_all[idx_train]])
    X_test = np.hstack([X_num_test_s, X_tfidf_all[idx_test]])
    y_train, y_test = y_bin[idx_train], y_bin[idx_test]

    lr_bin = LogisticRegression(C=1.5, max_iter=1000, class_weight="balanced", random_state=random_state)
    lr_bin.fit(X_train, y_train)
    lr_probs = lr_bin.predict_proba(X_test)[:, 1]
    lr_preds = (lr_probs >= 0.5).astype(int)

    lgbm = lgb.LGBMClassifier(
        n_estimators=120,
        learning_rate=0.06,
        num_leaves=15,
        min_child_samples=8,
        class_weight="balanced",
        random_state=random_state,
        verbose=-1,
    )
    lgbm.fit(X_train, y_train)
    lgb_probs = np.asarray(lgbm.predict_proba(X_test), dtype=float)[:, 1]
    lgb_preds = (lgb_probs >= 0.5).astype(int)

    def _metrics(y_true: np.ndarray, probs: np.ndarray, preds: np.ndarray) -> dict[str, float]:
        return {
            "roc_auc": round(float(roc_auc_score(y_true, probs)), 4),
            "pr_auc": round(float(average_precision_score(y_true, probs)), 4),
            "f1": round(float(f1_score(y_true, preds)), 4),
            "precision": round(float(precision_score(y_true, preds)), 4),
            "recall": round(float(recall_score(y_true, preds)), 4),
        }

    benchmarks = {
        "train_size": int(len(idx_train)),
        "test_size": int(len(idx_test)),
        "positive_samples": int(len(pos_texts)),
        "negative_samples": int(len(neg_texts)),
        "logistic_regression": _metrics(y_test, lr_probs, lr_preds),
        "lightgbm": _metrics(y_test, lgb_probs, lgb_preds),
    }

    # Refit exportable LogisticRegression on full dataset for strongest production inference
    scaler_full = StandardScaler()
    X_num_full_s = scaler_full.fit_transform(X_num)
    X_full = np.hstack([X_num_full_s, X_tfidf_all])
    lr_full = LogisticRegression(C=1.5, max_iter=1000, class_weight="balanced", random_state=random_state)
    lr_full.fit(X_full, y_bin)

    # --- Head 2: Multi-Class Attack Vector Classifier ---
    vec_texts = [
        f"{refang_url(str(r.get('fraud_url_defanged', '')))} {r.get('scam_type_raw', '')} {r.get('alleged_name_en', '')}"
        for r in fraud_scams
    ]
    vec_labels = [str(r.get("scam_type_code", "other")) for r in fraud_scams]
    label_counts: dict[str, int] = {}
    for lbl in vec_labels:
        label_counts[lbl] = label_counts.get(lbl, 0) + 1
    valid_vec_idx = [i for i, lbl in enumerate(vec_labels) if label_counts[lbl] >= 3]
    vec_texts_f = [vec_texts[i] for i in valid_vec_idx]
    vec_labels_f = [vec_labels[i] for i in valid_vec_idx]
    unique_vec_classes = sorted(set(vec_labels_f))

    vec_tfidf = TfidfVectorizer(
        tokenizer=tokenize_for_tfidf,
        token_pattern=None,
        lowercase=False,
        max_features=120,
        min_df=2,
        norm="l2",
    )
    if len(unique_vec_classes) >= 2:
        X_vec = vec_tfidf.fit_transform(vec_texts_f).toarray()
        lr_vec = LogisticRegression(C=2.0, max_iter=1000, class_weight="balanced", random_state=random_state)
        lr_vec.fit(X_vec, vec_labels_f)
        vec_acc = round(float(lr_vec.score(X_vec, vec_labels_f)), 4)
        vec_classes = [str(c) for c in lr_vec.classes_]
        if len(vec_classes) == 2 and lr_vec.coef_.shape[0] == 1:
            # Expand binary LogisticRegression into explicit 2-class softmax weights
            w1 = [round(float(x), 6) for x in lr_vec.coef_[0]]
            w0 = [round(-float(x), 6) for x in lr_vec.coef_[0]]
            b1 = round(float(lr_vec.intercept_[0]), 6)
            vec_intercept = [-b1, b1]
            vec_coef = [w0, w1]
        else:
            vec_intercept = [round(float(v), 6) for v in lr_vec.intercept_]
            vec_coef = [[round(float(x), 6) for x in row] for row in lr_vec.coef_]
        vec_vocab_sorted = sorted(vec_tfidf.vocabulary_.items(), key=lambda kv: kv[1])
        vec_idf = [round(float(v), 6) for v in vec_tfidf.idf_]
    else:
        fallback_cls = unique_vec_classes[0] if unique_vec_classes else "fraudulent_website"
        vec_classes = [fallback_cls]
        vec_intercept = [0.0]
        vec_coef = [[]]
        vec_vocab_sorted = []
        vec_idf = []
        vec_acc = 1.0

    # Feature importance summary (top numeric + token weights)
    num_coefs = lr_full.coef_[0][: len(ALL_NUMERIC_FEATURES)]
    feature_importance_rows: list[dict[str, Any]] = [
        {"feature": name, "weight": round(float(w), 4), "abs_weight": round(abs(float(w)), 4)}
        for name, w in zip(ALL_NUMERIC_FEATURES, num_coefs, strict=True)
    ]
    feature_importance = sorted(
        feature_importance_rows,
        key=lambda x: float(x["abs_weight"]),
        reverse=True,
    )

    vocab_sorted = sorted(tfidf.vocabulary_.items(), key=lambda kv: kv[1])

    browser_model: dict[str, Any] = {
        "version": "1.0",
        "numeric_features": list(ALL_NUMERIC_FEATURES),
        "scaler_mean": [round(float(v), 6) for v in scaler_full.mean_],
        "scaler_scale": [round(float(v if v != 0 else 1.0), 6) for v in scaler_full.scale_],
        "binary_lr": {
            "intercept": round(float(lr_full.intercept_[0]), 6),
            "coef_numeric": [round(float(v), 6) for v in lr_full.coef_[0][: len(ALL_NUMERIC_FEATURES)]],
            "coef_tfidf": [round(float(v), 6) for v in lr_full.coef_[0][len(ALL_NUMERIC_FEATURES) :]],
            "vocab": {tok: int(idx) for tok, idx in vocab_sorted},
            "idf": [round(float(v), 6) for v in tfidf.idf_],
        },
        "vector_lr": {
            "classes": vec_classes,
            "intercept": vec_intercept,
            "coef": vec_coef,
            "vocab": {tok: int(idx) for tok, idx in vec_vocab_sorted},
            "idf": vec_idf,
            "train_accuracy": vec_acc,
        },
        "banks": [b.to_dict() for b in load_banks() if b.bank_id != "other"],
        "scam_types": {k: {"en": v[0], "zh": v[1]} for k, v in CANONICAL_SCAM_TYPES.items()},
        "benchmarks": benchmarks,
        "feature_importance": feature_importance,
    }

    target_dir = output_dir or MODELS_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    (target_dir / "browser_model.json").write_text(
        json.dumps(browser_model, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    (target_dir / "benchmark_metrics.json").write_text(
        json.dumps(benchmarks, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return browser_model


class FraudScorer:
    """Zero-dependency scorer executing the exact exported ML model weights (1:1 JS parity)."""

    def __init__(self, model_payload: dict[str, Any]) -> None:
        self.model = model_payload

    @classmethod
    def from_file(cls, path: Path | None = None) -> FraudScorer:
        model_path = path or (MODELS_DIR / "browser_model.json")
        return cls(json.loads(model_path.read_text(encoding="utf-8")))

    def score(self, raw_input: str) -> dict[str, Any]:
        """Score a suspicious URL or SMS message with binary risk, attack vector, and attributions."""
        num_vec, feat_map, typo_info = build_numeric_vector(raw_input)
        means = self.model["scaler_mean"]
        scales = self.model["scaler_scale"]
        std_num = [(v - m) / (s if s else 1.0) for v, m, s in zip(num_vec, means, scales, strict=True)]

        bin_lr = self.model["binary_lr"]
        tfidf_vec = _compute_tfidf_vector_from_vocab(raw_input, bin_lr["vocab"], bin_lr["idf"])

        logit = float(bin_lr["intercept"])
        attributions: list[dict[str, Any]] = []
        for name, sv, coef, raw_val in zip(
            self.model["numeric_features"],
            std_num,
            bin_lr["coef_numeric"],
            num_vec,
            strict=True,
        ):
            contrib = sv * coef
            logit += contrib
            attributions.append(
                {
                    "feature": name,
                    "raw_value": round(float(raw_val), 4),
                    "contribution": round(float(contrib), 4),
                }
            )
        for tv, coef in zip(tfidf_vec, bin_lr["coef_tfidf"], strict=True):
            logit += tv * coef

        prob = 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, logit))))
        risk_score = round(prob * 100.0, 2)

        if risk_score >= 80.0:
            risk_tier = "critical"
        elif risk_score >= 55.0:
            risk_tier = "high"
        elif risk_score >= 30.0:
            risk_tier = "medium"
        else:
            risk_tier = "low"

        # Head 2: Attack vector prediction
        vec_lr = self.model["vector_lr"]
        v_tfidf = _compute_tfidf_vector_from_vocab(raw_input, vec_lr["vocab"], vec_lr["idf"])
        classes = vec_lr["classes"]
        logits_vec: list[float] = []
        for c_idx in range(len(classes)):
            s = float(vec_lr["intercept"][c_idx])
            row = vec_lr["coef"][c_idx]
            for tv, w in zip(v_tfidf, row, strict=True):
                s += tv * w
            logits_vec.append(s)
        max_l = max(logits_vec) if logits_vec else 0.0
        exps = [math.exp(x - max_l) for x in logits_vec]
        denom = sum(exps) or 1.0
        vec_probs = {cls: round(e / denom, 4) for cls, e in zip(classes, exps, strict=True)}
        best_vec = max(vec_probs, key=lambda k: vec_probs[k]) if vec_probs else "fraudulent_website"
        vec_labels = CANONICAL_SCAM_TYPES.get(best_vec, ("Fraudulent Website", "欺詐網站"))

        bank_map = get_bank_map()
        bank = bank_map.get(typo_info["closest_bank_id"])

        attributions.sort(key=lambda x: abs(x["contribution"]), reverse=True)
        return {
            "input_defanged": defang_url(raw_input) if "://" in raw_input else raw_input,
            "phishing_probability": round(prob, 4),
            "risk_score": risk_score,
            "risk_tier": risk_tier,
            "predicted_vector_code": best_vec,
            "predicted_vector_en": vec_labels[0],
            "predicted_vector_zh": vec_labels[1],
            "vector_probabilities": vec_probs,
            "target_bank_id": typo_info["closest_bank_id"],
            "target_bank_en": bank.name_en if bank else typo_info["closest_bank_en"],
            "target_bank_zh": bank.name_zh if bank else typo_info["closest_bank_zh"],
            "closest_official_domain": typo_info["closest_official_domain"],
            "min_edit_distance": typo_info["min_edit_distance"],
            "typosquat_similarity": typo_info["max_similarity"],
            "is_exact_official_domain": typo_info["is_exact_official_domain"],
            "has_homoglyph_swap": typo_info["has_homoglyph_swap"],
            "top_attributions": attributions[:6],
            "lexical_features": feat_map,
        }
