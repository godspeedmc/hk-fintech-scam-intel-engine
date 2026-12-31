"""Bilingual TF-IDF + K-Means phishing campaign clustering with 2D PCA projection."""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

from hk_scam_intel.config import get_bank_map
from hk_scam_intel.defang import refang_url

_TOKEN_SPLIT_RE = re.compile(r"[^a-zA-Z0-9\u4e00-\u9fff]+")

_CLUSTER_LABEL_RULES: list[tuple[tuple[str, ...], str, str]] = [
    (("carousell", "merchant", "shop", "receive-money"), "Carousell Fake-Merchant Bank Phishing", "Carousell 假買家／商戶銀行釣魚"),
    (("julius", "baer", "telegram", "singapore", "vercel"), "Private Bank & Telegram Impersonation", "私人銀行及 Telegram 偽冒騙案"),
    (("reward", "points", "redeem", "sms", "短訊", "積分"), "SMS Reward & Points Expiry Lures", "釣魚短訊及積分到期誘餌"),
    (("ebanking", "login", "auth", "verify", "portal", "網上"), "E-Banking Credential Harvesting", "網上理財登入憑證竊取"),
    (("unlock", "alert", "email", "mail", "電郵"), "Account-Lock Phishing Emails", "戶口異常及解鎖釣魚電郵"),
    (("hotline", "callback", "phone", "call", "來電", "電話"), "Bogus Hotline & Voice Impersonation", "偽冒銀行熱線及語音來電"),
    (("apk", "app", "download", "mobile", "應用程式"), "Fake Banking Mobile Apps (APK)", "偽冒銀行流動應用程式"),
    (("promo", "offer", "claim", "social", "專頁", "社交"), "Social Media Promo Impersonation", "社交媒體優惠假專頁"),
]


def _build_corpus_doc(rec: dict[str, Any]) -> str:
    url_tokens = _TOKEN_SPLIT_RE.sub(" ", refang_url(str(rec.get("fraud_url_defanged", ""))).lower())
    parts = [
        url_tokens,
        str(rec.get("scam_type_en", "")).lower(),
        str(rec.get("scam_type_zh", "")),
        str(rec.get("alleged_name_en", "")).lower(),
        str(rec.get("alleged_name_zh", "")),
        str(rec.get("bank_id", "")).lower(),
    ]
    return " ".join(p for p in parts if p).strip()


def _infer_cluster_names(
    top_terms: list[str],
    dominant_vec_en: str,
    dominant_vec_zh: str,
    dom_bank_en: str,
    dom_bank_zh: str,
    idx: int,
) -> tuple[str, str]:
    joined = " ".join(top_terms).lower() + " " + dominant_vec_en.lower() + " " + dominant_vec_zh
    for keywords, name_en, name_zh in _CLUSTER_LABEL_RULES:
        if any(k in joined for k in keywords):
            return name_en, name_zh
    return f"{dom_bank_en} — {dominant_vec_en}", f"{dom_bank_zh} — {dominant_vec_zh}"


def cluster_phishing_campaigns(
    fraud_scams: list[dict[str, Any]],
    k_min: int = 4,
    k_max: int = 7,
    random_state: int = 42,
) -> dict[str, Any]:
    """Cluster HKMA phishing records into emerging campaigns via TF-IDF + K-Means.

    Selects optimal cluster count `k` in `[k_min, k_max]` using cosine/Euclidean
    silhouette score and projects records to 2D via TruncatedSVD for dashboard plotting.
    """
    import numpy as np
    from sklearn.cluster import KMeans
    from sklearn.decomposition import TruncatedSVD
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.metrics import silhouette_score

    if len(fraud_scams) < 8:
        return {
            "optimal_k": 1,
            "silhouette_score": 0.0,
            "clusters": [],
            "points": [],
            "alert_cluster_map": {},
        }

    docs = [_build_corpus_doc(r) for r in fraud_scams]
    vectorizer = TfidfVectorizer(
        ngram_range=(1, 2),
        min_df=2,
        max_features=400,
        token_pattern=r"(?u)\b[a-zA-Z0-9\u4e00-\u9fff]{2,}\b",
        stop_words="english",
    )
    X = vectorizer.fit_transform(docs)
    feature_names = np.array(vectorizer.get_feature_names_out())

    max_allowed_k = min(k_max, max(2, len(fraud_scams) // 8))
    min_allowed_k = min(k_min, max_allowed_k)

    best_k = min_allowed_k
    best_sil = -1.0
    best_model: KMeans | None = None
    best_labels: np.ndarray | None = None

    for k in range(min_allowed_k, max_allowed_k + 1):
        km = KMeans(n_clusters=k, random_state=random_state, n_init=10)
        labels = km.fit_predict(X)
        if len(set(labels)) < 2:
            continue
        sil = float(silhouette_score(X, labels, metric="cosine"))
        if sil > best_sil:
            best_sil = sil
            best_k = k
            best_model = km
            best_labels = labels

    assert best_model is not None and best_labels is not None

    n_components = 2 if X.shape[1] >= 2 else 1
    svd = TruncatedSVD(n_components=n_components, random_state=random_state)
    coords = svd.fit_transform(X)
    if n_components == 1:
        coords = np.hstack([coords, np.zeros((coords.shape[0], 1))])

    bank_map = get_bank_map()
    clusters_summary: list[dict[str, Any]] = []
    alert_cluster_map: dict[str, int] = {}
    used_names: set[str] = set()

    for cid in range(best_k):
        mask = best_labels == cid
        idxs = np.where(mask)[0]
        subset = [fraud_scams[int(i)] for i in idxs]

        centroid = best_model.cluster_centers_[cid]
        top_idx = np.argsort(centroid)[::-1][:6]
        top_terms = [str(feature_names[i]) for i in top_idx if centroid[i] > 0]

        bank_counts = Counter(r["bank_id"] for r in subset)
        dom_bank_id = bank_counts.most_common(1)[0][0]
        dom_bank = bank_map.get(dom_bank_id)

        vec_counts = Counter((r["scam_type_en"], r["scam_type_zh"]) for r in subset)
        dom_vec_en, dom_vec_zh = vec_counts.most_common(1)[0][0]

        dom_bank_en = dom_bank.name_en if dom_bank else dom_bank_id
        dom_bank_zh = dom_bank.name_zh if dom_bank else dom_bank_id
        name_en, name_zh = _infer_cluster_names(
            top_terms, dom_vec_en, dom_vec_zh, dom_bank_en, dom_bank_zh, cid
        )
        if name_en in used_names:
            name_en = f"{name_en} ({dom_bank_en})" if dom_bank_en not in name_en else f"{name_en} #{cid + 1}"
            name_zh = f"{name_zh}（{dom_bank_zh}）" if dom_bank_zh not in name_zh else f"{name_zh} #{cid + 1}"
        used_names.add(name_en)

        dates = sorted(str(r["issue_date"]) for r in subset)
        clusters_summary.append(
            {
                "cluster_id": int(cid),
                "name_en": name_en,
                "name_zh": name_zh,
                "size": int(len(subset)),
                "top_keywords": top_terms,
                "dominant_bank_id": dom_bank_id,
                "dominant_bank_en": dom_bank.name_en if dom_bank else dom_bank_id,
                "dominant_bank_zh": dom_bank.name_zh if dom_bank else dom_bank_id,
                "dominant_vector_en": dom_vec_en,
                "dominant_vector_zh": dom_vec_zh,
                "latest_date": dates[-1] if dates else "",
                "centroid_x": round(float(np.mean(coords[mask, 0])), 4),
                "centroid_y": round(float(np.mean(coords[mask, 1])), 4),
            }
        )

    clusters_summary.sort(key=lambda c: c["size"], reverse=True)
    cname_by_id = {c["cluster_id"]: (c["name_en"], c["name_zh"]) for c in clusters_summary}

    points: list[dict[str, Any]] = []
    for i, rec in enumerate(fraud_scams):
        cid = int(best_labels[i])
        alert_cluster_map[str(rec["alert_id"])] = cid
        c_en, c_zh = cname_by_id[cid]
        points.append(
            {
                "alert_id": str(rec["alert_id"]),
                "cluster_id": cid,
                "cluster_name_en": c_en,
                "cluster_name_zh": c_zh,
                "x": round(float(coords[i, 0]), 4),
                "y": round(float(coords[i, 1]), 4),
                "bank_id": str(rec["bank_id"]),
                "bank_en": str(rec.get("alleged_name_en", "")),
                "bank_zh": str(rec.get("alleged_name_zh", "")),
                "scam_type_en": str(rec.get("scam_type_en", "")),
                "scam_type_zh": str(rec.get("scam_type_zh", "")),
                "issue_date": str(rec.get("issue_date", "")),
                "fraud_url_defanged": str(rec.get("fraud_url_defanged", "")),
            }
        )

    return {
        "optimal_k": int(best_k),
        "silhouette_score": round(float(best_sil), 4),
        "clusters": clusters_summary,
        "points": points,
        "alert_cluster_map": alert_cluster_map,
    }
