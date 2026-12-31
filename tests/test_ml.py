"""Tests for lexical extraction, typosquatting, TF-IDF + K-Means clustering, and Dual-Head ML."""

from __future__ import annotations

from pathlib import Path

import pytest

from hk_scam_intel.ingest.hkma import fetch_hkma_fraud_scams
from hk_scam_intel.ml.classifier import FraudScorer, train_dual_head_models
from hk_scam_intel.ml.clustering import cluster_phishing_campaigns
from hk_scam_intel.ml.lexical import LEXICAL_FEATURE_NAMES, extract_lexical_features
from hk_scam_intel.ml.typosquat import (
    analyze_typosquatting,
    jaro_winkler_similarity,
    levenshtein_distance,
)


def test_lexical_features_bilingual_and_tld() -> None:
    phish = "[HSBC] 您的戶口異常，請立即核實 https://personal.hsbc-hk-ebanking-login.top/auth/verify"
    feats = extract_lexical_features(phish)
    assert set(feats.keys()) == set(LEXICAL_FEATURE_NAMES)
    assert feats["suspicious_tld_score"] == 1.0
    assert feats["is_hk_trusted_tld"] == 0.0
    assert feats["en_urgency_keyword_count"] >= 3.0
    assert feats["zh_urgency_keyword_count"] >= 2.0

    official = "https://www.hsbc.com.hk/personal/"
    off_feats = extract_lexical_features(official)
    assert off_feats["suspicious_tld_score"] == 0.0
    assert off_feats["is_hk_trusted_tld"] == 1.0


def test_typosquatting_and_homoglyphs() -> None:
    assert levenshtein_distance("hsbc", "h5bc") == 1
    assert jaro_winkler_similarity("bochk", "b0chk") > 0.75

    off_res = analyze_typosquatting("https://www.hsbc.com.hk/security/")
    assert off_res.is_exact_official_domain is True
    assert off_res.closest_bank_id == "hsbc"
    assert off_res.min_edit_distance == 0

    typo_res = analyze_typosquatting("https://security.b0chk-ebank-alert.vip/unlock")
    assert typo_res.is_exact_official_domain is False
    assert typo_res.closest_bank_id == "bochk"
    assert typo_res.has_homoglyph_swap is True

    # Real-world live HKMA feeds can include malformed brackets that trip stdlib urlparse()
    malformed = "https://hsbc-fake[1].top/login"
    mal_feats = extract_lexical_features(malformed)
    mal_typo = analyze_typosquatting(malformed)
    assert mal_feats["suspicious_tld_score"] == 1.0
    assert mal_typo.closest_bank_id == "hsbc"


    # General non-bank legitimate websites must NOT falsely match an HK bank
    gh_typo = analyze_typosquatting("https://github.com/godspeedmc?tab=repositories")
    assert gh_typo.closest_bank_id == "none"
    assert gh_typo.is_exact_official_domain is False


def test_clustering_and_dual_head_classifier(tmp_path: Path) -> None:
    pytest.importorskip("sklearn")
    pytest.importorskip("lightgbm")
    pytest.importorskip("numpy")

    scams, _ = fetch_hkma_fraud_scams(prefer_live=False)
    clusters = cluster_phishing_campaigns(scams)
    assert 4 <= clusters["optimal_k"] <= 7
    assert len(clusters["clusters"]) == clusters["optimal_k"]
    assert len(clusters["points"]) == len(scams)

    model = train_dual_head_models(scams, output_dir=tmp_path)
    assert model["benchmarks"]["logistic_regression"]["roc_auc"] >= 0.90
    assert model["benchmarks"]["lightgbm"]["roc_auc"] >= 0.90

    scorer = FraudScorer(model)
    phish_score = scorer.score("https://personal.hsbc-hk-ebanking-login.top/auth/verify")
    benign_score = scorer.score("https://www.hsbc.com.hk/personal/")
    github_score = scorer.score("https://github.com/godspeedmc?tab=repositories")
    google_score = scorer.score("https://www.google.com/search?q=hong+kong")
    assert phish_score["risk_score"] >= 75.0
    assert phish_score["target_bank_id"] == "hsbc"
    assert benign_score["risk_score"] <= 25.0
    assert benign_score["is_exact_official_domain"] is True
    assert github_score["risk_score"] < 30.0
    assert github_score["target_bank_id"] == "none"
    assert google_score["risk_score"] < 30.0
    assert google_score["target_bank_id"] == "none"
