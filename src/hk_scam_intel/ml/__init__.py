"""Lexical feature extraction, typosquatting, campaign clustering, and Dual-Head ML."""

from hk_scam_intel.ml.classifier import FraudScorer, train_dual_head_models
from hk_scam_intel.ml.clustering import cluster_phishing_campaigns
from hk_scam_intel.ml.lexical import LEXICAL_FEATURE_NAMES, extract_lexical_features
from hk_scam_intel.ml.typosquat import TYPOSQUAT_FEATURE_NAMES, analyze_typosquatting

__all__ = [
    "LEXICAL_FEATURE_NAMES",
    "TYPOSQUAT_FEATURE_NAMES",
    "FraudScorer",
    "analyze_typosquatting",
    "cluster_phishing_campaigns",
    "extract_lexical_features",
    "train_dual_head_models",
]
