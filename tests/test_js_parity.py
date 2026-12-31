"""Verify 1:1 numerical parity between Python FraudScorer and docs/index.html JS scorer."""

from __future__ import annotations

import json
import re
import shutil
import subprocess

import pytest

from hk_scam_intel.config import DOCS_DATA_DIR, DOCS_DIR
from hk_scam_intel.ml.classifier import FraudScorer

SAMPLE_INPUTS = [
    "https://personal.hsbc-hk-ebanking-login.top/auth/verify",
    "[ZA Bank] 您的積分即將到期，請立即點擊核實戶口 https://z4bank-reward-points-hk.xyz/sms/redeem?id=8812",
    "https://security-check.b0chk-ebank-alert.vip/account/unlock?ref=4029",
    "https://www.hsbc.com.hk/personal/",
    "https://mox.com/en/security/",
    "https://www.hkma.gov.hk/eng/smart-consumers/beware-of-fraudsters/",
    "https://github.com/godspeedmc?tab=repositories",
    "https://en.wikipedia.org/wiki/Hong_Kong",
]


def _extract_js_scorer_code(html_text: str) -> str:
    """Extract the inline scoring helper block from docs/index.html."""
    start_marker = "const SUSPICIOUS_TLDS ="
    end_marker = "let pendingUserScore = false;"
    start_idx = html_text.index(start_marker)
    end_idx = html_text.index(end_marker, start_idx)
    block = html_text[start_idx:end_idx]
    assert re.search(r"\bdocument\.", block) is None
    return block


def test_js_and_python_scorer_parity() -> None:
    bundle_path = DOCS_DATA_DIR / "latest.json"
    if not bundle_path.exists():
        pytest.skip("docs/data/latest.json not generated yet")
    if shutil.which("node") is None:
        pytest.skip("node not available in PATH")

    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    scorer = FraudScorer(bundle["model"])

    html_text = (DOCS_DIR / "index.html").read_text(encoding="utf-8")
    js_block = _extract_js_scorer_code(html_text)

    runner = f"""
const fs = require("fs");
const DATA = JSON.parse(fs.readFileSync({json.dumps(str(bundle_path))}, "utf-8"));
{js_block}
const samples = {json.dumps(SAMPLE_INPUTS, ensure_ascii=False)};
const out = samples.map(s => scoreInputML(s));
console.log(JSON.stringify(out));
"""
    proc = subprocess.run(
        ["node", "-e", runner],
        capture_output=True,
        text=True,
        check=True,
    )
    js_results = json.loads(proc.stdout)

    for sample, js_res in zip(SAMPLE_INPUTS, js_results, strict=True):
        py_res = scorer.score(sample)
        assert abs(py_res["risk_score"] - js_res["score"]) <= 0.05, (
            f"Score mismatch for {sample}: py={py_res['risk_score']} js={js_res['score']}"
        )
        assert py_res["risk_tier"] == js_res["tier"]
        assert py_res["target_bank_id"] == js_res["bank"]["bank_id"]
        assert py_res["is_exact_official_domain"] == js_res["exactOfficial"]
        assert py_res["predicted_vector_code"] == js_res["predVecCode"]
