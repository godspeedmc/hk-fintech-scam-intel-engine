"""Tests for URL and IOC defanging safety guarantees."""

from hk_scam_intel.defang import defang_text, defang_url, is_safe_press_release_url, refang_url


def test_defang_and_refang_roundtrip() -> None:
    raw = "https://hsbc-hk-verify.top/auth/login?id=123"
    defanged = defang_url(raw)
    assert defanged == "hxxps://hsbc-hk-verify[.]top/auth/login?id=123"
    assert not defanged.startswith("https://")
    assert not defanged.startswith("http://")
    assert refang_url(defanged) == raw


def test_defang_http_and_strips_html_chars() -> None:
    raw = 'http://b0chk-alert.xyz/<script>alert(1)</script>'
    defanged = defang_url(raw)
    assert defanged.startswith("hxxp://b0chk-alert[.]xyz/")
    assert "<" not in defanged and ">" not in defanged


def test_defang_idempotent_and_semicolon_list() -> None:
    already = "hxxps://t[.]me/Bank_Of_singapore2"
    assert defang_url(already) == already
    assert "[[.]]" not in defang_url(already)

    multi = "http://bocomhk[.]com/;https://evil-second.top/login"
    res = defang_url(multi)
    assert "http://" not in res and "https://" not in res and "[[.]]" not in res
    assert res == "hxxp://bocomhk[.]com/; hxxps://evil-second[.]top/login"


def test_defang_text_preserves_hkma_but_defangs_phishing() -> None:
    msg = (
        "Alert from https://www.hkma.gov.hk/eng/news/ regarding bogus site "
        "https://za-bank-points.vip/redeem"
    )
    cleaned = defang_text(msg)
    assert "https://www.hkma.gov.hk/eng/news/" in cleaned
    assert "hxxps://za-bank-points[.]vip/redeem" in cleaned
    assert "https://za-bank-points.vip" not in cleaned


def test_safe_press_release_url_validation() -> None:
    assert is_safe_press_release_url("https://www.hkma.gov.hk/eng/news-and-media/press-releases/2026/")
    assert not is_safe_press_release_url("https://hsbc-hk-verify.top/login")
    assert not is_safe_press_release_url("javascript:alert(1)")
