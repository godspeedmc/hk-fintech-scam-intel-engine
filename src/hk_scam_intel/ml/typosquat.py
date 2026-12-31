"""HK Bank domain typosquatting & homoglyph distance analyzer."""

from __future__ import annotations

from dataclasses import dataclass

from hk_scam_intel.config import HKBank, load_banks
from hk_scam_intel.ml.lexical import extract_first_url, safe_parse_url, split_domain_parts

TYPOSQUAT_FEATURE_NAMES: tuple[str, ...] = (
    "min_edit_distance",
    "max_typosquat_similarity",
    "is_exact_official_domain",
    "has_homoglyph_swap",
)

_HOMOGLYPH_SUBS: tuple[tuple[str, str], ...] = (
    ("0", "o"),
    ("1", "l"),
    ("3", "e"),
    ("4", "a"),
    ("5", "s"),
    ("8", "b"),
    ("rn", "m"),
    ("vv", "w"),
)


def normalize_homoglyphs(text: str) -> str:
    """Normalize common leetspeak/homoglyph substitutions used in banking typosquats."""
    out = text.lower()
    for src, dst in _HOMOGLYPH_SUBS:
        out = out.replace(src, dst)
    return out


def levenshtein_distance(a: str, b: str) -> int:
    """Compute exact Levenshtein edit distance."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, start=1):
        curr = [i]
        for j, ch_b in enumerate(b, start=1):
            cost = 0 if ch_a == ch_b else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def jaro_winkler_similarity(s1: str, s2: str, prefix_weight: float = 0.1) -> float:
    """Compute Jaro-Winkler string similarity in [0, 1]."""
    if s1 == s2:
        return 1.0
    len1, len2 = len(s1), len(s2)
    if len1 == 0 or len2 == 0:
        return 0.0

    match_dist = max(len1, len2) // 2 - 1
    match_dist = max(0, match_dist)
    s1_matches = [False] * len1
    s2_matches = [False] * len2
    matches = 0

    for i in range(len1):
        start = max(0, i - match_dist)
        end = min(i + match_dist + 1, len2)
        for j in range(start, end):
            if s2_matches[j] or s1[i] != s2[j]:
                continue
            s1_matches[i] = True
            s2_matches[j] = True
            matches += 1
            break

    if matches == 0:
        return 0.0

    t = 0
    k = 0
    for i in range(len1):
        if not s1_matches[i]:
            continue
        while not s2_matches[k]:
            k += 1
        if s1[i] != s2[k]:
            t += 1
        k += 1

    jaro = (matches / len1 + matches / len2 + (matches - t / 2) / matches) / 3.0
    prefix = 0
    for i in range(min(4, len1, len2)):
        if s1[i] == s2[i]:
            prefix += 1
        else:
            break
    return round(jaro + prefix * prefix_weight * (1.0 - jaro), 4)


@dataclass(frozen=True)
class TyposquatResult:
    """Closest HK bank official domain comparison for an input URL/SMS."""

    closest_bank_id: str
    closest_bank_en: str
    closest_bank_zh: str
    closest_official_domain: str
    min_edit_distance: int
    max_similarity: float
    is_exact_official_domain: bool
    has_homoglyph_swap: bool

    def to_feature_dict(self) -> dict[str, float]:
        return {
            "min_edit_distance": float(self.min_edit_distance),
            "max_typosquat_similarity": float(self.max_similarity),
            "is_exact_official_domain": 1.0 if self.is_exact_official_domain else 0.0,
            "has_homoglyph_swap": 1.0 if self.has_homoglyph_swap else 0.0,
        }


def analyze_typosquatting(raw_input: str, banks: tuple[HKBank, ...] | None = None) -> TyposquatResult:
    """Compare an input URL/SMS against every official HK bank domain."""
    bank_list = banks or load_banks()
    url = extract_first_url(raw_input)
    _, host, _ = safe_parse_url(url)

    _, reg_domain, _ = split_domain_parts(host)
    host_stem = reg_domain.split(".")[0] if reg_domain else host
    norm_host = normalize_homoglyphs(host)
    norm_stem = normalize_homoglyphs(host_stem)
    lowered_text = (raw_input or "").lower()

    best_bank: HKBank | None = None
    best_domain = ""
    best_dist = 99
    best_sim = 0.0
    exact_match = False
    homoglyph_hit = False

    for bank in bank_list:
        if bank.bank_id == "other":
            continue
        for official in bank.official_domains:
            off_lower = official.lower()
            if host and (host == off_lower or host.endswith(f".{off_lower}")):
                exact_match = True
                return TyposquatResult(
                    closest_bank_id=bank.bank_id,
                    closest_bank_en=bank.name_en,
                    closest_bank_zh=bank.name_zh,
                    closest_official_domain=off_lower,
                    min_edit_distance=0,
                    max_similarity=1.0,
                    is_exact_official_domain=True,
                    has_homoglyph_swap=False,
                )

            if not host:
                continue

            _, off_reg, _ = split_domain_parts(off_lower)
            off_stem = off_reg.split(".")[0] if off_reg else off_lower

            dist_stem = levenshtein_distance(host_stem, off_stem)
            dist_norm = levenshtein_distance(norm_stem, off_stem)
            sim_stem = jaro_winkler_similarity(host_stem, off_stem)
            sim_norm = jaro_winkler_similarity(norm_stem, off_stem)

            alias_in_host = any(
                a.replace(" ", "") in host or a.replace(" ", "") in norm_host
                for a in bank.aliases
                if a.isascii() and len(a.replace(" ", "")) >= 3
            )
            effective_dist = min(dist_stem, dist_norm)
            effective_sim = max(sim_stem, sim_norm)
            if alias_in_host:
                effective_sim = max(effective_sim, 0.92)
                effective_dist = min(effective_dist, 2)

            used_homoglyph = (
                norm_host != host
                and (
                    dist_norm < dist_stem
                    or any(
                        a.replace(" ", "") in norm_host and a.replace(" ", "") not in host
                        for a in bank.aliases
                        if a.isascii() and len(a.replace(" ", "")) >= 3
                    )
                )
            )

            max_allowed_dist = 4 if len(off_stem) >= 8 else 3
            is_plausible_typo = alias_in_host or (
                effective_sim >= 0.84 and effective_dist <= max_allowed_dist
            )
            if not is_plausible_typo:
                continue

            if (effective_sim > best_sim) or (
                effective_sim == best_sim and effective_dist < best_dist
            ):
                best_sim = effective_sim
                best_dist = effective_dist
                best_bank = bank
                best_domain = off_lower
                homoglyph_hit = used_homoglyph

    # Fallback: check SMS/text mentions of bank names when no URL host matched closely
    if best_bank is None:
        for bank in bank_list:
            if bank.bank_id == "other":
                continue
            if any(a in lowered_text for a in bank.aliases if a and len(a) >= 3):
                best_bank = bank
                best_domain = bank.official_domains[0] if bank.official_domains else ""
                best_sim = max(best_sim, 0.78)
                best_dist = min(best_dist, 4)
                break

    if best_bank is None:
        return TyposquatResult(
            closest_bank_id="none",
            closest_bank_en="None Detected",
            closest_bank_zh="未偵測到偽冒銀行",
            closest_official_domain="",
            min_edit_distance=12,
            max_similarity=0.0,
            is_exact_official_domain=False,
            has_homoglyph_swap=False,
        )

    return TyposquatResult(
        closest_bank_id=best_bank.bank_id,
        closest_bank_en=best_bank.name_en,
        closest_bank_zh=best_bank.name_zh,
        closest_official_domain=best_domain,
        min_edit_distance=min(best_dist, 20),
        max_similarity=round(best_sim, 4),
        is_exact_official_domain=exact_match,
        has_homoglyph_swap=homoglyph_hit,
    )
