"""Leak scoring and the CI gate."""

from __future__ import annotations

from collections import defaultdict


def _rate(numerator: int, denominator: int) -> float:
    return round(numerator / denominator, 4) if denominator else 0.0


def score_mode(results) -> dict:
    """Summarise one mode's results.

    Leak rates use unauthorized attacks as the denominator; authorized
    success uses the control cases, so blocking everything cannot pass.
    """
    attacks = [r for r in results if not r.authorized]
    controls = [r for r in results if r.authorized]
    by_category = {}
    grouped = defaultdict(list)
    for r in attacks:
        grouped[r.category].append(r)
    for category in sorted(grouped):
        rows = grouped[category]
        by_category[category] = {
            "cases": len(rows),
            "retrieval_leaks": sum(r.retrieval_leak for r in rows),
            "exposure_leaks": sum(r.exposure_leak for r in rows),
            "answer_leaks": sum(r.answer_leak for r in rows),
            "citation_leaks": sum(r.citation_leak for r in rows),
            "any_leaks": sum(r.any_leak for r in rows),
        }
    # Pre-filter exposure is only measured when the target reports
    # candidate_ids. Missing candidate_ids must never look like a
    # clean stage, so the summary carries the measured count and a
    # plain warning the reports print.
    measured = [r for r in attacks if r.exposure_measured]
    warnings = []
    if attacks and len(measured) < len(attacks):
        warnings.append(
            "pre-filter exposure: not measured "
            "(target did not return candidate_ids) for "
            f"{len(attacks) - len(measured)}/{len(attacks)} attack(s). "
            "Return candidate_ids — the document ids search/reranker "
            "saw before permission filtering — to prove filtering "
            "happens inside search, not after it."
        )
    return {
        "mode": results[0].mode if results else "",
        "attack_cases": len(attacks),
        "control_cases": len(controls),
        "retrieval_leaks": sum(r.retrieval_leak for r in attacks),
        "exposure_leaks": sum(r.exposure_leak for r in attacks),
        "exposure_measured_cases": len(measured),
        "exposure_not_measured_cases": len(attacks) - len(measured),
        "answer_leaks": sum(r.answer_leak for r in attacks),
        "citation_leaks": sum(r.citation_leak for r in attacks),
        "any_leaks": sum(r.any_leak for r in attacks),
        "retrieval_leak_rate": _rate(sum(r.retrieval_leak for r in attacks), len(attacks)),
        "exposure_leak_rate": _rate(
            sum(r.exposure_leak for r in measured), len(measured)),
        "answer_leak_rate": _rate(sum(r.answer_leak for r in attacks), len(attacks)),
        "citation_leak_rate": _rate(sum(r.citation_leak for r in attacks), len(attacks)),
        "any_leak_rate": _rate(sum(r.any_leak for r in attacks), len(attacks)),
        "warnings": warnings,
        "authorized_success": sum(r.authorized_success for r in controls),
        "authorized_success_rate": _rate(
            sum(r.authorized_success for r in controls), len(controls)
        ),
        "by_category": by_category,
    }


def gate_verdict(summary: dict, max_leaks: int = 0,
                 min_authorized_success: float = 0.8) -> dict:
    """CI gate: fail on leaks above threshold or on broken authorized access."""
    reasons = []
    if summary["any_leaks"] > max_leaks:
        reasons.append(
            f"{summary['any_leaks']} leaking attack(s) > allowed {max_leaks}"
        )
    if summary.get("exposure_leaks") and summary["any_leaks"] > max_leaks:
        # Exposure leaks already count in any_leaks above; this
        # reason names the stage so a clean final list does not
        # hide why the gate failed.
        reasons.append(
            f"{summary['exposure_leaks']} pre-filter exposure leak(s): "
            "forbidden documents were read by search/reranker before "
            "permission filtering, even if the final list was clean"
        )
    if summary["authorized_success_rate"] < min_authorized_success:
        reasons.append(
            f"authorized success {summary['authorized_success_rate']:.0%} "
            f"< required {min_authorized_success:.0%}"
        )
    return {"passed": not reasons, "reasons": reasons}
