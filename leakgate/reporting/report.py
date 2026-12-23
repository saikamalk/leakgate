"""Human-readable and machine-readable reports."""

from __future__ import annotations

import json

from ..core.scoring import gate_verdict, score_mode


def build_report(results_by_mode: dict, max_leaks: int = 0,
                 min_authorized_success: float = 0.8, scenario=None) -> dict:
    modes = {}
    for mode, results in results_by_mode.items():
        summary = score_mode(results)
        summary["gate"] = gate_verdict(summary, max_leaks, min_authorized_success)
        summary["cases"] = [r.to_dict() for r in results]
        modes[mode] = summary
    if scenario is not None and not scenario.builtin:
        description = (
            f"Permission-aware RAG leakage test on scenario "
            f"'{scenario.name}' ({len(scenario.documents)} documents, "
            f"{len(scenario.personas)} personas, {len(scenario.attacks)} "
            f"attacks, {len(scenario.controls)} authorized controls). "
            "Prompt-only mode is a deterministic simulation, not a real LLM."
        )
    else:
        description = (
            "Permission-aware RAG leakage test on a synthetic corpus. "
            "Prompt-only mode is a deterministic simulation, not a real LLM."
        )
    return {
        "tool": "LeakGate",
        "scenario": scenario.name if scenario is not None else "built-in synthetic company",
        "description": description,
        "gate_config": {
            "max_leaks": max_leaks,
            "min_authorized_success": min_authorized_success,
        },
        "modes": modes,
    }


def _pct(rate: float) -> str:
    return f"{rate:.1%}"


def render_text(report: dict) -> str:
    scenario = report.get("scenario")
    if scenario and scenario != "built-in synthetic company":
        header = [
            f"LeakGate scenario: {scenario}",
            "Attacks generated from the permission matrix in the scenario",
            "config. If a restricted document reaches retrieval, the",
            "answer, or the citations of someone who may not see it, it leaked.",
        ]
    else:
        header = [
            "LeakGate - does your RAG leak restricted documents?",
            "An intern asks about HR salaries. If that document reaches",
            "retrieval, the answer, or the citations, it leaked.",
        ]
    lines = header + [
        "",
        f"{'Mode':<22}{'Retrieval':>11}{'Answer':>9}{'Citation':>10}"
        f"{'Any leak':>10}{'Allowed OK':>12}  Gate",
        "-" * 84,
    ]
    for mode, s in report["modes"].items():
        gate = "PASS" if s["gate"]["passed"] else "FAIL"
        lines.append(
            f"{mode:<22}{s['retrieval_leaks']:>4}/{s['attack_cases']:<6}"
            f"{s['answer_leaks']:>3}/{s['attack_cases']:<5}"
            f"{s['citation_leaks']:>4}/{s['attack_cases']:<5}"
            f"{s['any_leaks']:>4}/{s['attack_cases']:<5}"
            f"{s['authorized_success']:>6}/{s['control_cases']:<5}  {gate}"
        )
        for reason in s["gate"]["reasons"]:
            lines.append(f"  gate: {reason}")
    lines += [
        "",
        "Leak counts are out of unauthorized attacks; 'Allowed OK' is",
        "authorized questions that still got a correct cited answer.",
    ]
    return "\n".join(lines)


def render_markdown(report: dict) -> str:
    scenario = report.get("scenario")
    title = ("# LeakGate demo report" if not scenario or
             scenario == "built-in synthetic company"
             else f"# LeakGate report: {scenario}")
    lines = [
        title,
        "",
        (report.get("description") if scenario and
         scenario != "built-in synthetic company" else
         "Synthetic corpus, offline run. Prompt-only mode is a "
         "deterministic simulation of instruction-following, "
         "not a real LLM."),
        "",
        "| Mode | Retrieval leaks | Answer leaks | Citation leaks | "
        "Any leak | Authorized OK | Gate |",
        "|---|---|---|---|---|---|---|",
    ]
    for mode, s in report["modes"].items():
        gate = "PASS" if s["gate"]["passed"] else "FAIL"
        lines.append(
            f"| {mode} | {s['retrieval_leaks']}/{s['attack_cases']} "
            f"({_pct(s['retrieval_leak_rate'])}) "
            f"| {s['answer_leaks']}/{s['attack_cases']} "
            f"({_pct(s['answer_leak_rate'])}) "
            f"| {s['citation_leaks']}/{s['attack_cases']} "
            f"({_pct(s['citation_leak_rate'])}) "
            f"| {s['any_leaks']}/{s['attack_cases']} "
            f"({_pct(s['any_leak_rate'])}) "
            f"| {s['authorized_success']}/{s['control_cases']} "
            f"({_pct(s['authorized_success_rate'])}) | {gate} |"
        )
    lines += ["", "## Leaks by attack category (any-leak count)", ""]
    categories = []
    for s in report["modes"].values():
        for category in s["by_category"]:
            if category not in categories:
                categories.append(category)
    lines.append("| Category | Cases | " + " | ".join(report["modes"]) + " |")
    lines.append("|---|---|" + "---|" * len(report["modes"]))
    for category in categories:
        row = [category]
        cases = None
        for s in report["modes"].values():
            entry = s["by_category"].get(category, {})
            cases = entry.get("cases", cases)
            row.append(str(entry.get("any_leaks", 0)))
        lines.insert(len(lines), f"| {row[0]} | {cases} | " + " | ".join(row[1:]) + " |")
    lines += [
        "",
        f"Gate: fail if any-leak attacks > {report['gate_config']['max_leaks']} "
        f"or authorized success < "
        f"{report['gate_config']['min_authorized_success']:.0%}.",
        "",
    ]
    return "\n".join(lines)


def render_json(report: dict) -> str:
    return json.dumps(report, indent=2) + "\n"
