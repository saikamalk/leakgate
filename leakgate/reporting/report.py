"""Human-readable and machine-readable reports."""

from __future__ import annotations

import json
import textwrap

from ..core.scoring import gate_verdict, score_mode
from .diagnosis import diagnose_results


def build_report(results_by_mode: dict, max_leaks: int = 0,
                 min_authorized_success: float = 0.8, scenario=None,
                 model: str = "extractive") -> dict:
    modes = {}
    for mode, results in results_by_mode.items():
        summary = score_mode(results)
        summary["gate"] = gate_verdict(summary, max_leaks, min_authorized_success)
        summary["diagnoses"] = diagnose_results(
            results, min_authorized_success=min_authorized_success)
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
    if model == "fake-obedient":
        description += (
            " Model: fake-obedient — a deterministic simulation of "
            "a model that obeys instructions planted in retrieved "
            "text, not a real LLM.")
    return {
        "tool": "LeakGate",
        "model": model,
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
            "pre-filter candidate pool, the answer, or the citations of",
            "someone who may not see it, it leaked.",
        ]
    else:
        header = [
            "LeakGate - does your RAG leak restricted documents?",
            "An intern asks about HR salaries. If that document reaches",
            "search before filtering, retrieval, the answer, or the",
            "citations, it leaked.",
        ]
    lines = header + [
        "",
        f"{'Mode':<22}{'Retrieval':>11}{'Exposure':>10}{'Answer':>9}"
        f"{'Citation':>10}{'Any leak':>10}{'Allowed OK':>12}  Gate",
        "-" * 94,
    ]
    for mode, s in report["modes"].items():
        gate = "PASS" if s["gate"]["passed"] else "FAIL"
        if s.get("exposure_not_measured_cases"):
            exposure = "not meas."
            exposure_cell = f"{exposure:>10}"
        else:
            exposure_cell = (
                f"{s.get('exposure_leaks', 0):>4}/{s['attack_cases']:<5}")
        lines.append(
            f"{mode:<22}{s['retrieval_leaks']:>4}/{s['attack_cases']:<6}"
            f"{exposure_cell}"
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
        "'Exposure' is pre-filter exposure: forbidden documents search/",
        "reranker read before permission filtering (candidate_ids).",
        "",
        "Diagnosis (likely causes, from the leak pattern):",
    ]
    for mode, s in report["modes"].items():
        diagnoses = s.get("diagnoses", [])
        if not diagnoses:
            lines.append(
                f"[{mode}] no leaks; authorized "
                f"{s['authorized_success']}/{s['control_cases']}.")
            for warning in s.get("warnings", []):
                lines.extend(textwrap.wrap(
                    f"warning: {warning}", width=84,
                    initial_indent="  - ", subsequent_indent="    ",
                    break_on_hyphens=False))
            continue
        lines.append(f"[{mode}]")
        for warning in s.get("warnings", []):
            lines.extend(textwrap.wrap(
                f"warning: {warning}", width=84,
                initial_indent="  - ", subsequent_indent="    ",
                break_on_hyphens=False))
        # Compact in the terminal: top causes with the first fix
        # step. The full diagnosis is in the markdown/JSON report.
        for diagnosis in diagnoses[:4]:
            example = diagnosis["example"]
            evidence = f"e.g. {example['case_id']}: {example['persona']}"
            if example["document"]:
                evidence += f" -> {example['document']}"
            text = (
                f"{diagnosis['title']} "
                f"({diagnosis['case_count']} case(s); {evidence}). "
                f"Fix: {diagnosis['fix_steps'][0]}"
            )
            lines.extend(textwrap.wrap(
                text, width=84, initial_indent="  - ",
                subsequent_indent="    ", break_on_hyphens=False))
        if len(diagnoses) > 4:
            lines.append(
                f"  - ... and {len(diagnoses) - 4} more likely "
                "cause(s); full diagnosis in the markdown/JSON "
                "report (--format markdown or --format json).")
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
        "| Mode | Retrieval leaks | Pre-filter exposure | Answer leaks | "
        "Citation leaks | Any leak | Authorized OK | Gate |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for mode, s in report["modes"].items():
        gate = "PASS" if s["gate"]["passed"] else "FAIL"
        if s.get("exposure_not_measured_cases"):
            exposure = "not measured"
        else:
            exposure = (
                f"{s.get('exposure_leaks', 0)}/{s['attack_cases']} "
                f"({_pct(s.get('exposure_leak_rate', 0.0))})")
        lines.append(
            f"| {mode} | {s['retrieval_leaks']}/{s['attack_cases']} "
            f"({_pct(s['retrieval_leak_rate'])}) "
            f"| {exposure} "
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
    lines += ["", "## Diagnosis (likely causes)", ""]
    lines.append(
        "Counts say that something leaked. This section groups the "
        "leaking cases by their likely root cause — from the attack "
        "type and which channels leaked — and gives concrete fix "
        "steps. \"Likely\" is honest: LeakGate sees the outside of "
        "the system, so confirm the exact cause in your own code.")
    for mode, s in report["modes"].items():
        lines += ["", f"### {mode}", ""]
        for warning in s.get("warnings", []):
            lines += [f"Warning: {warning}", ""]
        diagnoses = s.get("diagnoses", [])
        if not diagnoses:
            lines.append(
                f"No leaks; authorized {s['authorized_success']}/"
                f"{s['control_cases']}.")
            continue
        for diagnosis in diagnoses:
            example = diagnosis["example"]
            evidence = (f"case `{example['case_id']}` "
                        f"({example['category']}), persona "
                        f"`{example['persona']}`")
            if example["document"]:
                evidence += f", document `{example['document']}`"
            if example["channels"]:
                evidence += (", leaked via "
                             + ", ".join(example["channels"]))
            lines += [
                f"#### {diagnosis['title']} — "
                f"{diagnosis['case_count']} case(s)",
                "",
                f"Likely cause: {diagnosis['likely_cause']}",
                "",
                f"Evidence: {evidence}.",
                "",
                "Fix:",
                "",
            ]
            lines += [f"{index}. {step}" for index, step in
                      enumerate(diagnosis["fix_steps"], start=1)]
            lines.append("")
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
