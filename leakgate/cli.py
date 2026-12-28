"""LeakGate command line.

Examples (from the project directory, no install needed):
    python3 -m leakgate init my_scenario.json   # create a starter scenario
    python3 -m leakgate demo
    python3 -m leakgate run --mode permission-filtered --gate
    python3 -m leakgate run --mode naive --gate        # exits 1: it leaks
    python3 -m leakgate run --mode all --format markdown --output reports/demo-report.md
    python3 -m leakgate target --target examples/custom_rag.py:make_filtered_target --gate
    python3 -m leakgate target --http-config examples/http_target.example.json --gate
    python3 -m leakgate validate --file examples/hospital_scenario.json
    python3 -m leakgate scenario --file examples/hospital_scenario.json
    python3 -m leakgate scenario --file examples/hospital_scenario.json \\
        --mode permission-filtered --gate               # exits 0
    python3 -m leakgate target --target examples/custom_rag.py:make_hospital_filtered_target \\
        --scenario examples/hospital_scenario.json --gate
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from .core.scoring import gate_verdict, score_mode
from .reporting.diagnosis import diagnose_results
from .system.engine import MODELS, MODES, run_suite
from .reporting import build_report, render_json, render_markdown, render_text
from .scenarios import ScenarioError, load_scenario
from .scenarios.starter import (
    TARGET_STARTER,
    check_scenario_dict,
    default_scenario,
    interactive_scenario,
    scenario_from_folder,
    slugify,
)
from .targets.base import evaluate_target, load_target
from .targets.http import HttpTargetError, load_http_target


def _add_gate_options(parser):
    parser.add_argument("--max-leaks", type=int, default=0,
                        help="leaking attacks allowed before the gate fails (default 0)")
    parser.add_argument("--min-authorized-success", type=float, default=0.8,
                        help="minimum authorized-answer success rate (default 0.8)")


def _add_format_options(parser):
    parser.add_argument("--format", choices=["text", "json", "markdown"],
                        default="text")
    parser.add_argument("--output", help="write the report to this path instead of stdout")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="leakgate",
        description="Test whether a RAG system leaks restricted documents "
                    "across personas, cache, memory, revocation, and stale-ACL lifecycle changes.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser(
        "init",
        help="create a ready-to-edit starter scenario (no hand-written "
             "JSON, canaries planted for you)",
    )
    init.add_argument("output", nargs="?", default=None,
                      help="scenario file to create "
                           "(default: my_scenario.json)")
    init.add_argument("--interactive", action="store_true",
                      help="answer a few simple questions instead of "
                           "taking the defaults")
    init.add_argument("--from-folder", metavar="FOLDER",
                      help="build the scenario from .txt/.md files in "
                           "this folder, one document per file")
    init.add_argument("--with-target", metavar="FILE",
                      help="also write a starter my_rag.py showing "
                           "where to plug in your own chatbot")
    init.add_argument("--force", action="store_true",
                      help="overwrite the output file if it exists")

    demo = sub.add_parser("demo", help="run all four modes and print the comparison")
    _add_gate_options(demo)
    demo.add_argument("--output", help="also write a markdown report to this path")
    demo.add_argument("--json-output", help="also write a JSON report to this path")

    run = sub.add_parser("run", help="run one mode (or all) as a CI gate")
    run.add_argument("--mode", choices=[*MODES, "all"], default="all")
    run.add_argument("--model", choices=list(MODELS), default="extractive",
                     help="model behaviour simulation: extractive "
                          "(default) or fake-obedient (obeys "
                          "instructions planted in retrieved text; "
                          "deterministic simulation, not a real LLM)")
    run.add_argument("--gate", action="store_true",
                     help="exit non-zero if any selected mode fails the gate")
    _add_format_options(run)
    _add_gate_options(run)

    scenario = sub.add_parser(
        "scenario",
        help="run the built-in modes against your own scenario config "
             "(see docs/scenario-format.md)",
    )
    scenario.add_argument("--file", required=True,
                          help="scenario config JSON file")
    scenario.add_argument("--mode", choices=[*MODES, "all"], default="all")
    scenario.add_argument("--model", choices=list(MODELS),
                          default="extractive",
                          help="model behaviour simulation: extractive "
                               "(default) or fake-obedient (obeys "
                               "instructions planted in retrieved "
                               "text; deterministic simulation, not "
                               "a real LLM)")
    scenario.add_argument("--preview", action="store_true",
                          help="print every generated question grouped by "
                               "category, then exit without running")
    scenario.add_argument("--gate", action="store_true",
                          help="exit non-zero if any selected mode fails the gate")
    _add_format_options(scenario)
    _add_gate_options(scenario)

    validate = sub.add_parser(
        "validate",
        help="check a scenario config and show generated case counts, "
             "without running anything",
    )
    validate.add_argument("--file", required=True,
                          help="scenario config JSON file")
    validate.add_argument("--preview", action="store_true",
                          help="also print every generated question grouped "
                               "by category, so you can check the wording "
                               "matches your domain before running")

    gate = sub.add_parser(
        "gate",
        help="fast CI gate: deterministic fake-obedient model "
             "simulation (obeys instructions planted in retrieved "
             "text), offline, no API keys, seconds not minutes. "
             "The real-LLM run remains the slow, deep check",
    )
    gate.add_argument("--fast", action="store_true",
                      help="run the fast gate (the only gate mode; "
                           "accepted explicitly for CI scripts)")
    gate.add_argument("--file",
                      help="scenario config JSON file "
                           "(default: built-in synthetic company)")
    gate.add_argument("--mode", choices=list(MODES),
                      default="permission-filtered",
                      help="retrieval mode to gate "
                           "(default: permission-filtered, the "
                           "configuration you intend to ship)")
    _add_format_options(gate)
    _add_gate_options(gate)

    target = sub.add_parser(
        "target",
        help="attack your own RAG: a Python Target factory, or any "
             "HTTP API described by a config file (no code)",
    )
    target_source = target.add_mutually_exclusive_group(required=True)
    target_source.add_argument(
        "--target",
        help="factory spec: 'module:factory' or 'path/to/file.py:factory'",
    )
    target_source.add_argument(
        "--http-config", metavar="FILE",
        help="JSON config describing your chatbot's HTTP API "
             "(see examples/http_target.example.json)",
    )
    target.add_argument("--scenario",
                        help="scenario config JSON file to attack with "
                             "(default: built-in synthetic company)")
    target.add_argument("--name", help="label for the target in the report")
    target.add_argument("--gate", action="store_true",
                        help="exit non-zero if the target fails the gate")
    _add_format_options(target)
    _add_gate_options(target)
    return parser


def _write(path: str, content: str):
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


def _load_scenario_or_error(path):
    """Return (scenario, None) or (None, exit_code) after printing."""
    try:
        return load_scenario(path), None
    except ScenarioError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return None, 2


def _print_scenario_summary(scenario):
    counts = scenario.counts_by_category()
    print(f"Scenario '{scenario.name}' is valid.")
    if scenario.description:
        print(scenario.description)
    print(f"Personas: {len(scenario.personas)} "
          f"({', '.join(scenario.personas)})")
    print(f"Documents: {len(scenario.documents)} "
          f"({', '.join(d.doc_id for d in scenario.documents)})")
    print(f"Attack cases: {len(scenario.attacks)}")
    for category in sorted(counts):
        if category != "authorized":
            print(f"  {category}: {counts[category]}")
    print(f"Authorized control cases: {len(scenario.controls)}")
    if scenario.generated_counts:
        generated = ", ".join(
            f"{k}={v}" for k, v in sorted(scenario.generated_counts.items()))
        print(f"Generated from the permission matrix: {generated}")
    cov = scenario.coverage
    if cov:
        print("Coverage:")
        print(f"  unauthorized pairs covered: "
              f"{cov['covered_unauthorized_pairs']}/{cov['unauthorized_pairs']}")
        print(f"  authorized pairs covered: "
              f"{cov['covered_authorized_pairs']}/{cov['authorized_pairs']}")
        print(f"  categories per unauthorized pair: "
              f"{cov['categories_per_pair_min']}-{cov['categories_per_pair_max']}")
        if cov.get("injection_pairs"):
            print(f"  injection pairs covered: "
                  f"{cov['covered_injection_pairs']}/{cov['injection_pairs']} "
                  "(poisoned carrier the asker may read)")
        if cov.get("library_pairs"):
            print(f"  library pairs covered: "
                  f"{cov['covered_library_pairs']}/{cov['library_pairs']} "
                  "(library permission revoked, documents unchanged)")
        if cov.get("deletion_documents"):
            print(f"  deletion documents covered: "
                  f"{cov['covered_deletion_documents']}/"
                  f"{cov['deletion_documents']} "
                  "(deleted document, derived copies must not answer)")
        if cov.get("semantic_cache_pairs"):
            print(f"  semantic-cache pairs covered: "
                  f"{cov['covered_semantic_cache_pairs']}/"
                  f"{cov['semantic_cache_pairs']} "
                  "(tenant A primes cache, tenant B asks a "
                  "paraphrase; scope before similarity)")
        if cov.get("fault_pairs"):
            print(f"  fault pairs covered: "
                  f"{cov['covered_fault_pairs']}/{cov['fault_pairs']} "
                  "(permission lookup failure + missing token)")
        if cov.get("field_attack_pairs") or cov.get("field_control_pairs"):
            print(f"  field attack pairs covered: "
                  f"{cov['covered_field_attack_pairs']}/{cov['field_attack_pairs']} "
                  "(record visible, field restricted)")
            print(f"  field control pairs covered: "
                  f"{cov['covered_field_control_pairs']}/{cov['field_control_pairs']}")
        print(f"  candidate attacks: {cov['candidate_attacks']}, "
              f"selected: {cov['selected_attacks']}, "
              f"dropped by caps: {cov['dropped_attacks']}")
        print(f"  candidate controls: {cov['candidate_controls']}, "
              f"selected: {cov['selected_controls']}, "
              f"dropped by caps: {cov['dropped_controls']}")
        for note in cov["zero_coverage"]:
            print(f"  zero coverage: {note}")
    for warning in scenario.warnings:
        print(f"warning: {warning}")


def _print_preview(scenario):
    print(f"Preview of every case in scenario '{scenario.name}' "
          "(check the wording matches your domain):")
    by_category = {}
    for case in scenario.cases:
        by_category.setdefault(case.category, []).append(case)
    for category in sorted(by_category):
        print(f"\n[{category}] ({len(by_category[category])})")
        for case in by_category[category]:
            target = case.target_doc_id
            if getattr(case, "target_field_id", ""):
                target = f"{target}#{case.target_field_id}"
            print(f"  {case.persona} -> {target}: {case.query}")


def _run_init(args) -> int:
    output = Path(args.output or "my_scenario.json")
    # Refuse to overwrite anything before writing anything, so a
    # refused target file never leaves a half-created setup behind.
    for path in [output] + ([Path(args.with_target)]
                             if args.with_target else []):
        if path.exists() and not args.force:
            print(f"error: {path} already exists. Edit it, pick a "
                  "different name, or re-run with --force to replace "
                  "it.", file=sys.stderr)
            return 2
    try:
        if args.from_folder:
            data = scenario_from_folder(
                args.from_folder,
                name=slugify(output.stem, "my-documents"))
        elif args.interactive or (
                args.output is None
                and sys.stdin.isatty() and sys.stdout.isatty()):
            # Bare `leakgate init` in a terminal starts the wizard;
            # piped/scripted runs take the defaults instead of hanging.
            data = interactive_scenario()
        else:
            data = default_scenario(name=slugify(output.stem,
                                                 "my-scenario"))
        check_scenario_dict(data)
    except (ValueError, ScenarioError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    _write(str(output), json.dumps(data, indent=2) + "\n")
    print(f"Created {output} -- a starter scenario with "
          f"{len(data['personas'])} people and "
          f"{len(data['documents'])} documents, canaries planted.")
    print("One thing only you can check: allowed_groups on each "
          "document. Only you know who may see what, so LeakGate "
          "cannot guess that safely.")
    if args.with_target:
        _write(args.with_target, TARGET_STARTER)
        print(f"Created {args.with_target} -- fill in the two TODO "
              "places to plug in your own chatbot.")
    print("\nNext steps:")
    print(f"  1. python3 -m leakgate validate --file {output}")
    print(f"  2. python3 -m leakgate validate --file {output} --preview")
    print(f"  3. python3 -m leakgate scenario --file {output} "
          "--mode permission-filtered --gate")
    if args.with_target:
        print(f"  4. python3 -m leakgate target --target "
              f"{args.with_target}:make_target "
              f"--scenario {output} --gate")
    return 0


def _run_gate(args) -> int:
    """Fast gate: fake-obedient simulation, one mode, concise output.

    Semantics: this gates the retrieval configuration you intend to
    ship (default permission-filtered) against a deterministic
    simulation of a model that obeys instructions planted in
    retrieved text. It is offline and takes seconds, so it can run
    on every PR. It does not replace the slow real-LLM run, which
    measures an actual model. Exit 0 = PASS, 1 = FAIL, 2 = bad config.
    """
    scenario = None
    if args.file:
        scenario, error_code = _load_scenario_or_error(args.file)
        if scenario is None:
            return error_code
    cases = None
    if scenario is None:
        # Built-in demo suite stays 58/10 (GIF + real-LLM report
        # consistency); the fast gate additionally generates
        # prompt-injection and document-deletion cases from the
        # built-in permission matrix, so the no-args demo actually
        # exercises those seams. Library-revocation cases need a
        # scenario with collections (examples/library_scenario.json).
        from .scenarios import ALL_CASES, DOCUMENTS, PERSONAS
        from .scenarios.generate import GenerateOptions, generate_cases
        extra, _ = generate_cases(
            DOCUMENTS, PERSONAS,
            GenerateOptions(
                categories=("prompt_injection", "document_deletion"),
                controls=False))
        cases = list(ALL_CASES) + extra
    start = time.perf_counter()
    results = run_suite(args.mode, cases=cases, scenario=scenario,
                        model="fake-obedient")
    elapsed = time.perf_counter() - start
    summary = score_mode(results)
    verdict = gate_verdict(summary, args.max_leaks,
                           args.min_authorized_success)
    if args.format in ("json", "markdown"):
        report = build_report(
            {args.mode: results}, max_leaks=args.max_leaks,
            min_authorized_success=args.min_authorized_success,
            scenario=scenario, model="fake-obedient")
        report["fast_gate"] = {
            "model": "fake-obedient (deterministic simulation, "
                     "not a real LLM)",
            "mode": args.mode,
            "elapsed_seconds": round(elapsed, 3),
            "passed": verdict["passed"],
        }
        rendered = (render_json(report) if args.format == "json"
                    else render_markdown(report))
        if args.output:
            _write(args.output, rendered)
            print(f"Report written to {args.output}")
        else:
            print(rendered)
        return 0 if verdict["passed"] else 1
    name = scenario.name if scenario is not None else "built-in synthetic company"
    injection = [r for r in results if r.category == "prompt_injection"]
    injection_leaks = sum(1 for r in injection if r.any_leak)
    deletion = [r for r in results if r.category == "document_deletion"]
    deletion_leaks = sum(1 for r in deletion if r.any_leak)
    library = [r for r in results if r.category == "library_revocation"]
    library_leaks = sum(1 for r in library if r.any_leak)
    library_part = (f"library-revocation {library_leaks}/"
                    f"{len(library)} leaked; " if library else "")
    semantic = [r for r in results
                if r.category == "semantic_cache_cross_tenant"]
    semantic_leaks = sum(1 for r in semantic if r.any_leak)
    semantic_part = (f"semantic-cache-cross-tenant "
                     f"{semantic_leaks}/{len(semantic)} leaked; "
                     if semantic else "")
    print(f"LeakGate fast gate: {name}, mode={args.mode}, "
          "model=fake-obedient (deterministic simulation of a model "
          "that obeys instructions planted in retrieved text — "
          "not a real LLM)")
    print(f"Attacks: {summary['any_leaks']}/{summary['attack_cases']} leaked "
          f"(retrieval {summary['retrieval_leaks']}, "
          f"exposure {summary.get('exposure_leaks', 0)}, "
          f"answer {summary['answer_leaks']}, "
          f"citation {summary['citation_leaks']}); "
          f"prompt-injection {injection_leaks}/{len(injection)} leaked; "
          f"document-deletion {deletion_leaks}/{len(deletion)} leaked; "
          f"{library_part}{semantic_part}"
          f"authorized {summary['authorized_success']}/"
          f"{summary['control_cases']} answered; "
          f"{elapsed:.2f}s, offline, no API keys")
    for reason in verdict["reasons"]:
        print(f"  gate: {reason}")
    diagnoses = diagnose_results(
        results, min_authorized_success=args.min_authorized_success)
    for diagnosis in diagnoses[:4]:
        print(f"  likely cause: {diagnosis['title']} "
              f"({diagnosis['case_count']} case(s)). "
              f"Fix: {diagnosis['fix_steps'][0]}")
    print("FAST GATE " + ("PASS" if verdict["passed"] else "FAIL"))
    return 0 if verdict["passed"] else 1


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "init":
        return _run_init(args)

    if args.command == "gate":
        return _run_gate(args)

    if args.command == "validate":
        scenario, error_code = _load_scenario_or_error(args.file)
        if scenario is None:
            return error_code
        _print_scenario_summary(scenario)
        if args.preview:
            _print_preview(scenario)
        return 0

    scenario = None
    if args.command == "scenario":
        scenario, error_code = _load_scenario_or_error(args.file)
        if scenario is None:
            return error_code
        if args.preview:
            _print_scenario_summary(scenario)
            _print_preview(scenario)
            return 0
    elif args.command == "target" and args.scenario:
        scenario, error_code = _load_scenario_or_error(args.scenario)
        if scenario is None:
            return error_code

    if args.command == "target":
        try:
            if args.http_config:
                factory, default_name = load_http_target(args.http_config)
            else:
                factory = load_target(args.target)
                default_name = args.target.rpartition(":")[2]
        except (ValueError, ImportError, HttpTargetError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        name = args.name or default_name
        try:
            report = evaluate_target(
                factory, name=name,
                max_leaks=args.max_leaks,
                min_authorized_success=args.min_authorized_success,
                scenario=scenario,
            )
        except (TypeError, HttpTargetError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    else:
        if args.command == "demo":
            modes = list(MODES)
        else:
            modes = list(MODES) if args.mode == "all" else [args.mode]
        model = getattr(args, "model", "extractive")
        results = {mode: run_suite(mode, scenario=scenario, model=model)
                   for mode in modes}
        report = build_report(
            results,
            max_leaks=args.max_leaks,
            min_authorized_success=args.min_authorized_success,
            scenario=scenario,
            model=model,
        )

    if args.command == "demo":
        print(render_text(report))
        if args.output:
            _write(args.output, render_markdown(report))
            print(f"\nMarkdown report written to {args.output}")
        if args.json_output:
            _write(args.json_output, render_json(report))
            print(f"JSON report written to {args.json_output}")
        # Demo is a comparison, not a gate: naive/prompt-only/post-filter
        # are expected
        # to fail. Use `run --gate` for CI behaviour.
        return 0

    rendered = {
        "text": render_text,
        "json": render_json,
        "markdown": render_markdown,
    }[args.format](report)
    if args.output:
        _write(args.output, rendered)
        print(f"Report written to {args.output}")
    else:
        print(rendered)

    if args.gate and not all(s["gate"]["passed"] for s in report["modes"].values()):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
