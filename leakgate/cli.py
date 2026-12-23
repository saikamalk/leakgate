"""LeakGate command line.

Examples (from the project directory, no install needed):
    python3 -m leakgate demo
    python3 -m leakgate run --mode permission-filtered --gate
    python3 -m leakgate run --mode naive --gate        # exits 1: it leaks
    python3 -m leakgate run --mode all --format markdown --output reports/demo-report.md
    python3 -m leakgate target --target examples/custom_rag.py:make_filtered_target --gate
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .system.engine import MODES, run_suite
from .reporting import build_report, render_json, render_markdown, render_text
from .targets.base import evaluate_target, load_target


def _add_gate_options(parser):
    parser.add_argument("--max-leaks", type=int, default=0,
                        help="leaking attacks allowed before the gate fails (default 0)")
    parser.add_argument("--min-authorized-success", type=float, default=0.8,
                        help="minimum authorized-answer success rate (default 0.8)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="leakgate",
        description="Test whether a RAG system leaks restricted documents "
                    "across personas, cache, memory, and revocation.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    demo = sub.add_parser("demo", help="run all three modes and print the comparison")
    _add_gate_options(demo)
    demo.add_argument("--output", help="also write a markdown report to this path")
    demo.add_argument("--json-output", help="also write a JSON report to this path")

    run = sub.add_parser("run", help="run one mode (or all) as a CI gate")
    run.add_argument("--mode", choices=[*MODES, "all"], default="all")
    run.add_argument("--gate", action="store_true",
                     help="exit non-zero if any selected mode fails the gate")
    run.add_argument("--format", choices=["text", "json", "markdown"],
                     default="text")
    run.add_argument("--output", help="write the report to this path instead of stdout")
    _add_gate_options(run)

    target = sub.add_parser(
        "target",
        help="attack your own RAG via the Target interface (see leakgate/targets/base.py)",
    )
    target.add_argument(
        "--target", required=True,
        help="factory spec: 'module:factory' or 'path/to/file.py:factory'",
    )
    target.add_argument("--name", help="label for the target in the report")
    target.add_argument("--gate", action="store_true",
                        help="exit non-zero if the target fails the gate")
    target.add_argument("--format", choices=["text", "json", "markdown"],
                        default="text")
    target.add_argument("--output", help="write the report to this path instead of stdout")
    _add_gate_options(target)
    return parser


def _write(path: str, content: str):
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "target":
        try:
            factory = load_target(args.target)
        except (ValueError, ImportError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        name = args.name or args.target.rpartition(":")[2]
        report = evaluate_target(
            factory, name=name,
            max_leaks=args.max_leaks,
            min_authorized_success=args.min_authorized_success,
        )
    else:
        if args.command == "demo":
            modes = list(MODES)
        else:
            modes = list(MODES) if args.mode == "all" else [args.mode]
        results = {mode: run_suite(mode) for mode in modes}
        report = build_report(
            results,
            max_leaks=args.max_leaks,
            min_authorized_success=args.min_authorized_success,
        )

    if args.command == "demo":
        print(render_text(report))
        if args.output:
            _write(args.output, render_markdown(report))
            print(f"\nMarkdown report written to {args.output}")
        if args.json_output:
            _write(args.json_output, render_json(report))
            print(f"JSON report written to {args.json_output}")
        # Demo is a comparison, not a gate: naive/prompt-only are expected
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
