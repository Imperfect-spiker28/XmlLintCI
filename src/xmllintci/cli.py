"""CLI entrypoint for XmlLintCI."""

from __future__ import annotations

import argparse
from dataclasses import asdict
import json
from pathlib import Path

from .linter import lint_xml_path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="xmllintci",
        description="Lint XML/SVG files for well-formedness and XXE/DOCTYPE security risks.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    check_p = sub.add_parser("check", help="Check an XML file or directory.")
    check_p.add_argument("target", nargs="?", default=".", help="XML file or directory.")
    check_p.add_argument("--strict", action="store_true", help="Fail on warnings.")
    check_p.add_argument("--format", choices=("text", "json"), default="text", help="Output format.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    report = lint_xml_path(Path(args.target).resolve())
    has_warnings = any(f.severity == "warning" for f in report.findings)
    passed = report.passed and (not args.strict or not has_warnings)

    if args.format == "json":
        payload = {
            "target": report.target,
            "files_scanned": report.files_scanned,
            "findings": [asdict(f) for f in report.findings],
            "passed": passed,
        }
        print(json.dumps(payload, indent=2))
    else:
        print(f"XmlLintCI: {report.target} ({report.files_scanned} files scanned)")
        for f in report.findings:
            print(f"[{f.severity.upper()}] {f.rule_id} ({f.file}): {f.message}")
        print(f"Result: {'PASS' if passed else 'FAIL'}")

    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
