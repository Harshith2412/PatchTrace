"""PatchTrace local command line interface."""

import argparse
import json
import logging
import sqlite3
import sys
from pathlib import Path

from .core import assess, compare, load_cases, patch_check, verify_container
from .lab import Evidence, benchmark, experiment

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=Path("out/evidence.sqlite"))
    sub = parser.add_subparsers(dest="action", required=True)
    assessment = sub.add_parser("assess")
    assessment.add_argument("advisory")
    assessment.add_argument("version")
    assessment.add_argument("--backend", choices=["mbedtls", "openssl", "other"])
    for action in ("demo", "benchmark"):
        runner = sub.add_parser(action)
        runner.add_argument("--simulate-deployment", action="store_true")
        if action == "benchmark":
            runner.add_argument("--runs", type=int, default=3)
    report = sub.add_parser("report")
    report.add_argument("--format", choices=["json", "markdown"], default="markdown")
    sbom = sub.add_parser("compare-sbom")
    sbom.add_argument("before", type=Path)
    sbom.add_argument("after", type=Path)
    verify = sub.add_parser("verify-container")
    verify.add_argument("container")
    verify.add_argument("image_id")
    patch = sub.add_parser("check-patch")
    patch.add_argument("repository", type=Path)
    patch.add_argument("patch", type=Path)
    patch.add_argument("sha256")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    try:
        return dispatch(args)
    except (KeyError, ValueError, RuntimeError, OSError, sqlite3.Error) as error:
        logging.error(json.dumps({"event": "command_failed", "error": str(error)}))
        return 1


def dispatch(args):
    if args.action == "compare-sbom":
        print(json.dumps(compare(args.before, args.after), indent=2))
        return 0
    if args.action == "verify-container":
        report = verify_container(args.container, args.image_id)
        print(json.dumps(report, indent=2))
        return int(not report["verified"])
    if args.action == "check-patch":
        report = patch_check(args.repository, args.patch, args.sha256)
        print(json.dumps(report, indent=2))
        return int(report["applicability"]["exit_code"] != 0)
    if args.action == "assess":
        case = load_cases(ROOT / "cases")[args.advisory]
        print(json.dumps({"case": case, "assessment": assess(case, args.version, args.backend),
                          "remediation": "unknown"}, indent=2))
        return 0

    if args.action == "report" and not args.db.is_file():
        raise ValueError("evidence database does not exist")
    args.db.parent.mkdir(parents=True, exist_ok=True)
    store = Evidence(args.db)
    if args.action == "report":
        runs = store.export()
        if args.format == "json":
            print(json.dumps({"summary": benchmark(runs), "runs": runs}, indent=2))
        else:
            print("# PatchTrace remediation evidence\n")
            print("Public CVE remediation: unknown. Deployment results describe simulations.\n")
            for key, value in benchmark(runs).items():
                print(f"- {key.replace('_', ' ').capitalize()}: {value}")
            print("\n## Investigation records\n")
            for run in runs:
                print(f"- {run['id']} ({run['timestamp']}): {run['status']}")
        return 0

    cases = load_cases(ROOT / "cases")
    count = getattr(args, "runs", 1)
    if not 1 <= count <= 100:
        raise ValueError("runs must be between 1 and 100")
    outcomes = [experiment(store, cases, ROOT, args.simulate_deployment) for _ in range(count)]
    return int(not all(outcomes))


if __name__ == "__main__":
    sys.exit(main())
