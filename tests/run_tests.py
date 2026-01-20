import argparse
import sys
from datetime import datetime
from pathlib import Path

from test_cases import (
    VULN_TESTS,
    LEGACY_TESTS,
    NEW_VERSION_ONLY_TESTS,
    load_module,
)


def timestamp():
    return datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")


def run_tests(module_path: Path, category: str, expect_vulnerable: bool = False) -> list:
    module = load_module(str(module_path), module_path.stem + "_mod")
    workdir = Path(".tester_work") / module_path.stem / category
    workdir.mkdir(parents=True, exist_ok=True)

    if category == "vuln":
        tests = VULN_TESTS
    elif category == "legacy":
        tests = LEGACY_TESTS
    elif category == "newversion":
        tests = NEW_VERSION_ONLY_TESTS
    else:
        raise ValueError("Unknown category")

    results = []
    for name, fn in tests:
        try:
            outcome = fn(module, workdir)
            passed = outcome if not expect_vulnerable else not outcome
            # For vuln tests: outcome=True means vulnerability detected.
            # If expect_vulnerable is True (backup), then detection=True implies test should FAIL (to demonstrate vuln).
            # We invert for passed calculation accordingly.
            if category == "vuln":
                if expect_vulnerable:
                    # For backup: we expect vulnerability present (outcome True), so test considered FAILED intentionally
                    passed = False if outcome else True
                else:
                    # For patched: we expect no vulnerability (outcome False)
                    passed = not outcome
        except Exception as exc:  # noqa: BLE001
            outcome = f"exception: {exc}"
            # For legacy tests, exception means failure; for vuln tests on patched, exception is acceptable.
            if category == "vuln" and not expect_vulnerable:
                passed = True  # patched throwing is acceptable mitigation
            else:
                passed = False
        results.append({
            "timestamp": timestamp(),
            "module": str(module_path),
            "category": category,
            "test": name,
            "outcome": outcome,
            "passed": passed,
        })
    return results


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--module", required=True, help="Path to module to test")
    parser.add_argument("--category", required=True, choices=["vuln", "legacy", "newversion"])
    parser.add_argument("--expect-vulnerable", action="store_true", help="Invert vuln expectation (for backup)")
    args = parser.parse_args(argv)

    module_path = Path(args.module).resolve()
    results = run_tests(module_path, args.category, expect_vulnerable=args.expect_vulnerable)

    for r in results:
        print(f"{r['timestamp']} | {r['module']} | {r['category']} | {r['test']} | outcome={r['outcome']} | passed={r['passed']}")

    # Compute exit code
    all_passed = all(r["passed"] for r in results)
    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
