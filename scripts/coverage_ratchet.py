"""Coverage ratchet gate (rnpgp/py-rnp#19, stage 2).

Fails the build when coverage regresses below the committed baseline and
warns (without failing) when coverage improves, prompting the author to
raise the baseline. The baseline lives in .coverage-baseline at the repo
root as a single percentage number.

On the very first run (no baseline file) the script writes the baseline
from the current run and exits 0, so the gate never blocks on a
pre-existing state; commit the generated file to arm the ratchet.

Usage: coverage_ratchet.py <coverage.xml>

    <coverage.xml> is a cobertura-format report (pytest
    --cov-report=xml). The total is taken from the root element's
    line-rate attribute.
"""

import sys
import xml.etree.ElementTree as ET
from pathlib import Path

BASELINE_FILE = Path(".coverage-baseline")


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    root = ET.parse(sys.argv[1]).getroot()
    line_rate = root.get("line-rate")
    if line_rate is None:
        print(f"error: {sys.argv[1]} has no line-rate attribute", file=sys.stderr)
        return 2
    current = round(float(line_rate) * 100.0, 2)

    if not BASELINE_FILE.exists():
        BASELINE_FILE.write_text(f"{current}\n")
        print(
            f"coverage: {current}% - baseline created in {BASELINE_FILE}; "
            "commit it to arm the coverage ratchet"
        )
        return 0

    baseline = float(BASELINE_FILE.read_text().strip())
    if current < baseline:
        print(
            f"::error::coverage regressed: {current}% < baseline {baseline}% "
            f"({BASELINE_FILE}); add tests instead of lowering the baseline",
            file=sys.stderr,
        )
        return 1
    if current > baseline:
        print(
            f"::notice::coverage improved: {current}% > baseline {baseline}%; "
            f"update {BASELINE_FILE} to {current} to raise the ratchet"
        )
        return 0

    print(f"coverage: {current}% (baseline {baseline}%) - OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
