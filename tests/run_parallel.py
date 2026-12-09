"""Run the whole suite with one process per test module (US-TST-01 fast loop).

    python -m tests.run_parallel          # same tests as `python -m unittest discover -s tests`

The 60,000-record burst test alone takes ~15 s (FTS5 trigram indexing), so the serial
run is ~38 s on a typical workstation; running modules side by side keeps the wall time
near the slowest module. Every module uses its own temporary databases, so they are
independent. Exit code is non-zero if any module fails.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

TESTS = Path(__file__).parent


def _units() -> list[str]:
    """One unit per TestCase class (``tests.module.Class``), so the long burst test overlaps the rest."""
    units: list[str] = []
    for path in sorted(TESTS.glob("test_*.py")):
        classes = re.findall(r"^class (\w+Tests)\(", path.read_text(encoding="utf-8"), flags=re.M)
        units += [f"{path.stem}.{c}" for c in classes] or [path.stem]
    return units


def _run(module: str) -> tuple[str, int, float, str]:
    t0 = time.perf_counter()
    env = {**os.environ, "QT_QPA_PLATFORM": os.environ.get("QT_QPA_PLATFORM", "offscreen"),
           "PYTHONIOENCODING": "utf-8"}
    proc = subprocess.run([sys.executable, "-m", "unittest", f"tests.{module}"], cwd=TESTS.parent, env=env,
                          capture_output=True, text=True, encoding="utf-8", errors="replace")
    return module, proc.returncode, time.perf_counter() - t0, proc.stderr


def main() -> int:
    modules = _units()
    t0 = time.perf_counter()
    failed = 0
    total = 0
    with ThreadPoolExecutor(max_workers=min(len(modules), max(2, (os.cpu_count() or 2)))) as pool:
        for module, code, secs, err in pool.map(_run, modules):
            summary = next((ln for ln in reversed(err.splitlines()) if ln.startswith(("OK", "FAILED"))), "?")
            ran = next((ln for ln in reversed(err.splitlines()) if ln.startswith("Ran ")), "")
            total += int(ran.split()[1]) if ran else 0
            print(f"{'PASS' if code == 0 else 'FAIL'}  {module:<48} {secs:6.1f}s  {ran}  {summary}")
            if code != 0:
                failed += 1
                print(err[-4000:])
    print(f"\n{total} tests in {len(modules)} test classes, wall time {time.perf_counter() - t0:.1f}s - "
          + ("ALL PASSED" if not failed else f"{failed} MODULE(S) FAILED"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
