"""Synthetic load helper for the US-PERF-02 search check (plan §5.8).

    python -m tests.load_fixture 100000                 # → scratch DB tests/.load/siem_logs_load.db
    python -m tests.load_fixture 100000 --db siem_logs.db   # explicitly load the real DB
    python -m tests.load_fixture --purge --db siem_logs.db  # remove previously loaded rows

Rows are generated with the same mock Windows/Linux generator as the seed
(``src.core.seed``) over the last 7 days and tagged ``origin='load'``. Afterwards the
script times a keyword search for 192.168.1.45 exactly as the Log Explorer runs it.
"""
from __future__ import annotations

import argparse
import random
import sys
import time
from pathlib import Path

from src.core.database import Database
from src.core.models import LogQuery
from src.core.seed import generate_background_events, make_win_logon_failure

LOAD_ORIGIN = "load"
DEFAULT_DB = Path(__file__).parent / ".load" / "siem_logs_load.db"


def load(db: Database, count: int, seed: int = 4242, batch: int = 5000) -> float:
    rng = random.Random(seed)
    now = time.time()
    t0 = time.perf_counter()
    done = 0
    while done < count:
        n = min(batch, count - done)
        events = generate_background_events(rng, n, now - 7 * 86400, now - 60)
        for i in range(0, n, 200):  # sprinkle the brute-force source so the search has hits
            events.append(make_win_logon_failure(now - rng.uniform(60, 7 * 86400), "LAB-PC-04", "Windows 11",
                                                 "Administrator", "192.168.1.45"))
        for e in events:
            e.origin = LOAD_ORIGIN
        db.insert_logs(events)
        done += n
        print(f"\r  inserted {done:,}/{count:,}", end="", flush=True)
    print()
    return time.perf_counter() - t0


def purge(db: Database) -> int:
    with db.transaction() as conn:
        return conn.execute("DELETE FROM logs WHERE origin = ?", (LOAD_ORIGIN,)).rowcount


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("count", nargs="?", type=int, default=100_000)
    ap.add_argument("--db", type=Path, default=DEFAULT_DB)
    ap.add_argument("--purge", action="store_true", help="delete rows previously loaded by this script")
    args = ap.parse_args(argv)
    db = Database(args.db)
    db.migrate()
    if args.purge:
        print(f"Purged {purge(db):,} load rows from {args.db}")
        db.close_all()
        return 0
    print(f"Loading {args.count:,} synthetic rows into {args.db}")
    secs = load(db, args.count)
    total = db.count_logs()
    print(f"  done in {secs:.1f}s ({args.count / secs:,.0f} rows/s); table now holds {total:,} rows")
    for kw in ("192.168.1.45", "Administrator", "powershell"):
        page = db.search_logs(LogQuery(keyword=kw, page_size=50, ts_from=None), with_total=True)
        print(f"  search {kw!r:<16} -> {page.total:>7,} matches, first page + count in {page.elapsed_s:.3f}s")
    db.close_all()
    return 0


if __name__ == "__main__":
    sys.exit(main())
