"""Seed the LogSleuth MCP SQLite database with simulated security events.

Usage:
    uv run python scripts/seed_data.py           # Idempotent: seeds only if empty
    uv run python scripts/seed_data.py --reset   # Clears existing rows and re-seeds
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PROJECT_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from logsleuth.database import SecurityDatabase  # noqa: E402
from logsleuth.log_parser import load_events_from_file  # noqa: E402
from logsleuth.models import DEFAULT_SAMPLE_DATA_PATH  # noqa: E402


def seed_database(
    db: SecurityDatabase | None = None,
    sample_path: Path = DEFAULT_SAMPLE_DATA_PATH,
    *,
    reset: bool = False,
) -> int:
    database = db or SecurityDatabase()
    database.initialize()

    if reset:
        removed = database.clear_events()
        logging.getLogger("logsleuth.seed").info("Cleared %d existing event(s).", removed)
    else:
        existing = database.count_events()
        if existing > 0:
            logging.getLogger("logsleuth.seed").info(
                "Database already contains %d event(s); skipping seed (use --reset to reload).",
                existing,
            )
            return 0

    events = load_events_from_file(sample_path, default_source="simulated_seed")
    inserted = database.insert_events(events)
    return inserted


def main() -> int:
    parser = argparse.ArgumentParser(description="Seed LogSleuth MCP SQLite database.")
    parser.add_argument(
        "--reset",
        action="store_true",
        help="Clear existing events before loading sample_logs.json.",
    )
    parser.add_argument(
        "--data-file",
        type=Path,
        default=DEFAULT_SAMPLE_DATA_PATH,
        help="Path to the JSON/JSONL/CSV sample log file.",
    )
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        stream=sys.stderr,
    )

    db = SecurityDatabase()
    inserted = seed_database(db, sample_path=args.data_file, reset=args.reset)
    total = db.count_events()
    print(f"Database path: {db.db_path}")
    print(f"Inserted events: {inserted}")
    print(f"Total events in database: {total}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
