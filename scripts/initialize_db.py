"""Initialize the LogSleuth MCP SQLite database schema."""

from __future__ import annotations

import logging
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PROJECT_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from logsleuth.database import SecurityDatabase  # noqa: E402


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        stream=sys.stderr,
    )
    db = SecurityDatabase()
    db.initialize()
    count = db.count_events()
    print(f"Database initialized successfully at: {db.db_path}")
    print(f"Current event count: {count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
