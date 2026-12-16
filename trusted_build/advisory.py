"""Ingest a trusted advisory event or periodic feed replay. No source execution here."""

import argparse
import json
import os
import sys
from pathlib import Path

from .plan import require, unique
from .remediate import Queue


def reconcile(queue, batch):
    require(
        set(batch) == {"version", "advisories"}
        and batch["version"] == 1
        and isinstance(batch["advisories"], list),
        "Unknown advisory feed",
    )
    result = set()
    for event in batch["advisories"]:
        require(
            isinstance(event, dict)
            and {"kind", "finding", "affected"}
            <= event.keys()
            <= {"kind", "finding", "affected", "replacement", "major"},
            "Invalid advisory",
        )
        result.update(queue.observe(**event))
    return [
        {"job": queue.work(key), "status": queue.status(key)} for key in sorted(result)
    ]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    require(
        args.database.is_file() and not args.database.is_symlink(),
        "Expected an existing protected release index",
    )
    queue = Queue(args.database)
    try:
        print(
            json.dumps(
                reconcile(queue, json.load(sys.stdin, object_pairs_hook=unique)),
                indent=2,
            )
        )
    finally:
        queue.close()
