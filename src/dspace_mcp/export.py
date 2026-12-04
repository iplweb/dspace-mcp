# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 IPLweb Michał Pasternak
"""Export the audit log of writes: dspace-mcp-history [--format jsonl|csv] [--since DATE] [--item UUID].

In the container: docker compose exec mcp dspace-mcp-history --since 2026-01-01 > history.jsonl
"""

import argparse
import csv
import json
import os
import sys

from .store import Store
from .writes import iso, parse_since

CSV_COLUMNS = ["id", "time", "email", "eperson_id", "client_name", "client_id", "tool", "item_uuid", "handle",
               "workspace_item", "result", "error", "diff", "before", "after", "details"]


def rows(store: Store, item: str | None, since: float | None, batch: int = 500):
    offset = 0
    while True:
        chunk = store.history(item_uuid=item, since=since, limit=batch, offset=offset)
        yield from chunk  # newest first; main() sorts
        if len(chunk) < batch:
            return
        offset += batch


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(description="Export the MCP write history (audit log)")
    p.add_argument("--db", default=os.environ.get("MCP_DB_PATH", "/data/mcp.sqlite3"))
    p.add_argument("--format", choices=["jsonl", "csv"], default="jsonl")
    p.add_argument("--since", help="ISO date or time, e.g. 2026-12-01")
    p.add_argument("--item", help="only this item UUID")
    args = p.parse_args(argv)
    if not os.path.exists(args.db):
        raise SystemExit(f"no database at {args.db}")
    since = parse_since(args.since) if args.since else None
    entries = sorted(rows(Store(args.db), args.item, since), key=lambda r: r["id"])
    out = sys.stdout
    if args.format == "jsonl":
        for r in entries:
            r["time"] = iso(r.pop("ts"))
            out.write(json.dumps(r, ensure_ascii=False) + "\n")
        return
    writer = csv.DictWriter(out, CSV_COLUMNS, extrasaction="ignore")
    writer.writeheader()
    for r in entries:
        r["time"] = iso(r["ts"])
        for key in ("diff", "before", "after", "details"):
            if r.get(key) is not None:
                r[key] = json.dumps(r[key], ensure_ascii=False)
        writer.writerow(r)


if __name__ == "__main__":
    main()
