# Copyright (C) 2026 chatvault-mcp contributors
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

"""Incrementally synchronize a decrypted WeCom profile from saved keys."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from chatvault_mcp.crypto.sync import SyncSummary
from chatvault_mcp.crypto.wecom_sync import WeComSyncManager, run_sync_watch


def _summary_text(summary: SyncSummary, *, prefix: str = "") -> str:
    return (
        f"{prefix}total={summary.total} synced={summary.synced} "
        f"up_to_date={summary.up_to_date} skipped={summary.skipped} "
        f"failed={summary.failed}"
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Incrementally synchronize a decrypted WeCom profile using saved keys."
    )
    parser.add_argument("--profile", type=Path, required=True)
    parser.add_argument("--keys-file", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--core-only", action="store_true")
    parser.add_argument("--watch", action="store_true")
    parser.add_argument("--interval", type=float, default=15.0)
    args = parser.parse_args()
    if args.interval < 1.0:
        parser.error("--interval must be >= 1 second")

    profile = args.profile.expanduser().resolve()
    output = args.output.expanduser().resolve()
    if not profile.is_dir() or not (profile / "Messages1" / "Info.db").is_file():
        print("wecom_sync: --profile must be a WeCom profile directory", file=sys.stderr)
        return 2
    if output.is_relative_to(profile):
        print("wecom_sync: output must be outside the WeCom profile", file=sys.stderr)
        return 2
    containers = Path.home() / "Library" / "Containers"
    if output.is_relative_to(containers):
        print("wecom_sync: output must be outside WeCom containers", file=sys.stderr)
        return 2

    try:
        manager = WeComSyncManager(profile, args.keys_file, output)
        keys_loaded = len(manager.load_keys())
        print(f"keys_loaded={keys_loaded}", flush=True)
        if keys_loaded == 0:
            print("wecom_sync: no valid saved keys found", file=sys.stderr)
            return 2

        def emit(summary: SyncSummary) -> None:
            print(_summary_text(summary), flush=True)

        if args.watch:
            print(
                f"watching profile interval={args.interval:g}s "
                f"core_only={args.core_only}",
                flush=True,
            )
            try:
                run_sync_watch(
                    manager,
                    interval=args.interval,
                    core_only=args.core_only,
                    on_cycle=emit,
                )
            except KeyboardInterrupt:
                return 0
        else:
            summary = manager.sync_all(
                force=args.force,
                core_only=args.core_only,
            )
            emit(summary)
            return 1 if summary.failed else 0
        return 0
    except (OSError, ValueError) as error:
        print(f"wecom_sync: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
