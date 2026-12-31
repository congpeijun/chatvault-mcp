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

"""WeCom key persistence and incremental snapshot synchronization."""
from __future__ import annotations

import json
import logging
import os
import re
import shutil
import stat
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Optional, Union

from chatvault_mcp.crypto.sync import (
    SyncResult,
    SyncStatus,
    SyncSummary,
    parse_committed_wal_frames,
)
from chatvault_mcp.crypto.wecom import (
    WECOM_KEY_SIZE,
    WECOM_PAGE_SIZE,
    decrypt_wecom_database,
    decrypt_wecom_page,
)
from chatvault_mcp.private_files import (
    cross_process_file_lock,
    invoking_user_owner,
    open_private_input,
    private_output,
)

logger = logging.getLogger("chatvault_mcp.crypto.wecom_sync")

_KEY_RE = re.compile(r"[0-9a-fA-F]{32}")
_STATE_SCHEMA = "chatvault.wecom.syncstate.v1"
_STATE_SUFFIX = ".syncstate.json"
_CORE_DATABASES = frozenset(
    {
        "Messages1/Info.db",
        "Messages1/Session.db",
        "Contact/Contact.db",
    }
)


def _normalize_key(value: Union[bytes, bytearray, str]) -> bytes:
    if isinstance(value, str):
        if not _KEY_RE.fullmatch(value):
            raise ValueError("WeCom keys must be 16 bytes or 32 hexadecimal characters")
        value = bytes.fromhex(value)
    if isinstance(value, (bytes, bytearray)):
        key = bytes(value)
        if len(key) == WECOM_KEY_SIZE:
            return key
    raise ValueError("WeCom keys must be 16 bytes or 32 hexadecimal characters")


def _validate_rel_path(rel_path: str) -> None:
    if not isinstance(rel_path, str) or not rel_path or rel_path.startswith("/"):
        raise ValueError("WeCom database path must be relative")
    path = Path(rel_path)
    if path.is_absolute() or ".." in path.parts or "\\" in rel_path:
        raise ValueError("WeCom database path escapes the profile")


def _regular_stat(path: Path) -> Optional[os.stat_result]:
    try:
        result = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(result.st_mode):
        return None
    return result


def _fingerprint(result: Optional[os.stat_result]) -> Optional[list[int]]:
    if result is None:
        return None
    return [
        int(result.st_dev),
        int(result.st_ino),
        int(result.st_size),
        int(result.st_mtime_ns),
        int(result.st_ctime_ns),
    ]


class WeComKeyStore:
    """Read and merge a WeChat-compatible per-profile keys JSON file."""

    def __init__(self, path: Union[str, Path]):
        self.path = Path(path)

    def _read_raw(self) -> dict[str, Any]:
        if self.path.is_symlink():
            raise ValueError("Refusing symlink WeCom keys file")
        try:
            with open_private_input(self.path, require_owner=True) as handle:
                raw = json.load(handle)
        except FileNotFoundError:
            return {}
        if not isinstance(raw, dict):
            raise ValueError("WeCom keys file must contain a JSON object")
        return raw

    def load(self) -> dict[str, bytes]:
        raw = self._read_raw()
        keys: dict[str, bytes] = {}
        for rel_path, info in raw.items():
            if not isinstance(rel_path, str) or rel_path.startswith("_"):
                continue
            try:
                _validate_rel_path(rel_path)
            except ValueError:
                continue
            candidate = info.get("enc_key") if isinstance(info, dict) else info
            try:
                keys[rel_path] = _normalize_key(candidate)
            except (TypeError, ValueError):
                continue
        return keys

    def merge(self, keys: Mapping[str, Union[bytes, bytearray, str]]) -> None:
        normalized: dict[str, bytes] = {}
        for rel_path, value in keys.items():
            _validate_rel_path(rel_path)
            normalized[rel_path] = _normalize_key(value)
        if not normalized:
            return
        with cross_process_file_lock(self.path):
            existing = self._read_raw()
            for rel_path, key in normalized.items():
                existing[rel_path] = {"enc_key": key.hex()}
            with private_output(
                self.path,
                "w",
                owner=invoking_user_owner(),
            ) as output:
                json.dump(existing, output, indent=2, sort_keys=True)


@dataclass
class WeComDatabaseEntry:
    rel_path: str
    abs_path: Path
    has_wal: bool
    wal_size: int
    mtime_ns: int
    wal_mtime_ns: int


class WeComDatabaseCatalog:
    """Catalog the databases below one WeCom profile directory."""

    def __init__(self, profile_dir: Union[str, Path]):
        self.profile_dir = Path(profile_dir).resolve()

    def scan(self) -> dict[str, WeComDatabaseEntry]:
        entries: dict[str, WeComDatabaseEntry] = {}
        if not self.profile_dir.is_dir():
            return entries
        for root, dirs, files in os.walk(self.profile_dir, followlinks=False):
            dirs[:] = sorted(
                name
                for name in dirs
                if not (Path(root) / name).is_symlink()
            )
            for filename in sorted(files):
                if not filename.endswith(".db"):
                    continue
                abs_path = Path(root) / filename
                source_stat = _regular_stat(abs_path)
                if source_stat is None:
                    continue
                rel_path = abs_path.relative_to(self.profile_dir).as_posix()
                wal_path = Path(str(abs_path) + "-wal")
                wal_stat = _regular_stat(wal_path)
                entries[rel_path] = WeComDatabaseEntry(
                    rel_path=rel_path,
                    abs_path=abs_path,
                    has_wal=wal_stat is not None,
                    wal_size=wal_stat.st_size if wal_stat is not None else 0,
                    mtime_ns=int(source_stat.st_mtime_ns),
                    wal_mtime_ns=int(wal_stat.st_mtime_ns) if wal_stat is not None else 0,
                )
        return entries


class WeComSyncManager:
    """Incrementally synchronize one WeCom profile using saved master keys."""

    def __init__(
        self,
        profile_dir: Union[str, Path],
        keys_file: Union[str, Path],
        decrypted_dir: Union[str, Path],
    ):
        self.profile_dir = Path(profile_dir).expanduser().resolve()
        self.keys_file = Path(keys_file).expanduser().resolve()
        self.decrypted_dir = Path(decrypted_dir).expanduser().resolve()
        self.catalog = WeComDatabaseCatalog(self.profile_dir)
        self.key_store = WeComKeyStore(self.keys_file)
        self._lock = threading.RLock()
        self._cached_keys: Optional[dict[str, bytes]] = None
        self._cached_keys_fp: Optional[list[int]] = None
        self._last_sync_time: Optional[float] = None
        self._last_core_check_time: Optional[float] = None

    @staticmethod
    def _state_path(destination: Path) -> Path:
        return Path(str(destination) + _STATE_SUFFIX)

    def _load_keys(self) -> dict[str, bytes]:
        if self.keys_file.is_symlink():
            logger.warning("Refusing symlink WeCom keys file")
            return {}
        fingerprint = _fingerprint(_regular_stat(self.keys_file))
        if fingerprint is not None and self._cached_keys is not None and self._cached_keys_fp == fingerprint:
            return dict(self._cached_keys)
        if fingerprint is None:
            self._cached_keys = {}
            self._cached_keys_fp = None
            return {}
        try:
            loaded = self.key_store.load()
        except (OSError, ValueError) as error:
            logger.warning("Failed loading WeCom keys: %s", type(error).__name__)
            loaded = {}
        self._cached_keys = loaded
        self._cached_keys_fp = fingerprint
        return dict(loaded)

    def load_keys(self) -> dict[str, bytes]:
        return self._load_keys()

    def _read_state(self, destination: Path) -> Optional[dict[str, Any]]:
        try:
            with open_private_input(
                self._state_path(destination),
                require_owner=True,
            ) as handle:
                state = json.load(handle)
        except (OSError, ValueError):
            return None
        if not isinstance(state, dict) or state.get("schema") != _STATE_SCHEMA:
            return None
        if not all(key in state for key in ("src_fp", "wal_fp", "dst_fp", "page_size")):
            return None
        if state.get("page_size") != WECOM_PAGE_SIZE:
            return None
        return state

    def _write_state(
        self,
        destination: Path,
        source_fp: Optional[list[int]],
        wal_fp: Optional[list[int]],
    ) -> None:
        destination_stat = _regular_stat(destination)
        if destination_stat is None:
            raise OSError("Destination snapshot is not a regular file")
        payload = {
            "schema": _STATE_SCHEMA,
            "src_fp": source_fp,
            "wal_fp": wal_fp,
            "dst_fp": _fingerprint(destination_stat),
            "page_size": WECOM_PAGE_SIZE,
        }
        with private_output(
            self._state_path(destination),
            "w",
            owner=invoking_user_owner(),
        ) as output:
            json.dump(payload, output, indent=2, sort_keys=True)

    @staticmethod
    def _source_fps(entry: WeComDatabaseEntry) -> tuple[Optional[list[int]], Optional[list[int]]]:
        source_fp = _fingerprint(_regular_stat(entry.abs_path))
        wal_path = Path(str(entry.abs_path) + "-wal")
        wal_fp = _fingerprint(_regular_stat(wal_path))
        return source_fp, wal_fp

    def _apply_wal_increment(
        self,
        entry: WeComDatabaseEntry,
        destination: Path,
        key: bytes,
    ) -> bool:
        wal_path = Path(str(entry.abs_path) + "-wal")
        if _regular_stat(wal_path) is None:
            return False
        try:
            pages, database_size = parse_committed_wal_frames(
                wal_path,
                page_size=WECOM_PAGE_SIZE,
            )
        except (OSError, ValueError):
            return False
        if not pages or database_size <= 0:
            return False
        before_source = _fingerprint(_regular_stat(entry.abs_path))
        before_wal = _fingerprint(_regular_stat(wal_path))
        try:
            with private_output(
                destination,
                "wb",
                owner=invoking_user_owner(),
            ) as output:
                with open_private_input(
                    destination,
                    require_owner=True,
                    mode="rb",
                ) as existing:
                    shutil.copyfileobj(existing, output)
                for page_number, encrypted_page in sorted(pages.items()):
                    plain_page = decrypt_wecom_page(
                        key,
                        encrypted_page,
                        page_number,
                    )
                    output.seek((page_number - 1) * WECOM_PAGE_SIZE)
                    output.write(plain_page)
                output.truncate(database_size * WECOM_PAGE_SIZE)
        except (OSError, ValueError):
            return False
        after_source = _fingerprint(_regular_stat(entry.abs_path))
        after_wal = _fingerprint(_regular_stat(wal_path))
        if before_source != after_source or before_wal != after_wal:
            return False
        self._write_state(destination, after_source, after_wal)
        return True

    def _full_sync(
        self,
        entry: WeComDatabaseEntry,
        destination: Path,
        key: bytes,
    ) -> tuple[bool, bool, Optional[str]]:
        for attempt in range(2):
            before_source = _fingerprint(_regular_stat(entry.abs_path))
            before_wal = _fingerprint(
                _regular_stat(Path(str(entry.abs_path) + "-wal"))
            )
            try:
                decrypt_wecom_database(entry.abs_path, destination, key)
            except (OSError, ValueError):
                return False, False, "key mismatch or invalid WeCom database"
            after_source = _fingerprint(_regular_stat(entry.abs_path))
            after_wal = _fingerprint(
                _regular_stat(Path(str(entry.abs_path) + "-wal"))
            )
            if before_source == after_source and before_wal == after_wal:
                try:
                    self._write_state(destination, after_source, after_wal)
                except OSError:
                    return False, False, "cannot write sync state"
                return True, False, None
            if attempt == 0:
                time.sleep(0.1)
        return False, True, "source changed during snapshot"

    def _sync_one(
        self,
        entry: WeComDatabaseEntry,
        key: bytes,
        *,
        force: bool,
    ) -> SyncResult:
        destination = self.decrypted_dir / entry.rel_path
        try:
            if not destination.resolve().is_relative_to(self.decrypted_dir):
                return SyncResult(entry.rel_path, SyncStatus.FAILED, error="destination path escapes root")
        except OSError:
            return SyncResult(entry.rel_path, SyncStatus.FAILED, error="invalid destination path")
        try:
            with cross_process_file_lock(destination):
                source_fp, wal_fp = self._source_fps(entry)
                if source_fp is None:
                    return SyncResult(entry.rel_path, SyncStatus.SKIPPED_NO_SRC)
                destination_stat = _regular_stat(destination)
                state = self._read_state(destination)
                if not force and destination_stat is not None and state is not None:
                    if (
                        state.get("src_fp") == source_fp
                        and state.get("dst_fp") == _fingerprint(destination_stat)
                    ):
                        if state.get("wal_fp") == wal_fp:
                            return SyncResult(entry.rel_path, SyncStatus.UP_TO_DATE)
                        if wal_fp is not None and self._apply_wal_increment(
                            entry,
                            destination,
                            key,
                        ):
                            return SyncResult(entry.rel_path, SyncStatus.SYNCED)
                ok, busy, error = self._full_sync(entry, destination, key)
                if ok:
                    return SyncResult(entry.rel_path, SyncStatus.SYNCED)
                return SyncResult(
                    entry.rel_path,
                    SyncStatus.FAILED,
                    error=error,
                    source_busy=busy,
                )
        except (OSError, TimeoutError) as error:
            return SyncResult(
                entry.rel_path,
                SyncStatus.FAILED,
                error=type(error).__name__,
            )

    def sync_all(
        self,
        force: bool = False,
        *,
        core_only: bool = False,
    ) -> SyncSummary:
        with self._lock:
            keys = self._load_keys()
            entries = self.catalog.scan()
            if core_only:
                entries = {
                    rel: entry
                    for rel, entry in entries.items()
                    if rel in _CORE_DATABASES
                }
            summary = SyncSummary()
            for rel_path, entry in sorted(entries.items()):
                summary.total += 1
                key = keys.get(rel_path)
                if key is None:
                    result = SyncResult(rel_path, SyncStatus.SKIPPED_NO_KEY)
                    summary.skipped += 1
                    summary.results.append(result)
                    continue
                result = self._sync_one(entry, key, force=force)
                summary.results.append(result)
                if result.status == SyncStatus.SYNCED:
                    summary.synced += 1
                elif result.status == SyncStatus.UP_TO_DATE:
                    summary.up_to_date += 1
                elif result.status == SyncStatus.FAILED:
                    summary.failed += 1
                    if result.source_busy:
                        summary.source_busy += 1
                else:
                    summary.skipped += 1
            self._last_sync_time = time.monotonic()
            return summary

    def sync_core_if_stale(
        self,
        min_interval_seconds: float = 1.0,
        force: bool = False,
    ) -> Optional[SyncSummary]:
        with self._lock:
            now = time.monotonic()
            if (
                not force
                and min_interval_seconds > 0
                and self._last_core_check_time is not None
                and now - self._last_core_check_time < min_interval_seconds
            ):
                return None
            summary = self.sync_all(force=force, core_only=True)
            self._last_core_check_time = time.monotonic()
            return summary

    def fresh_sync(self, max_age_seconds: float = 30.0) -> bool:
        with self._lock:
            now = time.monotonic()
            if (
                self._last_sync_time is not None
                and now - self._last_sync_time < max_age_seconds
            ):
                return False
            summary = self.sync_all(force=False)
            return summary.synced > 0


def run_sync_watch(
    manager: WeComSyncManager,
    *,
    interval: float = 15.0,
    core_only: bool = False,
    stop_event: Optional[threading.Event] = None,
    on_cycle: Optional[Callable[[SyncSummary], None]] = None,
) -> None:
    """Poll for changed WeCom DBs and WALs until stop_event is set."""
    event = stop_event or threading.Event()
    delay = max(1.0, float(interval))
    while not event.is_set():
        summary = manager.sync_all(force=False, core_only=core_only)
        if on_cycle is not None:
            on_cycle(summary)
        event.wait(delay)
