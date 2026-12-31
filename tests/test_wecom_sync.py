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

"""Synthetic tests for WeCom key persistence and incremental synchronization."""
from __future__ import annotations

import sqlite3
import stat
import struct
from pathlib import Path

import pytest

from chatvault_mcp.crypto.sync import SyncStatus, _wal_checksum_bytes, parse_committed_wal_frames
from chatvault_mcp.crypto.wecom import (
    WECOM_PAGE_SIZE,
    encrypt_wecom_page_for_test,
)
from chatvault_mcp.crypto import wecom_sync
from chatvault_mcp.crypto.wecom_sync import (
    WeComKeyStore,
    WeComSyncManager,
)


MASTER_KEY = bytes(range(16))


def _make_plain_database(path: Path) -> None:
    connection = sqlite3.connect(path)
    try:
        connection.execute("PRAGMA page_size = 4096")
        connection.execute("PRAGMA journal_mode = DELETE")
        connection.execute("CREATE TABLE items(id INTEGER PRIMARY KEY, payload TEXT)")
        connection.executemany(
            "INSERT INTO items(payload) VALUES (?)",
            [(f"row-{index}-" + "x" * 120,) for index in range(20)],
        )
        connection.commit()
        connection.execute("VACUUM")
    finally:
        connection.close()


def _encrypt_bytes(data: bytes, master_key: bytes) -> bytes:
    return b"".join(
        encrypt_wecom_page_for_test(
            master_key,
            data[offset : offset + WECOM_PAGE_SIZE],
            offset // WECOM_PAGE_SIZE + 1,
        )
        for offset in range(0, len(data), WECOM_PAGE_SIZE)
    )


def _encrypted_wal(
    pages: dict[int, bytes],
    db_size: int,
    master_key: bytes,
) -> bytes:
    salt = (0x11223344, 0x55667788)
    header_prefix = struct.pack(
        ">IIIIII",
        0x377F0682,
        3007000,
        WECOM_PAGE_SIZE,
        1,
        salt[0],
        salt[1],
    )
    checksum = _wal_checksum_bytes(header_prefix, True)
    output = bytearray(header_prefix + struct.pack(">II", *checksum))
    ordered = sorted(pages.items())
    for index, (page_number, plain_page) in enumerate(ordered):
        encrypted_page = encrypt_wecom_page_for_test(
            master_key,
            plain_page,
            page_number,
        )
        commit_size = db_size if index == len(ordered) - 1 else 0
        frame_prefix = struct.pack(
            ">IIII",
            page_number,
            commit_size,
            salt[0],
            salt[1],
        )
        checksum = _wal_checksum_bytes(frame_prefix[:8], True, *checksum)
        checksum = _wal_checksum_bytes(encrypted_page, True, *checksum)
        output.extend(
            frame_prefix
            + struct.pack(">II", *checksum)
            + encrypted_page
        )
    return bytes(output)


def _row_count(path: Path) -> int:
    connection = sqlite3.connect(
        f"file:{path}?mode=ro&immutable=1",
        uri=True,
    )
    try:
        return int(connection.execute("SELECT count(*) FROM items").fetchone()[0])
    finally:
        connection.close()


def test_key_store_uses_private_file_and_merges_keys(tmp_path: Path) -> None:
    keys_file = tmp_path / "keys.json"
    store = WeComKeyStore(keys_file)
    store.merge({"Messages1/Info.db": MASTER_KEY})
    assert stat.S_IMODE(keys_file.stat().st_mode) == 0o600
    assert store.load() == {"Messages1/Info.db": MASTER_KEY}

    store.merge({"Contact/Contact.db": "01" * 16})
    loaded = store.load()
    assert loaded["Messages1/Info.db"] == MASTER_KEY
    assert loaded["Contact/Contact.db"] == bytes.fromhex("01" * 16)


def test_key_store_refuses_corrupt_file_and_unsafe_entries(tmp_path: Path) -> None:
    keys_file = tmp_path / "keys.json"
    keys_file.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError):
        WeComKeyStore(keys_file).merge({"Messages1/Info.db": MASTER_KEY})
    assert keys_file.read_text(encoding="utf-8") == "{not json"

    with pytest.raises(ValueError):
        WeComKeyStore(tmp_path / "other.json").merge({"../escape.db": MASTER_KEY})
    with pytest.raises(ValueError):
        WeComKeyStore(tmp_path / "other.json").merge({"Messages1/Info.db": b"short"})


def test_sync_full_then_incremental_wal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plain = tmp_path / "plain.db"
    _make_plain_database(plain)
    live = tmp_path / "live.db"
    live.write_bytes(plain.read_bytes())

    connection = sqlite3.connect(live)
    try:
        connection.execute("PRAGMA journal_mode = WAL")
        connection.commit()
        base_snapshot = live.read_bytes()
        connection.execute(
            "INSERT INTO items(payload) VALUES (?)",
            ("new-row",),
        )
        connection.commit()
        pages, db_size = parse_committed_wal_frames(
            Path(str(live) + "-wal"),
            page_size=WECOM_PAGE_SIZE,
        )
        encrypted_wal = _encrypted_wal(pages, db_size, MASTER_KEY)
    finally:
        connection.close()

    profile = tmp_path / "profile"
    info_dir = profile / "Messages1"
    info_dir.mkdir(parents=True)
    source = info_dir / "Info.db"
    source.write_bytes(_encrypt_bytes(base_snapshot, MASTER_KEY))
    keys_file = tmp_path / "keys.json"
    WeComKeyStore(keys_file).merge({"Messages1/Info.db": MASTER_KEY})
    output = tmp_path / "decrypted"
    manager = WeComSyncManager(profile, keys_file, output)

    first = manager.sync_all()
    assert first.total == 1
    assert first.synced == 1
    assert first.failed == 0
    assert _row_count(output / "Messages1" / "Info.db") == 20

    second = manager.sync_all()
    assert second.total == 1
    assert second.up_to_date == 1

    Path(str(source) + "-wal").write_bytes(encrypted_wal)
    original_decrypt = wecom_sync.decrypt_wecom_database

    def fail_full_decrypt(*args, **kwargs):
        raise AssertionError("incremental WAL sync unexpectedly used full decryption")

    monkeypatch.setattr(wecom_sync, "decrypt_wecom_database", fail_full_decrypt)
    third = manager.sync_all()
    monkeypatch.setattr(wecom_sync, "decrypt_wecom_database", original_decrypt)

    assert third.synced == 1
    assert third.failed == 0
    assert _row_count(output / "Messages1" / "Info.db") == 21


def test_sync_skips_database_without_saved_key(tmp_path: Path) -> None:
    plain = tmp_path / "plain.db"
    _make_plain_database(plain)
    profile = tmp_path / "profile"
    info_dir = profile / "Messages1"
    info_dir.mkdir(parents=True)
    (info_dir / "Info.db").write_bytes(_encrypt_bytes(plain.read_bytes(), MASTER_KEY))
    keys_file = tmp_path / "keys.json"
    keys_file.write_text("{}", encoding="utf-8")
    manager = WeComSyncManager(profile, keys_file, tmp_path / "decrypted")

    summary = manager.sync_all()

    assert summary.total == 1
    assert summary.skipped == 1
    assert summary.results[0].status == SyncStatus.SKIPPED_NO_KEY
    assert not (tmp_path / "decrypted" / "Messages1" / "Info.db").exists()
