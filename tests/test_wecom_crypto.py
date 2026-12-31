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

"""Synthetic verification for WeCom 5.x wxSQLite3 database decryption."""
from __future__ import annotations

import sqlite3
import struct
from pathlib import Path
from typing import Dict

import pytest

from chatvault_mcp.crypto.sync import _wal_checksum_bytes, parse_committed_wal_frames
from chatvault_mcp.crypto.wecom import (
    SQLITE_HEADER,
    WECOM_PAGE_SIZE,
    database_format,
    decrypt_wecom_database,
    decrypt_wecom_page,
    derive_master_key,
    encrypt_wecom_page_for_test,
    validate_wecom_key,
)


MASTER_KEY = bytes(range(16))


def _page_one() -> bytes:
    page = bytearray(WECOM_PAGE_SIZE)
    page[:16] = SQLITE_HEADER
    page[16:18] = WECOM_PAGE_SIZE.to_bytes(2, "big")
    page[18] = 1
    page[19] = 1
    page[21:24] = b"\x40\x20\x20"
    page[100] = 0x0D
    return bytes(page)


def _plain_database(path: Path) -> None:
    connection = sqlite3.connect(path)
    try:
        connection.execute("PRAGMA page_size = 4096")
        connection.execute("PRAGMA journal_mode = DELETE")
        connection.execute("CREATE TABLE items(id INTEGER PRIMARY KEY, payload TEXT)")
        connection.executemany(
            "INSERT INTO items(payload) VALUES (?)",
            [(f"row-{index}-" + "x" * 300,) for index in range(40)],
        )
        connection.commit()
        connection.execute("VACUUM")
    finally:
        connection.close()


def _encrypt_bytes(data: bytes, master_key: bytes) -> bytes:
    if len(data) < WECOM_PAGE_SIZE or len(data) % WECOM_PAGE_SIZE:
        raise ValueError("plaintext database must be page aligned")
    return b"".join(
        encrypt_wecom_page_for_test(
            master_key,
            data[offset : offset + WECOM_PAGE_SIZE],
            offset // WECOM_PAGE_SIZE + 1,
        )
        for offset in range(0, len(data), WECOM_PAGE_SIZE)
    )


def _encrypted_wal(
    pages: Dict[int, bytes],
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
        frame_prefix = struct.pack(">IIII", page_number, commit_size, salt[0], salt[1])
        checksum = _wal_checksum_bytes(frame_prefix[:8], True, *checksum)
        checksum = _wal_checksum_bytes(encrypted_page, True, *checksum)
        output.extend(frame_prefix + struct.pack(">II", *checksum) + encrypted_page)
    return bytes(output)


def _assert_sqlite_database(path: Path, *, expected_rows: int) -> None:
    with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as connection:
        assert connection.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        count = connection.execute("SELECT count(*) FROM items").fetchone()[0]
    assert count == expected_rows


@pytest.mark.parametrize(
    ("password", "expected"),
    [
        (b"", "1ed0b3d11eb935d323e975766e80cc70"),
        (bytes(range(16)), "6f27390c4f18b65d4c1dca626d7ad304"),
        (b"hello\x00world", "94d8fc48255d79a09931b71569530d79"),
    ],
)
def test_derive_master_key_matches_wxsqlite3_reference(
    password: bytes,
    expected: str,
) -> None:
    assert derive_master_key(password).hex() == expected


def test_page_round_trip_and_key_validation() -> None:
    page_one = _page_one()
    encrypted_one = encrypt_wecom_page_for_test(MASTER_KEY, page_one, 1)
    encrypted_one = b"\xb8\xa0\xae\x54\xc0\xf8\x28\xe9" + encrypted_one[8:]

    assert database_format(encrypted_one) == "wecom-wxsqlite3-aes128"
    assert validate_wecom_key(MASTER_KEY, encrypted_one)
    assert validate_wecom_key(MASTER_KEY.hex(), encrypted_one)
    assert not validate_wecom_key(bytes([0xFF]) * 16, encrypted_one)
    assert decrypt_wecom_page(MASTER_KEY, encrypted_one, 1) == page_one

    plain_page = bytes(range(256)) * (WECOM_PAGE_SIZE // 256)
    encrypted_page = encrypt_wecom_page_for_test(MASTER_KEY, plain_page, 2)
    assert decrypt_wecom_page(MASTER_KEY, encrypted_page, 2) == plain_page


def test_derive_password_then_decrypt_page() -> None:
    password = bytes(range(16))
    master_key = derive_master_key(password)
    encrypted_page = encrypt_wecom_page_for_test(master_key, _page_one(), 1)
    assert validate_wecom_key(master_key, encrypted_page)
    assert decrypt_wecom_page(master_key, encrypted_page, 1)[:16] == SQLITE_HEADER


def test_reject_wrong_key_and_non_wecom_source(tmp_path: Path) -> None:
    plain = tmp_path / "plain.db"
    _plain_database(plain)
    encrypted = tmp_path / "wecom.db"
    encrypted.write_bytes(_encrypt_bytes(plain.read_bytes(), MASTER_KEY))

    with pytest.raises(ValueError, match="key validation failed"):
        decrypt_wecom_database(encrypted, tmp_path / "wrong.db", bytes([0xFF]) * 16)
    assert not (tmp_path / "wrong.db").exists()

    with pytest.raises(ValueError, match="not a WeCom"):
        decrypt_wecom_database(plain, tmp_path / "plain-out.db", MASTER_KEY)
    assert not (tmp_path / "plain-out.db").exists()


def test_decrypt_database_and_verify_sqlite(tmp_path: Path) -> None:
    plain = tmp_path / "plain.db"
    _plain_database(plain)
    encrypted = tmp_path / "wecom.db"
    encrypted.write_bytes(_encrypt_bytes(plain.read_bytes(), MASTER_KEY))
    output = tmp_path / "decrypted.db"

    details = decrypt_wecom_database(encrypted, output, MASTER_KEY)

    assert details["source_format"] == "wecom-wxsqlite3-aes128"
    assert details["wal_pages_applied"] == 0
    _assert_sqlite_database(output, expected_rows=40)


def test_decrypt_database_merges_committed_wal(tmp_path: Path) -> None:
    plain = tmp_path / "plain.db"
    _plain_database(plain)
    live = tmp_path / "live.db"
    live.write_bytes(plain.read_bytes())

    connection = sqlite3.connect(live)
    try:
        connection.execute("PRAGMA journal_mode = WAL")
        connection.commit()
        base_snapshot = live.read_bytes()

        connection.execute(
            "INSERT INTO items(payload) VALUES (?)",
            ("new-row-" + "y" * 300,),
        )
        connection.commit()
        wal_path = Path(str(live) + "-wal")
        pages, db_size = parse_committed_wal_frames(
            wal_path,
            page_size=WECOM_PAGE_SIZE,
        )
        encrypted_wal = _encrypted_wal(pages, db_size, MASTER_KEY)
    finally:
        connection.close()

    encrypted = tmp_path / "wecom.db"
    encrypted.write_bytes(_encrypt_bytes(base_snapshot, MASTER_KEY))
    Path(str(encrypted) + "-wal").write_bytes(encrypted_wal)
    output = tmp_path / "decrypted.db"

    details = decrypt_wecom_database(encrypted, output, MASTER_KEY)

    assert details["wal_pages_applied"] == len(pages)
    _assert_sqlite_database(output, expected_rows=41)
