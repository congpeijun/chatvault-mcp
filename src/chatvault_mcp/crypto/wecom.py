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

"""WeCom 5.x wxSQLite3 AES-128-CBC page decryption helpers."""
from __future__ import annotations

import hashlib
import re
import stat
import struct
from pathlib import Path
from typing import Literal, Union

from chatvault_mcp.crypto.decrypt import _aes_cbc_decrypt, _aes_cbc_encrypt
from chatvault_mcp.crypto.sync import parse_committed_wal_frames
from chatvault_mcp.private_files import private_output

WECOM_PAGE_SIZE = 4096
WECOM_KEY_SIZE = 16
SQLITE_HEADER = b"SQLite format 3\x00"
_KEY_MATERIAL_TAG = b"sAlT"
_PDF_PASSWORD_PADDING = bytes.fromhex(
    "28bf4e5e4e758a4164004e56fffa01082e2e00b6d0683e802f0ca9fe6453697a"
)
_HEX_KEY_RE = re.compile(r"[0-9a-fA-F]{32}")


def is_plain_sqlite(page: bytes) -> bool:
    return page.startswith(SQLITE_HEADER)


def has_wecom_header_shape(page: bytes) -> bool:
    """Recognize the plaintext SQLite header fragment retained by WeCom."""
    if len(page) < 24 or is_plain_sqlite(page):
        return False
    fragment = page[16:24]
    page_size = int.from_bytes(fragment[:2], "big")
    if page_size == 1:
        page_size = 65536
    return (
        512 <= page_size <= 65536
        and page_size & (page_size - 1) == 0
        and fragment[5:8] == b"\x40\x20\x20"
    )


def database_format(page: bytes) -> Literal["sqlite", "wecom-wxsqlite3-aes128", "unknown"]:
    if is_plain_sqlite(page):
        return "sqlite"
    if has_wecom_header_shape(page):
        return "wecom-wxsqlite3-aes128"
    return "unknown"


def _coerce_master_key(master_key: Union[bytes, bytearray, str]) -> bytes:
    if isinstance(master_key, str):
        if not _HEX_KEY_RE.fullmatch(master_key):
            raise ValueError("WeCom master key must be 16 bytes or 32 hexadecimal characters")
        return bytes.fromhex(master_key)
    if isinstance(master_key, (bytes, bytearray)):
        key = bytes(master_key)
        if len(key) == WECOM_KEY_SIZE:
            return key
    raise ValueError("WeCom master key must be 16 bytes or 32 hexadecimal characters")


def _rc4(key: bytes, data: bytes) -> bytes:
    if not key:
        raise ValueError("RC4 requires a nonempty key")
    state = list(range(256))
    second = 0
    for first in range(256):
        second = (second + state[first] + key[first % len(key)]) & 255
        state[first], state[second] = state[second], state[first]
    first = second = 0
    output = bytearray()
    for byte in data:
        first = (first + 1) & 255
        second = (second + state[first]) & 255
        state[first], state[second] = state[second], state[first]
        output.append(byte ^ state[(state[first] + state[second]) & 255])
    return bytes(output)


def derive_master_key(password: bytes) -> bytes:
    """Derive the 16-byte wxSQLite3 AES-128 master from a cached password."""
    if not isinstance(password, (bytes, bytearray)):
        raise ValueError("WeCom password must be bytes")
    material = (bytes(password) + _PDF_PASSWORD_PADDING)[:32]
    digest = hashlib.md5(_PDF_PASSWORD_PADDING).digest()
    for _ in range(50):
        digest = hashlib.md5(digest).digest()
    owner_key = material
    for round_number in range(20):
        owner_key = _rc4(
            bytes(byte ^ round_number for byte in digest),
            owner_key,
        )
    digest = hashlib.md5(material + owner_key).digest()
    for _ in range(50):
        digest = hashlib.md5(digest).digest()
    return digest


def _page_iv(page_number: int) -> bytes:
    if page_number < 1:
        raise ValueError("WeCom page number must be >= 1")
    value = page_number + 1
    sequence = bytearray()
    for _ in range(4):
        quotient = value // 52774
        value = 40692 * (value - 52774 * quotient) - 3791 * quotient
        if value < 0:
            value += 2147483399
        sequence.extend(struct.pack("<I", value))
    return hashlib.md5(bytes(sequence)).digest()


def _page_key(master_key: bytes, page_number: int) -> bytes:
    return hashlib.md5(
        master_key + struct.pack("<I", page_number) + _KEY_MATERIAL_TAG
    ).digest()


def decrypt_wecom_page(
    master_key: Union[bytes, bytearray, str],
    encrypted_page: bytes,
    page_number: int,
) -> bytes:
    if len(encrypted_page) != WECOM_PAGE_SIZE:
        raise ValueError(f"WeCom page must be {WECOM_PAGE_SIZE} bytes")
    key = _coerce_master_key(master_key)
    if page_number == 1 and has_wecom_header_shape(encrypted_page):
        header_fragment = encrypted_page[16:24]
        ciphertext = encrypted_page[8:16] + encrypted_page[24:]
        plaintext_tail = _aes_cbc_decrypt(
            _page_key(key, page_number),
            _page_iv(page_number),
            ciphertext,
        )
        if plaintext_tail[:8] != header_fragment:
            raise ValueError("WeCom page 1 key validation failed")
        return SQLITE_HEADER + plaintext_tail
    return _aes_cbc_decrypt(
        _page_key(key, page_number),
        _page_iv(page_number),
        encrypted_page,
    )


def encrypt_wecom_page_for_test(
    master_key: Union[bytes, bytearray, str],
    plain_page: bytes,
    page_number: int,
) -> bytes:
    if len(plain_page) != WECOM_PAGE_SIZE:
        raise ValueError(f"WeCom page must be {WECOM_PAGE_SIZE} bytes")
    if page_number < 1:
        raise ValueError("WeCom page number must be >= 1")
    key = _coerce_master_key(master_key)
    if page_number == 1:
        if not is_plain_sqlite(plain_page):
            raise ValueError("Test page 1 must contain a SQLite header")
        ciphertext = _aes_cbc_encrypt(
            _page_key(key, page_number),
            _page_iv(page_number),
            plain_page[16:],
        )
        return bytes(8) + ciphertext[:8] + plain_page[16:24] + ciphertext[8:]
    return _aes_cbc_encrypt(
        _page_key(key, page_number),
        _page_iv(page_number),
        plain_page,
    )


def validate_wecom_key(
    master_key: Union[bytes, bytearray, str],
    page_one: bytes,
) -> bool:
    if len(page_one) < WECOM_PAGE_SIZE or database_format(page_one) != "wecom-wxsqlite3-aes128":
        return False
    try:
        plain = decrypt_wecom_page(master_key, page_one[:WECOM_PAGE_SIZE], 1)
    except (TypeError, ValueError):
        return False
    if not is_plain_sqlite(plain) or len(plain) < 108:
        return False
    return plain[100] in (0x02, 0x05, 0x0A, 0x0D)


def _validate_source(path: Path) -> int:
    if path.is_symlink():
        raise ValueError(f"Refusing symlink database: {path.name}")
    info = path.stat()
    if not stat.S_ISREG(info.st_mode):
        raise ValueError(f"Refusing non-regular database: {path.name}")
    if info.st_size < WECOM_PAGE_SIZE or info.st_size % WECOM_PAGE_SIZE:
        raise ValueError("WeCom database size must be a positive multiple of 4096 bytes")
    return info.st_size


def decrypt_wecom_database(
    source_db: Union[str, Path],
    destination_db: Union[str, Path],
    master_key: Union[bytes, bytearray, str],
    *,
    apply_wal: bool = True,
) -> dict[str, int | str]:
    """Decrypt one WeCom wxSQLite3 database and merge committed WAL pages."""
    source = Path(source_db)
    destination = Path(destination_db)
    key = _coerce_master_key(master_key)
    size = _validate_source(source)
    if source.resolve() == destination.resolve():
        raise ValueError("Destination must differ from the encrypted source")

    pages = size // WECOM_PAGE_SIZE
    with source.open("rb") as handle:
        page_one = handle.read(WECOM_PAGE_SIZE)
        if len(page_one) != WECOM_PAGE_SIZE:
            raise ValueError("WeCom database page 1 is incomplete")
        source_format = database_format(page_one)
        if source_format != "wecom-wxsqlite3-aes128":
            raise ValueError("Source is not a WeCom wxSQLite3 AES-128 database")
        if not validate_wecom_key(key, page_one):
            raise ValueError("WeCom database key validation failed")

        committed_pages: dict[int, bytes] = {}
        committed_db_size = 0
        wal_path = Path(str(source) + "-wal")
        if apply_wal and wal_path.exists():
            committed_pages, committed_db_size = parse_committed_wal_frames(
                wal_path,
                page_size=WECOM_PAGE_SIZE,
            )

        handle.seek(0)
        with private_output(destination, "wb") as output:
            for page_number in range(1, pages + 1):
                encrypted_page = handle.read(WECOM_PAGE_SIZE)
                if len(encrypted_page) != WECOM_PAGE_SIZE:
                    raise ValueError(f"WeCom page {page_number} is incomplete")
                output.write(decrypt_wecom_page(key, encrypted_page, page_number))

            final_size = pages * WECOM_PAGE_SIZE
            if committed_db_size > 0:
                final_size = committed_db_size * WECOM_PAGE_SIZE
                for page_number, encrypted_page in sorted(committed_pages.items()):
                    plain_page = decrypt_wecom_page(key, encrypted_page, page_number)
                    output.seek((page_number - 1) * WECOM_PAGE_SIZE)
                    output.write(plain_page)
            output.truncate(final_size)

    return {
        "source_format": source_format,
        "pages": pages,
        "wal_pages_applied": len(committed_pages),
        "output_bytes": final_size,
    }
