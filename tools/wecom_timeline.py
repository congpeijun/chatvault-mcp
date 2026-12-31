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

"""Read a small timeline from a decrypted WeCom 5.0.16 profile snapshot."""
from __future__ import annotations

import argparse
import datetime
import json
import sqlite3
import sys
from pathlib import Path
from typing import Any, Iterator


def _varint(data: bytes, offset: int) -> tuple[int, int]:
    value = 0
    shift = 0
    while offset < len(data) and shift < 70:
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            return value, offset
        shift += 7
    raise ValueError("invalid protobuf varint")


def _fields(data: bytes) -> Iterator[tuple[int, int, Any]]:
    offset = 0
    while offset < len(data):
        tag, offset = _varint(data, offset)
        field_number = tag >> 3
        wire_type = tag & 7
        if field_number == 0:
            raise ValueError("invalid protobuf field")
        if wire_type == 0:
            value, offset = _varint(data, offset)
        elif wire_type == 2:
            length, offset = _varint(data, offset)
            value = data[offset : offset + length]
            offset += length
            if len(value) != length:
                raise ValueError("truncated protobuf field")
        elif wire_type == 1:
            value = data[offset : offset + 8]
            offset += 8
        elif wire_type == 5:
            value = data[offset : offset + 4]
            offset += 4
        else:
            raise ValueError("unsupported protobuf wire type")
        yield field_number, wire_type, value


def _field(data: bytes, number: int, wire_type: int = 2) -> Any:
    for field_number, actual_wire_type, value in _fields(data or b""):
        if field_number == number and actual_wire_type == wire_type:
            return value
    return None


def _text(value: Any) -> str:
    if not isinstance(value, bytes):
        return ""
    try:
        result = value.decode("utf-8")
    except UnicodeDecodeError:
        return ""
    if not result or not all(char.isprintable() or char in "\r\n\t" for char in result):
        return ""
    return result


def _body_text(raw: bytes) -> str:
    parts: list[str] = []
    try:
        top_fields = list(_fields(raw))
    except ValueError:
        return ""
    for field_number, wire_type, segment in top_fields:
        if field_number != 1 or wire_type != 2:
            continue
        try:
            kind = _field(segment, 1, 0)
            value = _field(segment, 2)
            if kind in (0, 3):
                text = _text(_field(value, 1))
                if text:
                    parts.append(text)
        except ValueError:
            continue
    return "".join(parts)


def _rich_preview(raw: bytes) -> str:
    blob = _field(raw, 2)
    if not isinstance(blob, bytes):
        return ""
    try:
        value = json.loads(blob.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return ""
    if not isinstance(value, dict):
        return ""
    for key in ("text", "content", "header", "card_title", "card_header"):
        candidate = value.get(key)
        if isinstance(candidate, str) and candidate.strip():
            return candidate
    return ""


def _preview(content_type: int, raw: bytes, max_chars: int) -> tuple[str, str]:
    if content_type in (1002, 1004, 1011):
        text = raw.decode("utf-8", errors="replace")
        category = "system"
    elif content_type == 2:
        text = _body_text(raw)
        category = "text"
    elif content_type == 573:
        text = _rich_preview(raw)
        category = "rich"
    else:
        text = ""
        category = "unknown"
    compact = " ".join(text.split())
    if max_chars > 0 and len(compact) > max_chars:
        compact = compact[: max_chars - 1] + "…"
    return category, compact


def _connect_read_only(path: Path) -> sqlite3.Connection:
    return sqlite3.connect(
        path.resolve().as_uri() + "?mode=ro&immutable=1",
        uri=True,
        timeout=5,
    )


def _load_names(session_db: Path) -> dict[str, str]:
    if not session_db.is_file():
        return {}
    connection = _connect_read_only(session_db)
    try:
        rows = connection.execute("SELECT RID, name FROM USER").fetchall()
    finally:
        connection.close()
    return {str(row[0]): str(row[1]) for row in rows if row[1]}


def _sender_name(
    extras: bytes | None,
    users: dict[str, str],
    sender_id: int,
) -> str:
    try:
        observed = _text(_field(extras or b"", 4))
    except ValueError:
        observed = ""
    if observed:
        return observed
    if str(sender_id) in users:
        return users[str(sender_id)]
    return "系统" if sender_id == 0 else f"sender:{sender_id}"


def _timeline_messages(
    profile: Path,
    *,
    since: int | None,
    until: int | None,
    limit: int,
    order: str,
    max_chars: int,
) -> list[dict[str, Any]]:
    info_db = profile / "Messages1" / "Info.db"
    if not info_db.is_file():
        raise FileNotFoundError(f"missing {info_db}")
    session_db = profile / "Messages1" / "Session.db"
    users = _load_names(session_db)
    connection = _connect_read_only(info_db)
    try:
        conversations = {
            str(row[0]): str(row[1])
            for row in connection.execute("SELECT RID, name FROM CONVERSATION")
        }
        clauses: list[str] = []
        parameters: list[int] = []
        if since is not None:
            clauses.append("m.send_time >= ?")
            parameters.append(since)
        if until is not None:
            clauses.append("m.send_time <= ?")
            parameters.append(until)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        direction = "DESC" if order == "desc" else "ASC"
        parameters.append(limit)
        rows = connection.execute(
            f"""
            SELECT m.LID, m.RID, m.message_type, m.conv_id, m.sender_id,
                   m.content_type, m.send_time, m.content, m.extras
            FROM MESSAGE m
            {where}
            ORDER BY m.send_time {direction}, m.LID {direction}
            LIMIT ?
            """,
            parameters,
        ).fetchall()
    finally:
        connection.close()
    messages: list[dict[str, Any]] = []
    for row in rows:
        content_type = int(row[5])
        content = bytes(row[7] or b"")
        category, preview = _preview(content_type, content, max_chars)
        timestamp = int(row[6] or 0)
        messages.append(
            {
                "time": datetime.datetime.fromtimestamp(
                    timestamp
                ).astimezone().isoformat(timespec="seconds"),
                "timestamp": timestamp,
                "conversation_id": int(row[3]),
                "conversation": conversations.get(str(row[3]), f"conversation:{row[3]}"),
                "sender_id": int(row[4]),
                "sender": _sender_name(row[8], users, int(row[4])),
                "message_type": int(row[2]),
                "content_type": content_type,
                "category": category,
                "preview": preview,
                "content_bytes": len(content),
                "local_id": int(row[0]),
                "remote_id": row[1],
            }
        )
    return messages


def _count_messages(
    profile: Path,
    *,
    since: int | None,
    until: int | None,
) -> int:
    info_db = profile / "Messages1" / "Info.db"
    if not info_db.is_file():
        raise FileNotFoundError(f"missing {info_db}")
    clauses: list[str] = []
    parameters: list[int] = []
    if since is not None:
        clauses.append("send_time >= ?")
        parameters.append(since)
    if until is not None:
        clauses.append("send_time <= ?")
        parameters.append(until)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    connection = _connect_read_only(info_db)
    try:
        return int(
            connection.execute(
                f"SELECT count(*) FROM MESSAGE{where}",
                parameters,
            ).fetchone()[0]
        )
    finally:
        connection.close()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Read a cross-conversation timeline from a decrypted WeCom profile."
    )
    parser.add_argument("--profile", type=Path, required=True)
    parser.add_argument("--since", type=int)
    parser.add_argument("--until", type=int)
    parser.add_argument("--limit", type=int, default=50)
    parser.add_argument("--order", choices=("desc", "asc"), default="desc")
    parser.add_argument("--max-text", type=int, default=200)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--count-only", action="store_true")
    args = parser.parse_args()
    if args.limit < 1 or args.limit > 5000:
        parser.error("--limit must be between 1 and 5000")
    if args.max_text < 0:
        parser.error("--max-text must be >= 0")

    try:
        if args.count_only:
            print(
                json.dumps(
                    {
                        "count": _count_messages(
                            args.profile,
                            since=args.since,
                            until=args.until,
                        )
                    },
                    ensure_ascii=False,
                )
            )
            return 0
        messages = _timeline_messages(
            args.profile,
            since=args.since,
            until=args.until,
            limit=args.limit,
            order=args.order,
            max_chars=args.max_text,
        )
        if args.json:
            print(
                json.dumps(
                    {
                        "schema": "chatvault.wecom.timeline.v1",
                        "count": len(messages),
                        "messages": messages,
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
        else:
            for message in messages:
                preview = message["preview"] or f"[{message['category']}]"
                print(
                    f"{message['time']} | {message['conversation']} | "
                    f"{message['sender']} | {preview}"
                )
        return 0
    except (OSError, sqlite3.DatabaseError, ValueError) as error:
        print(f"wecom_timeline: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
