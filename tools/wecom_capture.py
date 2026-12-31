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

"""Captured-key verification and optional decryption for WeCom 5.0.16/91372.

This is a build-specific, explicitly authorized macOS helper. It copies and
ad-hoc re-signs only a temporary app copy, never the installed app, and never
disables SIP. Keys stay in memory unless an explicit private keys directory is
requested; captured keys are never printed.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import plistlib
import platform
import re
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from chatvault_mcp.crypto.wecom import (
    WECOM_KEY_SIZE,
    WECOM_PAGE_SIZE,
    database_format,
    decrypt_wecom_database,
    derive_master_key,
    validate_wecom_key,
)
from chatvault_mcp.crypto.wecom_sync import WeComKeyStore


DEFAULT_APP = Path("/Applications/企业微信.app")
EXPECTED_VERSION = "5.0.16"
EXPECTED_BUILD = "91372"
EXPECTED_ARCH = "x86_64"
EXPECTED_UUID = "1E4CB524-C725-35ED-86B0-1A51EFF0D649"
PAGE_CRYPT_RVAS = (0x2EDB28, 0x2EDC92)


FRIDA_AGENT = r"""
'use strict';

const keys = new Map();
const hooks = [];

function toHex(bytes) {
    return Array.from(new Uint8Array(bytes))
        .map(value => ('0' + value.toString(16)).slice(-2))
        .join('');
}

function mainModule() {
    if (Process.mainModule) return Process.mainModule;
    return Process.enumerateModules().find(
        module => module.path.indexOf('/Contents/MacOS/企业微信') !== -1
    );
}

function record(pointer) {
    try {
        const bytes = pointer.readByteArray(16);
        if (!bytes) return;
        const value = toHex(bytes);
        if (!keys.has(value)) keys.set(value, value);
    } catch (_) {}
}

const module = mainModule();
if (module) {
    for (const [offset, name] of [
        [0x2edb28, 'page-crypt-a'],
        [0x2edc92, 'page-crypt-b']
    ]) {
        try {
            Interceptor.attach(module.base.add(offset), {
                onEnter(args) {
                    record(args[3]);
                }
            });
            hooks.push(name);
        } catch (_) {}
    }
}

rpc.exports = {
    poll: function() {
        return {
            path: module ? module.path : '',
            base: module ? module.base.toString() : '',
            hooks: hooks.slice(),
            keys: Array.from(keys.keys())
        };
    }
};
"""


def _macho_uuid(executable: Path) -> str:
    data = executable.read_bytes()
    if data[:4] != b"\xcf\xfa\xed\xfe":
        raise ValueError("executable is not a 64-bit Mach-O file")
    commands = struct.unpack_from("<I", data, 16)[0]
    offset = 32
    for _ in range(commands):
        command, size = struct.unpack_from("<II", data, offset)
        if command == 0x1B:
            return str(uuid.UUID(bytes=data[offset + 8 : offset + 24])).upper()
        offset += size
    raise ValueError("Mach-O UUID not found")


def _check_build(app: Path) -> dict[str, Any]:
    if sys.platform != "darwin":
        raise RuntimeError("WeCom shadow capture is supported only on macOS")
    if platform.machine() != EXPECTED_ARCH:
        raise RuntimeError(
            f"unsupported architecture {platform.machine()}; expected {EXPECTED_ARCH}"
        )
    if not app.is_dir():
        raise RuntimeError(f"WeCom application bundle not found: {app}")
    info_path = app / "Contents" / "Info.plist"
    info = plistlib.loads(info_path.read_bytes())
    version = str(info.get("CFBundleShortVersionString", ""))
    build = str(info.get("CFBundleVersion", ""))
    if version != EXPECTED_VERSION or build != EXPECTED_BUILD:
        raise RuntimeError(
            f"unsupported WeCom build {version}/{build}; "
            f"verified build is {EXPECTED_VERSION}/{EXPECTED_BUILD}"
        )
    executable = app / "Contents" / "MacOS" / str(info.get("CFBundleExecutable", ""))
    if not executable.is_file():
        raise RuntimeError("WeCom executable not found")
    actual_uuid = _macho_uuid(executable)
    if actual_uuid != EXPECTED_UUID:
        raise RuntimeError(
            f"unsupported WeCom Mach-O UUID {actual_uuid}; expected {EXPECTED_UUID}"
        )
    return {
        "version": version,
        "build": build,
        "uuid": actual_uuid,
        "executable": executable,
    }


def _running_wecom_pids(app: Path) -> list[int]:
    executable = app / "Contents" / "MacOS" / "企业微信"
    try:
        result = subprocess.run(
            [shutil.which("pgrep") or "/usr/bin/pgrep", "-f", re.escape(str(executable))],
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    pids = []
    for line in result.stdout.splitlines():
        if line.strip().isdigit():
            pids.append(int(line.strip()))
    return pids


def _discover_profiles(home: Path) -> list[dict[str, Any]]:
    profiles: list[dict[str, Any]] = []
    containers = home / "Library" / "Containers"
    if not containers.is_dir():
        return profiles
    roots = [
        container / "Data" / "Documents" / "Profiles"
        for container in sorted(containers.iterdir())
        if (container / "Data" / "Documents" / "Profiles").is_dir()
    ]
    index = 0
    for root in roots:
        for profile in sorted(path for path in root.iterdir() if path.is_dir()):
            if not (profile / "io_data.json").is_file():
                continue
            pages: list[dict[str, Any]] = []
            for path in sorted(profile.rglob("*.db")):
                try:
                    if path.stat().st_size < WECOM_PAGE_SIZE:
                        continue
                    with path.open("rb") as handle:
                        page = handle.read(WECOM_PAGE_SIZE)
                except OSError:
                    continue
                if database_format(page) == "wecom-wxsqlite3-aes128":
                    pages.append(
                        {
                            "rel": str(path.relative_to(profile)),
                            "path": path,
                            "page": page,
                        }
                    )
            if pages:
                index += 1
                profiles.append({"index": index, "root": profile, "pages": pages})
    return profiles


def _candidate_masters(candidate: bytes) -> list[tuple[str, bytes]]:
    masters: list[tuple[str, bytes]] = []
    if len(candidate) == WECOM_KEY_SIZE:
        masters.append(("raw", candidate))
    if 8 <= len(candidate) <= 64:
        masters.append(("kdf", derive_master_key(candidate)))
    if (
        len(candidate) == WECOM_KEY_SIZE * 2
        and all(chr(value) in "0123456789abcdefABCDEF" for value in candidate)
    ):
        try:
            decoded = bytes.fromhex(candidate.decode("ascii"))
        except ValueError:
            decoded = b""
        if len(decoded) == WECOM_KEY_SIZE:
            masters.append(("hex", decoded))
            masters.append(("hex-kdf", derive_master_key(decoded)))
    unique: list[tuple[str, bytes]] = []
    seen: set[bytes] = set()
    for mode, master in masters:
        if master not in seen:
            seen.add(master)
            unique.append((mode, master))
    return unique


def _validate_keys(
    key_hex_values: list[str],
    profiles: list[dict[str, Any]],
    tested: set[str],
    key_map: dict[int, dict[str, bytes]],
    reported: set[tuple[int, str]],
) -> bool:
    added = False
    for key_hex in key_hex_values:
        try:
            candidate = bytes.fromhex(key_hex)
        except ValueError:
            continue
        if len(candidate) != WECOM_KEY_SIZE:
            continue
        digest = hashlib.sha256(candidate).hexdigest()
        if digest in tested:
            continue
        tested.add(digest)
        for mode, master in _candidate_masters(candidate):
            for profile in profiles:
                matched = [
                    item["rel"]
                    for item in profile["pages"]
                    if validate_wecom_key(master, item["page"])
                ]
                if not matched:
                    continue
                mapping = key_map.setdefault(profile["index"], {})
                for rel in matched:
                    mapping.setdefault(rel, master)
                    reported.add((profile["index"], rel))
                print(
                    f"key_verified profile={profile['index']} "
                    f"validated_databases={len(matched)}/{len(profile['pages'])} "
                    f"mode={mode}",
                    flush=True,
                )
                added = True
    return added


def _prepare_shadow_copy(app: Path, work_root: Path) -> tuple[Path, Path]:
    copy_app = work_root / "企业微信.app"
    shutil.copytree(app, copy_app, symlinks=True)
    result = subprocess.run(
        [
            "/usr/bin/codesign",
            "--force",
            "--deep",
            "--sign",
            "-",
            "--preserve-metadata=entitlements",
            str(copy_app),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError("ad-hoc re-signing of the temporary WeCom copy failed")
    executable = copy_app / "Contents" / "MacOS" / "企业微信"
    if not executable.is_file():
        raise RuntimeError("temporary WeCom executable not found")
    return copy_app, executable


def _process_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _open_db_handle_count(pid: int) -> int:
    try:
        result = subprocess.run(
            ["/usr/sbin/lsof", "-p", str(pid), "-Fn"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return -1
    count = 0
    for line in result.stdout.splitlines():
        if not line.startswith("n"):
            continue
        name = line[1:].lower()
        if name.endswith((".db", ".db-wal", ".db-shm", ".db-journal")):
            count += 1
    return count


def _capture_keys(
    executable: Path,
    profiles: list[dict[str, Any]],
    duration: int,
) -> dict[int, dict[str, bytes]]:
    try:
        import frida
    except ImportError as error:
        raise RuntimeError(
            "frida is required for shadow capture; run with `uv run --with frida`"
        ) from error

    key_map: dict[int, dict[str, bytes]] = {}
    tested: set[str] = set()
    reported: set[tuple[int, str]] = set()
    pid = None
    session = None
    script = None
    devnull_fd = None
    try:
        device = frida.get_local_device()
        devnull_fd = os.open(os.devnull, os.O_WRONLY)

        def discard_output(_pid: int, _fd: int, data: bytes) -> None:
            try:
                os.write(devnull_fd, bytes(data))
            except OSError:
                pass

        try:
            device.on("output", discard_output)
        except Exception:
            pass
        try:
            pid = device.spawn([str(executable)], stdio="pipe")
        except TypeError:
            pid = device.spawn([str(executable)])
        session = device.attach(pid)
        script = session.create_script(FRIDA_AGENT)
        script.load()
        device.resume(pid)
        print(
            "shadow_copy_started; if a login screen appears, log in manually",
            flush=True,
        )
        time.sleep(5.0)
        print(
            f"alive_after_5s={_process_alive(pid)} "
            f"open_db_handles={_open_db_handle_count(pid)}",
            flush=True,
        )
        deadline = time.monotonic() + duration
        while time.monotonic() < deadline:
            if not _process_alive(pid):
                break
            try:
                polled = script.exports_sync.poll()
            except Exception:
                time.sleep(0.5)
                continue
            hooks = polled.get("hooks", [])
            if not hooks:
                print("page crypt hooks not installed", file=sys.stderr)
                time.sleep(0.5)
                continue
            _validate_keys(
                polled.get("keys", []),
                profiles,
                tested,
                key_map,
                reported,
            )
            for profile in profiles:
                covered = key_map.get(profile["index"], {})
                if (
                    "Messages1/Info.db" in covered
                    and "Messages1/Session.db" in covered
                ):
                    return key_map
            time.sleep(0.3)
        return key_map
    finally:
        if pid is not None and _process_alive(pid):
            try:
                device.kill(pid)
            except Exception:
                pass
        if script is not None:
            try:
                script.unload()
            except Exception:
                pass
        if session is not None:
            try:
                session.detach()
            except Exception:
                pass
        if devnull_fd is not None:
            try:
                os.close(devnull_fd)
            except OSError:
                pass


def _prepare_output_dir(output_dir: Path, home: Path, app: Path) -> None:
    resolved = output_dir.resolve()
    forbidden = (
        home / "Library" / "Containers",
        app,
    )
    for root in forbidden:
        try:
            if resolved.is_relative_to(root.resolve()):
                raise ValueError("output directory must be outside WeCom data and application")
        except OSError:
            continue
    if output_dir.exists():
        if not output_dir.is_dir() or any(output_dir.iterdir()):
            raise ValueError("output directory must be absent or empty")
    else:
        output_dir.mkdir(parents=True, mode=0o700)
    os.chmod(output_dir, 0o700)


def _prepare_keys_dir(
    keys_dir: Path,
    home: Path,
    app: Path,
    output_dir: Path | None,
) -> Path:
    resolved = keys_dir.expanduser().resolve()
    forbidden = (
        home / "Library" / "Containers",
        app,
    )
    for root in forbidden:
        try:
            if resolved.is_relative_to(root.resolve()):
                raise ValueError("keys directory must be outside WeCom data and application")
        except OSError:
            continue
    if output_dir is not None:
        try:
            if resolved.is_relative_to(output_dir.expanduser().resolve()):
                raise ValueError("keys directory must be outside the decrypted output")
        except OSError:
            pass
    keys_dir = keys_dir.expanduser()
    if keys_dir.exists() and not keys_dir.is_dir():
        raise ValueError("keys path exists but is not a directory")
    keys_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(keys_dir, 0o700)
    return keys_dir.resolve()


def _decrypt_keys(
    profiles: list[dict[str, Any]],
    key_map: dict[int, dict[str, bytes]],
    output_dir: Path,
) -> None:
    ok = 0
    weak_checks = 0
    failed: list[str] = []
    for profile in profiles:
        mapping = key_map.get(profile["index"])
        if not mapping:
            continue
        by_rel = {item["rel"]: item for item in profile["pages"]}
        profile_root = output_dir / f"profile-{profile['index']}"
        profile_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(profile_root, 0o700)
        for rel, master in sorted(mapping.items()):
            item = by_rel[rel]
            destination = profile_root / rel
            destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(destination.parent, 0o700)
            try:
                decrypt_wecom_database(item["path"], destination, master)
                with sqlite3.connect(
                    f"file:{destination}?mode=ro&immutable=1",
                    uri=True,
                    timeout=5,
                ) as connection:
                    result = connection.execute("PRAGMA quick_check").fetchall()
                if result != [("ok",)]:
                    failed.append(rel)
                    continue
                ok += 1
            except sqlite3.OperationalError as error:
                message = str(error).lower()
                if "unknown tokenizer" in message or "sql logic error" in message:
                    weak_checks += 1
                    ok += 1
                else:
                    failed.append(rel)
            except Exception:
                failed.append(rel)
    print(
        f"decrypted={ok} quick_check_tokenizer_limited={weak_checks} "
        f"failed={len(failed)}",
        flush=True,
    )
    if failed:
        print("failed=" + ",".join(sorted(failed)), file=sys.stderr)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Capture verified WeCom 5.0.16 database keys and optionally decrypt."
    )
    parser.add_argument("--app", type=Path, default=DEFAULT_APP)
    parser.add_argument("--duration", type=int, default=60)
    parser.add_argument("--check", action="store_true", help="Verify build and exit")
    parser.add_argument(
        "--confirm-shadow-capture",
        action="store_true",
        help="Explicitly authorize temporary copy, ad-hoc re-sign and Frida capture",
    )
    parser.add_argument("--decrypt", action="store_true")
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument(
        "--keys-dir",
        type=Path,
        help="Save verified keys as keys-profile-<index>.json in this private directory",
    )
    args = parser.parse_args()

    if args.duration < 1 or args.duration > 3600:
        parser.error("--duration must be between 1 and 3600 seconds")
    if args.output_dir is not None and not args.decrypt:
        parser.error("--output-dir requires --decrypt")
    if args.decrypt and args.output_dir is None:
        parser.error("--decrypt requires --output-dir")
    if args.check and args.keys_dir is not None:
        parser.error("--keys-dir cannot be combined with --check")
    if not args.check and not args.confirm_shadow_capture:
        parser.error(
            "--confirm-shadow-capture is required to copy, re-sign and launch a temporary app"
        )

    home = Path.home()
    try:
        build = _check_build(args.app)
        profiles = _discover_profiles(home)
        encrypted_count = sum(len(profile["pages"]) for profile in profiles)
        print(
            f"wecom={build['version']}/{build['build']} arch={EXPECTED_ARCH} "
            f"uuid={build['uuid']} profiles={len(profiles)} "
            f"encrypted_databases={encrypted_count}",
            flush=True,
        )
        running = _running_wecom_pids(args.app)
        if args.check:
            print(
                f"original_wecom_running={bool(running)} "
                f"shadow_capture_supported=True"
            )
            return 0
        if running:
            print(
                "The installed WeCom client is running. Quit it manually before "
                "shadow capture; this tool will not quit or modify it.",
                file=sys.stderr,
            )
            return 2
        if not profiles:
            print("No encrypted WeCom profiles found", file=sys.stderr)
            return 2
        if args.decrypt:
            _prepare_output_dir(args.output_dir, home, args.app)

        work_parent = home / "Library" / "Application Support" / "chatvault-mcp"
        work_parent.mkdir(parents=True, exist_ok=True)
        os.chmod(work_parent, 0o700)
        work_root = Path(
            tempfile.mkdtemp(prefix="wecom-shadow-", dir=work_parent)
        )
        os.chmod(work_root, 0o700)
        try:
            _, executable = _prepare_shadow_copy(args.app, work_root)
            key_map = _capture_keys(executable, profiles, args.duration)
        finally:
            shutil.rmtree(work_root, ignore_errors=True)
        if not key_map:
            print("No verified WeCom database key was captured", file=sys.stderr)
            return 3
        print(
            f"keys_captured={len({key for mapping in key_map.values() for key in mapping.values()})} "
            f"validated_databases={sum(len(mapping) for mapping in key_map.values())}",
            flush=True,
        )
        if args.keys_dir is not None:
            keys_dir = _prepare_keys_dir(
                args.keys_dir,
                home,
                args.app,
                args.output_dir,
            )
            saved_profiles = 0
            for profile_index, mapping in sorted(key_map.items()):
                WeComKeyStore(
                    keys_dir / f"keys-profile-{profile_index}.json"
                ).merge(mapping)
                saved_profiles += 1
            print(
                f"saved_keys_profiles={saved_profiles} keys_dir={keys_dir}",
                flush=True,
            )
        if args.decrypt:
            _decrypt_keys(profiles, key_map, args.output_dir)
            print(f"output_dir={args.output_dir}", flush=True)
            print(
                "Decrypted files are private chat data. Keep the output directory "
                "owner-only and delete it when verification is complete."
            )
        return 0
    except (RuntimeError, ValueError, OSError) as error:
        print(f"wecom_capture: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
