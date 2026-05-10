#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 dko-strd
"""Winbox 4 .cdb connection database editor.

Targets one connection at a time, looked up by its address (IP or MAC).
Supports: list, show, set (comment/group), delete.
"""
from __future__ import annotations

import argparse
import ipaddress
import os
import re
import struct
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

MAGIC = b"\x0d\xf0\x1d\xc0"

FID_NAME = 0
FID_ADDR = 1
FID_LOGIN = 2
FID_PASSWORD = 3
FID_COMMENT = 4
FID_KEEP_PWD = 6
FID_GROUP = 8
FID_ROMON_AGENT = 11

KIND_MANAGED = b"\x05\x00\x00\x00"
KIND_SUBENTRY = b"\x07\x00\x00\x01"


@dataclass
class Field:
    fid: int
    framing: str  # "explicit" or "implicit"
    head_offset: int  # offset of field header (id-bytes or 09 00 fe)
    data_offset: int  # offset of the data bytes inside record body
    length: int
    value: bytes


@dataclass
class Record:
    kind: bytes
    body: bytearray
    fields: list[Field] = field(default_factory=list)


def parse_record(body: bytes) -> list[Field]:
    """Walk a record body and extract every length-prefixed string field.

    Two framings:
        explicit:  <fid:u24_le> 21 <len:u8> <data>
        implicit:  09 00 FE 21 <len:u8> <data>     (used for field id 0)
    Heuristic: a 0x21 byte at offset i is a field tag if
      - i+1 < len(body) and i+2+body[i+1] <= len(body), AND
      - the 3 bytes at i-3..i-1 are either <fid_byte>00 00 (explicit) or 09 00 FE (implicit).
    Otherwise the 0x21 is data, not a tag.
    """
    fields: list[Field] = []
    i = 6  # past "M2" + 4-byte kind
    n = len(body)
    while i < n:
        if body[i] != 0x21 or i + 2 > n:
            i += 1
            continue
        ln = body[i + 1]
        if i + 2 + ln > n:
            i += 1
            continue
        if i < 3:
            i += 1
            continue
        prev3 = body[i - 3 : i]
        framing: str | None = None
        fid = -1
        if prev3 == b"\x09\x00\xfe":
            framing = "implicit"
            fid = FID_NAME
        elif prev3[1] == 0x00 and prev3[2] == 0x00:
            # explicit: <fid_byte> 00 00
            framing = "explicit"
            fid = prev3[0]
        if framing is None:
            i += 1
            continue
        head_off = i - 3
        data_off = i + 2
        data = bytes(body[data_off : data_off + ln])
        fields.append(Field(fid, framing, head_off, data_off, ln, data))
        i = data_off + ln
    return fields


def read_file(path: str) -> tuple[bytes, list[Record]]:
    buf = Path(path).read_bytes()
    if buf[:4] != MAGIC:
        raise ValueError(f"bad magic: {buf[:4].hex()}, expected {MAGIC.hex()}")
    off = 4
    records: list[Record] = []
    while off < len(buf):
        if off + 4 > len(buf):
            raise ValueError(f"truncated size prefix at offset {off}")
        (size,) = struct.unpack_from("<I", buf, off)
        off += 4
        if off + size > len(buf):
            raise ValueError(f"record at {off} overruns file (size={size})")
        body = bytearray(buf[off : off + size])
        if body[:2] != b"M2":
            raise ValueError(f"bad record marker at {off}: {bytes(body[:2])!r}")
        kind = bytes(body[2:6])
        rec = Record(kind=kind, body=body)
        rec.fields = parse_record(rec.body)
        records.append(rec)
        off += size
    return MAGIC, records


def serialize(records: Iterable[Record]) -> bytes:
    out = bytearray(MAGIC)
    for r in records:
        out += struct.pack("<I", len(r.body))
        out += r.body
    return bytes(out)


def get_field(rec: Record, fid: int) -> Field | None:
    for f in rec.fields:
        if f.fid == fid:
            return f
    return None


def set_string_field(rec: Record, fid: int, new_value: bytes) -> int:
    """Replace the data of an existing string field. Returns Δlen."""
    f = get_field(rec, fid)
    if f is None:
        raise KeyError(f"record has no field id {fid}")
    if len(new_value) > 254:
        raise ValueError(f"value too long ({len(new_value)} bytes); max 254")
    old_total = 1 + 1 + f.length  # tag(0x21) + len(1) + data
    new_total = 1 + 1 + len(new_value)
    delta = new_total - old_total
    # splice: replace bytes from data_offset-2 (0x21) up to data_offset+length
    start = f.data_offset - 2  # the 0x21 tag
    end = f.data_offset + f.length
    rec.body[start:end] = bytes([0x21, len(new_value)]) + new_value
    # re-parse fields (offsets shifted)
    rec.fields = parse_record(rec.body)
    return delta


MAC_RE = re.compile(r"^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$")


def normalize_address(value: str) -> str:
    """Validate and normalize an address (IPv4 / IPv6 / MAC).

    Returns the canonical string form:
      - MAC addresses are upper-cased (`aa:bb:..` -> `AA:BB:..`).
      - IPv4 / IPv6 are returned in their `ipaddress` canonical form.
    Raises `ValueError` if the input matches none of the three formats.
    """
    s = value.strip()
    if MAC_RE.match(s):
        return s.upper()
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        raise ValueError(
            f"{value!r} is not a valid IPv4, IPv6 or MAC address"
        ) from None


def addr_match(field_addr: bytes, query: str) -> bool:
    try:
        s = field_addr.decode("ascii")
    except UnicodeDecodeError:
        return False
    if ":" in query and ":" in s and len(query) == len(s):
        return s.upper() == query.upper()
    return s == query


def find_by_addr(records: list[Record], query: str) -> list[int]:
    hits: list[int] = []
    for idx, rec in enumerate(records):
        f = get_field(rec, FID_ADDR)
        if f and addr_match(f.value, query):
            hits.append(idx)
    return hits


def get_str(rec: Record, fid: int, default: str = "") -> str:
    f = get_field(rec, fid)
    if f is None:
        return default
    try:
        return f.value.decode("utf-8")
    except UnicodeDecodeError:
        return f.value.decode("latin-1")


def cmd_list(args: argparse.Namespace) -> int:
    _, records = read_file(args.file)
    rows = []
    for idx, rec in enumerate(records):
        addr = get_str(rec, FID_ADDR)
        name = get_str(rec, FID_NAME)
        comment = get_str(rec, FID_COMMENT)
        group = get_str(rec, FID_GROUP)
        if args.group is not None and group != args.group:
            continue
        rows.append((idx, addr, group, comment, name))
    widths = [
        max((len(str(r[i])) for r in rows), default=0)
        for i in range(5)
    ]
    headers = ("#", "address", "group", "comment", "name")
    widths = [max(w, len(h)) for w, h in zip(widths, headers)]
    fmt = "  ".join("{:<" + str(w) + "}" for w in widths)
    print(fmt.format(*headers))
    print(fmt.format(*("-" * w for w in widths)))
    for r in rows:
        print(fmt.format(*r))
    print(f"\n{len(rows)} entr{'y' if len(rows)==1 else 'ies'}.")
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    _, records = read_file(args.file)
    hits = find_by_addr(records, args.addr)
    if not hits:
        print(f"no entry with address {args.addr!r}", file=sys.stderr)
        return 2
    if len(hits) > 1:
        print(f"{len(hits)} entries match address {args.addr!r}:", file=sys.stderr)
        for i in hits:
            print(f"  #{i}  name={get_str(records[i], FID_NAME)!r}  group={get_str(records[i], FID_GROUP)!r}", file=sys.stderr)
        return 3
    rec = records[hits[0]]
    print(f"record  : #{hits[0]}  kind={rec.kind.hex()}  body={len(rec.body)}B")
    for f in rec.fields:
        try:
            shown = f.value.decode("utf-8")
        except UnicodeDecodeError:
            shown = f.value.decode("latin-1")
        print(f"  fid={f.fid:<3} ({f.framing:<8}) len={f.length:<3}  {shown!r}")
    return 0


BACKUP_STALE_SECS = 10 * 60


def _backup(path: str) -> tuple[str, str]:
    """Ensure a `<path>.bak` exists. Returns (backup_path, status).

    Status is "reused" if an existing backup is younger than
    `BACKUP_STALE_SECS`, "created" if a fresh one was just written.

    Aborts via SystemExit if an existing backup is older than the
    threshold — the user must rename or remove it first. This protects
    a known-good pre-batch backup from being overwritten when several
    edits are run in sequence.
    """
    bak = f"{path}.bak"
    bp = Path(bak)
    if bp.exists():
        age = time.time() - bp.stat().st_mtime
        if age > BACKUP_STALE_SECS:
            mins = int(age // 60)
            raise SystemExit(
                f"refusing to write: existing backup {bak!r} is ~{mins} min old (stale).\n"
                f"  Rename or remove it first so a fresh backup can be created.\n"
                f"  (This guards against overwriting a known-good backup with a possibly-broken file.)"
            )
        return bak, "reused"
    Path(bak).write_bytes(Path(path).read_bytes())
    return bak, "created"


def _atomic_write(path: str, data: bytes) -> None:
    tmp = path + ".tmp"
    with open(tmp, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def _check_lock(path: str) -> None:
    if Path(path + ".lock").exists():
        raise SystemExit(f"refusing to write: lock file {path}.lock exists")


def _verify(path: str, expected: dict[int, bytes], addr: str) -> None:
    _, records = read_file(path)
    hits = find_by_addr(records, addr)
    if len(hits) != 1:
        raise SystemExit(f"post-write verification failed: {len(hits)} matches for {addr!r}")
    rec = records[hits[0]]
    for fid, want in expected.items():
        f = get_field(rec, fid)
        got = f.value if f else None
        if got != want:
            raise SystemExit(f"post-write verification failed: fid={fid} got={got!r} want={want!r}")


def cmd_set(args: argparse.Namespace) -> int:
    if (
        args.comment is None
        and args.group is None
        and args.new_addr is None
        and args.user is None
        and args.password is None
        and args.romon_agent is None
    ):
        print(
            "nothing to do (provide --new-addr, --user, --password, "
            "--romon-agent, --comment and/or --group)",
            file=sys.stderr,
        )
        return 1
    _check_lock(args.file)
    _, records = read_file(args.file)
    hits = find_by_addr(records, args.addr)
    if not hits:
        print(f"no entry with address {args.addr!r}", file=sys.stderr)
        return 2
    if len(hits) > 1:
        print(f"{len(hits)} entries match address {args.addr!r}; refuse to edit", file=sys.stderr)
        return 3
    target_idx = hits[0]
    rec = records[target_idx]
    expected: dict[int, bytes] = {}
    verify_addr = args.addr
    if args.new_addr is not None:
        try:
            new_addr = normalize_address(args.new_addr)
        except ValueError as e:
            print(f"invalid --new-addr: {e}", file=sys.stderr)
            return 1
        # collision check: is the new address already used by *another* entry?
        clashes = [i for i in find_by_addr(records, new_addr) if i != target_idx]
        if clashes:
            print(
                f"refuse to set address {new_addr!r}: already used by entry #{clashes[0]} "
                f"(name={get_str(records[clashes[0]], FID_NAME)!r}). "
                f"Remove or change that entry first.",
                file=sys.stderr,
            )
            return 3
        if get_field(rec, FID_ADDR) is None:
            print(f"record has no address field (fid={FID_ADDR}); cannot set", file=sys.stderr)
            return 4
        new_val = new_addr.encode("utf-8")
        set_string_field(rec, FID_ADDR, new_val)
        expected[FID_ADDR] = new_val
        verify_addr = new_addr
    if args.romon_agent is not None:
        ra = args.romon_agent.strip()
        if ra:
            try:
                ipaddress.ip_address(ra)
            except ValueError:
                print(
                    f"invalid --romon-agent: {args.romon_agent!r} is not a valid IP address",
                    file=sys.stderr,
                )
                return 1
        if get_field(rec, FID_ROMON_AGENT) is None:
            print(
                f"record has no RoMON agent field (fid={FID_ROMON_AGENT}); "
                f"cannot set. Add a RoMON agent through Winbox first, then "
                f"this tool can update it.",
                file=sys.stderr,
            )
            return 4
        new_val = ra.encode("utf-8")
        set_string_field(rec, FID_ROMON_AGENT, new_val)
        expected[FID_ROMON_AGENT] = new_val
    if args.user is not None:
        new_val = args.user.encode("utf-8")
        if get_field(rec, FID_LOGIN) is None:
            print(f"record has no login field (fid={FID_LOGIN}); cannot set", file=sys.stderr)
            return 4
        set_string_field(rec, FID_LOGIN, new_val)
        expected[FID_LOGIN] = new_val
    if args.password is not None:
        new_val = args.password.encode("utf-8")
        if get_field(rec, FID_PASSWORD) is None:
            print(f"record has no password field (fid={FID_PASSWORD}); cannot set", file=sys.stderr)
            return 4
        set_string_field(rec, FID_PASSWORD, new_val)
        expected[FID_PASSWORD] = new_val
    if args.comment is not None:
        new_val = args.comment.encode("utf-8")
        if get_field(rec, FID_COMMENT) is None:
            print(f"record has no comment field (fid={FID_COMMENT}); cannot set", file=sys.stderr)
            return 4
        set_string_field(rec, FID_COMMENT, new_val)
        expected[FID_COMMENT] = new_val
    if args.group is not None:
        new_val = args.group.encode("utf-8")
        if get_field(rec, FID_GROUP) is None:
            print(f"record has no group field (fid={FID_GROUP}); cannot set", file=sys.stderr)
            return 4
        set_string_field(rec, FID_GROUP, new_val)
        expected[FID_GROUP] = new_val
    new_buf = serialize(records)
    bak, status = _backup(args.file)
    try:
        _atomic_write(args.file, new_buf)
        _verify(args.file, expected, verify_addr)
    except Exception as e:
        # restore backup
        Path(args.file).write_bytes(Path(bak).read_bytes())
        print(f"write failed, restored backup: {e}", file=sys.stderr)
        return 5
    addr_note = f"addr={args.addr}" if verify_addr == args.addr else f"addr={args.addr} -> {verify_addr}"
    print(f"updated entry #{target_idx} ({addr_note})  backup {status}: {bak}")
    return 0


def cmd_delete(args: argparse.Namespace) -> int:
    _check_lock(args.file)
    _, records = read_file(args.file)
    hits = find_by_addr(records, args.addr)
    if not hits:
        print(f"no entry with address {args.addr!r}", file=sys.stderr)
        return 2
    if len(hits) > 1:
        print(f"{len(hits)} entries match address {args.addr!r}; refuse to delete", file=sys.stderr)
        return 3
    idx = hits[0]
    rec = records[idx]
    name = get_str(rec, FID_NAME)
    group = get_str(rec, FID_GROUP)
    if not args.yes:
        print(f"about to delete entry #{idx}: addr={args.addr} name={name!r} group={group!r}")
        ans = input("type 'yes' to confirm: ").strip().lower()
        if ans != "yes":
            print("aborted.")
            return 1
    del records[idx]
    new_buf = serialize(records)
    bak, status = _backup(args.file)
    try:
        _atomic_write(args.file, new_buf)
        # verify the address is gone
        _, after = read_file(args.file)
        if find_by_addr(after, args.addr):
            raise RuntimeError(f"address {args.addr!r} still present after delete")
    except Exception as e:
        Path(args.file).write_bytes(Path(bak).read_bytes())
        print(f"write failed, restored backup: {e}", file=sys.stderr)
        return 5
    print(f"deleted entry #{idx} (addr={args.addr})  backup {status}: {bak}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Winbox 4 .cdb connection editor")
    p.add_argument("file", help="path to a .cdb file")
    sub = p.add_subparsers(dest="cmd", required=True)

    pl = sub.add_parser("list", help="list entries")
    pl.add_argument("--group", help="filter by exact group")
    pl.set_defaults(func=cmd_list)

    ps = sub.add_parser("show", help="show one entry by address")
    ps.add_argument("--addr", required=True)
    ps.set_defaults(func=cmd_show)

    pset = sub.add_parser(
        "set",
        help="set address, user, password, comment and/or group on one entry",
    )
    pset.add_argument("--addr", required=True, help="lookup address (current value of fid 1)")
    pset.add_argument(
        "--new-addr",
        dest="new_addr",
        default=None,
        help="new address (IPv4, IPv6, or MAC); MAC letters are upper-cased automatically",
    )
    pset.add_argument("--user", default=None, help='new login/user (use "" to clear)')
    pset.add_argument("--password", default=None, help='new password (use "" to clear)')
    pset.add_argument(
        "--romon-agent",
        dest="romon_agent",
        default=None,
        help='new RoMON agent (IPv4/IPv6); use "" to clear. Only updates an '
             "existing field; cannot synthesize a new RoMON agent on records "
             "that don't already have one.",
    )
    pset.add_argument("--comment", default=None, help='new comment (use "" to clear)')
    pset.add_argument("--group", default=None, help='new group (use "" to clear)')
    pset.set_defaults(func=cmd_set)

    pd = sub.add_parser("delete", help="delete one entry by address")
    pd.add_argument("--addr", required=True)
    pd.add_argument("-y", "--yes", action="store_true", help="skip confirmation")
    pd.set_defaults(func=cmd_delete)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
