#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 dko-strd
"""Winbox 4 .cdb connection database editor.

Targets one connection at a time, looked up by its address (IP or MAC).
Supports: list, show, set (comment/group), delete.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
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
FID_SESSION = 12

KIND_MANAGED = b"\x05\x00\x00\x00"
KIND_SUBENTRY = b"\x07\x00\x00\x01"

CSV_COLUMNS = [
    "__source_sha256",
    "__record_index",
    "__record_hash",
    "__action",
    "__clone_from",
    "__delete",
    "kind",
    "name",
    "address",
    "user",
    "password",
    "comment",
    "group",
    "romon_agent",
    "session",
    "keep_password",
]

CSV_EDITABLE_COLUMNS = {
    "address": FID_ADDR,
    "user": FID_LOGIN,
    "password": FID_PASSWORD,
    "comment": FID_COMMENT,
    "group": FID_GROUP,
    "romon_agent": FID_ROMON_AGENT,
}

CSV_ADD_COLUMNS = {
    "name": FID_NAME,
    "address": FID_ADDR,
    "user": FID_LOGIN,
    "password": FID_PASSWORD,
    "comment": FID_COMMENT,
    "group": FID_GROUP,
    "romon_agent": FID_ROMON_AGENT,
    "session": FID_SESSION,
    "keep_password": FID_KEEP_PWD,
}

CSV_READONLY_COLUMNS = ("kind", "name", "session", "keep_password")
CSV_RECORD_ID_KEY = 0xFE0001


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


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def record_hash(rec: Record) -> str:
    return sha256_bytes(bytes(rec.body))


def clone_record(rec: Record) -> Record:
    cloned = Record(kind=rec.kind, body=bytearray(rec.body))
    cloned.fields = parse_record(cloned.body)
    return cloned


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


def csv_row_for_record(source_hash: str, idx: int, rec: Record) -> dict[str, str]:
    return {
        "__source_sha256": source_hash,
        "__record_index": str(idx),
        "__record_hash": record_hash(rec),
        "__action": "",
        "__clone_from": "",
        "__delete": "",
        "kind": rec.kind.hex(),
        "name": get_str(rec, FID_NAME),
        "address": get_str(rec, FID_ADDR),
        "user": get_str(rec, FID_LOGIN),
        "password": get_str(rec, FID_PASSWORD),
        "comment": get_str(rec, FID_COMMENT),
        "group": get_str(rec, FID_GROUP),
        "romon_agent": get_str(rec, FID_ROMON_AGENT),
        "session": get_str(rec, FID_SESSION),
        "keep_password": get_str(rec, FID_KEEP_PWD),
    }


def _clean_meta(value: str | None) -> str:
    return (value or "").strip()


def _row_value(row: dict[str, str | None], col: str) -> str:
    value = row.get(col, "")
    return "" if value is None else value


def _truthy(value: str | None) -> bool:
    return _clean_meta(value).lower() in {"1", "true", "yes", "y", "delete", "deleted"}


def _validate_string_bytes(col: str, value: str, row_num: int) -> bytes:
    raw = value.encode("utf-8")
    if len(raw) > 254:
        raise ValueError(
            f"CSV row {row_num}: {col!r} is {len(raw)} UTF-8 bytes; max is 254"
        )
    return raw


def _csv_field_value(col: str, value: str, row_num: int) -> str:
    if col == "address":
        value = value.strip()
        if not value:
            raise ValueError(f"CSV row {row_num}: address cannot be empty")
    elif col == "romon_agent":
        value = value.strip()
        if value:
            try:
                ipaddress.ip_address(value)
            except ValueError:
                raise ValueError(
                    f"CSV row {row_num}: romon_agent {value!r} is not a valid IP address"
                ) from None
    _validate_string_bytes(col, value, row_num)
    return value


def _set_csv_field(rec: Record, col: str, fid: int, value: str, row_num: int) -> bool:
    value = _csv_field_value(col, value, row_num)
    field = get_field(rec, fid)
    if field is None:
        if value == "":
            return False
        raise ValueError(
            f"CSV row {row_num}: record has no {col!r} field (fid={fid}); "
            "choose a clone/source row that already has it"
        )
    old = get_str(rec, fid)
    if value == old:
        return False
    set_string_field(rec, fid, value.encode("utf-8"))
    return True


def _skip_tlv_payload(body: bytearray, pos: int, tcode: int) -> int | None:
    n = len(body)
    if tcode in (0x00, 0x01):
        return pos
    if tcode == 0x09:
        return pos + 1 if pos + 1 <= n else None
    if tcode == 0x08:
        return pos + 4 if pos + 4 <= n else None
    if tcode == 0x10:
        return pos + 8 if pos + 8 <= n else None
    if tcode == 0x18:
        return pos + 16 if pos + 16 <= n else None
    if tcode in (0x21, 0x29, 0x31):
        if pos >= n:
            return None
        ln = body[pos]
        return pos + 1 + ln if pos + 1 + ln <= n else None
    if tcode in (0x20, 0x28, 0x30):
        if pos + 2 > n:
            return None
        ln = int.from_bytes(body[pos : pos + 2], "little")
        return pos + 2 + ln if pos + 2 + ln <= n else None
    return None


def set_u32_tlv(rec: Record, full_key: int, value: int) -> bool:
    if not 0 <= value <= 0xFFFFFFFF:
        raise ValueError(f"cannot store u32 field {full_key:#x}={value}")
    i = 2  # past "M2"
    body = rec.body
    while i + 4 <= len(body):
        key = body[i] | (body[i + 1] << 8) | (body[i + 2] << 16)
        tcode = body[i + 3]
        payload = i + 4
        end = _skip_tlv_payload(body, payload, tcode)
        if end is None:
            return False
        if key == full_key:
            if tcode == 0x09:
                if value > 255:
                    raise ValueError(
                        f"cannot store compact field {full_key:#x}={value}; max is 255"
                    )
                body[payload] = value
            elif tcode == 0x08:
                body[payload : payload + 4] = value.to_bytes(4, "little")
            else:
                raise ValueError(
                    f"field {full_key:#x} is tcode {tcode:#x}, not u32"
                )
            rec.fields = parse_record(rec.body)
            return True
        i = end
    return False


def _parse_csv_rows(path: str) -> list[tuple[int, dict[str, str | None]]]:
    with open(path, newline="", encoding="utf-8-sig") as fh:
        sample = fh.read(8192)
        fh.seek(0)
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
        except csv.Error:
            dialect = csv.excel
        reader = csv.DictReader(fh, dialect=dialect)
        if reader.fieldnames is None:
            raise ValueError("CSV has no header row")
        missing = [col for col in CSV_COLUMNS if col not in reader.fieldnames]
        if missing:
            raise ValueError(f"CSV is missing required columns: {', '.join(missing)}")
        rows = []
        for line_num, row in enumerate(reader, start=2):
            extra = row.get(None)
            if extra:
                raise ValueError(f"CSV row {line_num}: too many cells: {extra!r}")
            if not any((_row_value(row, col) or "").strip() for col in CSV_COLUMNS):
                continue
            rows.append((line_num, row))
    return rows


def _normalized_readonly_value(col: str, value: str) -> str:
    if col == "kind":
        cleaned = value.strip().lower()
        if re.fullmatch(r"[0-9a-f]{1,8}", cleaned):
            return cleaned.zfill(8)
    return value


def _validate_existing_row(
    row: dict[str, str | None],
    expected: dict[str, str],
    idx: int,
    row_num: int,
) -> None:
    for col in ("__source_sha256", "__record_index", "__record_hash", *CSV_READONLY_COLUMNS):
        got = _normalized_readonly_value(col, _row_value(row, col))
        want = _normalized_readonly_value(col, expected[col])
        if got != want:
            raise ValueError(
                f"CSV row {row_num}: read-only column {col!r} changed for "
                f"record #{idx} (got {got!r}, expected {expected[col]!r})"
            )
    if _clean_meta(_row_value(row, "__clone_from")):
        raise ValueError(
            f"CSV row {row_num}: __clone_from is only valid with __action=add"
        )


def _build_records_from_csv(
    source_hash: str,
    records: list[Record],
    rows: list[tuple[int, dict[str, str | None]]],
    *,
    allow_add: bool,
) -> tuple[list[Record], list[str]]:
    result = [clone_record(rec) for rec in records]
    seen: set[int] = set()
    deleted: set[int] = set()
    added: list[Record] = []
    report = {
        "edited_records": 0,
        "changed_fields": 0,
        "deleted_records": 0,
        "added_records": 0,
    }
    warnings: list[str] = []

    for row_num, row in rows:
        action = _clean_meta(_row_value(row, "__action")).lower()
        if action in {"", "update"}:
            action = "update"
        elif action == "delete":
            action = "update"
            row["__delete"] = "yes"
        elif action != "add":
            raise ValueError(f"CSV row {row_num}: unsupported __action {action!r}")

        row_source = _row_value(row, "__source_sha256")
        if row_source != source_hash:
            raise ValueError(
                f"CSV row {row_num}: __source_sha256 does not match the input .cdb"
            )

        if action == "add":
            if not allow_add:
                raise ValueError(
                    f"CSV row {row_num}: add rows require --allow-add"
                )
            if _truthy(_row_value(row, "__delete")):
                raise ValueError(f"CSV row {row_num}: add row cannot also be deleted")
            clone_from = _clean_meta(_row_value(row, "__clone_from"))
            if not clone_from:
                clone_from = _clean_meta(_row_value(row, "__record_index"))
            if not clone_from.isdigit():
                raise ValueError(
                    f"CSV row {row_num}: add row needs __clone_from or __record_index"
                )
            source_idx = int(clone_from)
            if source_idx < 0 or source_idx >= len(records):
                raise ValueError(
                    f"CSV row {row_num}: clone source #{source_idx} is out of range"
                )
            row_hash = _clean_meta(_row_value(row, "__record_hash"))
            if row_hash and row_hash != record_hash(records[source_idx]):
                raise ValueError(
                    f"CSV row {row_num}: __record_hash does not match clone source "
                    f"#{source_idx}"
            )

            rec = clone_record(records[source_idx])
            next_id = len(records) + len(added) + 1
            if not set_u32_tlv(rec, CSV_RECORD_ID_KEY, next_id):
                raise ValueError(
                    f"CSV row {row_num}: clone source #{source_idx} has no "
                    f"record id field {CSV_RECORD_ID_KEY:#x}"
                )

            name = _row_value(row, "name") or _row_value(row, "comment") or _row_value(row, "address")
            row["name"] = name
            for col, fid in CSV_ADD_COLUMNS.items():
                value = _row_value(row, col)
                if col in {"session", "keep_password"} and value == "":
                    continue
                _set_csv_field(rec, col, fid, value, row_num)
            added.append(rec)
            report["added_records"] += 1
            continue

        raw_idx = _clean_meta(_row_value(row, "__record_index"))
        if not raw_idx.isdigit():
            raise ValueError(f"CSV row {row_num}: invalid __record_index {raw_idx!r}")
        idx = int(raw_idx)
        if idx < 0 or idx >= len(records):
            raise ValueError(f"CSV row {row_num}: record index #{idx} is out of range")
        if idx in seen:
            raise ValueError(f"CSV row {row_num}: duplicate record index #{idx}")
        seen.add(idx)

        expected = csv_row_for_record(source_hash, idx, records[idx])
        _validate_existing_row(row, expected, idx, row_num)

        if _truthy(_row_value(row, "__delete")):
            deleted.add(idx)
            report["deleted_records"] += 1
            continue

        changed = 0
        for col, fid in CSV_EDITABLE_COLUMNS.items():
            new_value = _row_value(row, col)
            old_value = expected[col]
            if col in {"address", "romon_agent"}:
                old_value = old_value.strip()
            if new_value != old_value:
                if _set_csv_field(result[idx], col, fid, new_value, row_num):
                    changed += 1
        if changed:
            report["edited_records"] += 1
            report["changed_fields"] += changed

    missing = sorted(set(range(len(records))) - seen)
    if missing:
        shown = ", ".join(f"#{i}" for i in missing[:8])
        suffix = "..." if len(missing) > 8 else ""
        raise ValueError(
            f"CSV is missing {len(missing)} original record rows ({shown}{suffix}); "
            "use __delete=yes instead of removing rows"
        )

    new_records = [rec for idx, rec in enumerate(result) if idx not in deleted]
    new_records.extend(added)

    addrs: dict[str, int] = {}
    duplicate_addrs: set[str] = set()
    for rec in new_records:
        addr = get_str(rec, FID_ADDR)
        if addr:
            if addr in addrs:
                duplicate_addrs.add(addr)
            addrs[addr] = addrs.get(addr, 0) + 1
    if duplicate_addrs:
        warnings.append(
            "duplicate addresses present: " + ", ".join(sorted(duplicate_addrs)[:8])
        )

    summary = [
        f"edited={report['edited_records']}",
        f"fields={report['changed_fields']}",
        f"deleted={report['deleted_records']}",
        f"added={report['added_records']}",
        f"records_out={len(new_records)}",
    ]
    return new_records, summary + warnings


def cmd_export_csv(args: argparse.Namespace) -> int:
    out_path = Path(args.csv)
    if out_path.exists() and not args.force:
        print(
            f"refusing to overwrite existing CSV {str(out_path)!r}; pass --force",
            file=sys.stderr,
        )
        return 1

    source = Path(args.file).read_bytes()
    source_hash = sha256_bytes(source)
    _, records = read_file(args.file)

    with open(out_path, "w", newline="", encoding="utf-8-sig") as fh:
        writer = csv.DictWriter(
            fh,
            fieldnames=CSV_COLUMNS,
            quoting=csv.QUOTE_ALL,
            lineterminator="\n",
        )
        writer.writeheader()
        for idx, rec in enumerate(records):
            writer.writerow(csv_row_for_record(source_hash, idx, rec))

    print(f"exported {len(records)} records to {out_path}")
    return 0


def _verify_written_file(path: str, expected: bytes) -> None:
    _, records = read_file(path)
    rebuilt = serialize(records)
    if rebuilt != expected:
        raise RuntimeError("post-write parse/serialize verification failed")


def cmd_import_csv(args: argparse.Namespace) -> int:
    if args.apply and args.out:
        print("choose either --apply or --out, not both", file=sys.stderr)
        return 1

    if args.apply:
        _check_lock(args.file)

    original = Path(args.file).read_bytes()
    source_hash = sha256_bytes(original)
    _, records = read_file(args.file)

    try:
        rows = _parse_csv_rows(args.csv)
        new_records, report = _build_records_from_csv(
            source_hash,
            records,
            rows,
            allow_add=args.allow_add,
        )
    except ValueError as e:
        print(f"CSV import refused: {e}", file=sys.stderr)
        return 1

    new_buf = serialize(new_records)
    changed = new_buf != original
    print("CSV import OK: " + ", ".join(report))
    if not changed:
        print("No byte changes.")

    if args.out:
        out_path = Path(args.out)
        if out_path.exists() and not args.force:
            print(
                f"refusing to overwrite existing output {str(out_path)!r}; pass --force",
                file=sys.stderr,
            )
            return 1
        if out_path.resolve() == Path(args.file).resolve():
            print("use --apply to write back to the input file", file=sys.stderr)
            return 1
        try:
            _atomic_write(str(out_path), new_buf)
            _verify_written_file(str(out_path), new_buf)
        except Exception as e:
            print(f"write failed: {e}", file=sys.stderr)
            return 5
        print(f"wrote {out_path}")
        return 0

    if args.apply:
        bak, status = _backup(args.file)
        try:
            _atomic_write(args.file, new_buf)
            _verify_written_file(args.file, new_buf)
        except Exception as e:
            Path(args.file).write_bytes(Path(bak).read_bytes())
            print(f"write failed, restored backup: {e}", file=sys.stderr)
            return 5
        print(f"updated {args.file}  backup {status}: {bak}")
        return 0

    print("Dry run only. Pass --out <file.cdb> or --apply to write changes.")
    return 0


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

    pexp = sub.add_parser("export-csv", help="export entries to an editable CSV")
    pexp.add_argument("csv", help="path to write the CSV file")
    pexp.add_argument("--force", action="store_true", help="overwrite an existing CSV")
    pexp.set_defaults(func=cmd_export_csv)

    pimp = sub.add_parser(
        "import-csv",
        help="validate/import an edited CSV; dry-run unless --out or --apply is used",
    )
    pimp.add_argument("csv", help="path to the edited CSV file")
    pimp.add_argument("--out", help="write the edited database to a new .cdb file")
    pimp.add_argument(
        "--apply",
        action="store_true",
        help="write changes back to the input .cdb using the normal backup policy",
    )
    pimp.add_argument(
        "--allow-add",
        action="store_true",
        help="allow rows with __action=add to clone an existing record",
    )
    pimp.add_argument(
        "--force",
        action="store_true",
        help="overwrite an existing --out file",
    )
    pimp.set_defaults(func=cmd_import_csv)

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
