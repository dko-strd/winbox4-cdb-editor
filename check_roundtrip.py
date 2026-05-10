#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 dko-strd
"""Verify that parse + serialize is byte-identical to the input file.

Usage: ./check_roundtrip.py <file.cdb>
"""
import sys
from pathlib import Path

from winbox_cdb import read_file, serialize


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: check_roundtrip.py <file.cdb>", file=sys.stderr)
        return 2
    path = argv[1]
    original = Path(path).read_bytes()
    _, records = read_file(path)
    rebuilt = serialize(records)
    if original == rebuilt:
        print(f"OK  {path}: {len(records)} records, {len(original)} bytes, byte-identical round-trip")
        return 0
    print(f"FAIL {path}: round-trip differs", file=sys.stderr)
    print(f"  original len={len(original)} rebuilt len={len(rebuilt)}", file=sys.stderr)
    # find first differing byte
    n = min(len(original), len(rebuilt))
    for i in range(n):
        if original[i] != rebuilt[i]:
            lo = max(0, i - 8)
            hi = min(n, i + 16)
            print(f"  first diff at {i:#x}: orig {original[lo:hi].hex()!s} vs rebuilt {rebuilt[lo:hi].hex()!s}", file=sys.stderr)
            break
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
