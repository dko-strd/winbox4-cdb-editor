#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Regression tests for CSV export/import editing workflows."""
from __future__ import annotations

import csv
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import winbox_cdb as cdb  # noqa: E402


ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "winbox_cdb.py"
FIXTURES = ROOT / "tests" / "fixtures"
BASE_CDB = FIXTURES / "test_1.cdb"
BASE_CSV = FIXTURES / "test_1.csv"


def run_tool(*args: str, check: bool = False) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        [sys.executable, str(TOOL), *args],
        cwd=ROOT,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if check and result.returncode != 0:
        raise AssertionError(
            f"command failed: {' '.join(args)}\n"
            f"stdout:\n{result.stdout}\n"
            f"stderr:\n{result.stderr}"
        )
    return result


def load_rows(path: Path) -> list[dict[str, str]]:
    with open(path, newline="", encoding="utf-8-sig") as fh:
        return list(csv.DictReader(fh))


def write_rows(
    path: Path,
    rows: list[dict[str, str]],
    *,
    delimiter: str = ",",
    columns: list[str] | None = None,
) -> None:
    fieldnames = columns or cdb.CSV_COLUMNS
    with open(path, "w", newline="", encoding="utf-8-sig") as fh:
        writer = csv.DictWriter(
            fh,
            fieldnames=fieldnames,
            delimiter=delimiter,
            quoting=csv.QUOTE_ALL if delimiter == "," else csv.QUOTE_MINIMAL,
            lineterminator="\n",
        )
        writer.writeheader()
        for row in rows:
            writer.writerow({col: row.get(col, "") for col in fieldnames})


def read_records(path: Path) -> list[cdb.Record]:
    _, records = cdb.read_file(str(path))
    return records


def assert_roundtrip(path: Path) -> None:
    original = path.read_bytes()
    records = read_records(path)
    assert cdb.serialize(records) == original


def make_csv(tmpdir: Path, mutator=None, *, delimiter: str = ",") -> Path:
    rows = load_rows(BASE_CSV)
    if mutator is not None:
        mutator(rows)
    path = tmpdir / "scenario.csv"
    write_rows(path, rows, delimiter=delimiter)
    return path


def make_add_row(source: dict[str, str], **updates: str) -> dict[str, str]:
    row = dict(source)
    row["__action"] = "add"
    row["__clone_from"] = source["__record_index"]
    row["__record_index"] = ""
    row["__record_hash"] = ""
    row.update(updates)
    return row


def make_romon_cdb(path: Path) -> None:
    records = read_records(BASE_CDB)
    first = cdb.clone_record(records[0])
    first.body.extend(bytes([cdb.FID_ROMON_AGENT, 0x00, 0x00, 0x21, 0x00]))
    first.fields = cdb.parse_record(first.body)
    records[0] = first
    path.write_bytes(cdb.serialize(records))
    assert_roundtrip(path)


class CsvImportTests(unittest.TestCase):
    def assert_success(self, result: subprocess.CompletedProcess[str]) -> None:
        self.assertEqual(
            result.returncode,
            0,
            msg=f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}",
        )

    def assert_failure_contains(
        self,
        result: subprocess.CompletedProcess[str],
        text: str,
    ) -> None:
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(text, result.stdout + result.stderr)

    def test_fixture_csv_is_noop(self) -> None:
        result = run_tool(str(BASE_CDB), "import-csv", str(BASE_CSV))
        self.assert_success(result)
        self.assertIn("No byte changes.", result.stdout)

    def test_export_matches_fixture_rows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "export.csv"
            result = run_tool(str(BASE_CDB), "export-csv", str(out))
            self.assert_success(result)
            self.assertEqual(load_rows(out), load_rows(BASE_CSV))

    def test_edit_existing_text_fields(self) -> None:
        def mutate(rows: list[dict[str, str]]) -> None:
            rows[0]["address"] = "10.0.1.10"
            rows[0]["user"] = "new-user"
            rows[0]["password"] = "new-pass"
            rows[0]["comment"] = "new-comment"
            rows[0]["group"] = "new-group"

        with tempfile.TemporaryDirectory() as tmp:
            tmpdir = Path(tmp)
            csv_path = make_csv(tmpdir, mutate)
            out = tmpdir / "edited.cdb"
            result = run_tool(str(BASE_CDB), "import-csv", str(csv_path), "--out", str(out))
            self.assert_success(result)
            self.assertIn("edited=1", result.stdout)
            self.assertIn("fields=5", result.stdout)
            assert_roundtrip(out)
            records = read_records(out)
            self.assertEqual(cdb.get_str(records[0], cdb.FID_ADDR), "10.0.1.10")
            self.assertEqual(cdb.get_str(records[0], cdb.FID_LOGIN), "new-user")
            self.assertEqual(cdb.get_str(records[0], cdb.FID_PASSWORD), "new-pass")
            self.assertEqual(cdb.get_str(records[0], cdb.FID_COMMENT), "new-comment")
            self.assertEqual(cdb.get_str(records[0], cdb.FID_GROUP), "new-group")

    def test_delete_with_delete_column(self) -> None:
        def mutate(rows: list[dict[str, str]]) -> None:
            rows[1]["__delete"] = "yes"

        with tempfile.TemporaryDirectory() as tmp:
            tmpdir = Path(tmp)
            csv_path = make_csv(tmpdir, mutate)
            out = tmpdir / "deleted.cdb"
            result = run_tool(str(BASE_CDB), "import-csv", str(csv_path), "--out", str(out))
            self.assert_success(result)
            self.assertIn("deleted=1", result.stdout)
            records = read_records(out)
            self.assertEqual(len(records), 3)
            self.assertNotIn("10.0.1.2", [cdb.get_str(rec, cdb.FID_ADDR) for rec in records])

    def test_delete_with_action_delete(self) -> None:
        def mutate(rows: list[dict[str, str]]) -> None:
            rows[2]["__action"] = "delete"

        with tempfile.TemporaryDirectory() as tmp:
            tmpdir = Path(tmp)
            csv_path = make_csv(tmpdir, mutate)
            out = tmpdir / "deleted.cdb"
            result = run_tool(str(BASE_CDB), "import-csv", str(csv_path), "--out", str(out))
            self.assert_success(result)
            self.assertIn("deleted=1", result.stdout)
            records = read_records(out)
            self.assertEqual(len(records), 3)
            self.assertNotIn("10.0.1.3", [cdb.get_str(rec, cdb.FID_ADDR) for rec in records])

    def test_add_by_clone(self) -> None:
        def mutate(rows: list[dict[str, str]]) -> None:
            rows.append(
                make_add_row(
                    rows[0],
                    name="mk-05",
                    address="10.0.1.5",
                    user="clone-user",
                    password="clone-pass",
                    comment="mk-05",
                    group="test-5",
                )
            )

        with tempfile.TemporaryDirectory() as tmp:
            tmpdir = Path(tmp)
            csv_path = make_csv(tmpdir, mutate)
            out = tmpdir / "added.cdb"
            result = run_tool(
                str(BASE_CDB),
                "import-csv",
                str(csv_path),
                "--out",
                str(out),
                "--allow-add",
            )
            self.assert_success(result)
            self.assertIn("added=1", result.stdout)
            records = read_records(out)
            self.assertEqual(len(records), 5)
            self.assertEqual(cdb.get_str(records[-1], cdb.FID_NAME), "mk-05")
            self.assertEqual(cdb.get_str(records[-1], cdb.FID_ADDR), "10.0.1.5")
            self.assertEqual(cdb.get_str(records[-1], cdb.FID_LOGIN), "clone-user")
            self.assertEqual(cdb.get_str(records[-1], cdb.FID_PASSWORD), "clone-pass")
            self.assertEqual(cdb.get_str(records[-1], cdb.FID_COMMENT), "mk-05")
            self.assertEqual(cdb.get_str(records[-1], cdb.FID_GROUP), "test-5")

    def test_semicolon_csv_and_stripped_kind_zero(self) -> None:
        def mutate(rows: list[dict[str, str]]) -> None:
            for row in rows:
                row["kind"] = row["kind"].lstrip("0") or "0"

        with tempfile.TemporaryDirectory() as tmp:
            csv_path = make_csv(Path(tmp), mutate, delimiter=";")
            result = run_tool(str(BASE_CDB), "import-csv", str(csv_path))
            self.assert_success(result)
            self.assertIn("No byte changes.", result.stdout)

    def test_apply_creates_backup_and_writes(self) -> None:
        def mutate(rows: list[dict[str, str]]) -> None:
            rows[0]["group"] = "applied"

        with tempfile.TemporaryDirectory() as tmp:
            tmpdir = Path(tmp)
            work_cdb = tmpdir / "work.cdb"
            shutil.copy2(BASE_CDB, work_cdb)
            csv_path = make_csv(tmpdir, mutate)
            result = run_tool(str(work_cdb), "import-csv", str(csv_path), "--apply")
            self.assert_success(result)
            self.assertTrue(Path(str(work_cdb) + ".bak").exists())
            records = read_records(work_cdb)
            self.assertEqual(cdb.get_str(records[0], cdb.FID_GROUP), "applied")

    def test_romon_agent_edit_when_field_exists(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmpdir = Path(tmp)
            romon_cdb = tmpdir / "romon.cdb"
            make_romon_cdb(romon_cdb)
            csv_path = tmpdir / "romon.csv"
            run_tool(str(romon_cdb), "export-csv", str(csv_path), check=True)
            rows = load_rows(csv_path)
            rows[0]["romon_agent"] = "192.0.2.1"
            write_rows(csv_path, rows)
            out = tmpdir / "romon-edited.cdb"
            result = run_tool(str(romon_cdb), "import-csv", str(csv_path), "--out", str(out))
            self.assert_success(result)
            records = read_records(out)
            self.assertEqual(cdb.get_str(records[0], cdb.FID_ROMON_AGENT), "192.0.2.1")

    def test_refuses_missing_original_row(self) -> None:
        def mutate(rows: list[dict[str, str]]) -> None:
            rows.pop()

        with tempfile.TemporaryDirectory() as tmp:
            csv_path = make_csv(Path(tmp), mutate)
            result = run_tool(str(BASE_CDB), "import-csv", str(csv_path))
            self.assert_failure_contains(result, "CSV is missing 1 original record rows")

    def test_refuses_duplicate_record_index(self) -> None:
        def mutate(rows: list[dict[str, str]]) -> None:
            rows.append(dict(rows[0]))

        with tempfile.TemporaryDirectory() as tmp:
            csv_path = make_csv(Path(tmp), mutate)
            result = run_tool(str(BASE_CDB), "import-csv", str(csv_path))
            self.assert_failure_contains(result, "duplicate record index #0")

    def test_refuses_wrong_source_hash(self) -> None:
        def mutate(rows: list[dict[str, str]]) -> None:
            rows[0]["__source_sha256"] = "0" * 64

        with tempfile.TemporaryDirectory() as tmp:
            csv_path = make_csv(Path(tmp), mutate)
            result = run_tool(str(BASE_CDB), "import-csv", str(csv_path))
            self.assert_failure_contains(result, "__source_sha256 does not match")

    def test_refuses_wrong_record_hash(self) -> None:
        def mutate(rows: list[dict[str, str]]) -> None:
            rows[0]["__record_hash"] = "0" * 64

        with tempfile.TemporaryDirectory() as tmp:
            csv_path = make_csv(Path(tmp), mutate)
            result = run_tool(str(BASE_CDB), "import-csv", str(csv_path))
            self.assert_failure_contains(result, "read-only column '__record_hash' changed")

    def test_refuses_readonly_visible_column_change(self) -> None:
        def mutate(rows: list[dict[str, str]]) -> None:
            rows[0]["name"] = "changed-name"

        with tempfile.TemporaryDirectory() as tmp:
            csv_path = make_csv(Path(tmp), mutate)
            result = run_tool(str(BASE_CDB), "import-csv", str(csv_path))
            self.assert_failure_contains(result, "read-only column 'name' changed")

    def test_refuses_real_kind_change(self) -> None:
        def mutate(rows: list[dict[str, str]]) -> None:
            rows[0]["kind"] = "deadbeef"

        with tempfile.TemporaryDirectory() as tmp:
            csv_path = make_csv(Path(tmp), mutate)
            result = run_tool(str(BASE_CDB), "import-csv", str(csv_path))
            self.assert_failure_contains(result, "read-only column 'kind' changed")

    def test_refuses_missing_required_column(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rows = load_rows(BASE_CSV)
            columns = [col for col in cdb.CSV_COLUMNS if col != "__record_hash"]
            csv_path = Path(tmp) / "missing-column.csv"
            write_rows(csv_path, rows, columns=columns)
            result = run_tool(str(BASE_CDB), "import-csv", str(csv_path))
            self.assert_failure_contains(result, "CSV is missing required columns")

    def test_refuses_add_without_allow_add(self) -> None:
        def mutate(rows: list[dict[str, str]]) -> None:
            rows.append(make_add_row(rows[0], address="10.0.1.5"))

        with tempfile.TemporaryDirectory() as tmp:
            csv_path = make_csv(Path(tmp), mutate)
            result = run_tool(str(BASE_CDB), "import-csv", str(csv_path))
            self.assert_failure_contains(result, "add rows require --allow-add")

    def test_refuses_invalid_romon_agent(self) -> None:
        def mutate(rows: list[dict[str, str]]) -> None:
            rows[0]["romon_agent"] = "not-an-ip"

        with tempfile.TemporaryDirectory() as tmp:
            csv_path = make_csv(Path(tmp), mutate)
            result = run_tool(str(BASE_CDB), "import-csv", str(csv_path))
            self.assert_failure_contains(result, "is not a valid IP address")

    def test_refuses_romon_agent_when_field_missing(self) -> None:
        def mutate(rows: list[dict[str, str]]) -> None:
            rows[0]["romon_agent"] = "192.0.2.1"

        with tempfile.TemporaryDirectory() as tmp:
            csv_path = make_csv(Path(tmp), mutate)
            result = run_tool(str(BASE_CDB), "import-csv", str(csv_path))
            self.assert_failure_contains(result, "record has no 'romon_agent' field")

    def test_refuses_too_long_value(self) -> None:
        def mutate(rows: list[dict[str, str]]) -> None:
            rows[0]["comment"] = "x" * 255

        with tempfile.TemporaryDirectory() as tmp:
            csv_path = make_csv(Path(tmp), mutate)
            result = run_tool(str(BASE_CDB), "import-csv", str(csv_path))
            self.assert_failure_contains(result, "max is 254")

    def test_refuses_existing_output_without_force(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmpdir = Path(tmp)
            csv_path = make_csv(tmpdir)
            out = tmpdir / "exists.cdb"
            out.write_bytes(b"existing")
            result = run_tool(str(BASE_CDB), "import-csv", str(csv_path), "--out", str(out))
            self.assert_failure_contains(result, "refusing to overwrite existing output")

    def test_refuses_apply_and_out_together(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmpdir = Path(tmp)
            csv_path = make_csv(tmpdir)
            out = tmpdir / "edited.cdb"
            result = run_tool(
                str(BASE_CDB),
                "import-csv",
                str(csv_path),
                "--out",
                str(out),
                "--apply",
            )
            self.assert_failure_contains(result, "choose either --apply or --out")

    def test_refuses_unsupported_action(self) -> None:
        def mutate(rows: list[dict[str, str]]) -> None:
            rows[0]["__action"] = "remove"

        with tempfile.TemporaryDirectory() as tmp:
            csv_path = make_csv(Path(tmp), mutate)
            result = run_tool(str(BASE_CDB), "import-csv", str(csv_path))
            self.assert_failure_contains(result, "unsupported __action")


if __name__ == "__main__":
    unittest.main()
