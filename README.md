# winbox_cdb.py

> **Personal note from [dko-strd/winbox4-cdb-editor](https://github.com/dko-strd/winbox4-cdb-editor).**
> I wrote this little helper during a larger network migration to bulk-edit
> comments and groups in an unencrypted Winbox 4.1 `.cdb` file. Out of 100+
> saved devices, about a dozen entries needed adjusting — doing that one by
> one through the Winbox GUI is exhausting, so a small CLI that runs one
> targeted edit per invocation made the batch tractable. It's a personal tool
> that turned out useful enough to share; the parser was reverse-engineered
> from a single sample file, so treat it accordingly.

A small Python CLI to inspect and edit a Winbox 4 connection database (`*.cdb`).

Supports `list`, `show`, `set`, `delete`, and CSV `export-csv` /
`import-csv` for spreadsheet-style bulk editing.

No third-party dependencies — uses only the Python 3 standard library.

---

## Usage

```sh
python3 winbox_cdb.py <file.cdb> list                                  [--group GROUP]
python3 winbox_cdb.py <file.cdb> show   --addr <IP-or-MAC>
python3 winbox_cdb.py <file.cdb> set    --addr <IP-or-MAC> [--new-addr <IP-or-MAC>] [--user TEXT] [--password TEXT] [--romon-agent <IP>] [--comment TEXT] [--group TEXT]
python3 winbox_cdb.py <file.cdb> delete --addr <IP-or-MAC> [-y]
python3 winbox_cdb.py <file.cdb> export-csv <file.csv> [--force]
python3 winbox_cdb.py <file.cdb> import-csv <file.csv> [--out <edited.cdb> | --apply] [--allow-add] [--force]
```

### Examples

```sh
# Show all entries.
python3 winbox_cdb.py sample.cdb list

# Show only entries in a specific group.
python3 winbox_cdb.py sample.cdb list --group Rathaus

# Inspect every field of one entry.
python3 winbox_cdb.py sample.cdb show --addr 10.109.9.35

# Update its comment and group in one go.
python3 winbox_cdb.py sample.cdb set --addr 10.109.9.35 \
    --comment "RAT-C-COR-A" --group "RAT-C (Core)"

# Change the address (renumbering / replacing hardware).
# Letters in MAC addresses are upper-cased automatically.
python3 winbox_cdb.py sample.cdb set --addr 10.109.9.35 --new-addr 10.109.9.36
python3 winbox_cdb.py sample.cdb set --addr 10.109.9.36 --new-addr aa:bb:cc:dd:ee:ff

# Rotate credentials.
python3 winbox_cdb.py sample.cdb set --addr 10.109.9.35 --user "operator" --password "newpw"

# Change or clear the RoMON agent (only on entries that already use one).
python3 winbox_cdb.py sample.cdb set --addr 00:15:5D:09:7B:39 --romon-agent 10.109.9.36
python3 winbox_cdb.py sample.cdb set --addr 00:15:5D:09:7B:39 --romon-agent ""

# Clear the comment.
python3 winbox_cdb.py sample.cdb set --addr 10.109.9.35 --comment ""

# Delete an entry (asks for confirmation; pass -y to skip it).
python3 winbox_cdb.py sample.cdb delete --addr 10.109.9.35

# Export all records to CSV for spreadsheet/text-editor editing.
python3 winbox_cdb.py sample.cdb export-csv connections.csv

# Validate an edited CSV without writing anything.
python3 winbox_cdb.py sample.cdb import-csv connections.csv

# Write edited CSV output to a new .cdb file.
python3 winbox_cdb.py sample.cdb import-csv connections.csv --out edited.cdb

# Apply edited CSV back to the source file using the normal backup policy.
python3 winbox_cdb.py sample.cdb import-csv connections.csv --apply
```

---

## CSV bulk editing

`export-csv` writes a UTF-8 CSV with these columns:

```csv
__source_sha256,__record_index,__record_hash,__action,__clone_from,__delete,kind,name,address,user,password,comment,group,romon_agent,session,keep_password
```

`import-csv` accepts comma, semicolon, or tab-delimited files. This helps
with spreadsheet applications in locales where CSV is saved with `;`.
If a spreadsheet strips the leading zero from the informational `kind`
column (`07000001` → `7000001`), import tolerates it; the hidden record
hash is the authoritative safety check.

Spreadsheet-safe workflow:

1. Export the `.cdb` to CSV.
2. Edit only the editable columns: `address`, `user`, `password`,
   `comment`, `group`, and `romon_agent`.
3. To delete an existing record, set `__delete` to `yes`.
4. Run `import-csv` once without `--out` or `--apply` to validate.
5. Write to a new `.cdb` with `--out`, or write back in place with `--apply`.

Import refuses to continue if:

- the CSV was exported from a different/stale `.cdb` file,
- a hidden record index/hash column was changed,
- an original record row is missing (use `__delete=yes` instead),
- a read-only column such as `name`, `session`, or `kind` changed on an
  existing row,
- a string is longer than the Winbox one-byte length field allows.

### Adding rows by cloning

Creating records completely from scratch is still risky, but CSV import can
clone an existing record and patch known fields:

1. Copy an existing CSV row that is similar to the connection you want.
2. Set `__action` to `add`.
3. Set `__clone_from` to the source record index, or leave the copied
   `__record_index` in place.
4. Change `name`, `address`, `user`, `password`, `comment`, `group`, etc.
5. Import with `--allow-add`.

Example:

```sh
python3 winbox_cdb.py sample.cdb import-csv connections.csv --out edited.cdb --allow-add
```

For cloned rows, the tool updates the observed record-id field (`0xFE0001`)
to the next record number. Both compact one-byte and wide four-byte u32 forms
are supported.

---

## Address matching

`--addr` is matched against the entry's address field (fid 1):

- IPv4 addresses are matched **exactly** (`10.109.9.35`).
- MAC addresses are matched **case-insensitively** (`AA:BB:…` == `aa:bb:…`).
- If 0 entries match, the command fails with exit code `2`.
- If more than 1 entry matches, the command fails with exit code `3` and lists them.
  Every operation targets exactly one entry — there is no bulk mode by design.

`--new-addr` (on `set`) accepts IPv4, IPv6 or a MAC address. Input is
validated and normalized before writing:

- MAC letters are upper-cased (`aa:bb:cc:dd:ee:ff` → `AA:BB:CC:DD:EE:FF`).
- IPv4 / IPv6 are stored in `ipaddress` canonical form.
- Invalid values are rejected before any file is touched.
- If another entry already has the requested address, `set` refuses with
  exit code `3` and points at the colliding entry.

`--romon-agent` (on `set`) updates the RoMON Agent field (fid 11):

- Accepts an IPv4 or IPv6 address. Empty string (`""`) clears the field.
- Anything else is rejected before any file is touched.
- The tool only **updates** an existing RoMON Agent field; it cannot
  add the field to records that don't already have one. If a connection
  has no RoMON Agent yet, configure it once through Winbox first, then
  this tool can take over the future updates.

---

## Safety guarantees

Every in-place write command (`set`, `delete`, `import-csv --apply`):

1. **Refuses to run** if a `<file>.lock` is present next to the database.
2. **Manages a single backup** `<file>.bak` next to the database, with the
   following session-aware policy:
   - If `<file>.bak` does **not** exist → a fresh backup is **created**.
   - If `<file>.bak` is **≤ 10 minutes old** → it is **reused**, not
     overwritten. This protects the pre-batch state when several edits
     are run in quick succession (the first edit captures the safety net,
     subsequent edits keep that same safety net).
   - If `<file>.bak` is **> 10 minutes old** → the command **aborts**
     and asks the user to rename or remove the stale backup first. This
     guards against silently overwriting a known-good backup with a file
     that may itself have been bricked by an earlier edit.

   Each write reports whether the backup was `created` or `reused`.
3. Writes the new file **atomically** via `<file>.tmp` + `os.replace`.
4. **Re-parses** the freshly-written file and verifies that the targeted
   record really has the new value(s). On any verification failure the
   backup is restored and the command exits non-zero.

The parser is tested to round-trip the sample database **byte-for-byte**
(`check_roundtrip.py sample.cdb`), so an unedited write reproduces the
input exactly. An edit only changes:

- the bytes of the affected record body, and
- the 4-byte size prefix of that record.

All other records remain bit-identical.

---

## File format (short)

```
file := MAGIC (4B = 0D F0 1D C0)  record*
record := size:u32_le  body[size]
body  := "M2"  kind_header  field*
```

Two record kinds appear in the wild:

| kind bytes (after `M2`) | meaning                                       |
|-------------------------|-----------------------------------------------|
| `05 00 00 00`           | top-level managed connection                  |
| `07 00 00 01`           | sub-entry under a category like *IP Services* |

Inside the body, every string field is one of:

```
explicit:  <fid:u24_le> 21 <len:u8> <data>
implicit:  09 00 FE   21 <len:u8> <data>     # used for fid 0 (name)
```

Field IDs known to this tool:

| fid | meaning                              |
|-----|--------------------------------------|
| 0   | session name (implicit framing)      |
| 1   | **address** (IP or MAC) — lookup key |
| 2   | login                                |
| 3   | password (sometimes encrypted)       |
| 4   | **comment / display label**          |
| 6   | `<own>` keep-password flag           |
| 8   | **group**                            |
| 11  | **RoMON agent** (IPv4/IPv6, may be empty) |
| 12  | **Session** (e.g. *IP Services*)     |

String length is one byte, so `--comment` / `--group` values are limited
to **254 bytes** (UTF-8 encoded). The tool refuses longer values rather
than guessing a different encoding.

---

## Limitations

- **No standalone `add` command.** The per-record header contains small-int
  slots whose meaning isn't fully decoded; creating a fresh record from
  scratch risks Winbox rejecting or rewriting the file. CSV import can add
  rows by cloning an existing record and patching known fields, which is the
  safer path currently implemented.
- Only fields with **explicit** framing can be safely set; fields 4
  (comment) and 8 (group) both qualify. The implicit-framing name
  field (fid 0) is not editable through `set`.
- The format was reverse-engineered from one sample file. If you
  encounter a `.cdb` that fails the round-trip check, do **not**
  edit it with this tool — there's a wrinkle the parser hasn't seen.

---

## Files

- `winbox_cdb.py` — the CLI tool (parser + editor in one file).
- `check_roundtrip.py` — sanity check: re-serialize and compare to original.
- `tests/` — CSV workflow fixtures and regression tests.
- `sample.cdb` — local working copy for development / testing.

Run the regression tests:

```sh
python3 -m unittest discover -s tests
```

---

## Contributors

- [dko-strd](https://github.com/dko-strd/winbox4-cdb-editor) — original
  author and maintainer.
- [sevenuthsky](https://github.com/sevenuthsky) — CSV bulk-edit workflow,
  clone-add support, and regression tests.

---

## License

[MIT](LICENSE) © 2026 dko-strd

The software is provided "as is", without warranty of any kind. See the
[`LICENSE`](LICENSE) file for the full text.
