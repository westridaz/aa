# ACCEPTED FOR ISOLATED TEST QUALIFICATION ONLY: register entry for CVE-2026-119586

Status: **accepted by the operator on 2026-12-16 for isolated TEST qualification only; production and release use are explicitly excluded.** The entry is applied as exactly one new object in `docs/release/finding-register.json` (49 entries now; the 48 earlier entries are unchanged, including CVE-2026-91094 with its `expires` of 2027-01-15). The applied entry differs from the example below in that it carries the machine-readable `"expires": "2027-01-15"` field the register checker enforces (the example only described the date in prose) and a `reassess_when` field with the five triggers. The scanner output is not filtered: the finding is still reported and shown as accepted for TEST only. The expiry is never extended automatically.

The original proposal text follows.

Original status: **proposal for the operator's decision.** Evidence: `encrypted-dns-r627.md` §9.2.

## Assessment

* Scope of the flaw: the `sqlite3` command-line shell's `.recover` command (through 3.54.1); the advisories describe no library flaw.
* The built image has no SQLite shell or other SQLite executable and the application starts no process (evidence step of the release-security workflow; `test_r627_sqlite_scope.py`).
* Python's `sqlite3` module and the backup/restore code use only the library API; an uploaded backup is opened read-only, checked and copied with the backup API. No dot-command is produced or interpreted.
* No Debian fix at the scan time; upstream reports a fix after 3.54.1.
* Residual: library defects fixed upstream with the same release are separate CVEs (three are already in the register); an operator running the `sqlite3` shell with `.recover` on a downloaded backup is outside the image.

## Proposed entry (TEST qualification only, time-limited)

```json
{
  "id": "CVE-2026-119586",
  "package": "libsqlite3-0",
  "installed": "3.46.1-7+deb13u2",
  "fix_status": "affected, no Debian fix at scan time",
  "applicability": "not_applicable",
  "rationale": "The flaw is in the sqlite3 command-line shell's .recover command, not in libsqlite3. The image ships no sqlite3 shell or any other SQLite executable.",
  "mitigation": "The application starts no process, runs no SQL script and never produces or interprets shell dot-commands; uploaded backups are opened read-only through the library and copied with the backup API.",
  "evidence": "release-security workflow step 'evidence for the applicability statements' (items 7 and 8: no sqlite executable in the image filesystem, python sqlite3 only, application source scan); backend/tests/test_r627_sqlite_scope.py",
  "reviewed": "R6.2.7 engineering review 2026-12-16; PROPOSED, not accepted. Operator acceptance for TEST qualification only would expire 2027-01-15 and is never extended."
}
```

Expiry: the register's expiry enforcement applies to the entry; the proposed date is 2027-01-15 (not later than the CVE-2026-91094 expiry; neither is extended).

## Reassessment triggers (entry must be re-reviewed or removed if any occurs)

1. Debian publishes a fixed `libsqlite3-0` (then upgrade and delete the entry).
2. Any `sqlite3` shell/CLI or SQLite tool is added to the image, or the entrypoint/base changes so the evidence step fails.
3. The application gains process execution, `executescript`, extension loading, or an import/recovery feature that runs SQL text or dump output.
4. The advisory is amended to include the library, or exploitation is reported.
5. Use outside isolated TEST qualification (any release candidate).
