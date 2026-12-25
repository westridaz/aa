# 19 new SQLite findings, published 24 December 2026

**Status: open. No waiver, acceptance or exception is granted here.** This is a description for a later decision by the operator. The existing decisions for R6.3 and R6.3.1 name their CVEs one by one and do not cover these.

* **Package:** `libsqlite3-0` 3.46.1-7+deb13u2 (Debian 13), the only one concerned.
* **Fix:** SQLite 3.55.0. Debian had no fixed package when this was scanned.
* **Seen in:** the R6.4.6 images, and by package version also the accepted R6.3 and R6.3.1 images, **including the production manager**. Those were not scanned again.
* **Cause:** newly published. No package changed in R6.4.6.
* **Rating:** the scanner still shows them as *unknown*. The ratings below are from the CVE records, by VulnCheck: 1 high, 18 medium. All need local access or a crafted file.

| CVE | Score | What | How it could be reached in this product |
|---|---|---|---|
| CVE-2026-159452 | **7.8 high** | FTS5: heap overflow, possibly code execution, crafted database and a MATCH query | A |
| CVE-2026-159458 | 6.1 | FTS5: one-byte heap overflow | A |
| CVE-2026-159504 | 5.5 | FTS5: read out of bounds | A |
| CVE-2026-159502 | 5.5 | stack exhaustion through nested views | A |
| CVE-2026-159451 | 5.5 | stack exhaustion through generated columns and a trigger | A |
| CVE-2026-159453 | 4.7 | crash in a failed commit over several databases | B |
| CVE-2026-159450 | 6.1 | heap over-read, only when built with sorter references | B, build option not checked |
| CVE-2026-159503 | 5.3 | session extension: crafted changeset | C |
| CVE-2026-159456 | 6.1 | RBU: crafted update database | C |
| CVE-2026-159449, -159457 | 5.5, 6.1 | kvvfs, a key-value storage layer | C |
| CVE-2026-159445, -159447, -159448, -159455 | 5.5, 5.5, 5.5, 4.4 | add-on functions decimal, REGEXP, ieee754, zipfile | C |
| CVE-2026-159446, -159454, -159459 | 4.4, 5.5, 6.1 | integrity check, recovery and index adviser add-ons | C |
| CVE-2026-159460 | 5.5 | `diskused` in the shell, from version 3.54.0 | D |

**A. Through a restored backup file.** The product has no virtual table, view or trigger, and users cannot send it SQL. The way in would be a database file from elsewhere, restored by an administrator. The product refuses a file with a virtual table, a view or a trigger from the text of its schema, before anything can use it. The rule from the earlier decisions still matters: **restore only backups this deployment made itself.**

**B. Needs its own SQL or a special build.** The product was not found to attach a second database. That was read in the code, not tested.

**C. Parts the product does not use.** From reading the code. Whether Debian builds each of them into the library was not checked.

**D. Outside the affected versions,** by the range in the CVE record. The scanner reports it all the same.

## What to expect

**The security check will probably turn red without any change of ours.** It fails on every high finding without a written review. As soon as the scanner takes over the 7.8 rating, CVE-2026-159452 counts as one, for every branch. That is the check doing its job; it should not be silenced.

## For the decision

1. Look again on or before 8 January 2027, the review date of the existing decisions.
2. When Debian publishes a fix, rebuild. That is better than accepting 19 findings.
3. If there is no fix by then, decide per CVE and per image, as before. Until then, treat them as open for production.

Sources: the scan of run 51766287651 and the 19 CVE records of the CVE Program, read on 25 December 2026.
