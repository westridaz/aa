# 19 new SQLite findings, published 24 December 2026

**Status: open for production and every other image. No waiver.** One acceptance exists, for the NPMplus TEST only (last section). The existing decisions for R6.3 and R6.3.1 name their CVEs one by one and do not cover these.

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

## Added on 26 December 2026

* Fixed in Debian's development versions (3.55.0-1). Debian 13 is reported as vulnerable, without a fixed version or a decision. The next planned update, 13.9, is on 9 January 2027.
* The worst one is also rated 8.5 by CVSS 4.0.
* The operator approved the TEST manager at `10.0.20.100` with AA-DNS until 28 February 2027, looked at again on 8 January. That is no waiver for production.
* For R6.3.1 there is a [review of its own](r631-security-review-2026-12-26.md), not decided.

## What to expect

**The security check will probably turn red without any change of ours.** It fails on every high finding without a written review. As soon as the scanner takes over the 7.8 rating, CVE-2026-159452 counts as one, for every branch. That is the check doing its job; it should not be silenced.

## For the decision

1. Look again on or before 8 January 2027, the review date of the existing decisions.
2. When Debian publishes a fix, rebuild. That is better than accepting 19 findings. It is not certain to come: Debian 13 still has SQLite findings from before, and rated some as minor issues without an update of their own. If it does not, another base image or an own SQLite 3.55.0 is the way, as a separate piece of work.
3. If there is no fix by then, decide per CVE and per image, as before. Until then, treat them as open for production.

## Proposal, for the NPMplus TEST only

**Approved by the operator on 25 December 2026 for stage 1**, see the [record](../design/live-test/r64-npmplus-test/STAGE1-RECORD.md). It does not cover stage 2, because its conditions exclude a DNS host and delivery. It is no waiver for production or any other image.

> I accept the open findings of image `sha256:d87d2e7bcf2cf6eb22f937eb94a691a1553704955b764262c94d32a336a86a74` (the 53 high entries already on the register, and the 19 SQLite findings of 24 December 2026) for the TEST manager `aa-npmplus-test` on KMS only, from the import until 28 February 2027, to be looked at again on 8 January 2027. No production use. No automatic extension.

With these conditions:

| Condition | Held by |
|---|---|
| no backup file is ever restored into this manager | the operator; the product also refuses files with virtual tables, views or triggers |
| not privileged, no capability, uid 10001, `no-new-privileges` | `compose.yml`; shown by step A4 of the runbook |
| reachable on the local network only, no proxy, no guest or extra accounts | `compose.yml`; the operator |
| no agent, no DNS host, delivery off, lock on | `compose.yml`; `manager.py status` |
| ends at once when a finding turns out to be reachable, or is reported as exploited over the network | the operator |

End date: long enough to see one real renewal, which is expected around 8 February 2027. The step `manager.py status` also prints which of the SQLite parts are really in this image, which was not checked so far.

Sources: the scan of run 51766287651 and the 19 CVE records of the CVE Program, read on 25 December 2026.
