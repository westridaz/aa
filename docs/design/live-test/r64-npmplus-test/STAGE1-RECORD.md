# R6.4 stage 1 record: the real NPMplus certificate is in the TEST manager

**PASSED, operator-confirmed, 25 December 2026.** Claude prepared the runbook and did not perform, see or verify anything on the hosts. Everything below marked *operator* is recorded as reported; no output was sent along.

| Item | Result | Source |
|---|---|---|
| First import of the real wildcard certificate from NPMplus | successful, generation 1, 25 December 2026 | operator |
| Duplicate detection | works: an unchanged certificate is not imported again | operator |
| Synchronisation every 15 minutes | works | operator |
| Set-up | [runbook](RUNBOOK.md): importer on `10.0.10.115`, TEST manager `10.0.10.30:8084`, image `sha256:d87d2e7bcf2cf6eb22f937eb94a691a1553704955b764262c94d32a336a86a74` | as prepared |
| Security findings | the operator approved an acceptance for this TEST only | operator |
| Backups | Veeam, encrypted | operator |
| Swap | residual risk recorded, see below | operator |

## The TEST-only security acceptance

Approved by the operator. The text put forward was the [proposal of 25 December](../../../release/r64-sqlite-findings-2026-12-24.md#proposal-for-the-npmplus-test-only): this image digest, the TEST manager `aa-npmplus-test` only, until 28 February 2027, looked at again on 8 January 2027, no production use, no automatic extension. No other dates were named; if others were meant, correct them here.

**It covers stage 1 only.** Two of its conditions are "no agent, no DNS host" and "delivery off, lock on". Stage 2 breaks both, so it needs a decision of its own (gate H1 in the [stage 2 runbook](STAGE2-RUNBOOK.md)).

## Backups and swap

* **Veeam, encrypted.** A backup of the KMS disk holds the wildcard key only in the TEST manager's encrypted database. The key that opens it is in memory (`/run`) and in the operator's password manager. The backup encryption is a second layer, not the only one.
* **Residual risk: swap.** Memory can be written to swap, and with it the key in `/run`. If KMS has swap that is not encrypted, a disk image could hold it. Small, known, and open until the TEST manager is removed or swap is encrypted or off.
* The same limits as before: no snapshot with memory during the test.

## Still open from stage 1

* **The real renewal.** It proves itself when NPMplus next renews, around 8 February 2027 if it keeps to 30 days before the end. Nothing is forced. Expected: generation 2 by itself.
* The [19 SQLite findings](../../../release/r64-sqlite-findings-2026-12-24.md) for production.
