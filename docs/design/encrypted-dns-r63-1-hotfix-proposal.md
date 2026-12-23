# R6.3.1 security hotfix proposal: axios only

**Status: PROPOSAL, 23 December 2026. Not approved, not built, not deployed, not merged.** No CI run, image or waiver exists for it.

| | |
|---|---|
| Base | the frozen production candidate `b6114453592539da0b3bc823a18a6261eb517fe1` (image `sha256:b27871b09801dae8f1dfc5745cac3c3da1ef8a530c26624b805514876c639106`) |
| Hotfix | branch `hotfix/r6.3.1`, one commit on that base: **`373308ca9fe76cc563f396b89dcd56b98bcf6d6c`** |
| Content | axios 1.20.0 -> 1.21.0 in `frontend/package.json` and `frontend/package-lock.json`, and the matching line in `docs/release/frontend-licences.txt`: 3 files, 6 lines each way |
| Not included | any R6.4 code, database change, backend change, agent change, configuration change. This document is on `testing/r64`, so the hotfix branch holds only the fix |

## 1. The finding and how far it reaches production

GHSA-6746-99mh-37fc / CVE-2026-139876, rated high, affects axios 1.7.6 up to but not including 1.21.0. If something else has already polluted `Object.prototype.unsubscribe`, the **fetch adapter's** abort-signal cleanup throws an uncaught exception; the published impact is a crashed Node.js process.

* The production manager ships the affected version in its browser bundle.
* axios is used in one place (`frontend/src/api.js`), in the browser only. The manager's server is Python and runs no Node.js.
* The interface sets no `adapter` and passes no abort signal, and axios's default order is XHR first. In a browser the vulnerable fetch code is therefore not on the path used.
* It also needs a separate prototype-pollution flaw in the page. None is known here; none was specifically searched for.

**Assessment (static reading, not an exploit test):** low practical exposure in this deployment. The case for the hotfix is a clean security gate and removing the affected code, not an emergency. It can wait for a planned window.

## 2. Verified locally on the hotfix commit

| Check | Result |
|---|---|
| `npm ci`, `npm audit --audit-level=low` | 0 vulnerabilities (the unmodified base reports the axios finding) |
| Dependency tree against the base | one difference: axios |
| ruff; frontend unit tests; build | clean; 105 of 105; successful |
| Built interface against the base | one JavaScript bundle (new hashed name) and `index.html`, which refers to it; every other file identical |
| R6.4 content | absent (no certificate module, route or page) |

Not run on this commit: backend tests, browser tests, agent tests, image build, image scan. The same axios version passed the full browser suite in CI on `testing/r64` (`6f6b49d`), which includes the 146 R6.3 browser tests. That is supporting evidence, not qualification of the hotfix. The qualification record of R6.4.2, section 6, discloses one unexplained local browser failure seen during that work.

**Behaviour change to know about:** on HTTPS pages, axios 1.21.0 may read its optional XSRF cookie through the browser's asynchronous cookie API before sending a request. The manager authenticates with a bearer token and does not use that cookie, so no functional effect is expected.

## 3. Expected image

* Base images, Python packages and the two patched Debian packages are pinned, so their content should not change. The agent stamp is unchanged; the same inputs produced byte-identical agent binaries in today's `testing/r64` image. Both must be confirmed on the hotfix image itself.
* **The digest will be new.** Your 16 CVE acceptances (53 register entries) apply to the frozen image only and say that any other image needs a new decision. **They do not carry over.** Production deployment of R6.3.1 needs your new written decision after its scan. The existing dates (re-review 2027-01-08, expiry 2027-01-15) are near; whether to keep them is yours to decide.

## 4. Proposed steps, each needing your approval

1. **Qualify.** Push the same commit `373308c` as `testing/r631`, because the workflows run only for `testing/**`. One cycle: CI, image build, release-security. Expected counts: Go 1,095 labels, backend 1,659, browser 146, frontend unit 105. Stop on any difference.
2. **Confirm the image.** Record the digest; compare agent hashes, Python packages and Debian packages with `b27871b0…`; confirm that the scan shows the same register entries and nothing new. No repeat of C0 to C8 or live acceptance: nothing they exercise changes.
3. **Decide.** New signed acceptance for that exact digest, then a separate deployment approval.
4. **Deploy (operator, manager only).** Take a backup of the data volume together with `.env`; change only the image digest; keep `ENCRYPTED_DNS_RELEASE_LOCK=true` and `AGENT_AUTO_UPDATE=false`; recreate the container. The manager is briefly unavailable; DNS on the hosts does not pass through it.
5. **Check.** Container healthy, release eligibility `locked=true` and `eligible=true`, hardening as recorded for R6.3 (C1 to C6), sign-in and the main pages load after a browser reload.

**Rollback:** set the image back to `sha256:b27871b09801dae8f1dfc5745cac3c3da1ef8a530c26624b805514876c639106` and recreate the container. There is no database change, so no restore is expected. Its acceptance remains valid only until its own expiry date.

## 5. Unchanged

The frozen candidate, its image, the acceptance record, the finding register, the agents, `aa/main` and all 3,036 regression events. The open operator obligations of R6.3 (signature, C7, C8, C9) and the B8 limitation stay open.
