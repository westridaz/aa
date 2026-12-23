# R6.3.1 hotfix candidate record

**Reviewed 23 December 2026: the security decision was given at 21:42 (16 decisions plus CVE-2026-120664, conditionally). Not deployed, not merged; deployment is separately authorized.** The security decision is `docs/release/r631-security-decision-for-review.md`; the proposal is `encrypted-dns-r63-1-hotfix-proposal.md`.

| | |
|---|---|
| Commit | `373308ca9fe76cc563f396b89dcd56b98bcf6d6c` on `testing/r631` (same commit as `hotfix/r6.3.1`), direct child of the frozen `b6114453592539da0b3bc823a18a6261eb517fe1` |
| Image | `ghcr.io/westridaz/aa@sha256:67e132b24c2261bce57f94f32076a16c03004c25e8898f0f12d910d3401ee55c` |
| Agent | `0.6.0-rc1-dev.25f8a3820750`, commit `b8923581f393d580ccedd1bdb06fdba352084d18` |

## 1. The one approved cycle (all first attempt)

| Workflow | Run | Result |
|---|---|---|
| CI | 51429596007 | success, 8 of 8 jobs |
| Build and publish image | 51429596061 | success |
| Release security assessment | 51429789313 | success, 4 of 4 jobs |

**Disclosed:** the security assessment did not start with the push. It runs only when a push contains changed files, and this commit was already on the remote as `hotfix/r6.3.1`. It was started once by hand on the same branch and commit. There was no second cycle.

## 2. Only axios changed

* **Source:** three files, six lines each way: `frontend/package.json`, `frontend/package-lock.json`, `docs/release/frontend-licences.txt`. The trees `agent/`, `backend/`, `release/`, `.github/`, `frontend/src`, `frontend/e2e`, the `Dockerfile` and the finding register are identical to the frozen candidate.
* **Interface:** in local builds of both commits, one JavaScript bundle (`index-Dz_gUx3m.js` to `index-C90CrZ46.js`) and the `index.html` that refers to it differ. The two CI image builds produced the same two bundle names.
* **Agent binaries:** SHA-256 identical to the frozen image for amd64, arm64 and arm.
* **Python packages:** the same 54 distributions and versions, equal to the lock.
* **System packages:** the same package and version for all 39 packages that have any finding, on the same pinned base image.
* **Limit:** the two images were compared through the build and scan logs. The images themselves and the scan's report files could not be downloaded from this workspace, so there is no byte-by-byte comparison of image layers.

## 3. Regression: 3,036 of 3,036

| Suite | Frozen candidate (run 51140427133) | R6.3.1 (run 51429596007) |
|---|---|---|
| Go agent, passed labels | 1,095 | 1,095, 0 failed |
| Backend | 1,659 | 1,659 |
| Browser | 146 | 146 |
| Frontend unit | 105 | 105 |
| Acceptance self-tests | 31 | 31 |
| **Total** | **3,036** | **3,036** |

Test names were compared for the Go, browser and frontend suites: none missing, none added. Backend tests are compared by count, with an identical `backend/` tree. Both columns are counted from the CI logs.

## 4. Live evidence reused

No live acceptance was run. The R6.3 live evidence concerns the agent, the backend and the hosts, whose code is unchanged. It was gathered on image `b27871b0...` and earlier candidates, not on this image, and its recorded limits stay in force.

## 5. Security result

HIGH 53, CRITICAL 0, fixable 0, unreviewed 0, blockers 0; npm, Python and Go audits clean. The 53 HIGH findings are identical to those accepted for R6.3. Across all severities there is one new identifier, CVE-2026-120664 (OpenSSL, severity not yet rated by the scanner), which also affects the image now in production. See decision 17 in the decision document.

## 6. Unchanged

`aa/main`, the frozen candidate and its image, the R6.3 acceptance record, the finding register, the agents and all hosts. The open R6.3 operator obligations and the B8 limitation remain.
