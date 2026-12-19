# C6 combined live acceptance plan (one run, prepared, NOT run, no grant issued)

Status: **awaiting the operator's approval** of the host, certificates, scope and expiry in section 8 of `docs/design/encrypted-dns-r63-c6.md`. Whether and how far it ran is recorded in the run record, never here. It repeats no C4 or C5 acceptance.

Where: one GitHub-hosted runner VM (Ubuntu 24.04, real systemd) for this job only; started by `.github/workflows/c6-dot-live.yml` (dispatch only, approval sentence required). Not used: TEST-DNS, TEST-LB, TEST-UNBOUND, CLEAN-DNS, CLEAN-LB, NPMplus, DEV, production data, keys or wildcard certificates, any firewall. TLS verification is never disabled anywhere. The sandbox cannot reach the artifact host, so every value is printed into the job log.

Evidence rules: every value is copied from the output that produced it; a retry is reported as a retry; if a step fails the failure is recorded as found and nothing is "fixed" mid-run.

| # | Step | Passes when |
|---|------|-------------|
| 0 | Start state | capability listed; plain DNS answers; 8535 closed; no DoT file; AdGuard Home has the operator list |
| 1 | Default off, no grant | enable refused (409 "not authorized"); agent says off and unauthorized; DoT upstream preview refused |
| 2 | **The TEST grant** (`dot` only, 1 day) | agent: dot true, doh false, doq false; spec has exactly one grant; no 443/853/8853 listener |
| 3 | Refusals (synthetic) | wrong name, untrusted chain, key mismatch, 30-minute leaf each refused with its reason; store empty; DoT enabled -> not installed, 8535 closed, plain DNS ok |
| 4 | Live rollback | port 8535 held by a bound, non-listening socket: agent reports a **verified** rollback; drop-in and copy gone; plain DNS resolves; 8535 refuses connections |
| 5 | Install | state ready; 127.0.0.1:8535 only; OpenSSL verifies chain **and** name against the system store and the served fingerprint is the synthetic leaf's; a different name does not verify; `unbound-checkconf -o` shows tls-port 8535 and loopback interfaces; hosts file byte-identical; the manager's live check shows the same fingerprint |
| 6 | Resolution proof | with AdGuard Home's bootstrap answering a public address, or SERVFAIL, the DoT upstream preview is refused and AdGuard Home is untouched |
| 7 | DoT upstream | preview shows `tls://unbound.c6.test:8535`, fingerprint and 127.0.0.1; preview writes nothing; the host is measured again at approval; read-back verified; AdGuard Home's only upstream is DoT **and a real query is answered** |
| 8 | No silent switching | disabling DoT refused (409) while AdGuard Home uses it |
| 9 | Renewal | listener serves the new certificate (verified); plain DNS ok; AdGuard Home still answers |
| 10 | Restart recovery | agent restart, then record deleted and restart: ready again, Unbound's process id unchanged |
| 11 | Store missing | with the certificates role stopped and the store moved away: state `warning`, still serving a verified certificate |
| 12 | Coordinated withdrawal | restore previewed and approved; AdGuard Home has the operator list; only then DoT off; agent proves drop-in and copies gone, 8535 refuses connections, plain DNS resolves |
| 13 | Grant expiry | with the throwaway row shortened to 150 s: DoT withdrawn, closed, plain DNS ok, wish kept; row restored to one day (same grant), DoT returns from the stored wish |
| 14 | Certificate expiry | a **65-minute** leaf passes the one-hour minimum, is `critical`, serves until expiry; after expiry DoT is withdrawn, closed, plain DNS ok; the DoT upstream preview is refused. (~65 minutes of the run) |
| 15 | Never touched | operator list restored; no `/etc/adguardhome/certs`; hosts file unchanged by the product; the distribution's remote-control file as the disposable-VM step left it |

Stands in for the manager's normal paths (disclosed, not product behaviour): the loop's functions are called directly; the certificates role is given its spec directly with a synthetic source directory; the grant row of the run's throwaway database is shortened in step 13; the synthetic CA is in that VM's trust store and the test name is in that VM's `/etc/hosts`; a helper on 127.0.0.1:5353 is AdGuard Home's bootstrap server.

Known limits of this plan: single host; no reboot test; no IPv6 listener case (the fragment of the run has no `::1`); AdGuard Home's behaviour with a failing upstream among several is not a goal; the harness itself has not yet been executed, so a first run can fail on the harness before the product.
