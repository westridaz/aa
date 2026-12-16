# R6.3 C0 findings: real-binary verification of a managed Unbound role

Status: C0 evidence complete, **no product code written**. C1 to C8 are not started and need operator approval of the revised C1 plan in section 9.
Evidence: GitHub Actions run `49788080329` (run 1 harness fixed) and run `49789906041` (run 2), workflow `c0-unbound.yml`, script `docs/design/live-test/c0/c0-unbound.sh`, AdGuard spike `c0-adguard-dot.py`. Everything ran in disposable runner VMs and throwaway containers. No TEST or production host was touched, and the existing TEST-DNS Unbound is unchanged.
Preserved: R6.2.7 qualification, the 2,081-test baseline, all ten release blockers, the finding register (CVE-2026-91094 and CVE-2026-119586 remain TEST-only, expiry 2027-01-15, no new acceptances).

## 1. What was tested and what was not

| Platform | Unbound | Environment | Coverage |
|---|---|---|---|
| Ubuntu 22.04 | 1.13.1-1ubuntu5.17 | runner VM, real systemd | install, units, reload, rollback, AppArmor, checkconf. **Local DNSSEC not demonstrated; real-root DNSSEC not demonstrated** (see 7) |
| Ubuntu 24.04 | 1.19.2-1ubuntu3.12 | runner VM, real systemd | full, except local signed-zone DNSSEC |
| Debian 12 | 1.17.1-2+deb12u4 | plain container (no init) | install, config, reload, DNSSEC (real root), DoT, rollback. Real systemd **not** exercised |
| Debian 13 | 1.26.3-0+deb13u1 | plain container (no init) | same as Debian 12 |
| Debian 12/13 | same | container with systemd as PID 1 | unreliable: `systemctl` failed inside the container (`deb-systemd-invoke` could not execute systemctl). **Not valid evidence for Debian systemd behaviour.** |

Not verified, and not claimed: any ARM or armhf host; behaviour across a reboot (unit enablement is only read from `UnitFileState`); Debian on real systemd; the local signed-zone DNSSEC experiment (the authoritative stub returned NXDOMAIN for a name that exists in the signed zone file, a harness defect I did not resolve; Ubuntu 22.04's real-root test failed because the packaged service already held control port 8953, also a harness defect). Support-matrix statements below are therefore "verified" only for the cells marked as such and otherwise "expected, unverified".

## 2. Install behaviour and start suppression (the port-53 hazard)

Result by approach, on the two systemd VMs (Ubuntu) and the containers (Debian):

* **Plain `apt-get install unbound` on a systemd host starts Unbound at once on 127.0.0.1:53 and [::1]:53**, with the control channel on 127.0.0.1:8953 and [::1]:8953. This confirms the hazard in the proposal.
* **`RUNLEVEL=1` does not suppress the start on systemd hosts.**
* **An existing allow-all `policy-rc.d` is consulted by the postinst (for `unbound` and `unbound.service`) and allowed the start**; it was preserved byte-for-byte. On a Debian container an existing permissive policy started Unbound on all addresses, not just loopback.
* **A temporary `policy-rc.d` returning 101 prevented every start** (0 samples on port 53), leaving the unit enabled/inactive. It must only be created when none exists and removed afterwards; it must never replace an existing one (an existing file is a conflict to report, see 10).
* **Unpack-then-configure** (`dpkg --unpack`, write a loopback-only fragment into `unbound.conf.d`, then `dpkg --configure`) never bound port 53 on Ubuntu 22.04 or 24.04, and the unit came up listening only on 127.0.0.1:5335 and [::1]:5335. This is the only approach that preserves any existing `policy-rc.d` untouched. Its cost is complexity (dpkg-level handling; conffiles arrive as `*.dpkg-new` before configure).
* Debian plain containers without init: `invoke-rc.d` blocks the start by default ("No init system and policy-rc.d missing").
* `/etc/resolv.conf` was byte-identical after install in every approach. Install side effects under `/etc` are package files, the `unbound` user and group, an AppArmor profile, init/insserv links, `resolvconf/update.d/unbound` and the `unbound-resolvconf.service` symlink. **`unbound-resolvconf.service` is enabled by the package on systemd hosts**; it is a resolvconf integration and must be checked (and reported) rather than assumed inert.
* Locks and interruption: a held dpkg lock made `apt-get` fail without changes; a SIGKILLed install was recovered with `dpkg --configure -a` and `apt-get install -f`, ending in a clean `install ok installed` state.

**Recommendation:** default to unpack-then-configure with a pre-written loopback fragment; use the temporary `policy-rc.d` 101 guard only as a fallback when no policy file exists. Refuse to proceed when a policy file exists and the unpack approach is unavailable. Verify after install that nothing besides the intended listeners exists, and abort/report if port 53 was ever bound.

## 3. Root trust anchor: package set is a hard requirement

With `--no-install-recommends unbound` on Ubuntu 24.04 and Debian 12/13, **`/var/lib/unbound/root.key` does not exist, `unbound-anchor` is not installed, the shipped config (`auto-trust-anchor-file: "/var/lib/unbound/root.key"`) fails `unbound-checkconf`, and the service ends `failed`** (`error reading auto-trust-anchor-file`; `root_trust_anchor_update` helper exits 1). Ubuntu 22.04 pulled `unbound-anchor` and `dns-root-data` and created `root.key` (owned `unbound:unbound`).
With `unbound unbound-anchor dns-root-data` installed, `root.key` is created, checkconf passes and real-root validation works (section 7). The managed install must therefore install that exact set (or the distribution's equivalent), and must verify `root.key` exists and parses before starting anything.

## 4. Duplicate options, includes and candidate validation (Ubuntu 24.04 evidence; Debian 12/13 consistent where run)

* Single-valued options repeated across or within files are **not errors**; `unbound-checkconf` returns 0 and the **last occurrence in include order wins** (`num-threads` 3, `msg-cache-size`, `port`). Include globs are processed lexicographically.
* List options accumulate (`interface`, `access-control`; the same netblock may appear with different actions and both are kept). An `interface:` in a managed fragment therefore **adds** to an operator's interfaces; it cannot replace them. This is the key reason a fragment can leave the operator listening elsewhere (for example on port 53 or on a non-loopback address).
* Duplicate `forward-zone` for the same name: one is dropped with a log line ("duplicate forward zone . ignored"), checkconf still passes, and `-o forward-zone` cannot be printed.
* A second `auto-trust-anchor-file` accumulates both paths; a missing one is a checkconf failure.
* Unknown keyword, bad value or missing include target: reported with file and line; checkconf fails (rc 1) for bad values and missing includes. An unknown keyword inside a fragment was reported as three errors and rc 1 for a staged candidate.
* **Staging works**: a copy of `/etc/unbound` with the candidate placed in it validates without touching the live tree; an invalid candidate gives rc 1; a symlinked include target and a symlinked include directory are followed; `unbound-checkconf` does not modify the files (mtime unchanged).
* **checkconf does not validate a certificate against its key, nor a certificate name** (rc 0 for a mismatched key/certificate pair and for a wrong-name certificate). Agent-side pre-checks are required (section 6).
* Effective values are read with `unbound-checkconf -o <option>` for static config and `unbound-control get_option` for the running process; they can differ after a reload.

## 5. Reload versus restart (Debian 12 and 13 containers, real daemon; Ubuntu 24.04 via systemd)

* `reload` (SIGHUP / `unbound-control reload`) keeps the PID. Observed on Debian 12 and 13: `num-threads`, `msg-cache-size`, `prefetch`, `harden-glue`, `cache-max-ttl`, `verbosity` and `access-control` take effect, and a **`port` change also moved the listeners** (5461 to 5462, same PID). **An added `interface:` (`::1`) did NOT produce a new listener on reload** (`get_option interface` showed both addresses while `ss` still showed only 127.0.0.1); only a restart bound `::1` (and, in the same restart, both addresses on the new port). So listener-set changes require a restart even though `get_option` already reports the new value: **the product must verify with `ss`, never with `get_option` alone.**
* `reload_keep_cache` is supported on all three tested versions.
* Ubuntu 24.04 systemd: `systemctl reload` keeps the main PID; `systemctl restart` changes it; the control socket `/run/unbound.ctl` is `root:unbound 0660`; unit `Type=notify`, enabled.
* The Ubuntu run for reload/restart classification was not usable in run 1 (AppArmor confinement, section 8) and was not repeated with the copy-binary harness for Ubuntu in run 2; the classification above rests on Debian 12 and 13 plus the Ubuntu 24.04 systemd reload/restart observation. Treat it as verified for Unbound 1.17.1 and 1.26.3 and expected for 1.13/1.19.

**Rule for the product:** classify each managed option as reload-safe or restart-required, restart (not reload) whenever listeners change, and report which was used. The operator remains in control of restart (decision 4 of the safeguards: no automatic restart of adopted installations).

## 6. DoT certificate behaviour (Debian 13 and Ubuntu 24.04, daemon dropping privileges to `unbound`)

* TLS handshake with the correct name verifies; the wrong expected name fails with `hostname mismatch`.
* **Key readability**: with the key `root:root 0600` the daemon (after dropping privileges) cannot read it (`Permission denied` / `could not set up listen SSL_CTX`) and, on a restart, **does not start at all, including the plain 5335 listener**. With `root:unbound 0640` it works. The product must not chmod or chown an operator's key; it must **detect** an unreadable key (by checking the `unbound` user's access with the key's metadata only) and refuse to enable DoT.
* **Certificate replacement plus reload**: on Debian 13 the new serial was served after reload in the `unbound`-readable-key variant. On Ubuntu 24.04 the handshake after the reload still showed the old serial in both variants. I cannot tell a timing race from a real difference, so **a restart is the deterministic path** and a reload is "verify, never assume".
* **A mismatched key/certificate pair after replacement left no running process** (`process alive? 0`) even though checkconf returned 0 and the reload command returned ok. Wrong-name certificate: process stayed up, certificate served with the wrong name, checkconf unaware.
* A DoT startup failure takes the whole daemon down (missing certificate at start: `alive after start with missing pem: 0`), including the plain-DNS listener. Plain DNS on 5335 therefore **does** depend on a valid DoT configuration whenever DoT is in the same server block: decision 4 ("plain DNS must not depend on C6") means DoT must be a separate, later, explicitly enabled step, and the product must pre-validate cert and key (matching public key, validity, name, readable by the daemon user) before writing any DoT option.

## 7. DNSSEC (real root, informational; not a TEST-DNS test)

Ubuntu 24.04, Debian 12 and Debian 13 with the packaged `root.key` copied to a scratch directory and the system root hints:
* `example.com` and `cloudflare.com` A: `NOERROR` with the `ad` flag.
* `dnssec-failed.org` A: `SERVFAIL` (validation failure), no `ad`.
* The `root.key` becomes an RFC 5011 autotrust file (`;;id: . 1`, `last_success`, `next_probe_time`, `query_interval 43200`, `retry_time 8640`) and is rewritten by the daemon, so it must live in a path the `unbound` user can write (`/var/lib/unbound`); AppArmor allows `/var/lib/unbound/**` write, `/etc/unbound/*.key*` rw.
* Ubuntu 22.04 and the local signed-zone test (including `+cd`) are **not demonstrated** (section 1).
* The four states in the proposal stay distinct: configuration valid (`unbound-checkconf`), process ready (control `status`, socket), recursive resolution succeeds, DNSSEC validation works (`ad` and SERVFAIL on a known-bad name). Ready for upstream integration needs the last two.

## 8. AppArmor confinement (Ubuntu 22.04 and 24.04; Debian ships the same profile file)

The packaged `/usr/sbin/unbound` is confined. Reading a configuration from an arbitrary path (for example `/tmp/...`) is **denied** (`Could not open ... Permission denied`, `apparmor="DENIED" operation="open"` in the audit log). The profile reads `/etc/unbound/**` and the `local/usr.sbin.unbound` override file is empty and operator-controlled. Implications:
* Certificates, keys and include targets outside `/etc/unbound`, `/etc/ssl` and the abstractions the profile includes may be unreadable even when unix permissions are right. The product must **not** write operator files into `/etc/apparmor.d/local`; it must detect and report an AppArmor denial for a configured path and refuse.
* Staged candidates for `unbound-checkconf` can be anywhere (checkconf is not confined), but a live daemon test cannot be.
* The harness works around this with an unconfined copy of the binary; that proves nothing about the packaged confinement and is not used for any such claim.

## 9. Package rollback feasibility (config rollback versus package rollback)

On all three of Ubuntu 24.04 (1.19.2-1ubuntu3.12 to 1.19.2-1ubuntu3), Debian 12 (1.17.1-2+deb12u4 to u3) and Debian 13 (1.26.3 to 1.26.2), an exact-version downgrade of the `unbound` family (`unbound`, `libunbound8`, `unbound-anchor`) was **offered by the archive, simulated, performed (rc 0), left `/etc/unbound` identical, validated with checkconf, and upgraded back with only the unbound family changing**. This is a demonstration, not a guarantee: it needs the previous version still available in an enabled archive (it was, in these snapshots; security pockets drop old versions) and Ubuntu 22.04 was not exercised. Product statement: config rollback (restore the pre-change backup) is guaranteed by the transaction design; package rollback is offered only when the previous exact version of every installed unbound-family package is available at that moment (checked by `apt-cache madison` and a simulation), and is never advertised as guaranteed.
No general `apt-get upgrade` was ever run; updates are exact-version, operator-triggered, with the package set listed before action.

## 10. AdGuard Home upstream by hostname (trust model B; real AdGuard v1.0.2 and v0.107.73)

* `tls://name:port` upstream verifies the certificate against the **system trust store** only; no skip-verify. Unknown CA fails (`certificate signed by unknown authority`), a wrong-name certificate fails (`valid for other.c0.test, not unbound.c0.test`). With the CA in the system store the TLS handshake passes (the remaining failure was my stub server's canned answer).
* A hostname upstream must be **resolvable by AdGuard's bootstrap** (NXDOMAIN gives "no addresses"; an unreachable bootstrap errors). `/etc/hosts` **is** consulted even when the bootstrap is unreachable. An IP-literal upstream `tls://127.0.0.1:port` validates against an IP SAN and needs no resolution.
* A **circular bootstrap** (bootstrap = AdGuard's own port that forwards to the DoT hostname) fails after a 20 s timeout; it does not hang.
* Consequences for model B: the existing certificate must carry the name, the local name must resolve to loopback from AdGuard's perspective without circularity, and the operator must add the hosts entry or an IP SAN themselves. The product must not edit the system hosts file or trust store (safeguard); it verifies and reports. The IP-literal form is the simplest option and needs an IP SAN in the operator's certificate.

## 11. Findings that change the proposal

1. Install set must include `unbound-anchor` and `dns-root-data`, and root.key must be verified (section 3).
2. Start suppression: unpack-then-configure preferred; temporary policy file only when none exists (section 2).
3. Fragment `interface:` adds to the operator's interfaces: adoption must check effective interfaces with `-o interface` after the fragment, and refuse if a non-loopback interface or port 53 exists (section 4).
4. DoT must be a separate, explicitly enabled step with full cert/key/name/readability/AppArmor pre-validation, because a bad DoT configuration kills the whole daemon (sections 6 and 8).
5. Reload is not sufficient for listener changes; restart is operator-gated for adopted installs (section 5).
6. Package rollback is an offered, conditional capability (section 9).
7. Standalone Unbound on a load balancer without an AdGuard server record is **deferred**; R6.3 keeps a per-server `UnboundConfig` attached to an existing server record.

## 12. Revised C1 plan (for approval; nothing started)

C1: data model and read-only discovery only. `UnboundConfig` per server (state machine: absent, discovered-unmanaged, adopted-fragment, managed), schema migration, discovery module (read-only: packages, unit state, listeners, effective options through `checkconf -o`, certificate metadata, AppArmor state, policy-rc.d state, resolver/systemd-resolved state) over the existing agent channel with no mutation, discovery hash and preview model, API and a read-only UI card, tests with fixtures taken from the C0 logs. No install, no write, no restart. Agent changes are required; they change the agent tree hash and version, so C1 includes the version/identity update procedure and a full qualification.
Later checkpoints keep their order: C2 fresh install (unpack-then-configure), C3 fragment adoption with stale-preview refusal, C4 transactional config, C5 upstream integration (off by default), C6 DoT (deferrable), C7 updates and rollback, C8 qualification.

## 13. Open items needing the TEST-DNS discovery output

Distribution and Unbound version on TEST-DNS, whether the install is from the distribution package or a source build, the unit and drop-ins, configured interfaces/ports, `unbound-checkconf -o` effective values, DNSSEC file paths, certificate metadata, resolver stack and `unattended-upgrades` state. Run `docs/design/live-test/c0/test-dns-unbound-discovery.sh` as root on that host; it is read-only and never opens a private key.
