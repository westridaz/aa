# R6.4 final acceptance: one integrated run

Status: **run once and PASSED, 25 December 2026.** See the [result](../../encrypted-dns-r64-final-acceptance.md). The start described under "Starting it" was replaced by the guarded one-time branch, because `workflow_dispatch` needs a workflow on the default branch. Another run needs a new approval.

## What it is

One run, on one disposable GitHub-hosted virtual machine, of the exact published image (by digest, built from a named commit). The manager runs from that image; the agent and the importer are taken out of the same image. Real programs do the work: AdGuard Home (the pinned release), Unbound (the Ubuntu package), systemd, the agent, the importer.

The hosts are four systemd machines (`systemd-nspawn`) on a bridge of their own:

| machine | what it stands for |
|---|---|
| `aa-dns1` | a DNS server, the first (canary) host |
| `aa-dns2` | a second DNS server, the one that loses its power |
| `aa-sync` | the sync host: files as NPMplus keeps them, a stand-in for the existing synchronisation, the importer |
| `aa-net` | the lab's whole outside world: a DNSSEC-signed DNS root of its own and a signed package repository |

The lab has no route, no NAT and no way out. It cannot reach NPMplus, the real FourNine synchronisation, a production agent, DEV or TEST. No firewall rule is read or changed. On the disposable machine itself one kernel switch is set (`bridge-nf-call-*tables=0`) so that Docker's packet filter leaves the lab's bridge alone. All certificates and keys are made during the run. Nothing is written back to the repository.

## What it does

| # | phase | what must be true |
|---|---|---|
| 1 | `prepare` | the image has the approved digest and commit; the importer in it matches its checksums; the manager answers over verified HTTPS |
| 2 | `hosts` | two hosts enrol with the manager's own command; AdGuard Home is set up; its own HTTPS listener is switched off by the operator (see "Operator steps") |
| 3 | `unbound` | the agent installs Unbound after approval, from a signed repository, and proves sockets, trust anchor, resolution and DNSSEC |
| 4 | `ungranted` | without the DoT authorization the local listener is refused |
| 5 | `importer` | setup starts nothing; the timer imports the first certificate; the next runs send nothing; the other synchronisation is untouched |
| 6 | `refusals` | a mixed pair, a stale certificate, a wrong token and an unverified manager are refused and reported |
| 7 | `distribute` | no host authorised: nothing; a director: refused; no grant: refused by the host; then the first host, then the second |
| 8 | `local_dot` | AdGuard Home trusts only the private CA in addition, after an approved restart, and uses Unbound over DoT as its only upstream |
| 9 | `client_dot` | clients verify DoT on port 853 on both hosts; a wrong name and a wrong root are refused; DoH and DoQ stay off |
| 10 | `renewal` | 90 days become 45: imported by the timer, distributed, served |
| 11 | `outage` | the manager is away during a renewal: the hosts do not notice, the importer gives up within bounds and catches up |
| 12 | `offline` | the second host loses power, misses a renewal, returns without the manager on its last good certificate, then gets the newest one only |
| 13 | `rollback` | an approved rollback reaches both hosts; the importer does not undo it; the next renewal goes forward again |
| 14 | `reboot` | the first host restarts and everything is as before |
| 15 | `finish` | no secret in any log, journal, database, state, argument list or answer; the importer is removed without a trace |

Every client check is made over **IPv4 and IPv6**, from outside the host, with the chain and the name verified. Local Unbound DoT is checked on `127.0.0.1` and `::1` on the host itself.

## How the result is made

Every check is written down when it is made. A requirement passes only when it has at least one check and none failed; a later success never repairs a failure. A requirement nobody checked is `UNVERIFIED`, and one of those is enough for the run not to pass. A phase that does not reach its end stops the run. There is no retry of a phase and no second attempt of the workflow.

Requirements: `manager-identity`, `hosts-enrolled`, `unbound-installed`, `importer-separate`, `import-first`, `import-unchanged`, `import-refusals`, `import-renewal`, `import-outage`, `delivery-needs-authorization`, `delivery-director-refused`, `delivery-canary`, `delivery-renewal`, `client-dot-ipv4`, `client-dot-ipv6`, `client-dot-negative`, `unbound-dot-ipv4`, `unbound-dot-ipv6`, `unbound-dot-private`, `offline-recovery`, `rollback`, `roll-forward`, `reboot`, `plain-dns`, `no-doh-doq`, `no-secrets`, `removed-clean`.

## What it does not show

- **DoT through the directors (IPVS, VIPs).** The clients here ask the hosts directly. A director is only shown to be refused as a receiver of the certificate.
- The real NPMplus files, the real sync host, the real FourNine service. The stand-in shows that the importer keeps to its own files and units.
- Resolution from the real DNS root and installation from the real Ubuntu archive. Both were shown in earlier live runs and are not repeated.
- A public CA. The lab's root stands in the hosts' trust store where a public CA would be.
- AdGuard Home in Docker (deferred), DoH and DoQ (deferred).

## Operator steps the run makes, because the product asks for them and never does them itself

- AdGuard Home's own HTTPS port is set to 0 (`tls.port_https`). A new native AdGuard Home has 443 there, and the agent refuses DoT until the operator clears it. **Every existing native host needs this once.**
- The loopback name of the local DoT listener is added to `/etc/hosts` (decision Q5).

## Starting it

1. The operator approves with this exact sentence: "I approve one R6.4 final acceptance run on a disposable machine with synthetic certificates".
2. `r64-acceptance-once.workflow.yml.txt` is copied to `.github/workflows/r64-acceptance.yml` on `testing/r64`, dispatched once with the digest, the commit and the sentence, and removed again.

The workflow refuses another sentence, an image without a digest, a second attempt, and a machine without IPv6.

## Rehearsal

24 December 2026, `rehearse-qemu.sh`: the whole run inside an emulated machine (kernel 6.8.0-163, with IPv6), with the manager from the source tree. **PASSED: 228 checks, 0 failed, all 27 requirements proved**, both address families. Harness `c64270b1c1afe90872e5ab30db3ed7b0b6ef1728c9387c80663edcda8b4578b4` (SHA-256 over `lab.sh`, `labnet.py`, `r64_lib.py`, `r64_run.py`). The log is in `rehearsal/`.

As on a machine with Docker, the emulated machine had the bridge filter loaded with a default of drop. What the rehearsal could not show: the manager from its published image, and Docker itself. The image steps of `prepare` (digest, commit, checksums, `docker run`) run for the first time in the real run.

Earlier rehearsals found two product defects, both fixed before the passing run:

- **A host that is away took the DoT listener out of the settings of the others.** After the next renewal the agent on a healthy host did not reload AdGuard Home, called the certificate "stored", and the old one stayed in service. The manager now keeps a listener a host already has, and repeats a delivery that was only stored on a host with a listener.
- `remove` left a running import going while it took the unit away. It is stopped first now.

