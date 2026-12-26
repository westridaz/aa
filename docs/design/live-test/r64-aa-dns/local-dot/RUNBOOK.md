# R6.4.4 on AA-DNS: AdGuard Home asks its own Unbound over DoT

> **Done and closed, 26 December 2026.** All steps passed, operator-confirmed: see the [acceptance record](ACCEPTANCE-RECORD.md). AA-DNS is back on plain. The text below is kept as it was used. Permanent use of the link stays blocked.

**First live run on 26 December 2026, operator-confirmed:** parts A, B, C1 and D passed, except one check that took an ordinary HTTPS connection for DoH ([finding](BYPASS-CHECK.md)). AA-DNS is back on plain. **The reboot is still open; continue with "Continue here".** Only AA-DNS changes (`10.0.1.205`, `2a02:a469:614a:1001::205`). The manager at `10.0.20.100` is used as it is: no new image, no restart, no new setting. No other host or manager is involved.

| | Now | During the test | At the end |
|---|---|---|---|
| Clients to AdGuard Home | DNS on 53, DoT on 853 with the wildcard | the same | the same |
| AdGuard Home to Unbound | plain, `127.0.0.1:5335` | DoT, `tls://aa-dns-1.unbound.fournine.ltd:8535` | **plain again** |
| Certificate for that link | none | its own, from a private CA that may vouch for `unbound.fournine.ltd` only | not used any more |

The number in the name is the server's number in the manager. `status` shows the real name; use that one below.

## Read this first: why the test ends on plain DNS

**The local link exists only as long as the DoT authorisation.** When it ends, at most 30 days after it was given, the agent takes Unbound's DoT port away. AdGuard Home then has nobody left to ask, and **AA-DNS stops resolving**. The rehearsal showed exactly that. Nothing switches back to plain by itself.

* Go back to plain (part D) in the same session. That is the plan here.
* If you want to keep the link anyway, renew the authorisation before it ends, every time: `aa.py authorise 30`. If it says `the host is provisioning`, wait a minute and repeat.
* **Never run `aa.py dot-off` while the link is in use.** It takes the authorisation away.

## What clients notice

| Step | Interruption |
|---|---|
| `listen`, `listen-off` | Unbound restarts: names not in AdGuard Home's memory may fail for a few seconds |
| `trust-apply`, `untrust-apply`, the reboot | AdGuard Home restarts: DNS and client DoT are away for a few seconds, longer for the reboot |
| `to-dot`, `to-plain` | none expected. In between AdGuard Home asks the list it had **before Unbound**, because the product goes back to that list before it can set another. About one second at normal speed in the rehearsal, 14 to 54 seconds on the slow emulated machine. `status` shows that list |

If AA-DNS is the only resolver for anyone, choose a quiet moment.

# Continue here, after the first run

**R1. The new check.** Copy the new `localcheck.py` to AA-DNS and compare it with `SHA256SUMS`. Then, reading only:

```bash
sudo python3 localcheck.py plain                          # on AA-DNS: ALL PASS
aa status; ld status                                      # on 10.0.20.100, with the two functions from A3
```

`ld status` must still show the listener `verified True`, the trust `active True`, and AdGuard Home asking `127.0.0.1:5335`. The new check reads more settings than before. If one of them fails, stop: it is a real setting on your host, not a repeat of the last mistake.

## STOP. L2b: approval to continue

You approve: the switch to DoT again, **two short stops of Unbound** (`bypass`), and one reboot.

**R2. To DoT, and the three proofs:**

```bash
ld to-dot                                                 # on 10.0.20.100
NAME=aa-dns-1.unbound.fournine.ltd                        # on AA-DNS; the name from `ld status`
sudo python3 localcheck.py dot "$NAME"                    # ALL PASS
sudo python3 localcheck.py bypass "$NAME"                 # ALL PASS; Unbound is away for a moment
systemctl is-active unbound                               # active
```

Then the client check from A5. If `bypass` is ever cut off half-way: `sudo systemctl start unbound`.

**R3. Reboot AA-DNS**, wait two minutes, set `NAME` again, and repeat both checks and A5. Right after the reboot the update check to port 443 will probably be there again. That is fine now: the check shows whether anything was sent over it for the test names.

**R4. The way back:** part D, then L3.

# Part A. Look

**A1. Snapshot "AA-DNS before local DoT"**, without memory. It then holds the wildcard's key: treat it like a backup of the VM.

**A2. Copy the two files.** `localdot.py` to `~/docker/aa-r64/` on `10.0.20.100`; `localcheck.py` to AA-DNS. Compare with `SHA256SUMS`:

```bash
sha256sum --ignore-missing -c SHA256SUMS
```

**A3. The manager**, on `10.0.20.100`:

```bash
cd ~/docker/aa-r64
aa()  { docker exec -i aa-r64 python /aa.py "$@"; }
ld()  { docker exec -i aa-r64 python - "$@" < localdot.py; }
aa status
ld status
```

Expected: `locked: False`, DoT authorised, **at least 3 days left**, Unbound `ready`, AdGuard Home asks `127.0.0.1:5335`. `status` says `PROBLEM no DoT certificate is installed` at this point; that is right. A note that Unbound "is not verified ready" can also be there; the steps measure it again themselves.

**A4. The host**, on AA-DNS. Reads only:

```bash
sudo python3 localcheck.py plain                          # last line: ALL PASS
```

Keep the `sha256` of the client DoT line. **A5. A client**, from another machine, with your DoT name:

```bash
python3 dotcheck.py aa-dns.fournine.cloud SHA256          # last line: ALL PASS
```

# STOP. L1: approval to start

Send back the output of A3 to A5. None of it holds a secret.

# Part B. Listener and trust

**B1. Unbound also listens for DoT**, on loopback only. The key is made on AA-DNS and never leaves it; the manager signs it.

```bash
ld listen                                                 # on 10.0.20.100
```

Must end with `state ready, verified True`, your name, and a certificate of about 90 days. AdGuard Home still asks plain.

**B2. The name leads to this machine only.** You do this; the product never writes this file. On AA-DNS, with the name from B1:

```bash
NAME=aa-dns-1.unbound.fournine.ltd
printf '127.0.0.1 %s\n::1 %s\n' "$NAME" "$NAME" | sudo tee -a /etc/hosts
getent ahosts "$NAME"                                     # 127.0.0.1 and ::1, nothing else
grep -rs '^ *manage_etc_hosts: *\(true\|localhost\)' /etc/cloud/    # must print nothing, or the line is gone after a reboot
```

No public DNS record is needed for this name, and there should be none.

**B3. What the trust would change.** Changes nothing:

```bash
ld trust-plan
```

It must name one new file for AdGuard Home's service, the CA from B1, and `only for unbound.fournine.ltd`.

# STOP. L2: approval for one restart of AdGuard Home and the switch

```bash
ld trust-apply HASH                                       # done; the running AdGuard Home has the CA
ld to-dot
```

`trust-apply` proves plain DNS before and after, and puts everything back if it does not return. `to-dot` measures the listener, certificate, name and Unbound first. If one is in doubt it goes back to plain and says why.

# Part C. Prove it

**C1. On AA-DNS:**

```bash
sudo python3 localcheck.py dot "$NAME"                    # last line: ALL PASS
```

| Question | What it shows |
|---|---|
| Is the link really used? | the only upstream is the DoT name, no fallback, bytes to 8535 on loopback rise with every new name, nothing is sent anywhere else; `bypass` proves that nothing stands by |
| Certificate and trust | verified with the private CA on `127.0.0.1` and `::1`; another name and the bare address are refused; the machine's own CAs do not vouch for it |
| Limits of the CA | critical limit to `unbound.fournine.ltd`, no IP address, no CA below it; not in the machine's trust store; only the AdGuard Home process has it |
| Keys apart | Unbound's key is not the wildcard's; no copy of the wildcard under `/etc/unbound`; the `unbound` account reads its own key and not the other |
| DNSSEC | through AdGuard Home and on the link itself: `example.com` validated, `dnssec-failed.org` refused, and answered only when the check is switched off |
| Client DoT | port 853 still serves the wildcard from the store |

**C2. A client**, from another machine: the command from A5, with the same `SHA256`.

**C3. Reboot AA-DNS**, wait two minutes, then C1 and C2 again (set `NAME` again first).

# Part D. The way back to plain loopback DNS

```bash
ld to-plain                                               # on 10.0.20.100
sudo python3 localcheck.py plain                          # on AA-DNS: ALL PASS
```

Then the command from A5 again. **This is the proof of the rollback.** DNS now no longer depends on the link.

# STOP. L3: approval to clean up

One more restart of AdGuard Home, one of Unbound:

```bash
ld untrust-plan
ld untrust-apply HASH
ld listen-off
```

On AA-DNS, take your two lines out and check that nothing is left:

```bash
sudo cp -p /etc/hosts /etc/hosts.before-cleanup
sudo sed -i "/[[:space:]]$NAME\$/d" /etc/hosts
sudo python3 localcheck.py off "$NAME"                    # ALL PASS
```

And A5 a last time. Two things stay, unused: the private CA in the manager's database, with its key encrypted, and AA-DNS's own small certificate with its key in the agent's store, readable by root only. Nothing trusts them any more.

# If something goes wrong

| What you see | Do |
|---|---|
| `STOP: ... AdGuard Home asks: 127.0.0.1:5335` | it went back by itself; send me the reason |
| `STOP: ... AdGuard Home asks:` another list | DNS works through that list; send me the reason before you repeat anything |
| `rolled_back` | the old state is back and proved |
| `unproven`, or a lost answer | check DNS on AA-DNS now, then `ld status` |
| **AA-DNS does not resolve while the link is on** | `ld to-plain`. This also works when the listener is already gone |
| the manager is away too | the commands below |

By hand on AA-DNS, only when the manager cannot do it:

```bash
sudo cp -p /opt/AdGuardHome/AdGuardHome.yaml /root/AdGuardHome.yaml.before-hand
sudo systemctl stop AdGuardHome
sudo sed -i "s#tls://$NAME:8535#127.0.0.1:5335#" /opt/AdGuardHome/AdGuardHome.yaml
sudo systemctl start AdGuardHome
```

Tell me if you used it: the manager's record then no longer matches, and that needs its own look before the next step.

# What was tried beforehand, and what was not

The later change to `localcheck.py` was tried separately, see the [finding](BYPASS-CHECK.md).

In the closed lab, before the first live run, AdGuard Home v1.0.2 and real Unbound ([`rehearsal_local.py`](rehearsal_local.py)): **[57 checks passed, 0 failed](logs/rehearsal-ipv4-ipv6.log)**, IPv4 and IPv6. AA-DNS was first brought to where it is today. Then: every step of this runbook, the refusals, a missing line in `/etc/hosts` (it went back to plain by itself), a reboot, the manager stopped, an ended authorisation and the way out of it, the commands for by hand, the clean-up.

Three earlier runs stopped on mistakes in the two scripts or the rehearsal itself; those are corrected. The product was not changed, and no CI was run.

**Not tried:** Ubuntu 26.04 with its Unbound 1.24 (the lab has 24.04), your real list from before Unbound, and `example.com` and `dnssec-failed.org` on the internet (the lab has signed and broken names of its own). If something on 26.04 is different, `listen` is the step most likely to show it, and AdGuard Home does not depend on the link yet at that point.

