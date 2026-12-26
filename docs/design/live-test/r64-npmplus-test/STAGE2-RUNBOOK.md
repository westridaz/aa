# R6.4 stage 2: the certificate to one DNS host, TEST-DNS

> **Superseded on 26 December 2026** by [r64-aa-dns](../r64-aa-dns/RUNBOOK.md).

> **Do not use this on TEST-DNS.** `look` answered `NOT READY` on 25 December 2026: the host already runs on the agent's store, with DoT and DoQ. The new plan is [STAGE2-REVISION.md](STAGE2-REVISION.md) and waits for approval. This runbook still fits a host like the one in section 11.

**Prepared on 25 December 2026 for the operator to run by hand. Nothing in here has been run on a real host.** Host: TEST-DNS, `10.0.1.175` and `2a02:a469:614a:1001::175`, as in the earlier documents.

Four stops: before anything (H1 to H4), after the look at the host, before the cut-over, and before staying cut over. The way back is one command at every point: `dnshost.py back`.

Not touched: NPMplus, the FourNine sync and its receiver on TEST-DNS, production, TEST-LB, other DNS hosts, firewalls. No renewal is forced. DoH and DoQ are not switched on.

## 1. What happens, in short

| Step | What changes on TEST-DNS | Seen by clients |
|---|---|---|
| look, save, enrol | a copy in `/root/aa-stage2`, a second identity | nothing |
| switch | the **agent** works for the TEST manager, with the R6.4 agent program | nothing; AdGuard Home is not restarted |
| authorise, deliver | the certificate lies in the agent's own store | nothing |
| **cut-over** | AdGuard Home reads its certificate from that store instead of FourNine's files | **one restart of AdGuard Home**, some seconds without DNS from this host |
| back | agent, identity, program, settings and `AdGuardHome.yaml` as saved | one restart, only if there was a cut-over |

## 2. Who owns what

| Thing | Before | After the cut-over |
|---|---|---|
| Issuing and renewing | NPMplus | NPMplus |
| `/etc/adguardhome/certs/fullchain.pem`, `privkey.pem` | FourNine | **FourNine**. The agent reads them, never writes them; its optional copy to these paths ("mirror") stays off. |
| `/var/lib/adguard-admin-agent/certs/` | the agent | the agent. Fed by the TEST manager **and**, as a second source, by FourNine's files. The newer certificate wins; an older one is not taken back. |
| What AdGuard Home serves | FourNine's files | the agent's store |
| Unbound's local DoT (port 8535) and its own CA | operator | operator, untouched |

FourNine therefore stays a working safety net: a renewal that comes through it first is served too. **The fingerprint cannot show who delivered the certificate, because both deliver the same one.** `dnshost.py show` tells it by the path AdGuard Home reads and by the agent's delivery record.

## 3. Will the agent fit

* The stage 2 functions need the R6.4 agent, `0.6.0-rc1-dev.875ffce2077a`. An older agent is refused with `agent_too_old`. `enrol` and `switch` install the one from the qualified image; `back` puts the old program back.
* The manager on the image can talk to it: they come from the same commit.
* The TEST manager is new to this host. A new manager switches off what it finds from an old one and does not know, such as the virtual address for TEST-LB or the management pages. `switch` prevents that by setting the old manager's settings aside. They are neither carried out nor undone.
* During the test the management pages served by the agent (ports 9080 to 9082, if used) are off. After a **reboot** during the test the virtual address on `lo` is missing until `back`, so TEST-LB cannot use this host then.
* `look` refuses the host when the agent would have to change more than the certificate: web interface not on `127.0.0.1`, HTTPS/DoH in AdGuard Home itself, other DNS addresses than the agent would set, an account not named `admin`, a container instead of a native installation, DoQ that would be switched off.

## 4. Decide first

| # | Question | Why |
|---|---|---|
| H1 | Do you accept the open findings also for stage 2? | The acceptance of stage 1 has the conditions "no DNS host" and "delivery off". Proposal: same image, same end date, plus **one** host, TEST-DNS, for at most 7 days. |
| H2 | Which manager does TEST-DNS belong to now? `look` prints it. | A stopped DEV manager: go on. **The production manager: stop.** Production would lose sight of the host. |
| H3 | Does something real use TEST-DNS or the virtual address of TEST-LB? | There is one restart at the cut-over and one at `back`. |
| H4 | A Veeam restore point or snapshot (without memory) of TEST-DNS | The second way back, if `back` itself should fail. |

## 5. Part A. Look (changes nothing)

Copy `dnshost.py` to TEST-DNS. The checksum list is at the end. The fingerprint comes from the TEST manager:

```bash
# KMS
cd ~/docker/aa/npmplus-test
docker exec -i aa-npmplus-test python - status < manager.py        # copy the sha256
# TEST-DNS
sudo python3 dnshost.py look SHA256
```

It must end with `READY`. Read these lines yourself:

* `belongs to`: see H2.
* `WEB PORT for the manager`: needed in part B.
* `DoT now: ... name`: the name for the cut-over. Keep the one that is there. If there is none, use `dns-test.fournine.cloud`.
* `what the receiver does to services`: if FourNine's script restarts AdGuard Home or changes `AdGuardHome.yaml`, stop and send the lines. A restart is harmless; a change of the certificate paths would undo the cut-over.

**STOP 1.** Send the output of `look`. It holds no secret. Go on only with H1 to H4 settled.

## 6. Part B. Enrol and switch the agent

**B1. The TEST manager may deliver** (KMS). `compose.stage2.yml` changes two settings and nothing else:

```bash
cd ~/docker/aa/npmplus-test
docker compose -f compose.yml -f compose.stage2.yml up -d
sleep 40; docker compose ps                                        # healthy
docker cp stage2.py aa-npmplus-test:/tmp/stage2.py                 # again after every "up" that makes a new container
docker exec -it aa-npmplus-test python /tmp/stage2.py status       # locked: False; delivery on: True; no agent, no server
```

From here on no host may be registered but TEST-DNS.

**B2. The agent, from the same image** (KMS):

```bash
c=$(docker create ghcr.io/westridaz/aa@sha256:d87d2e7bcf2cf6eb22f937eb94a691a1553704955b764262c94d32a336a86a74)
docker cp "$c:/app/agent-bin" . && docker rm "$c"
python3 -c "import json,hashlib; m=json.load(open('agent-bin/manifest.json')); f='agent-bin/adguard-admin-agent-linux-amd64'; print(m['version'], hashlib.sha256(open(f,'rb').read()).hexdigest()==m['files']['linux/amd64']['sha256'])"
```

It must print `0.6.0-rc1-dev.875ffce2077a True`. Copy `agent-bin/adguard-admin-agent-linux-amd64` and `tls/ca.pem` to TEST-DNS.

**B3. Save** (TEST-DNS):

```bash
sudo python3 dnshost.py save
```

**B4. A token** (KMS). It asks for AdGuard Home's existing password on TEST-DNS and does not show it. The wrong password changes nothing, but the test cannot go on with it.

```bash
docker exec -it aa-npmplus-test python /tmp/stage2.py token
```

**B5. The second identity** (TEST-DNS). Paste the token, then Enter:

```bash
sudo python3 dnshost.py enrol ./adguard-admin-agent-linux-amd64 ./ca.pem
```

**B6. The host as it is** (KMS), with the port of `look`. **Before B7**, or the manager would move the web interface and restart AdGuard Home:

```bash
docker exec -it aa-npmplus-test python /tmp/stage2.py record 80
```

**B7. Switch the agent** (TEST-DNS):

```bash
sudo python3 dnshost.py switch
```

It must say that AdGuard Home and Unbound were not restarted. Wait two minutes, then:

```bash
sudo python3 dnshost.py show                                       # AdGuardHome.yaml: as saved; processes as at `save`; FourNine unchanged
docker exec -it aa-npmplus-test python /tmp/stage2.py status       # KMS: online, role ready, managed: nothing
```

Anything else: `sudo python3 dnshost.py back`.

## 7. Part C. Authorise and deliver (no service changes)

KMS:

```bash
docker exec -it aa-npmplus-test python /tmp/stage2.py authorise    # DoT, scope "test", 7 days, this host only
docker exec -it aa-npmplus-test python /tmp/stage2.py deliver      # must end with: test-dns: stored
```

`unbound and the key` must say `not_readable`. On TEST-DNS `dnshost.py show` must now give the same fingerprint for the store and for FourNine's files, and still `not the agent's store` for AdGuard Home.

A first test of the clients, for comparison, from KMS or another machine **with IPv6**:

```bash
python3 dotcheck.py dns-test.fournine.cloud SHA256
```

**STOP 2: the approval of the cut-over.** Send both outputs. Until here nothing changed for clients.

## 8. Part D. Cut over and test

```bash
docker exec -it aa-npmplus-test python /tmp/stage2.py cutover dns-test.fournine.cloud
```

This writes the certificate paths into `AdGuardHome.yaml`, restarts AdGuard Home once and waits until the agent has proved, from the host itself, which certificate is served. If AdGuard Home does not come up with it, the agent restores the file by itself.

Then all three:

```bash
sudo python3 dnshost.py show                                       # TEST-DNS: "the agent's store: cut over", delivery verified, FourNine unchanged
docker exec -it aa-npmplus-test python /tmp/stage2.py status       # KMS: dot ipv4 served, dot ipv6 served, dns ipv4 answers
python3 dotcheck.py dns-test.fournine.cloud SHA256                 # ALL PASS
```

`dotcheck.py` asks TEST-DNS directly, not through TEST-LB. For IPv4 **and** IPv6 it checks: chain against the public CAs, name, exactly this certificate, a DNS answer, a wrong name refused, plain DNS. An IPv6 failure with `Network is unreachable` is the client's, not the host's: use a machine with IPv6. **Without an IPv6 result the stage is not passed.**

One look on a real device (Android *Private DNS* or similar) is worth the minute; the name must lead to TEST-DNS for that.

After 20 minutes, and after FourNine ran again: `show` and `dotcheck.py` once more, same result.

**STOP 3.** Choose: go back now (part E, recommended), or stay until a date.

**If it stays:** the authorisation ends after 7 days. After that the agent takes no delivery and does not look after a renewal, so AdGuard Home would keep an old certificate at the next renewal, FourNine or not. Go back before it ends. Stage 2 is not meant to run until February.

## 9. Part E. Back

```bash
docker exec -it aa-npmplus-test python /tmp/stage2.py stop         # KMS: takes DoT, the host and the authorisation back
sudo python3 dnshost.py back                                       # TEST-DNS
docker exec -it aa-npmplus-test python /tmp/stage2.py forget       # KMS: contacts the host no more
docker compose -f compose.yml up -d                                # KMS: lock on, delivery off, as in stage 1
```

In an emergency **`dnshost.py back` alone is enough**; it needs no manager. It works after every step of parts B to D, puts back what `save` copied, and deletes the store with the delivered key. It never writes FourNine's files.

If AdGuard Home's settings changed during the test, `back` names them and stops, because the saved file does not have them. `back --anyway` drops them, and is the right command in an emergency.

Then: `dotcheck.py` again (ALL PASS, now from FourNine's files), `manager.py status` on KMS (four `ok`), TEST-LB as before. At the end, on TEST-DNS: `sudo rm -r /root/aa-stage2` and delete the copied files.

## 10. Results that count as passed

| # | Requirement | Shown by |
|---|---|---|
| 1 | Nothing changes for clients before the cut-over | `show` after B7 and C: same process, file as saved |
| 2 | Only the approved host gets the certificate | `status`: one host |
| 3 | The served certificate is the TEST manager's, from the agent's store | `show`, `status`, `dotcheck.py` with the fingerprint |
| 4 | DoT over IPv4 and IPv6, strict | `dotcheck.py`: ALL PASS |
| 5 | FourNine goes on beside it | `show`: files and script unchanged, its timer ran |
| 6 | The way back | `back`: everything as saved; `dotcheck.py`: ALL PASS |

Not shown by this stage: a real renewal on this host, several hosts, delivery over TEST-LB's virtual address, DoH, DoQ.

## 11. Rehearsal

With synthetic certificates, in the closed lab of the final acceptance, with exactly these tools ([script](stage2_rehearsal.py)). One machine was first made what TEST-DNS is: AdGuard Home v1.0.2 with DoT from FourNine's paths, a receiver, an agent of another manager, a virtual address. No CI run and no repetition of the acceptance.

| Run | Checks | Failed |
|---|---|---|
| IPv4 and IPv6, emulated machine ([log](rehearsal/2026-12-25-stage2-ipv4-ipv6.log)) | 52 | 0 |
| IPv4, with a resolver stub on `127.0.0.53` and the operator's own rewrite and rule ([log](rehearsal/2026-12-25-stage2-resolver-stub.log)) | 54 | 0 |

Shown there: every refusal of `look`, `save` and `enrol`; no restart and no changed file until the cut-over; a renewal that comes through FourNine first and one through the manager first; an older FourNine file does not take the newer one back; `back` right after `switch` and after the cut-over, each time byte for byte as before.

Earlier runs failed. Three were mistakes of the script. In a fourth `look` said `NOT READY`, because the addresses of AdGuard Home did not fit, and it was right: when the script went on regardless, AdGuard Home was restarted, as predicted. That is why `READY` is a condition.

**Not rehearsed:** your host, FourNine's real script, Ubuntu 26.04 (the lab is 24.04), a host with Unbound, the published image (the manager ran from the same source), and an **older** agent as the starting point. The lab used the R6.4 agent on both sides, because the old one could not be built in the workspace. So the first contact between the old settings on TEST-DNS and these tools is `look`, which only reads.

**A fault found in the product:** a DNS server that ever had a certificate assigned cannot be deleted in the manager; it answers with error 500. `forget` switches the entry off instead. Not corrected here, because it needs a code change with its own test run. It does no harm in this test.

## Checksums

    ba5f954540b59d64a1001a19b118059744216f18e4b7d48d89fe157fa311da80  compose.stage2.yml
    c08cf15cb2d4a11e3f01e3721a54ba5171b86e10c7a9331f13c487357431b282  dnshost.py
    4528c59171b1f8a79fb50f65e3dacab274088d4b27cb753e28d85adb4cbee6ad  stage2.py
    ec23667c7ef90d444a45822e6c7e0336e445135b046265cb765d98dd959932dc  dotcheck.py
