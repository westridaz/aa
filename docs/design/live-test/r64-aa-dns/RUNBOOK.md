# R6.4: a dedicated manager and a clean DNS server, AA-DNS

**Used by the operator on 26 December 2026; accepted, see the [record](DEPLOYMENT-RECORD.md).** It replaces both stage 2 plans for TEST-DNS. AA-DNS became Ubuntu 26.04.1, not 24.04 as step C1 asked.

| | |
|---|---|
| Manager | `10.0.20.100`, `https://10.0.20.100:8084`, Compose project `aa-r64` |
| DNS server | new VM AA-DNS, `10.0.1.205` and `2a02:a469:614a:1001::205` |
| Certificate | NPMplus on `10.0.10.115`, `*.fournine.cloud` and `fournine.cloud` |
| Image | `ghcr.io/westridaz/aa@sha256:d87d2e7bcf2cf6eb22f937eb94a691a1553704955b764262c94d32a336a86a74` |
| DoT name | `aa-dns.fournine.cloud` is used below. Any name with one label in front of `fournine.cloud` works. |

**Four stops:** G1 before anything, G2 before the importer changes managers, G3 before Unbound, G4 before the certificate goes to AA-DNS and DoT starts.

**Not touched:** all existing managers and DNS servers, NPMplus with its files, FourNine, firewalls. No renewal is forced. DoH and DoQ stay off. One existing thing does change, on `10.0.10.115`: the importer reports to the new manager (part B, with a way back).

# G1. Decide before you start

| # | Question | Proposal |
|---|---|---|
| 1 | **Security findings.** The approval of 25 December covers only the manager on KMS, without DNS hosts and without delivery. This manager needs its own. | The same image and the same dates (until 28 February 2027, looked at again on 8 January 2027, no automatic extension), for `aa-r64` with one DNS server, AA-DNS, and DoT only. No production use. |
| 2 | **The importer serves one manager at a time.** After part B, `aa-npmplus-test` on KMS keeps generation 1 but gets no renewals, and will report that the importer is silent. | Accept. Remove that manager later, when this one has proved itself. |
| 3 | **Backups and swap of `10.0.20.100`.** The wildcard key lies encrypted in the database. The key that opens it is in memory only. | Encrypted backups, no snapshot with memory, swap off or encrypted. |
| 4 | **DoT authorisation**, at most 30 days | 30 days. See "Renewal". |

These connections must be possible. The preflights test them. If one is blocked, stop: the rule is yours to decide, and nothing here changes a firewall.

| From | To | For |
|---|---|---|
| `10.0.10.115` | `10.0.20.100:8084` | importer |
| `10.0.1.205` | `10.0.20.100:8084` | enrolment, once |
| `10.0.20.100` | `10.0.1.205:8443` | manager to agent |
| `10.0.1.205` | internet: 443, 80, and **53 over UDP and TCP to any address** | packages; Unbound asks the root servers itself |
| your clients | `10.0.1.205` and the IPv6 address, 53 and 853 | DNS and DoT |

> **AA-DNS has a public IPv6 address and answers whoever reaches it.** Your firewall must not let the internet reach ports 53, 853, 3000 and 8443 on it. C8 tests that.

# Part A. The manager, on 10.0.20.100

**A1. Look and copy.**

```bash
docker version --format '{{.Server.Version}}'; docker compose version
ss -ltn 'sport = :8084'                                   # must list nothing
timedatectl show -p NTPSynchronized --value               # yes
swapon --show                                             # G1, question 3
mkdir -p ~/docker/aa-r64 && cd ~/docker/aa-r64
# copy into it: compose.yml compose.dot.yml prepare-manager.sh aa.py importer.sh preflight-aa-dns.sh aghome.sh SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS && chmod 644 aa.py
```

**A2. New keys and a new CA.** Overwrites nothing.

```bash
sudo bash prepare-manager.sh
sudo cat /run/aa-r64/secrets.env                          # into your password manager; then clear the screen
```

**A3. Start and check.** The image is private: use a token that can only read packages (`read:packages`).

```bash
docker login ghcr.io && docker compose pull && docker logout ghcr.io
docker compose up -d; sleep 40; docker compose ps         # (healthy)
curl -sS --cacert tls/ca.pem https://10.0.20.100:8084/api/health     # {"status":"ok"}
curl -sS https://10.0.20.100:8084/api/health              # must FAIL: not a public CA
docker exec -it aa-r64 python /aa.py status
docker inspect aa-r64 --format 'user={{.Config.User}} privileged={{.HostConfig.Privileged}} drop={{.HostConfig.CapDrop}} add={{.HostConfig.CapAdd}} {{.HostConfig.SecurityOpt}} {{.Config.Image}}'
```

Expected: `locked: True`, `delivery on: False`, 0 certificates, 0 agents, 0 DNS servers. User `10001:10001`, not privileged, `[ALL]` dropped, `[no-new-privileges:true]`, the digest above.

**A4. The keys are not on disk.** Must print nothing:

```bash
sudo sh -c "sed -n 's/^[A-Z_]*=//p' /run/aa-r64/secrets.env | grep -rlFf - $(docker info -f '{{.DockerRootDir}}')/containers $(docker info -f '{{.DockerRootDir}}')/volumes/aa-r64_data $HOME/docker/aa-r64"
```

# Part B. The importer, on 10.0.10.115

Copy `importer.sh` and the manager's `tls/ca.pem` to `10.0.10.115`.

**B1. Look.** Reads only.

```bash
sudo bash importer.sh look ca.pem                         # last line: READY
sudo sh -c 'find /opt/npmplus/tls/certbot/live /opt/npmplus/tls/certbot/archive -printf "%M %U:%G %p -> %l\n" | sort' > ~/tls-before.txt
```

It must show `https://10.0.10.30:8084`, `source_id 1`, interval 15, the two `npm-1` paths and `enabled active`. Keep `leaf_fingerprint`: that is the certificate you want to see later.

# STOP. G2: approval to move the importer and import

Send back the output of A3, A4 and B1 (it holds no secret), with your decisions from G1. **Never** send `secrets.env` or a token.

**B2. The source**, on `10.0.20.100`. It accepts `10.0.10.115` and your two names only. The token is shown once.

```bash
docker exec -it aa-r64 python /aa.py source               # must say: source number 1
```

**B3. Save and move**, on `10.0.10.115`:

```bash
sudo bash importer.sh save
sudo bash importer.sh point ca.pem                        # paste the token, Enter, Ctrl-D
```

`point` stops the timer first, so nothing runs in between. Expected: the same `leaf_fingerprint`, `"manager": "answers"`, `"already_in_manager": false`, `Nothing was imported`.

**B4. Import and switch the timer on:**

```bash
sudo adguard-admin-cert-importer run                      # imported, generation 1
sudo adguard-admin-cert-importer run                      # unchanged
sudo adguard-admin-cert-importer enable                   # every 15 minutes
sudo sh -c 'find /opt/npmplus/tls/certbot/live /opt/npmplus/tls/certbot/archive -printf "%M %U:%G %p -> %l\n" | sort' | diff ~/tls-before.txt - && echo 'NPMplus files: same'
```

On `10.0.20.100`, `aa.py status` must show `generation 1` with the fingerprint from B1.

**The way back**, at any moment: `sudo bash importer.sh back`. The manager on KMS then gets its importer, token and timer back exactly as saved.

# Part C. The new VM, AA-DNS

**C1. Make it.** Ubuntu Server **24.04** LTS, amd64, 2 vCPU, 2 GiB memory, 20 GiB disk, no extra roles or snaps chosen in the installer. Both addresses static, without automatic extra IPv6 addresses. Example for `/etc/netplan/`; name, prefixes, gateways and resolver are yours to fill in:

```yaml
network:
  version: 2
  ethernets:
    INTERFACE:
      dhcp4: false
      dhcp6: false
      accept-ra: false
      addresses: [10.0.1.205/PREFIX, "2a02:a469:614a:1001::205/PREFIX"]
      routes: [{to: default, via: IPV4_GATEWAY}, {to: default, via: "IPV6_GATEWAY"}]
      nameservers: {addresses: [AN_EXISTING_RESOLVER]}
```

`nameservers` is what the VM itself uses, for updates. Leave it on an existing resolver, so that it does not depend on itself.

**C2. Take Ubuntu's own resolver off port 53.** This is needed: in one rehearsal AdGuard Home did not come back after a restart of the machine, because another program had `127.0.0.53:53`.

```bash
sudo mkdir -p /etc/systemd/resolved.conf.d
printf '[Resolve]\nDNSStubListener=no\n' | sudo tee /etc/systemd/resolved.conf.d/aa-dns.conf
sudo ln -sfn ../run/systemd/resolve/resolv.conf /etc/resolv.conf
sudo systemctl restart systemd-resolved
getent hosts github.com                                   # must still answer
```

Then update, restart, and **take a snapshot "AA-DNS clean"**: `sudo apt update && sudo apt full-upgrade -y && sudo reboot`

**C3. Preflight.** Copy `preflight-aa-dns.sh`, `aghome.sh` and the manager's `tls/ca.pem` to AA-DNS.

```bash
sha256sum ca.pem                                          # the same as on 10.0.20.100: sha256sum tls/ca.pem
sudo bash preflight-aa-dns.sh ca.pem                      # last line: READY
```

**C4. AdGuard Home v1.0.2**, the version of the acceptance, checked before it is installed. The agent leaves an installed one alone; otherwise it would fetch the newest.

```bash
curl -fLO https://github.com/AdguardTeam/AdGuardHome/releases/download/v1.0.2/AdGuardHome_linux_amd64.tar.gz
sudo bash aghome.sh install AdGuardHome_linux_amd64.tar.gz        # installed and stopped
```

**C5. A one-time token**, on `10.0.20.100`. It asks for a new password for AdGuard Home (account `admin`, at least 14 characters; put it in your password manager first).

```bash
docker exec -it aa-r64 python /aa.py token
```

**C6. The agent**, on AA-DNS. The manager's CA counts for this one command only and is not added to the system.

```bash
read -rsp 'token: ' T; echo
curl -fsS --cacert ca.pem "https://10.0.20.100:8084/api/provision/$T/install.sh" -o install.sh
sudo env CURL_CA_BUNDLE="$PWD/ca.pem" SSL_CERT_FILE="$PWD/ca.pem" bash install.sh
rm install.sh; unset T
```

Expected: `Agent is running on 0.0.0.0:8443`. The agent accepts only this manager. For a few seconds AdGuard Home's first-run page is open on port 3000, until the agent has filled it in.

**C7. Wait, then switch off AdGuard Home's own HTTPS port.** The agent refuses DoT while it is set.

```bash
docker exec -it aa-r64 python /aa.py ready                # on 10.0.20.100
sudo bash aghome.sh no-https                              # on AA-DNS
docker exec -it aa-r64 python /aa.py ready                # on 10.0.20.100: online, ready, no error
```

**C8. First answers.** From a client: `dig @10.0.1.205 example.com` and `dig @2a02:a469:614a:1001::205 example.com`. Then **from outside your network**, for example a phone on mobile data: the IPv6 address must not answer on 53, 853, 3000 or 8443. If it does, stop and close it first.

# STOP. G3: approval for Unbound

```bash
docker exec -it aa-r64 python /aa.py unbound-plan         # changes nothing on the host
```

Send back the output of C3, C7, C8 and this plan. After your approval, with the hash that was shown:

```bash
docker exec -it aa-r64 python /aa.py unbound-install HASH
docker exec -it aa-r64 python /aa.py upstream-plan        # shows the list before and after; changes nothing
docker exec -it aa-r64 python /aa.py upstream-apply HASH2
```

AdGuard Home then asks only Unbound on `127.0.0.1:5335`, and Unbound asks the internet's own servers. Check from a client:

```bash
dig @10.0.1.205 example.com +dnssec                       # NOERROR
dig @10.0.1.205 dnssec-failed.org                         # SERVFAIL: the signature check works
```

On AA-DNS, `sudo ss -lntup 'sport = :5335'` may show `127.0.0.1` and `[::1]` only. Way back: `aa.py upstream-restore`. **Snapshot "AA-DNS with Unbound"**, without memory.

# STOP. G4: approval for delivery and DoT

From here the wildcard's private key also lies on AA-DNS, readable by root only. Whoever controls that VM or an unencrypted backup of it has the key.

**D1. Switch the two locks off**, on `10.0.20.100`. Same image, database and keys:

```bash
cd ~/docker/aa-r64 && docker compose -f compose.yml -f compose.dot.yml up -d; sleep 40
docker exec -it aa-r64 python /aa.py status               # locked: False, delivery on: True
```

**D2. Authorise and deliver.** No service changes yet.

```bash
docker exec -it aa-r64 python /aa.py authorise 30
docker exec -it aa-r64 python /aa.py deliver              # generation 1, stored
```

**D3. DoT on.** One restart of AdGuard Home. Allow about six minutes: AA-DNS then reports by itself what it really serves.

```bash
docker exec -it aa-r64 python /aa.py dot aa-dns.fournine.cloud
```

Must end with `verified`, `dot ipv4: served` and `dot ipv6: served`.

**D4. From another machine**, as a real client, over IPv4 and IPv6. No DNS record is needed for this.

```bash
python3 dotcheck.py aa-dns.fournine.cloud SHA256_FROM_B1  # last line: ALL PASS
```

**D5. Restart AA-DNS once** and run D4 again.

For clients that use the name, make `aa-dns.fournine.cloud` in your DNS with `A 10.0.1.205` and `AAAA 2a02:a469:614a:1001::205`. That is your step, and no client has to change for this test.

# Renewal: two commands from you

NPMplus decides when; with the usual 30 days before the end that is about 8 February 2027. The importer brings the new certificate to the manager within about 15 minutes. **AA-DNS gets it only when you say so.** `status` then says `not the newest`:

```bash
docker exec -it aa-r64 python /aa.py authorise 30         # the first authorisation has ended by then
docker exec -it aa-r64 python /aa.py deliver              # in service without a restart; then D4 with the new sha256
```

When an authorisation ends, AdGuard Home keeps serving DoT, but no new certificate is delivered. Do these two before **10 March 2027**, or clients get an expired certificate. The security approval proposed in G1 ends on 28 February.

# After a restart of 10.0.20.100

The keys are gone from memory and the manager stays down. That is intended; AA-DNS keeps answering.

```bash
cd ~/docker/aa-r64
sudo install -d -m 0755 /run/aa-r64
sudo install -o 10001 -g 10001 -m 0400 /dev/stdin /run/aa-r64/secrets.env      # paste the three lines, Enter, Ctrl-D
docker compose -f compose.yml -f compose.dot.yml up -d    # before G4: only docker compose up -d
```

# Take it away

1. `sudo bash importer.sh back` on `10.0.10.115`, if the manager on KMS still exists.
2. `docker exec -it aa-r64 python /aa.py dot-off`, then delete the VM AA-DNS with its snapshots.
3. On `10.0.20.100`: `docker compose down -v`, `sudo rm /run/aa-r64/secrets.env`, and delete the three lines from your password manager.
4. On `10.0.10.115`, once you will not go back: `sudo rm -r /root/aa-importer-before`. It holds the old token.

If the wildcard key may have leaked, this is not enough: get a certificate with a new key from NPMplus and revoke the old one.

# When something refuses

Every step stops by itself and changes nothing more. `aa.py status` shows where it stands.

| Word | Meaning |
|---|---|
| `network_not_allowed` | the manager sees another address than `10.0.10.115`: stop, do not widen the source |
| `tls_not_verified` | wrong `ca.pem` |
| `untrusted_chain` | the image does not know the CA of the certificate: stop |
| `STOP: not within ... s` | not finished in time; look at `status` before you repeat anything |
| `The plan changed since it was shown` | show the plan again, and approve that one |

**`dot-off` and an ended authorisation also end the [local DoT link](local-dot/RUNBOOK.md).** While AdGuard Home uses that link, go back to plain first.

Known fault: a DNS server that ever had a certificate cannot be deleted in the manager (error 500). That is why taking it away means removing the whole manager.

# What was tried beforehand, and what was not

With synthetic certificates in the closed lab, using these files as they are ([`rehearsal.py`](rehearsal.py)):

* **IPv4 and IPv6: [75 checks passed, 0 failed](logs/rehearsal-ipv4-ipv6.log).** Two managers at once; look, save, move, back and move again with the importer; first import; preflight; the enrolment with a private CA; AdGuard Home v1.0.2; Unbound and the upstream, back and forth; delivery refused while locked; DoT over both families; a renewal; a restart of AA-DNS; the manager stopped. The old manager was not changed.
* **An earlier run, IPv4 only: [69 passed, 3 failed](logs/rehearsal-ipv4-with-ubuntu-resolver-3-failed.log).** After a restart of the machine AdGuard Home was down. The agent had looked at port 53 just before a stand-in for Ubuntu's resolver took `127.0.0.53`, and chose the wildcard address, which then clashed. Ubuntu's real resolver starts much earlier, so this may never happen on a real host. Step C2 removes the possibility. The agent was not changed.
* **The Compose project in a real Docker daemon**, with a stand-in image of the same code: healthy, strict TLS, the database kept when `compose.dot.yml` is added, the password question, the keys in no file on disk.

**Not tried:** your hosts and network, the published image itself in this set-up (it cannot be downloaded in the workspace), a certificate from Let's Encrypt, the two internet checks of the preflight, the change to `systemd-resolved` in C2 (the lab has only a stand-in), and netplan.

