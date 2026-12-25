# R6.4.6 stage 1: the real NPMplus certificate into a TEST manager

**Done: passed on 25 December 2026, operator-confirmed, see the [record](STAGE1-RECORD.md).** The text below is the runbook as it was prepared.

| | |
|---|---|
| Sync host, NPMplus and FourNine | `10.0.10.115` |
| Files (certbot links) | `/opt/npmplus/tls/certbot/live/npm-1/fullchain.pem` and `privkey.pem` |
| Names | `*.fournine.cloud`, `fournine.cloud`; ends 10 March 2027 |
| TEST manager | KMS, `https://10.0.10.30:8084`, project `aa-npmplus-test` |
| Image | `ghcr.io/westridaz/aa@sha256:d87d2e7bcf2cf6eb22f937eb94a691a1553704955b764262c94d32a336a86a74` |

Parts A to C prepare everything; the private key does not leave `10.0.10.115`. **Then stop.** Part D is the first real import and needs its own approval.

Not touched: NPMplus and its files, links and permissions; FourNine; the production manager; the stopped DEV managers; DNS hosts; firewalls. On `10.0.10.115` the importer adds an account, five systemd units and directories of its own.

## Part A. KMS: the TEST manager

**A1. Who makes backups here?** Look first; it decides nothing yet, but you need the answer at the gate.

```bash
systemctl list-timers --all --no-pager | grep -iE 'back|snap|restic|borg|rsync|dupl'
sudo crontab -l; sudo ls /etc/cron.d /etc/cron.daily
docker ps --format '{{.Names}}  {{.Image}}' | grep -iE 'back|restic|borg|dupl|kopia|volume'
swapon --show
```

If KMS is a virtual machine, its host may back it up as a whole, and no folder can be left out of that. **So this set-up does not depend on an exclusion:** the key that opens the database is only in memory (`/run`). It is in no file on disk and not in `docker inspect`. A copy of the disk has the wildcard key only in encrypted form.

This does not cover: a snapshot **with memory**, and swap. Take no snapshot with memory of KMS during this test. If `swapon` shows unencrypted swap, decide whether you accept that small remaining risk.

**A2. Files.** Put `compose.yml`, `prepare-kms.sh` and `manager.py` in a new directory:

```bash
ss -ltn 'sport = :8084'                                   # must list nothing
mkdir -p ~/docker/aa/npmplus-test && cd ~/docker/aa/npmplus-test
# copy the three files here, then:
sha256sum compose.yml prepare-kms.sh manager.py           # compare with the list at the end
```

**A3. Keys and CA of its own.**

```bash
sudo bash prepare-kms.sh
sudo cat /run/aa-npmplus-test/secrets.env                 # put these three lines in your password manager; clear the screen
```

**A4. Start and check.**

```bash
docker compose pull
docker compose up -d
sleep 40; docker compose ps                               # must say (healthy)
curl -sS --cacert tls/ca.pem https://10.0.10.30:8084/api/health      # {"status":"ok"}
curl -sS https://10.0.10.30:8084/api/health               # must FAIL: the certificate is not from a public CA
docker exec -i aa-npmplus-test python - status < manager.py
docker inspect aa-npmplus-test --format 'user={{.Config.User}} privileged={{.HostConfig.Privileged}} drop={{.HostConfig.CapDrop}} add={{.HostConfig.CapAdd}} {{.HostConfig.SecurityOpt}} {{.Config.Image}}'
```

`status` must show four lines with `ok`: locked, delivery off, 0 DNS servers, 0 agents. Keep its SQLite line; it belongs to the security decision. `inspect` must show user `10001:10001`, not privileged, `[ALL]` dropped, nothing added, `no-new-privileges` and the digest above.

**A5. The keys are not on disk.** Both must print nothing (they compare with the three values, without showing them):

```bash
sudo sh -c "sed -n 's/^[A-Z_]*=//p' /run/aa-npmplus-test/secrets.env | grep -rlFf - /var/lib/docker/containers /var/lib/docker/volumes/aa-npmplus-test_data"
sudo sh -c "sed -n 's/^[A-Z_]*=//p' /run/aa-npmplus-test/secrets.env | grep -rlFf - $HOME/docker/aa/npmplus-test"
```

If Docker keeps its data elsewhere (`docker info | grep 'Root Dir'`), use that path.

**A6. The importer, out of the same image.**

```bash
c=$(docker create ghcr.io/westridaz/aa@sha256:d87d2e7bcf2cf6eb22f937eb94a691a1553704955b764262c94d32a336a86a74)
docker cp "$c:/app/importer-bin" . && docker rm "$c"
(cd importer-bin && sha256sum --strict -c SHA256SUMS)
mkdir to-sync && cp importer-bin/adguard-admin-cert-importer-linux-amd64 tls/ca.pem to-sync/
```

Copy `to-sync/` and `preflight-sync-host.sh` to `10.0.10.115` the way you normally do, for example `scp -r to-sync preflight-sync-host.sh YOU@10.0.10.115:`. For an ARM host take `-linux-arm64`.

## Part B. 10.0.10.115: look, change nothing

**B1. A picture of what must stay the same.**

```bash
sudo sh -c 'find /opt/npmplus/tls/certbot/live /opt/npmplus/tls/certbot/archive -printf "%M %U:%G %p -> %l\n" | sort' > ~/tls-before.txt
sudo sh -c 'find /opt/fournine-cert-sync /etc/systemd/system -type f -exec sha256sum {} + | sort -k2' > ~/fournine-before.txt
systemctl list-timers --all --no-pager | grep -iE 'cert|fournine'
```

The first file holds names, owners and permissions, no contents.

**B2. Preflight.**

```bash
sudo bash preflight-sync-host.sh
```

Go on only when the last line is `READY`. Compare the end date with 10 March 2027, and keep the sha256. If the port cannot be reached, stop; no firewall is changed for this test.

## Part C. 10.0.10.115: install the importer, send nothing

**C1. The import source, on KMS:**

```bash
cd ~/docker/aa/npmplus-test && docker exec -i aa-npmplus-test python - source < manager.py
```

It accepts imports from `10.0.10.115` only, for the two names only. It must say `source number 1`. The token is shown once.

**C2. On 10.0.10.115:**

```bash
cd ~/to-sync
echo '18384fcf95b03a1b6c45e2b2c7efdb268cf7665ea46f4d290b17f5add8f02733  adguard-admin-cert-importer-linux-amd64' | sha256sum -c
sudo install -m 0755 adguard-admin-cert-importer-linux-amd64 /usr/local/bin/adguard-admin-cert-importer
sudo install -d -m 0755 /usr/local/share/aa-npmplus-test
sudo install -m 0644 ca.pem /usr/local/share/aa-npmplus-test/ca.pem
sudo adguard-admin-cert-importer setup \
  --manager-url https://10.0.10.30:8084 --manager-address 10.0.10.30 --source-id 1 --interval 15 \
  --manager-ca /usr/local/share/aa-npmplus-test/ca.pem \
  --certificate /opt/npmplus/tls/certbot/live/npm-1/fullchain.pem \
  --private-key /opt/npmplus/tls/certbot/live/npm-1/privkey.pem
sudo adguard-admin-cert-importer set-token                # paste the token, Enter, Ctrl-D
```

Use the `live` paths, never the numbered files behind them. The links are followed anew at every run.

**C3. Check.** This starts the confined service once. It reads the files and asks the manager; it sends no certificate and no key.

```bash
sudo adguard-admin-cert-importer check
systemctl is-enabled adguard-admin-cert-importer.timer; systemctl is-active adguard-admin-cert-importer.timer
```

Expected: the two names, the sha256 of B2, `"manager": "answers"`, `"already_in_manager": false`. The timer: `disabled` and `inactive`. **Do not run `run` or `enable`.**

**C4. On KMS:** `docker exec -i aa-npmplus-test python - status < manager.py` must say `certificates stored: 0`.

# STOP: approval before the first real import

| # | Must be settled | By |
|---|---|---|
| G1 | Parts A to C gave the expected answers | send back the output of A4, A5, B2, C3 and C4. None of it holds a secret. **Never** `secrets.env` or the token. |
| G2 | Backups: the answer to A1 is known, and no snapshot with memory is made | operator |
| G3 | The open security findings: a decision for this TEST only, see [the proposal](../../../release/r64-sqlite-findings-2026-12-24.md#proposal-for-the-npmplus-test-only) | operator |
| G4 | Approval of the import itself | operator |

## Part D. The import, only after approval

On `10.0.10.115`:

```bash
sudo adguard-admin-cert-importer run                      # ok: imported
sudo adguard-admin-cert-importer run                      # ok: unchanged
sudo adguard-admin-cert-importer enable                   # every 15 minutes from now on
```

## Part E. Verify

On KMS:

```bash
cd ~/docker/aa/npmplus-test
docker exec -i aa-npmplus-test python - status < manager.py       # generation 1 of 1, sha256 of B2, authorised hosts 0, importer ok
docker logs aa-npmplus-test 2>&1 | grep -c 'PRIVATE KEY'          # 0
sudo sh -c "sed -n 's/^[A-Z_]*=//p' /run/aa-npmplus-test/secrets.env | grep -rlFf - /var/lib/docker/containers /var/lib/docker/volumes/aa-npmplus-test_data"    # nothing
```

On `10.0.10.115`, after about 20 minutes:

```bash
sudo adguard-admin-cert-importer status                   # a run by the timer, unchanged
systemctl list-timers adguard-admin-cert-importer.timer --no-pager
systemctl show adguard-admin-cert-importer -p User -p PrivateNetwork -p CapabilityBoundingSet -p AmbientCapabilities     # aa-cert-importer, yes, two empty
sudo journalctl -u 'adguard-admin-cert-importer*' --no-pager | grep -c 'PRIVATE KEY'       # 0
sudo sh -c 'find /opt/npmplus/tls/certbot/live /opt/npmplus/tls/certbot/archive -printf "%M %U:%G %p -> %l\n" | sort' | diff ~/tls-before.txt - && echo 'NPMplus files: same'
sudo sh -c 'find /opt/fournine-cert-sync /etc/systemd/system -type f -exec sha256sum {} + | sort -k2' | diff ~/fournine-before.txt -
systemctl list-timers --all --no-pager | grep -iE 'cert|fournine'
```

The FourNine comparison may show only the new `adguard-admin-cert-importer*` units and files that FourNine changes itself, such as state or a copy of the certificate. Its scripts, units and `servers.conf` must not be in it, and its timer must have run again.

**The real renewal** proves itself later. NPMplus decides when; if it follows the usual 30 days before the end, that is around 8 February 2027. Within about 15 minutes after certbot has moved the links, `status` on KMS must show generation 2. A renewal that is half written is refused (`pair_mismatch`) and taken at the next run.

## After a restart of KMS

The keys are gone from memory and the container stays down. That is intended. The importer says `manager_unreachable`; nothing is lost.

```bash
cd ~/docker/aa/npmplus-test
sudo install -d -m 0755 /run/aa-npmplus-test
sudo install -o 10001 -g 10001 -m 0400 /dev/stdin /run/aa-npmplus-test/secrets.env       # paste the three lines, Enter, Ctrl-D
docker compose up -d
```

Without the three lines the database cannot be opened again. Then remove it (below) and start over from A3.

## When something refuses

| Word | Meaning |
|---|---|
| `network_not_allowed` | the manager sees another address than `10.0.10.115`: stop, do not widen the source |
| `tls_not_verified` | wrong or old `ca.pem` on the sync host |
| `untrusted_chain` | the manager's image does not know the CA of the certificate: stop |
| `not_confined` | the host cannot offer the isolation; nothing was read or sent: stop |
| "a file ... is missing or cannot be read" | a link points nowhere; look with `ls -l`, change nothing |

## Take it away

On `10.0.10.115`:

```bash
sudo adguard-admin-cert-importer remove --purge
sudo rm /usr/local/bin/adguard-admin-cert-importer /usr/local/share/aa-npmplus-test/ca.pem
sudo rmdir /usr/local/share/aa-npmplus-test
```

On KMS:

```bash
cd ~/docker/aa/npmplus-test && docker compose down -v     # only this project and its database
sudo rm /run/aa-npmplus-test/secrets.env && sudo rmdir /run/aa-npmplus-test
```

Then delete the three lines from your password manager. Copies of the database in backups cannot be opened any more after that. If the wildcard key may have leaked at any point, removing this is not enough: get a new certificate with a new key from NPMplus and revoke the old one.

## What was tested beforehand, with synthetic certificates

* **The links** ([`symlink_test.py`](symlink_test.py)): the installed, confined importer (the qualified code, built from source) under a real systemd, with these very paths, `live` links to `../../archive/npm-1/…N.pem`, everything for root only. First import; one link moved and the other not yet: refused; both moved: generation 2; old files deleted and links moved again: generation 3. Nothing was set up or restarted in between. Links, owners and permissions stayed as they were.
* **This Compose project** with a real Docker daemon: refuses to start without the keys, healthy with them, strict TLS, import accepted from `10.0.10.115`, `unchanged` the second time, no key in the logs, the keys and the certificate's private key not in clear text on disk, a restart with the keys put back, removal. The image was a stand-in with the same manager code, because the published one cannot be downloaded in the development workspace. Its SQLite is another version.
* **Not tested:** your hosts, and a certificate from Let's Encrypt.

One key does lie unencrypted in the database volume, `/data/pki/client.key`. It is this TEST manager's own identity towards agents. It has none, and no existing agent trusts it. The TLS key in `tls/` is on disk too; with it somebody could pose as the TEST manager, but not open the database.

## Stage 2, later

Delivery to one DNS host is not part of this and needs its own approval.

## Checksums

    1d5b983b0e11b7bf42cea2d0ead1fff6ec178a64ec6351b7dc0b4b8d811cf31a  compose.yml
    5f530abd9683cfa58db8ec0d17e1271846ee4d8179b90e0ae8307f23ebdc95f6  prepare-kms.sh
    ab418d2001a914dc1c9429058e43f1da81da3a38e8b20089fd52f53db48f43dd  manager.py
    728cd6c814c35754f274f8e6a79588e7e2926152590b12867a698b7af79269b3  preflight-sync-host.sh
