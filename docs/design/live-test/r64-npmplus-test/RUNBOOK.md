# TEST: the real NPMplus certificate into AdGuard Admin

**Prepared on 25 December 2026. Nothing in here has been run.** The operator runs it, after approving it. It is the first time a real private key enters AdGuard Admin.

**Stage 1 (this document): import only.** The real certificate goes from the sync host into a separate TEST manager. That manager sends it to no DNS host: the encrypted-DNS lock is on, delivery is off and no host is enrolled. **Stage 2, delivery to one DNS host,** needs its own approval (section 7).

Not touched: NPMplus, the FourNine synchronisation, the production manager, the stopped DEV managers, any DNS host, any firewall.

## 1. Decide first

| # | Question | Proposal |
|---|---|---|
| 1 | Which host is the sync host, and where are the two files on it? | The host with `/opt/fournine-cert-sync`. The project does not know its address or the paths. |
| 2 | Where does the TEST manager run? | On KMS, port 8084, next to production but with its own project, database and keys. It adds a container there. A separate VM is cleaner, because this manager will hold the real key. |
| 3 | Is the image acceptable for TEST? | It has the open findings of earlier images plus [19 new ones in SQLite](../../../release/r64-sqlite-findings-2026-12-24.md). No security decision covers it. Reachable from the LAN only; restore no backup file into it. |

The documents name two addresses for NPMplus (`10.0.30.123` and `10.0.10.115`). Stage 1 needs neither: only the sync host talks to the TEST manager.

## 2. Look at the sync host (reads only)

Find the units and the files. Do not open FourNine's configuration files in a shared terminal; they may hold credentials.

```bash
systemctl list-timers --all | grep -i -E 'cert|fournine'
sudo ls -l /opt/fournine-cert-sync
```

Keep a picture of FourNine, to compare at the end:

```bash
sudo find /opt/fournine-cert-sync /etc/systemd/system -type f -exec sha256sum {} + | sort -k2 > ~/before.txt
```

Certificates, logs or state that FourNine keeps in that directory may change by themselves; its scripts, units and `servers.conf` may not.

## 3. Start the TEST manager

On the manager's host, with `compose.yml` and `prepare-manager.sh` from this directory:

```bash
ss -ltn 'sport = :8084'                       # must list nothing
mkdir -p ~/docker/aa/npmplus-test && cd ~/docker/aa/npmplus-test
cp /path/to/compose.yml /path/to/prepare-manager.sh .
bash prepare-manager.sh 10.0.10.30 8084       # the address of THIS host
sudo chown 10001 tls/tls.key
docker login ghcr.io -u westridaz             # the image is private: a token with read:packages
docker compose up -d
docker compose ps                             # wait for "healthy"
```

If it does not become healthy: `docker compose logs --tail 50`, and stop.

The manager serves HTTPS itself. **Do not put NPMplus, Cloudflare or another proxy in front of it**: the private key would then be readable there, and on the way from the proxy.

Take the importer out of the same image:

```bash
c=$(docker create ghcr.io/westridaz/aa@sha256:d87d2e7bcf2cf6eb22f937eb94a691a1553704955b764262c94d32a336a86a74)
docker cp "$c:/app/importer-bin" . && docker rm "$c"
(cd importer-bin && sha256sum --strict -c SHA256SUMS)
```

Copy to the sync host: `importer-bin/adguard-admin-cert-importer-linux-amd64` (or `-arm64`), `tls/ca.pem` and `preflight-sync-host.sh`. **Not** `.env` and not `tls.key`.

## 4. Check before anything is installed

On the sync host, with the real paths:

```bash
sudo bash preflight-sync-host.sh /path/to/fullchain.pem /path/to/privkey.pem 10.0.10.30 8084
```

Go on only when the last line says `READY`. Write down the names, the end date and the sha256. If the port cannot be reached, a firewall or VLAN rule is in the way: stop. No firewall is changed for this test.

## 5. Import

Open `https://10.0.10.30:8084`. The browser warns, because the certificate is from the small CA made in section 3. Sign in as `admin`; the password is in `.env`.

**Certificates**, **Add import source**:

* Name: `npmplus-test`
* Networks the import may come from: the sync host's address with `/32`
* Names the certificate may carry: every name the preflight showed, for example `*.fournine.cloud`

Store the token; it is shown once. This is the first source of a new manager, so its number is 1. The page does not show the number.

On the sync host:

```bash
sudo install -m 0755 adguard-admin-cert-importer-linux-amd64 /usr/local/bin/adguard-admin-cert-importer
sudo install -d -m 0755 /usr/local/share/aa-npmplus-test
sudo install -m 0644 ca.pem /usr/local/share/aa-npmplus-test/ca.pem
sudo adguard-admin-cert-importer setup \
  --manager-url https://10.0.10.30:8084 --source-id 1 \
  --manager-ca /usr/local/share/aa-npmplus-test/ca.pem \
  --certificate /path/to/fullchain.pem --private-key /path/to/privkey.pem
sudo adguard-admin-cert-importer set-token    # paste the token, Enter, Ctrl-D
sudo adguard-admin-cert-importer check        # sends no certificate and no key
```

**Stop here and look.** `check` must say `"manager": "answers"`, the right names and the sha256 of the preflight. Up to this point the key has not left the host.

```bash
sudo adguard-admin-cert-importer run          # the import: the key goes to the TEST manager
sudo adguard-admin-cert-importer run          # again: must say "unchanged"
sudo adguard-admin-cert-importer enable       # the timer, every 15 minutes
```

## 6. What must be true

| # | Check | Expected |
|---|---|---|
| 1 | Certificates page | one certificate, generation 1, the sha256 and end date of the preflight |
| 2 | Same page | delivery not enabled, no authorised host; **Importer** says *Works* |
| 3 | `sudo adguard-admin-cert-importer status`, after 20 minutes | a new run by the timer, `unchanged` |
| 4 | `systemctl show adguard-admin-cert-importer -p User -p PrivateNetwork -p AmbientCapabilities -p CapabilityBoundingSet` | `aa-cert-importer`, `yes`, and two empty values |
| 5 | On the manager's host: `docker logs aa-npmplus-test 2>&1 \| grep -c 'PRIVATE KEY'` | `0` |
| 6 | On the sync host: `sudo journalctl -u 'adguard-admin-cert-importer*' \| grep -c 'PRIVATE KEY'` | `0` |
| 7 | FourNine: the command of section 2 into `~/after.txt`, then `diff ~/before.txt ~/after.txt` | only new `adguard-admin-cert-importer*` units, and files FourNine changes itself |
| 8 | FourNine's own timer | still runs, last run without an error |
| 9 | **The real renewal**, whenever NPMplus does it | generation 2 by itself, within 15 minutes after FourNine wrote the files |

Check 9 cannot be forced without touching NPMplus, so it is not. Until it has happened, the real renewal is **not** proved; with synthetic certificates it is.

What a refusal means:

| Word | Meaning |
|---|---|
| `network_not_allowed` | The manager sees another address than you allowed. The **Audit** page shows which. If the sync host is the manager's host itself, that is a Docker address. Correct the source; do not allow a whole network. |
| `untrusted_chain` | the manager's image does not know the CA; keep the preflight output and stop |
| `name_not_allowed` | a name in the certificate is missing from the source |
| `not_confined` | the host cannot offer the isolation. Nothing was read or sent. Stop; there is no switch to skip it. |

## 7. Stage 2, for a later approval

Delivery to **one** DNS host. Proposal: a new small VM as that host, not TEST-DNS. TEST-DNS already gets this certificate through FourNine and has its own Unbound and DoT set-up, so a mistake there is harder to tell apart, and enrolling it here would take it away from the manager it belongs to.

It needs, each decided by you: the VM, the lock off and delivery on in this TEST manager only, a dated TEST authorisation, and the approval for that host. FourNine stays the active route everywhere else. The steps are written after stage 1, from what it shows.

## 8. Take it away again

On the sync host:

```bash
sudo adguard-admin-cert-importer remove --purge
sudo rm /usr/local/bin/adguard-admin-cert-importer /usr/local/share/aa-npmplus-test/ca.pem
```

On the manager's host, **only in `~/docker/aa/npmplus-test`**:

```bash
docker compose down -v                        # deletes this TEST manager's database with the encrypted key
```

Then delete that directory. If KMS makes backups of Docker volumes or home directories, they can hold the encrypted key **and** `.env`, which decrypts it. Exclude both before section 5, or delete those copies too.

If the key may have leaked at any point, removing this is not enough: have NPMplus issue a new certificate with a new key and revoke the old one.
