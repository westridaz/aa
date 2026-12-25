# The certificate importer

A small program for the host that already has a copy of the renewed certificate (the existing sync host). It looks at two files every 15 minutes and sends them to AdGuard Admin when they changed. It is not the existing synchronisation and does not touch it: it has its own program, settings, account, service and timer, and it only reads the certificate files.

## Install

In AdGuard Admin, open **Certificates**, add an import source with the address of the sync host as the only allowed network and the names of the certificate. The token is shown once.

Take the program out of the AdGuard Admin image you run, and check it (the image is named by its digest):

```bash
c=$(docker create ghcr.io/westridaz/aa@sha256:...)
docker cp "$c:/app/importer-bin" . && docker rm "$c"
cd importer-bin && sha256sum --strict -c SHA256SUMS
```

On the sync host, as root:

```bash
install -m 0755 adguard-admin-cert-importer-linux-amd64 /usr/local/bin/adguard-admin-cert-importer
adguard-admin-cert-importer setup \
  --manager-url https://aa.example.net --source-id 1 \
  --certificate /path/to/fullchain.pem --private-key /path/to/privkey.pem
adguard-admin-cert-importer set-token      # paste the token, then Ctrl-D
adguard-admin-cert-importer check          # in the confined service: reads the files, asks the manager; sends no certificate and no key
adguard-admin-cert-importer enable         # checks again, then starts the timer
```

`setup` starts nothing. It makes the account `aa-cert-importer` and says which address the service can reach. Run it again with only what changes, for example `setup --interval 30` (1 to 1440 minutes). If the manager's own certificate is from a private CA, add `--manager-ca /path/to/ca.pem`.

If AdGuard Admin is behind a reverse proxy, the proxy must be in `TRUSTED_PROXIES`; otherwise every import seems to come from the proxy and is refused as `network_not_allowed`.

## What it does with the files

- It gets the pair as it is at the start of a run and accepts it only when the key belongs to the certificate and the chain is in order. A renewal that is half written at that moment is refused and left to the next run, 15 minutes later.
- It asks the manager for the current fingerprints first, and sends the pair only when the certificate or its chain is different.
- A certificate the manager knows and an administrator set aside (after a rollback) is not sent again and not used again. An older one it does not know is refused.
- It makes no assumption about how long a certificate lives. If a CA goes from 90 to 45 days, the new certificate ends sooner and is still accepted as the renewal, because it was issued later.
- When the manager does not answer it tries four times within a few minutes, then waits for the next run.

For certificates that live only a few days, lower the warning days of the import source; the Certificates page says so when they do not fit.

## When something is wrong

The **Importer** column on the Certificates page shows what the importer reported itself: *Works*, *Last run failed*, *Keeps failing* (three times in a row) or *No longer reports*. The last two can also send a notification ("The certificate importer fails or no longer reports").

On the host: `adguard-admin-cert-importer status` and `journalctl -u adguard-admin-cert-importer`. Common words: `pair_mismatch` (the key is not the certificate's), `unauthorized` (token), `network_not_allowed` (address), `tls_not_verified` (the manager's certificate), `refused:stale_generation`, `not_confined` (see below). A missing certificate file keeps the service from starting at all: then the manager shows *No longer reports*, and `status` on the host says why.

A new token: **New token** in AdGuard Admin, then `set-token` again on the host. Nothing else changes.

## What it may do on the host

The service runs as an account of its own, `aa-cert-importer`: no login, no other group, no privilege. By itself that account can read neither the certificate files nor the token. systemd reads exactly these files and gives the service copies that only it can see, in memory:

- the certificate and its private key, from the two paths you named;
- the import token;
- its own settings, and the manager's CA file if you named one.

Their owners and permissions stay as they are. Everything else on the host is out of sight, whatever its permissions: the service lives in an almost empty root directory with only its own program, the public CA list and its state.

It has **no network**. Its one way out is a socket to a second small service (`adguard-admin-cert-importer-link`, systemd's own `systemd-socket-proxyd`), which forwards to one address and one port: the manager's. That service sees encrypted traffic only and is given no secret.

At every start the importer checks from the inside that all this is in force. If something is missing, because a unit was edited or the host cannot offer it, it stops with `not_confined` before it reads or sends anything. There is no switch to skip that.

Neither a key nor the token is ever an argument, in a log, or in the manager's answers.

### The manager's address

`setup` looks the address up once and keeps it, so that a changed DNS answer opens nothing. It tells you which one it is. If the name has several addresses, choose one with `--manager-address`. **If the manager, or the reverse proxy in front of it, gets another address**, imports fail with `manager_unreachable` until you run `setup --manager-address auto` or name the new one.

### What the host needs

systemd 249 or newer; `setup` refuses an older one. It was tested on Ubuntu 22.04 and 24.04. In a container without the needed kernel features the importer refuses to run; use the host or a virtual machine.

## Remove

```bash
adguard-admin-cert-importer remove --purge   # its services, timer, account, settings, token and state; nothing else
rm /usr/local/bin/adguard-admin-cert-importer
```
