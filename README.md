# AdGuard Admin

Manage a fleet of [AdGuard Home](https://github.com/AdguardTeam/AdGuardHome) servers
from one place. You declare DNS records, filters and settings once, group your servers
into zones, and the app keeps every server in sync. It can also install AdGuard Home on
your hosts and put a load balancer with a failover IP (IPv4, IPv6 or both) in front of
them.

## What it does

- **Zones and records.** Group servers into zones. DNS records apply to every server or
  only to one zone.
- **Settings that stay in sync.** Upstream DNS, blocklists, allowlists, blocked services,
  general settings, DNS config, access lists, clients, DHCP and theme. Set them globally,
  per zone or per server, and choose per server what the app manages.
- **Your own blocklists.** Import lists from web addresses, combine them into blocklists and
  allowlists without duplicates, and choose per list where it applies: every server, some
  zones or one server. Search a domain to see where it comes from.
- **Self-healing.** A change is pushed within about a second, and a periodic check repairs
  edits made directly on a server. Offline servers catch up when they return.
- **Host agent.** One copy-paste command enrolls a host over mutual TLS. The app then
  installs and configures AdGuard Home and/or dnsdist there, as a Docker container or a
  native install.
- **Load balancing.** Per zone, a dnsdist proxy or IPVS direct routing (AdGuard sees the
  real client address). Each zone can have an IPv4 VIP, an IPv6 VIP or both, floated with
  keepalived so the balancer is redundant too.
- **Overview, traffic and query log.** Fleet health, what needs attention, traffic history
  and a combined, live query log across servers.
- **Updates.** Keeps AdGuard Home itself current, with an optional maintenance window.
- **Accounts.** Admin, editor and viewer roles, plus OpenID Connect single sign-on.
- **Integrations.** A Prometheus `/metrics` endpoint, and an AdGuard-compatible API so
  Home Assistant's built-in AdGuard integration can drive the fleet.

## Quick start (Docker)

The app is a single container serving the UI and the API on one port. A prebuilt image
is published to GitHub Container Registry, so nothing has to be compiled.

**You need** Docker with the Compose plugin and `openssl`, on a machine your AdGuard
hosts can reach.

**1. Get the files**

```bash
git clone https://github.com/westridaz/aa.git
cd aa
```

The repository and its image are private. Clone with a GitHub token that can read the repo, and run `docker login ghcr.io -u westridaz` once with a token that has `read:packages` before `docker compose pull`.

**2. Create `.env`**

Set `BASE` to the address you will open the app on. Hosts use it to enroll, so it must
be reachable from them: not `localhost`, unless everything runs on one machine.

```bash
BASE=http://192.168.1.10:8080

cat > .env <<EOF
SECRET_KEY=$(openssl rand -base64 48 | tr -d '\n')
FERNET_KEY=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '\n')
ADMIN_USERNAME=admin
ADMIN_PASSWORD=$(openssl rand -base64 18 | tr -d '/+=\n')
PUBLIC_BASE_URL=$BASE
FRONTEND_URL=$BASE
CORS_ORIGINS=$BASE
EOF
chmod 600 .env
```

The block above is everything you need. Every other setting, with its default and a
comment, is listed in [`.env.example`](.env.example); copy the lines you want into `.env`.

**3. Start it**

```bash
docker compose pull
docker compose up -d
```

**4. Log in**

Open `http://<your-address>:8080` and sign in as `admin`. Print the generated password
with:

```bash
grep ADMIN_PASSWORD .env
```

Change the password on the **Users** page. The API docs are at `/docs`.

## First steps

1. **Fleet → Zones:** create a zone, for example `home`.
2. Add servers, either way:
   - **Fleet → Servers → Add server** for an AdGuard Home that already runs. Enter its
     URL and admin login.
   - **Fleet → Hosts → Provision a host** for a fresh install. Choose the roles (AdGuard
     Home, load balancer), copy the command and run it as root on the host.
3. **DNS → Records, Upstreams, Filtering, Settings:** declare what you want. It reaches
   every server in the scope within seconds.
4. Optional: **Fleet → Lists → Sources**, add a blocklist by its web address, then build a
   list from it under **Blocklists** and choose where it applies.
5. Optional: add a load balancer under **Fleet → Load Balancers**, and give the zone a
   VIP under **Fleet → Zones**.

## Keep it running

**Back up the data and `.env` together.** The `adguard_admin_data` volume holds your
configuration and a certificate authority that every host agent trusts. `FERNET_KEY`
unlocks it. If you lose either, or start a fresh install, the agents no longer trust the
app and the Hosts page shows `certificate verify failed`.

```bash
docker run --rm -v adguard_admin_data:/data -v "$PWD":/backup alpine \
  tar czf /backup/adguard-admin-backup.tgz -C /data .
```

**Update**

```bash
docker compose pull && docker compose up -d --force-recreate
```

Then hard refresh the browser. A release can include a new host agent. When a host shows
**update available**, use **Update agent** in its row menu.

**Move to another machine.** Copy the volume and `.env`, then set `PUBLIC_BASE_URL`,
`FRONTEND_URL` and `CORS_ORIGINS` to the new address.

**Start over.** `docker compose down -v` deletes everything, including the CA. Hosts that
were enrolled before must be reset first:

```bash
sudo systemctl stop adguard-admin-agent
sudo rm -rf /etc/adguard-admin-agent
```

Then run the new enroll command from **Provision a host**.

**HTTPS.** Put a reverse proxy in front of port 8080, switch the three URLs in `.env` to
`https://`, and recreate the container. Use HTTPS beyond a trusted LAN, because enrollment
tokens and certificates travel over `PUBLIC_BASE_URL`.

## Documentation

Guides are in [`docs/`](docs/README.md):

| Guide | Covers |
|---|---|
| [Getting started](docs/getting-started.md) | Run it, log in, add a first server |
| [Concepts](docs/concepts.md) | Source of truth, zones, scopes, reconciliation |
| [Servers](docs/servers.md) and [Provisioning](docs/provisioning.md) | Adding servers, installing hosts |
| [Hosts](docs/hosts.md) | The agent and its security model |
| [Lists](docs/lists.md) | Your own blocklists and allowlists from web addresses |
| [Load balancing](docs/load-balancing.md) | dnsdist and IPVS, IPv4 and IPv6 VIPs |
| [Settings sync](docs/settings-sync.md) | Keeping settings, clients and DHCP identical |
| [DNS settings](docs/dns-settings.md) and [Filtering](docs/filtering.md) | Upstreams, lists, blocked services |
| [Updates](docs/updates.md) | Keeping AdGuard Home current |
| [Users and SSO](docs/users-and-sso.md) | Roles and OpenID Connect |
| [Observability](docs/observability.md) | Metrics and Prometheus |
| [Home Assistant](docs/home-assistant.md) | Driving the fleet from Home Assistant |
| [Configuration](docs/configuration.md) | Every environment variable |

## Security

- The app refuses to start with placeholder keys, the password `admin`, or a wildcard
  CORS origin.
- Server passwords and the CA key are encrypted at rest with `FERNET_KEY`.
- Hosts are managed over mutual TLS with a per-install CA. Agent keys are generated on the
  host and never sent.
- Logins are rate limited, tokens are validated on every request, and responses carry a
  strict content security policy.
- The container runs as an unprivileged user with a read-only app directory.

## Development

```bash
# backend
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env          # fill in SECRET_KEY and FERNET_KEY
uvicorn app.main:app --reload

# frontend (another terminal)
cd frontend
npm install
npm run dev                   # http://localhost:5173, proxies /api to :8000
```

Run the tests with `docker build -f backend/Dockerfile.test -t adguard-admin-test backend`
followed by `docker run --rm adguard-admin-test`.

## License

[MIT](LICENSE)
