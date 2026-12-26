# R6.3.1 to production: runbook

**Prepared on 26 December 2026. Do not run it yet.** It needs your decision on the [updated security review](r631-security-review-2026-12-26.md) and a separate deployment approval. No CI, scan or live test was repeated for it, and it was not rehearsed.

**What changes:** the web interface's axios, 1.20.0 to 1.23.0. **What does not:** the server code, the agent file (`0.6.0-rc1-dev.25f8a3820750`), the database, your settings. Agents and DNS servers are not touched. DNS keeps answering while the manager restarts, for about a minute.

| | |
|---|---|
| Host | KMS, container `adguard-admin`, project `aa-prod`, port 8080 |
| New | `ghcr.io/westridaz/aa@sha256:61088720b0f0d484b97a10122c1aeeb1e86a3369505b8a865e703626510467e3` |
| Back | `ghcr.io/westridaz/aa@sha256:b27871b09801dae8f1dfc5745cac3c3da1ef8a530c26624b805514876c639106` |

Commands start with `sudo` if your account needs it for Docker.

# 1. Look. Reads only

```bash
docker inspect adguard-admin --format 'image={{.Config.Image}} health={{.State.Health.Status}} privileged={{.HostConfig.Privileged}} drop={{.HostConfig.CapDrop}} add={{.HostConfig.CapAdd}} {{.HostConfig.SecurityOpt}} net={{.HostConfig.NetworkMode}}'
docker inspect adguard-admin --format '{{index .Config.Labels "com.docker.compose.project.working_dir"}} {{index .Config.Labels "com.docker.compose.project.config_files"}}'
docker inspect adguard-admin --format '{{range .Mounts}}{{.Name}} -> {{.Destination}}{{"\n"}}{{end}}'
docker exec adguard-admin sh -c 'echo "agents update by themselves: $AGENT_AUTO_UPDATE; lock: ${ENCRYPTED_DNS_RELEASE_LOCK:-not set, so on}"'
docker exec adguard-admin grep -E '^(Uid|CapEff|NoNewPrivs)' /proc/1/status
```

Expected: the **Back** digest, healthy, not privileged, `AGENT_AUTO_UPDATE` is `false`, lock on, Uid 10001, `CapEff` 0, `NoNewPrivs` 1. Write down the folder, the Compose file and the volume name; you need them below.

The release check, inside the container, reading only:

```bash
docker exec -i -u 10001 adguard-admin python - <<'END'
from sqlmodel import Session
from app.database import engine
from app.encrypted_lock import release_eligibility
r = release_eligibility(Session(engine))
print("locked", r["locked"], "eligible", r["eligible"])
[print(b) for b in r["blockers"]]
END
```

Must say `locked True eligible True` and nothing below it.

# STOP: approval

Needed: the security decision, the output of step 1 (it holds no secret), and a moment when nobody works in the manager.

# 2. Backup

In the manager, make a backup under System, and check that it is listed. Then the whole volume, with the manager stopped:

```bash
cd FOLDER_FROM_STEP_1
docker compose stop app
sudo install -d -m 0700 /root/aa-before-r631
sudo tar -C "$(docker volume inspect -f '{{.Mountpoint}}' VOLUME_NAME)" -czf /root/aa-before-r631/data.tar.gz .
sudo cp -p .env COMPOSE_FILE /root/aa-before-r631/
sudo tar -tzf /root/aa-before-r631/data.tar.gz | grep adguard_admin.db
```

This folder holds the keys and the database together. Leave it readable by root only, and delete it when you no longer need it.

# 3. Change one line

In the Compose file, set `image:` of the service `app` to the **New** line above. If there is a `build:` line, take it out, so that nothing is built here. Then:

```bash
docker compose config | grep -E 'image:|AGENT_AUTO_UPDATE|RELEASE_LOCK'
docker login ghcr.io && docker compose pull app && docker logout ghcr.io      # token with read:packages only
docker compose up -d app; sleep 45; docker compose ps
```

# 4. Check

1. Step 1 again: the **New** digest, everything else the same, the release check still `eligible True`.
2. `curl -sS http://127.0.0.1:8080/api/health` answers `{"status":"ok"}`.
3. Reload the browser with Ctrl+Shift+R, sign in, and look at Dashboard, Servers and Query log.
4. Every host shows the agent version it had before, and is in sync.
5. `dig @` one server of each zone answers.

Send back the output of 1 and 2.

# 5. The way back

The database did not change, so only the line changes: put the **Back** digest in the `image:` line again, then

```bash
docker compose up -d app; sleep 45; docker compose ps
```

Only if the data itself is damaged: `docker compose stop app`, empty the volume folder, unpack `data.tar.gz` into it, put `.env` back, and start. Never restore a database that was not made by this manager.

# Until the deletion fault is fixed

**Do not delete a DNS server in this manager when Unbound was ever looked up on it, or when it has upstreams, lists or blocked services of its own.** The deletion ends in error 500, **and by then its own settings are gone and it is out of its load balancer**. R6.3 and R6.3.1 both have this fault; see the [design](../design/r64-production/SERVER-DELETION-DESIGN.md). Switch such a server off instead.
