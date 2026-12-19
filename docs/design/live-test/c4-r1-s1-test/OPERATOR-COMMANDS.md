# C4-R1-S1 Part A on KMS: exact commands (network_mode none)

Run as the normal deploying user on KMS (10.0.10.30). No sudo, no firewall, DEV or production contact. Docker adds/removes its own rules only for a network; `network_mode: none` creates no network, so it adds none for this container.
The files come from the working tree next to candidate `9d7be7e8f612a51c57684079abf8b3c4f95f7a2c` (`docs/design/live-test/c4-r1-s1-test/`, uncommitted; copy the folder to KMS, for example with `scp -r`).

```bash
# 1. prepare: fresh project folder (700), fresh .env (600) with new random keys and password. Starts nothing.
cd <copied-folder>/c4-r1-s1-test && ./setup.sh
cd ~/docker/aa/c4-r1-s1-test

# 2. pull and check the digest (must print ...@sha256:beee9a1bce9eca56765fb4523c9f9a6fb61fee0894cf5c844ac4a6a2682eb24f)
docker pull "$(sed -n 's/^AA_IMAGE=//p' .env)"
docker image inspect "$(sed -n 's/^AA_IMAGE=//p' .env)" -f '{{index .RepoDigests 0}}'

# 3. start with NO network device, own volume aa_c4r1s1_test_data
export COMPOSE_FILE=docker-compose.none.yml
docker compose --env-file .env config -q && docker compose --env-file .env up -d
docker ps --filter name=aa-c4r1s1-test-manager --format '{{.Names}} {{.Status}}'

# 4. isolation facts (no listener, no control container needed in this mode)
./verify.sh none                                   # must end: RESULT: PASS (none)

# 5. backup acceptance, inside the container, against 127.0.0.1:8000, fresh synthetic data
docker exec -i -w /app aa-c4r1s1-test-manager python - < partA_accept.py | tee partA-result.txt
#   must end: RESULT: PASS

# 6. keep the evidence
docker inspect aa-c4r1s1-test-manager -f '{{.Config.Image}} {{.HostConfig.NetworkMode}}' | tee -a partA-result.txt
docker exec aa-c4r1s1-test-manager python -c "import sqlite3; print('sqlite', sqlite3.sqlite_version)" | tee -a partA-result.txt

# 7. stop / teardown
docker compose --env-file .env stop                # keep the data
docker compose --env-file .env down -v             # remove container AND delete aa_c4r1s1_test_data
```

What step 5 does, in order (22 checks): seeds one synthetic server whose password is encrypted with this instance's `FERNET_KEY`; makes a manual backup (has a sidecar); (a) changes a marker setting, uploads that backup (no sidecar) and expects HTTP 200, the marker back, one `pre-restore` copy; (b) changes the first hex digit of the saved backup's `.sha256` to the next hex digit (still 64 valid hex digits, exactly one position different, shown in the output), expects the route to refuse with "changed since it was made", marker and `pre-restore` count unchanged, then restores the sidecar; (c) re-encrypts the synthetic server password under a different Fernet key inside a copy of the backup, first checking that the backup does contain the encrypted password and that the current key could read it before the change, uploads it and expects the `FERNET_KEY` message and no change; (d) the same wrong-key file with a tab-spelled virtual table added must be refused for the virtual table and must not mention `FERNET_KEY`; (e) five virtual-table spellings (exact, double space, tab, newline, `/**/`) on a correct-key file are each refused, with the marker and `pre-restore` count unchanged. Live state is judged by that marker and the count, not by a file hash, because a running manager writes to its database.

Not covered (stated plainly): the layout/footer screenshots (no browser runner, skipped by decision), CA-fingerprint comparison with DEV (needs a DEV value; not touched), and the image's own SQLite 3.46.1 behaviour beyond what the CI evidence step already printed. The script was validated only against the same backend code on a local manager (sandbox SQLite 3.53.1), never on the image or on KMS.
