# Managed Unbound (optional resolver beside AdGuard Home)

> **Status: development-qualified, not production-qualified.** Everything here is off until you enable it per host. See the [C8 record](design/encrypted-dns-r63-c8.md) for the evidence, the supported platforms and the open limitations.

AdGuard Admin can install and manage a **loopback-only, validating Unbound** on a host it already manages, adopt an Unbound you installed yourself, and optionally use it as AdGuard Home's upstream. It is never an externally reachable resolver: Unbound listens on `127.0.0.1` and `::1`, port **5335** (DoT, if enabled, on **8535**).

## What it does and does not touch
- Installs only the Unbound family (`unbound`, `unbound-anchor`, `dns-root-data`, `libunbound*`); it never runs a general upgrade, `purge` or `autoremove`.
- Leaves `/etc/resolv.conf`, systemd-resolved, `policy-rc.d`, your APT policies and holds, and port 53 alone.
- Does not disable Unbound remote control or edit the distribution's `remote-control.conf` (see OR-1 below).
- Never reads or exports private keys; certificate use is restricted by the production role lock.

## Platforms
Managed installation: Ubuntu 22.04, 24.04 and 26.04 and Debian 12 and 13 on amd64. arm64 and armhf are refused. Upstream integration, DoT and the lifecycle actions have live evidence on Ubuntu 24.04 only. Anything else is reported as unsupported.

## Fresh install
1. Provision or open a managed host, Resolver tab → enable Unbound. You get a plan (hash, cache sizes, ports) and nothing is installed yet.
2. Approve the plan. Progress shows in Active operations; the host is **Ready** only after the configuration check, the process, a real recursive answer and DNSSEC validation all pass.
3. Verify on the host: `ss -lntup | grep -E ':(53|5335)\b'` shows Unbound only on loopback 5335; `dig @127.0.0.1 -p 5335 cloudflare.com +dnssec` shows `ad`.

## Existing Unbound
Discovery is read-only and changes nothing. You can *observe* it or adopt **one managed fragment file**; your own files stay byte-identical. Adoption is bound to the discovered configuration hash and an exact preview; a stale preview is refused. Update, release and uninstall actions are for installations AdGuard Admin made, and are refused on an adopted Unbound.

## Configuration
Management tab → a fixed catalog of single-valued options, each previewed, hash-approved, validated with `unbound-checkconf`, reloaded (never restarted) and verified. A failed verification restores the previous file. If the file drifts, the agent refuses all writes: preserve the file, restore the last verified bytes yourself, check again.

## AdGuard Home upstream
Off by default. **Preview → approve → apply** adds or replaces the upstream; **restore** puts back the previous list and keeps your later edits. The host must be provably ready (fresh evidence), and loops (AdGuard → Unbound → AdGuard) are refused. A host whose Unbound has `control-enable: yes` (the distribution default) is **refused** for forwarding evidence until OR-1 is delivered; do not work around this by editing the distribution file through the product.

## Local DoT (TEST scope only)
Needs a temporary `dot` activation grant and a valid certificate for the configured name; the production certificate role lock stays in force. DoT is withdrawn automatically when the grant or the certificate expires. Plain DNS on 5335 depends on a valid DoT configuration while DoT is enabled (a DoT start failure takes the daemon down).

## Updates, release and removal
Resolver → Management → *Updates, release and removal*. Each action is previewed, hash-bound and approved by an administrator.
- **Check for updates:** read-only; the package list is refreshed only if you tick the box.
- **Update:** exact candidate versions of the family only, held packages refuse the plan; shows whether the previous version can be installed again (a simulation, not a guarantee).
- **Release:** hands the host back; Unbound keeps running untouched.
- **Remove configuration:** removes only the managed fragment.
- **Uninstall:** turn the desired state off first (the *withdraw* step), type `uninstall unbound`. Only recorded Unbound-family packages are removed (`apt-get remove`); dependencies such as `libevent` and pre-existing packages stay; configuration is backed up and left in place; ownership ends only after the agent reports done. Blocked while AdGuard Home or DoT uses this Unbound.

## Upgrade and rollback of the product
Upgrade: pull the manager image by digest, start it (additive database columns), update agents through the normal path. Roll back by redeploying the previous manager digest and agent; newer columns are ignored. The Unbound features stay off per host until enabled.

## Known limitations
Package rollback depends on the archive still offering the old version. The uninstall preview's *retained packages* can list a recorded dependency that is no longer installed; check the inventory. OR-1 (read-only runtime verification) is outstanding. All ten production blockers and the 49 TEST-only acceptances remain open. See the [C8 record](design/encrypted-dns-r63-c8.md).
