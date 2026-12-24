from datetime import datetime, timezone
from enum import Enum
from typing import Optional

from sqlalchemy import JSON, Index, UniqueConstraint
from sqlmodel import Field, Relationship, SQLModel


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Role(str, Enum):
    admin = "admin"      # full control incl. user management
    editor = "editor"    # manage zones/servers/records, trigger sync
    viewer = "viewer"    # read-only
    guest = "guest"      # anonymous visitor: a few read-only pages, no account row


class RecordScope(str, Enum):
    global_ = "global"   # applies to every server in every zone
    zone = "zone"        # applies only to servers in a specific zone


class ConfigScope(str, Enum):
    """Scope for DNS settings (upstreams, forward zones)."""
    global_ = "global"   # every server
    zone = "zone"        # servers in a specific zone
    server = "server"    # a single server


class DnsServerKind(str, Enum):
    """Which AdGuard DNS list a server address belongs to."""
    upstream = "upstream"     # -> upstream_dns
    bootstrap = "bootstrap"   # -> bootstrap_dns
    fallback = "fallback"     # -> fallback_dns
    private = "private"       # -> local_ptr_upstreams (private reverse-DNS resolvers)


class FilterKind(str, Enum):
    """Which AdGuard filtering list a subscription belongs to."""
    blocklist = "blocklist"   # -> filters (whitelist=false): blocks matching domains
    allowlist = "allowlist"   # -> whitelist_filters (whitelist=true): exempts domains


class SyncStatus(str, Enum):
    unknown = "unknown"
    online = "online"
    offline = "offline"
    error = "error"
    # An agent-managed host whose AdGuard role is still being installed or
    # configured; the server is not reconciled until the agent reports ready.
    provisioning = "provisioning"


class InstallMethod(str, Enum):
    docker = "docker"
    bare_metal = "bare_metal"


class ProvisionStatus(str, Enum):
    pending = "pending"      # token issued, install not yet completed
    completed = "completed"  # box installed and registered itself
    revoked = "revoked"      # cancelled before use


class UpdateState(str, Enum):
    """Outcome of the last automatic-update attempt on a server."""
    idle = "idle"                # never attempted, or nothing to do
    running = "running"          # an upgrade is in flight right now
    succeeded = "succeeded"      # the box came back on the new version
    failed = "failed"            # the attempt errored; retried after a backoff
    # AdGuard cannot upgrade itself here (a container, or a read-only install).
    # The box updates itself instead — see the on-box updater in updater.py.
    delegated = "delegated"


class AgentRole(str, Enum):
    """What an on-box agent is asked to run. A host may hold several."""
    adguard = "adguard"
    dnsdist = "dnsdist"


class LbMode(str, Enum):
    """How a zone's balancers forward traffic."""
    dnsdist = "dnsdist"   # dnsdist proxy: per-query stats, works across routers; backends see the balancer
    ipvs = "ipvs"         # keepalived + IPVS direct routing: kernel L4, backends see the real client


class IpvsAlgo(str, Enum):
    rr = "rr"
    wrr = "wrr"
    lc = "lc"
    wlc = "wlc"
    sh = "sh"


class LbPolicy(str, Enum):
    """dnsdist server-selection policies this app exposes."""
    leastOutstanding = "leastOutstanding"
    roundrobin = "roundrobin"
    wrandom = "wrandom"
    whashed = "whashed"
    firstAvailable = "firstAvailable"


class HealthCheckMode(str, Enum):
    auto = "auto"
    lazy = "lazy"


# --------------------------------------------------------------------------- #
# Users
# --------------------------------------------------------------------------- #
class User(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    username: str = Field(index=True, unique=True)
    email: Optional[str] = Field(default=None, index=True)
    display_name: Optional[str] = None
    created_via: Optional[str] = None            # "signup" for accounts people made themselves
    avatar_color: Optional[str] = None           # one of the profile colours; None means the default green
    last_login_at: Optional[datetime] = None
    token_version: int = 0                       # raised to sign the account out everywhere at once
    # Optional second sign-in step (see totp.py). The secret is stored encrypted;
    # recovery codes are stored only as hashes and each works once.
    totp_secret: Optional[str] = None
    totp_enabled: bool = False
    totp_recovery: list = Field(default_factory=list, sa_type=JSON)
    totp_last_step: int = 0
    hashed_password: Optional[str] = None  # null for OIDC-only accounts
    role: Role = Field(default=Role.viewer)
    is_active: bool = True
    # Subject claim from the OIDC provider; links the external identity.
    oidc_sub: Optional[str] = Field(default=None, index=True, unique=True)
    created_at: datetime = Field(default_factory=utcnow)

    @property
    def recovery_codes_left(self) -> int:
        return len(self.totp_recovery or [])


class EmailToken(SQLModel, table=True):
    """A one-time link sent by mail: activating a new account or resetting a password.

    Only a hash of the token is stored, so a copy of the database cannot be used to take over accounts."""
    id: Optional[int] = Field(default=None, primary_key=True)
    user_id: int = Field(index=True, foreign_key="user.id")
    kind: str = Field(index=True)                      # "activate" | "reset"
    token_hash: str = Field(index=True, unique=True)
    expires_at: datetime
    used_at: Optional[datetime] = None
    created_at: datetime = Field(default_factory=utcnow)


# --------------------------------------------------------------------------- #
# Zones & Servers
# --------------------------------------------------------------------------- #
class Zone(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    name: str = Field(index=True, unique=True)      # e.g. "IoT VLAN"
    slug: str = Field(index=True, unique=True)       # e.g. "iot-vlan"
    description: Optional[str] = None
    # One virtual IP per zone (CIDR, e.g. 10.0.0.53/24), floated between the
    # zone's load balancers by VRRP. Null means no VIP.
    vip: Optional[str] = None
    # Optional second VIP for IPv6 (CIDR, e.g. 2001:db8::53/64). VRRP keeps a
    # separate instance per address family; the two are kept in one sync group
    # so they always fail over together.
    vip6: Optional[str] = None
    # VRRP router id shared by every balancer in the zone (1-255).
    vrrp_router_id: Optional[int] = None
    # VRRP authentication password (up to 8 chars), generated, Fernet-encrypted.
    vrrp_auth_enc: Optional[str] = None
    created_at: datetime = Field(default_factory=utcnow)

    # --- AdGuard Home administration through the VIP (R6.2.4). Off by default; see app.management ---
    mgmt_vip_enabled: bool = False
    mgmt_vip_port: Optional[int] = None            # the port the VIPs answer on (explicitly chosen)
    mgmt_hop_port: Optional[int] = None            # the selected backend's internal listener, director -> backend only
    mgmt_vip_server_id: Optional[int] = None       # the backend the VIP management targets (explicit)
    mgmt_vip_failover: bool = False                # controlled failover to the next enabled backend
    mgmt_vip_trusted: Optional[list] = Field(default=None, sa_type=JSON)
    # R6.2.6: https on the VIPs, authenticated (mutual TLS) director-to-backend hop, optional HTTP->HTTPS redirect.
    mgmt_vip_scheme: str = "http"
    mgmt_hop_secure: bool = False
    mgmt_vip_redirect_port: Optional[int] = None

    servers: list["Server"] = Relationship(back_populates="zone")


class Server(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    name: str = Field(index=True)
    url: str                                   # e.g. http://10.0.0.2:3000
    username: Optional[str] = None             # AdGuard Home admin user
    password_enc: Optional[str] = None         # Fernet-encrypted password
    # Agent-managed hosts: the bcrypt hash of the password the agent writes into
    # AdGuardHome.yaml, set once the operator has chosen their own password.
    password_hash: Optional[str] = None
    # A password change the agent has not confirmed yet. The app keeps using
    # `password_enc` until the host reports it applied, so a failed change
    # cannot lock the app out of the instance.
    password_next_enc: Optional[str] = None
    password_next_hash: Optional[str] = None
    zone_id: Optional[int] = Field(default=None, foreign_key="zone.id", index=True)
    enabled: bool = True
    # Whether to remove un-managed rewrites on this server during reconcile.
    prune: bool = False
    # Opt-in: also reconcile this server's upstream DNS config (upstreams + forward zones).
    manage_upstreams: bool = False
    # Opt-in: also reconcile this server's filtering (blocklists, allowlists, blocked services).
    manage_filtering: bool = False
    # Opt-in: also sync AdGuard's general settings, DNS config, access lists,
    # custom filtering rules and theme (see app.settings_profile).
    manage_settings: bool = False
    # Opt-in: also sync persistent clients (see ManagedClient).
    manage_clients: bool = False
    # Opt-in, kept apart because a DHCP server is specific to one network:
    # sync the built-in DHCP server's config and static leases.
    manage_dhcp: bool = False
    # Pinned PEM certificate for verifying TLS to this server (self-signed boxes).
    tls_cert: Optional[str] = None
    # What this app itself put on the server (see app.sync.ManagedState): the
    # rewrites, filter lists and blocked services it is responsible for. A
    # record deleted here is removed from the server because it is in this
    # set, even with prune off; anything the app never added is left alone.
    managed_state: Optional[dict] = Field(default=None, sa_type=JSON)

    # --- Agent-managed hosts ----------------------------------------------- #
    # Set when this AdGuard instance runs on a host with an agent. The agent
    # installs and configures it and fronts its API over mutual TLS; `url` then
    # points at the agent's proxy path and the app never speaks to the box
    # directly. Null for servers added by URL.
    agent_id: Optional[int] = Field(default=None, foreign_key="agent.id", index=True)
    # Port AdGuard serves DNS on. 53 normally; 5335 on loopback when the same
    # host also runs a dnsdist balancer that owns :53.
    dns_port: int = 53
    # Publish AdGuard's own web UI on the host's LAN address (0.0.0.0) instead of
    # keeping it on loopback behind the agent. Off by default.
    expose_web_ui: bool = False
    # --- Managed LAN administration (R6.2.4): the agent's access-controlled forwarder on this backend's
    # LAN addresses. Independent of `expose_web_ui` (which is kept as it was) and off by default.
    mgmt_lan_enabled: bool = False
    mgmt_lan_port: Optional[int] = None
    mgmt_lan_scheme: str = "http"
    mgmt_lan_trusted: Optional[list] = Field(default=None, sa_type=JSON)
    mgmt_lan_redirect_port: Optional[int] = None
    # Port AdGuard's web UI listens on (on the host's loopback, or its LAN
    # address when exposed). 3000 is AdGuard's default.
    web_port: int = 3000
    # IPv6 address a balancer in IPVS mode reaches this backend on, when the
    # one the agent detects is not the right one. Empty = detect.
    address6: Optional[str] = None
    # Last AdGuard role status the agent reported (see docs/design/agent-api.md).
    agent_state: Optional[dict] = Field(default=None, sa_type=JSON)
    # What the zone's balancers currently think of this backend.
    lb_state: Optional[dict] = Field(default=None, sa_type=JSON)
    # The last /control/stats the collector read: window totals and top lists,
    # so the Traffic page never has to ask the server itself (see app.telemetry).
    stats_snapshot: Optional[dict] = Field(default=None, sa_type=JSON)

    # --- Automatic AdGuard Home upgrades ---------------------------------- #
    # Opt-in: keep this server's AdGuard Home on the latest release.
    auto_update: bool = False
    # How AdGuard Home was installed here. Recorded by provisioning; settable by
    # hand for servers added manually. It decides *who* performs the upgrade:
    # a bare-metal box is upgraded by this app over the control API, a container
    # by the on-box updater (a container cannot replace its own image).
    install_method: Optional[InstallMethod] = None
    # Whether AdGuard itself reports that it can self-upgrade (false in Docker).
    can_autoupdate: bool = False
    # AdGuard's version check is switched off on this server (its version.json
    # answers {"disabled": true}), so it will never report a new release. Without
    # this the server looks permanently, and misleadingly, up to date.
    update_check_disabled: bool = False
    update_state: UpdateState = Field(default=UpdateState.idle)
    update_attempted_at: Optional[datetime] = None
    # Target of the last attempt; keyed on so a failure is retried with a backoff
    # and a delegated/unsupported target is not re-attempted every cycle.
    update_attempted_version: Optional[str] = None
    update_completed_at: Optional[datetime] = None
    update_error: Optional[str] = None

    # Health / sync bookkeeping (updated by the reconcile loop)
    status: SyncStatus = Field(default=SyncStatus.unknown)
    version: Optional[str] = None
    latest_version: Optional[str] = None      # newest version AdGuard reports
    update_available: bool = False
    last_seen: Optional[datetime] = None
    last_synced: Optional[datetime] = None
    last_error: Optional[str] = None
    # Set when auth fails / AdGuard rate-limits us; the loop skips the server
    # until this passes so we don't worsen a brute-force lockout.
    cooldown_until: Optional[datetime] = None
    # True once the desired state matches what's on the server.
    in_sync: bool = False

    created_at: datetime = Field(default_factory=utcnow)

    zone: Optional[Zone] = Relationship(back_populates="servers")


# --------------------------------------------------------------------------- #
# DNS records (the source of truth)
# --------------------------------------------------------------------------- #
class DNSRecord(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    domain: str = Field(index=True)            # e.g. nas.home.lan
    answer: str                                 # IP or hostname (CNAME)
    scope: RecordScope = Field(default=RecordScope.global_)
    # One or more zones when scope == zone; empty/ignored for global records.
    zone_ids: list[int] = Field(default_factory=list, sa_type=JSON)
    enabled: bool = True
    description: Optional[str] = None
    # True for records the app auto-maintains (e.g. server hostnames -> IP).
    # These are read-only in the UI and kept in sync by the reconcile loop.
    managed: bool = False
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)


# --------------------------------------------------------------------------- #
# DNS settings: upstream servers & per-domain forward zones
# --------------------------------------------------------------------------- #
class Upstream(SQLModel, table=True):
    """A DNS server address for one of AdGuard's lists (upstream / bootstrap /
    fallback / private), scoped global / zone / server."""
    id: Optional[int] = Field(default=None, primary_key=True)
    address: str
    kind: DnsServerKind = Field(default=DnsServerKind.upstream, index=True)
    scope: ConfigScope = Field(default=ConfigScope.global_)
    zone_ids: list[int] = Field(default_factory=list, sa_type=JSON)
    server_id: Optional[int] = Field(default=None, foreign_key="server.id", index=True)
    enabled: bool = True
    description: Optional[str] = None
    created_at: datetime = Field(default_factory=utcnow)


class ForwardZone(SQLModel, table=True):
    """Per-domain forwarding: send queries for `domains` to specific `upstreams`.

    Rendered into AdGuard's upstream syntax, e.g. [/internal.lan/]10.0.0.53.
    """
    id: Optional[int] = Field(default=None, primary_key=True)
    # One or more domains, whitespace/comma separated (e.g. "internal.lan corp.lan").
    domains: str
    # One or more upstream addresses, whitespace/comma/newline separated.
    upstreams: str
    scope: ConfigScope = Field(default=ConfigScope.global_)
    zone_ids: list[int] = Field(default_factory=list, sa_type=JSON)
    server_id: Optional[int] = Field(default=None, foreign_key="server.id", index=True)
    enabled: bool = True
    description: Optional[str] = None
    created_at: datetime = Field(default_factory=utcnow)


# --------------------------------------------------------------------------- #
# Filtering: blocklists / allowlists & blocked services
# --------------------------------------------------------------------------- #
class FilterList(SQLModel, table=True):
    """A filter-list subscription (blocklist or allowlist), scoped global /
    zone / server. Pushed to AdGuard's /control/filtering on sync."""
    id: Optional[int] = Field(default=None, primary_key=True)
    name: str
    url: str
    kind: FilterKind = Field(default=FilterKind.blocklist, index=True)
    scope: ConfigScope = Field(default=ConfigScope.global_)
    zone_ids: list[int] = Field(default_factory=list, sa_type=JSON)
    server_id: Optional[int] = Field(default=None, foreign_key="server.id", index=True)
    enabled: bool = True
    description: Optional[str] = None
    # Set when the row is the subscription of one of the Lists pages' lists;
    # such a row is edited there, not on the Filtering page.
    list_id: Optional[int] = Field(default=None, index=True)
    created_at: datetime = Field(default_factory=utcnow)


class SettingsProfile(SQLModel, table=True):
    """Settings to enforce on servers, at one level: the whole fleet, one zone
    or one server. A server's effective settings are the global profile, then
    its zone's, then its own, merged key by key (see app.settings_profile).
    Only keys that are present are enforced, so an empty profile syncs nothing."""
    id: Optional[int] = Field(default=None, primary_key=True)
    scope: ConfigScope = Field(default=ConfigScope.global_, index=True)
    zone_id: Optional[int] = Field(default=None, foreign_key="zone.id", index=True)
    server_id: Optional[int] = Field(default=None, foreign_key="server.id", index=True)
    values: dict = Field(default_factory=dict, sa_type=JSON)
    updated_at: datetime = Field(default_factory=utcnow)


class ManagedClient(SQLModel, table=True):
    """A persistent AdGuard client (a device or group with its own filtering
    settings), scoped global / zone / server and matched on the server by name."""
    id: Optional[int] = Field(default=None, primary_key=True)
    name: str = Field(index=True)
    ids: list[str] = Field(default_factory=list, sa_type=JSON)    # IP, CIDR, MAC or ClientID
    tags: list[str] = Field(default_factory=list, sa_type=JSON)
    scope: ConfigScope = Field(default=ConfigScope.global_)
    zone_ids: list[int] = Field(default_factory=list, sa_type=JSON)
    server_id: Optional[int] = Field(default=None, foreign_key="server.id", index=True)
    enabled: bool = True
    use_global_settings: bool = True
    filtering_enabled: bool = True
    parental_enabled: bool = False
    safebrowsing_enabled: bool = False
    safesearch_enabled: bool = False
    use_global_blocked_services: bool = True
    blocked_services: list[str] = Field(default_factory=list, sa_type=JSON)
    upstreams: list[str] = Field(default_factory=list, sa_type=JSON)
    ignore_querylog: bool = False
    ignore_statistics: bool = False
    description: Optional[str] = None
    created_at: datetime = Field(default_factory=utcnow)


class BlockedService(SQLModel, table=True):
    """A service to block (e.g. "youtube", "tiktok"), scoped global / zone /
    server. The set of enabled ids is pushed to /control/blocked_services."""
    id: Optional[int] = Field(default=None, primary_key=True)
    service_id: str = Field(index=True)   # AdGuard service id, e.g. "facebook"
    scope: ConfigScope = Field(default=ConfigScope.global_)
    zone_ids: list[int] = Field(default_factory=list, sa_type=JSON)
    server_id: Optional[int] = Field(default=None, foreign_key="server.id", index=True)
    enabled: bool = True
    description: Optional[str] = None
    created_at: datetime = Field(default_factory=utcnow)


# --------------------------------------------------------------------------- #
# Provisioning tokens (one-line server install)
# --------------------------------------------------------------------------- #
class ProvisioningToken(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    token: str = Field(index=True, unique=True)
    name: str                                   # name the resulting server gets
    zone_id: Optional[int] = Field(default=None, foreign_key="zone.id")
    method: InstallMethod = Field(default=InstallMethod.docker)
    prune: bool = False
    # Install the auto-updater on the box and enable auto-update on the Server.
    auto_update: bool = False

    ssl_enabled: bool = False
    # Address the admin app will use to reach the box (cert SAN). Required for SSL.
    connect_address: Optional[str] = None
    http_port: int = 3000
    https_port: int = 443
    dns_port: int = 53

    # Credentials the install script sets on the new AdGuard instance.
    admin_username: str = "admin"
    admin_password_enc: Optional[str] = None
    # Generated cert/key for the box (key encrypted at rest).
    tls_cert: Optional[str] = None
    tls_key_enc: Optional[str] = None

    # Which roles the enrolled host should run. The install script only installs
    # the agent; the roles are converged by reconciliation afterwards.
    roles: list[str] = Field(default_factory=lambda: ["adguard"], sa_type=JSON)
    agent_port: int = 8443
    vrrp_priority: int = 100
    expose_web_ui: bool = False
    lb_mode: LbMode = Field(default=LbMode.dnsdist)
    # R6.3 C2: optional native Unbound installation intent ({"enabled": true, "settings": {...}}); null = off (the default).
    unbound: Optional[dict] = Field(default=None, sa_type=JSON)

    status: ProvisionStatus = Field(default=ProvisionStatus.pending)
    created_at: datetime = Field(default_factory=utcnow)
    expires_at: datetime = Field(default_factory=utcnow)
    completed_at: Optional[datetime] = None
    server_id: Optional[int] = Field(default=None, foreign_key="server.id")
    agent_id: Optional[int] = Field(default=None, foreign_key="agent.id")
    load_balancer_id: Optional[int] = Field(default=None, foreign_key="loadbalancer.id")

    # Secret-bearing provisioning endpoints are single-fetch: once install.sh has
    # collected the config / private key, a replay of the (log-visible) URL is
    # refused. Set to the time of the first successful fetch.
    config_fetched_at: Optional[datetime] = None
    key_fetched_at: Optional[datetime] = None


# --------------------------------------------------------------------------- #
# Agents (one per managed host) and the CA that authenticates them
# --------------------------------------------------------------------------- #
class AgentCA(SQLModel, table=True):
    """The deployment's private CA plus this app's own client certificate.

    One row. Keys are Fernet-encrypted at rest like every other secret here.
    """
    id: Optional[int] = Field(default=None, primary_key=True)
    ca_cert_pem: str
    ca_key_enc: str
    client_cert_pem: str
    client_key_enc: str
    created_at: datetime = Field(default_factory=utcnow)


class ManagementCA(SQLModel, table=True):
    """The management transport's certificate authorities (R6.2.6), kept apart from the agent identity CA.

    ``purpose`` is ``management`` (signs the HTTPS identities browsers see; its public certificate is the one an operator
    may choose to trust) or ``hop`` (signs the internal director-to-backend identities; never offered for download).
    Keys are Fernet-encrypted at rest. A retired row stays for audit and is never used to sign.
    """
    id: Optional[int] = Field(default=None, primary_key=True)
    purpose: str = Field(index=True)
    cert_pem: str
    key_enc: str
    created_at: datetime = Field(default_factory=utcnow)
    retired_at: Optional[datetime] = None


class Agent(SQLModel, table=True):
    """An on-box agent, reachable only over mutual TLS.

    The host's roles (AdGuard, dnsdist) hang off it through Server.agent_id and
    LoadBalancer.agent_id; a host may hold both.
    """
    id: Optional[int] = Field(default=None, primary_key=True)
    name: str = Field(index=True)
    url: str                                   # https://10.0.0.11:8443
    address: str                               # the SAN the cert was issued for
    port: int = 8443
    zone_id: Optional[int] = Field(default=None, foreign_key="zone.id", index=True)
    hostname: Optional[str] = None
    os: Optional[str] = None
    arch: Optional[str] = None
    version: Optional[str] = None              # agent version it reported
    cert_pem: str
    cert_not_after: Optional[datetime] = None
    status: SyncStatus = Field(default=SyncStatus.unknown)
    last_seen: Optional[datetime] = None
    last_error: Optional[str] = None
    info: Optional[dict] = Field(default=None, sa_type=JSON)
    health: Optional[dict] = Field(default=None, sa_type=JSON)
    # Self-update bookkeeping: when we last asked the agent to replace itself,
    # and what it answered if it refused.
    update_attempted_at: Optional[datetime] = None
    update_error: Optional[str] = None
    created_at: datetime = Field(default_factory=utcnow)
    # Observed status of the encrypted-DNS roles on this host (certificates, DoH gateway),
    # recorded by the reconcile pass. Status only: never key material.
    encrypted_state: Optional[dict] = Field(default=None, sa_type=JSON)
    # Observed status of the admin_access role (R6.2.4), with the time the manager collected it.
    admin_state: Optional[dict] = Field(default=None, sa_type=JSON)


# --------------------------------------------------------------------------- #
# Unbound resolver (R6.3 C1: read-only discovery; no managed role yet)
# --------------------------------------------------------------------------- #
class UnboundConfig(SQLModel, table=True):
    """What the manager knows about the Unbound on one DNS server, apart from what it saw.

    The three parts are kept apart on purpose. ``state`` is the manager's reading of the latest discovery. ``desired`` is what the
    operator asked for and is never written in C1 (it stays null; there is no endpoint that sets it). ``managed`` says whether the
    manager runs the role, and discovery never changes it: an existing installation stays unmanaged until a later checkpoint's
    explicit, previewed, hash-bound adoption.
    """
    id: Optional[int] = Field(default=None, primary_key=True)
    server_id: int = Field(foreign_key="server.id", unique=True, index=True)
    # not_installed | discovered_unmanaged | existing_unsupported | unreachable | unknown   (reserved for later checkpoints:
    # adopted_fragment | managed; nothing in C1 can set them)
    state: str = "unknown"
    managed: bool = False
    desired: Optional[dict] = Field(default=None, sa_type=JSON)
    desired_hash: Optional[str] = None
    # The discovery hash of the latest successful observation: what a later approval would be bound to.
    observed_hash: Optional[str] = None
    last_observed_at: Optional[datetime] = None
    # R6.3 C2: the operator's installation intent, the approval bound to a plan hash, and what the agent last reported
    # (see app.unbound_install). Null means "never asked for an installation": the default.
    install: Optional[dict] = Field(default=None, sa_type=JSON)
    # R6.3 C3: the adoption of an EXISTING Unbound (see app.unbound_adopt): the last preview, the approval bound to it, what the
    # agent last reported. Null means "never previewed": the default. Mutually exclusive with `install`.
    adoption: Optional[dict] = Field(default=None, sa_type=JSON)
    # R6.3 C4: the managed configuration of an Unbound this manager manages (see app.unbound_config): the last document the agent gave, the
    # last preview, the approval bound to it and the operation records (approval, application, verification, outcome kept apart).
    config: Optional[dict] = Field(default=None, sa_type=JSON)
    # R6.3 C5: the integration of this Unbound as an AdGuard Home upstream (see app.unbound_upstream): mode off|add|replace (default off), the
    # tagged entries it added, the operator's list from before (for restore), the last preview and the history. Null means "never integrated".
    upstream: Optional[dict] = Field(default=None, sa_type=JSON)
    # R6.3 C5-R2: the revision of the `upstream` document. Every change of it is a compare-and-set on this number, which only that document
    # moves (discovery and the other Unbound features touch `updated_at` all the time and must not look like a conflict).
    upstream_rev: int = Field(default=0)
    # R6.3 C6: the operator's wish for the local DNS-over-TLS listener of this Unbound (see app.unbound_dot): enabled (default False), the name
    # AdGuard Home will dial, and the last status the agent gave. Null means "never asked": DoT stays off.
    dot: Optional[dict] = Field(default=None, sa_type=JSON)
    # R6.3 C7: the operator-controlled lifecycle of a managed Unbound (see app.unbound_life): the last package facts, the last preview, the
    # operation records and the history. Null means "never used".
    life: Optional[dict] = Field(default=None, sa_type=JSON)
    life_rev: int = Field(default=0)
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)


class UnboundObservation(SQLModel, table=True):
    """One discovery attempt. ``payload`` is the sanitized observation, never the raw agent answer; a failed attempt has only ``error``."""
    id: Optional[int] = Field(default=None, primary_key=True)
    server_id: int = Field(foreign_key="server.id", index=True)
    observed_at: datetime = Field(default_factory=utcnow, index=True)
    ok: bool = False
    state: str = "unknown"
    reason: str = ""
    discovery_hash: Optional[str] = None
    agent_version: Optional[str] = None
    actor: str = ""
    payload: Optional[dict] = Field(default=None, sa_type=JSON)
    error: Optional[str] = None


# --------------------------------------------------------------------------- #
# Load balancers (dnsdist in front of a zone's AdGuard servers)
# --------------------------------------------------------------------------- #
class LoadBalancer(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    name: str = Field(index=True)
    zone_id: Optional[int] = Field(default=None, foreign_key="zone.id", index=True)
    agent_id: int = Field(foreign_key="agent.id", index=True)
    enabled: bool = True
    install_method: InstallMethod = Field(default=InstallMethod.docker)
    image: str = "powerdns/dnsdist-20:2.0.8"
    listen_addresses: list[str] = Field(default_factory=lambda: ["0.0.0.0:53"], sa_type=JSON)
    policy: LbPolicy = Field(default=LbPolicy.leastOutstanding)
    # Forward the client's address as EDNS Client Subnet. AdGuard shows it in
    # the query log details but does not use it to identify clients.
    ecs: bool = True
    cache_enabled: bool = False
    cache_max_entries: int = 100000
    hc_name: str = "a.root-servers.net."
    hc_interval_s: int = 1
    hc_max_failures: int = 3
    hc_rise: int = 2
    hc_mode: HealthCheckMode = Field(default=HealthCheckMode.auto)
    acl: list[str] = Field(
        default_factory=lambda: [
            "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
            "::1/128", "fc00::/7", "fe80::/10",
        ],
        sa_type=JSON,
    )
    # VRRP: priority of this balancer for the zone's VIP, and the interface to
    # hold it on ("" = the one carrying the agent's address).
    vrrp_priority: int = 100
    vip_interface: str = ""
    # dnsdist (default) or ipvs direct routing. One mode per zone.
    mode: LbMode = Field(default=LbMode.dnsdist)
    ipvs_algo: IpvsAlgo = Field(default=IpvsAlgo.wlc)

    desired_hash: Optional[str] = None
    applied_hash: Optional[str] = None
    in_sync: bool = False
    status: SyncStatus = Field(default=SyncStatus.unknown)
    last_synced: Optional[datetime] = None
    last_error: Optional[str] = None
    state: Optional[dict] = Field(default=None, sa_type=JSON)
    keepalived_state: Optional[dict] = Field(default=None, sa_type=JSON)
    created_at: datetime = Field(default_factory=utcnow)


class EncryptedZoneConfig(SQLModel, table=True):
    """One encrypted protocol of one zone (R6.1). DoT, DoH and DoQ are independent rows.

    Nothing here is key material: the certificate is referred to by the service
    hostname, and the private key lives only on the backends (agent certificate store).
    A row is inert until the operator also authorizes its protocol (EncryptedActivation).
    """
    __table_args__ = (UniqueConstraint("zone_id", "protocol", name="uq_encrypted_zone_protocol"),)
    id: Optional[int] = Field(default=None, primary_key=True)
    zone_id: int = Field(foreign_key="zone.id", index=True)
    protocol: str = Field(index=True)             # dot | doh | doq
    enabled: bool = False
    service_hostname: str = ""                    # SNI / certificate name
    port: int = 0                                 # 0 = the protocol's default
    cert_warn_days: int = 14
    cert_critical_days: int = 5
    # "production" unless the operator marks the zone a test zone. A TEST-scope authorization
    # activates only a "test" zone, so a qualification grant can never reach a production one.
    environment: str = "production"
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)


class EncryptedActivation(SQLModel, table=True):
    """The operator's authorization of one protocol, separate from artifact capability (R6.3).

    Absent, disabled or expired means off. ``scope`` is ``test`` (short, for qualification)
    or ``release``. Nothing in the artifact turns this on.
    """
    id: Optional[int] = Field(default=None, primary_key=True)
    protocol: str = Field(index=True, unique=True)
    enabled: bool = False
    scope: str = "test"
    grant_id: str = ""
    authorized_by: str = ""
    authorized_at: Optional[datetime] = None
    expires_at: Optional[datetime] = None


class MetricSample(SQLModel, table=True):
    """One reading of one entity, taken by the collector each reconcile cycle.

    `values` is a flat name -> number map (see app.telemetry for the names);
    `resolution` is "1m" for raw cycles and "1h" for the hourly rollups.
    """
    __table_args__ = (Index("ix_metricsample_lookup", "kind", "entity_id", "resolution", "ts"),)
    id: Optional[int] = Field(default=None, primary_key=True)
    ts: datetime = Field(index=True)
    resolution: str = Field(default="1m")
    kind: str                                  # server | agent | load_balancer
    entity_id: int
    values: dict = Field(default_factory=dict, sa_type=JSON)


class LoadBalancerBackend(SQLModel, table=True):
    """Per-backend overrides. Absent = the zone default (enabled, weight 1, order 1)."""
    id: Optional[int] = Field(default=None, primary_key=True)
    load_balancer_id: int = Field(foreign_key="loadbalancer.id", index=True)
    server_id: int = Field(foreign_key="server.id", index=True)
    enabled: bool = True
    weight: int = 1
    order: int = 1


# --------------------------------------------------------------------------- #
# Lists: sources that are scraped or imported, and the lists built from them
# --------------------------------------------------------------------------- #
class SourceKind(str, Enum):
    builtin = "builtin"      # no longer created; rows from early previews are kept so they can be deleted
    custom = "custom"        # an imported list from an HTTPS URL


class ListSource(SQLModel, table=True):
    """Where domains come from. The domains themselves live in files under
    LISTS_DIR (millions of rows do not belong in SQLite); this row keeps the
    state of the last refresh."""
    id: Optional[int] = Field(default=None, primary_key=True)
    key: str = Field(index=True, unique=True)        # politie, afm, ... or custom-<hex>
    name: str
    kind: SourceKind = Field(default=SourceKind.custom)
    url: str = ""
    # custom only: auto | domains | adguard | hosts | allow-adguard | allow-domains
    format: str = "auto"
    role: FilterKind = Field(default=FilterKind.blocklist)
    enabled: bool = True
    interval_hours: int = 6
    domain_count: int = 0
    last_attempt_at: Optional[datetime] = None
    last_ok_at: Optional[datetime] = None
    last_error: Optional[str] = None
    created_at: datetime = Field(default_factory=utcnow)


class NotificationChannel(SQLModel, table=True):
    """Where alerts go: an email list or a set of webhook URLs, and which events each one wants."""
    id: Optional[int] = Field(default=None, primary_key=True)
    name: str
    kind: str = Field(default="email")                 # "email" | "webhook"
    enabled: bool = True
    recipients: list = Field(default_factory=list, sa_type=JSON)      # email: addresses; empty = every admin with an email
    urls_enc: Optional[str] = None                      # webhook: the URLs, one encrypted JSON list (they carry tokens)
    smtp: dict = Field(default_factory=dict, sa_type=JSON)            # email: the mail server this channel sends through
    account_mail: bool = False                          # email: also the server for activation and password-reset mails
    events: dict = Field(default_factory=dict, sa_type=JSON)
    created_at: datetime = Field(default_factory=utcnow)


class AppSetting(SQLModel, table=True):
    """Small app-wide values an admin edits in the UI (one JSON document per key)."""
    key: str = Field(primary_key=True)
    value: dict = Field(default_factory=dict, sa_type=JSON)


class ListEvent(SQLModel, table=True):
    """One refresh of one source: what changed, or why it failed."""
    id: Optional[int] = Field(default=None, primary_key=True)
    source_id: int = Field(foreign_key="listsource.id", index=True)
    at: datetime = Field(default_factory=utcnow, index=True)
    ok: bool = True
    message: str = ""
    added: Optional[int] = None
    removed: Optional[int] = None
    total: Optional[int] = None


class DomainList(SQLModel, table=True):
    """A published list: a set of sources (plus optional hand-added domains)
    served at /lists/<slug>.txt and subscribed on the servers its scope names."""
    id: Optional[int] = Field(default=None, primary_key=True)
    slug: str = Field(index=True, unique=True)
    name: str
    description: str = ""
    # Shown as a "! Note:" line in the published file's header.
    note: str = ""
    important: str = ""
    warning: str = ""
    caution: str = ""
    kind: FilterKind = Field(default=FilterKind.blocklist, index=True)
    source_ids: list[int] = Field(default_factory=list, sa_type=JSON)
    include_local: bool = False
    builtin: bool = False
    # Listed (name, size, address) on the public sign-in page. Off by default:
    # that page is visible to anyone who can reach the app.
    show_on_login: bool = False
    # Where AdGuard servers get it. Off means nobody subscribes (still served).
    enabled: bool = False
    scope: ConfigScope = Field(default=ConfigScope.global_)
    zone_ids: list[int] = Field(default_factory=list, sa_type=JSON)
    server_id: Optional[int] = Field(default=None, foreign_key="server.id")
    created_at: datetime = Field(default_factory=utcnow)


class LocalEntry(SQLModel, table=True):
    """A domain added by hand to every list that includes local entries."""
    id: Optional[int] = Field(default=None, primary_key=True)
    kind: FilterKind = Field(default=FilterKind.blocklist, index=True)
    domain: str = Field(index=True)
    note: str = ""
    created_at: datetime = Field(default_factory=utcnow)


class AuditEntry(SQLModel, table=True):
    """Who did what, and from where. Written by audit.record(); read by System > Audit log."""

    id: Optional[int] = Field(default=None, primary_key=True)
    at: datetime = Field(default_factory=utcnow, index=True)
    actor: str = Field(default="", index=True)
    action: str = Field(default="", index=True)
    target: str = ""
    detail: str = ""
    ip: str = ""


# --------------------------------------------------------------------------- #
# R6.4.2: public certificate inventory (imported from a certificate source such as NPMplus).
# Nothing here is delivered to a host in this release; assignments only record the operator's explicit authorization.
# --------------------------------------------------------------------------- #
class CertificateSource(SQLModel, table=True):
    """Something allowed to push certificates in. It holds a hashed single-purpose import token and nothing else."""
    id: Optional[int] = Field(default=None, primary_key=True)
    name: str = Field(index=True, unique=True)
    token_hash: Optional[str] = None               # SHA-256 of the token; the token itself is shown once and never stored
    ip_allow: list[str] = Field(default_factory=list, sa_type=JSON)      # CIDRs the import may come from (required, no /0)
    name_allow: list[str] = Field(default_factory=list, sa_type=JSON)    # exact DNS names a certificate may carry
    trust_anchors_pem: Optional[str] = None        # optional private/staging roots; empty = the system trust store
    warn_days: int = 14
    critical_days: int = 5
    enabled: bool = True
    created_at: datetime = Field(default_factory=utcnow)
    created_by: str = ""
    token_rotated_at: Optional[datetime] = None
    last_used_at: Optional[datetime] = None
    last_result: Optional[str] = None              # reason word of the last import attempt
    last_import_at: Optional[datetime] = None
    # R6.4.5: the importer's last report about its own run
    importer_state: Optional[str] = None           # a reason word
    importer_ok: Optional[bool] = None
    importer_failures: Optional[int] = None        # in a row
    importer_interval_s: Optional[int] = None
    importer_version: Optional[str] = None
    importer_seen_at: Optional[datetime] = None


class Certificate(SQLModel, table=True):
    """One certificate lineage: the same source and the same set of names across renewals."""
    __table_args__ = (UniqueConstraint("source_id", "names_key"),)
    id: Optional[int] = Field(default=None, primary_key=True)
    source_id: int = Field(foreign_key="certificatesource.id", index=True)
    names_key: str = Field(index=True)
    name: str = ""                                 # display name, the primary name
    current_generation_id: Optional[int] = None
    created_at: datetime = Field(default_factory=utcnow)
    # R6.4.3 delivery. The current generation is what was imported last; the APPROVED one is what a finished rollout made the
    # standard for every authorised host (a host that was offline, or is authorised later, gets this one).
    approved_generation_id: Optional[int] = None
    approved_allow_older: bool = False             # the approval was a rollback: hosts may go back to it
    auto_rollout: bool = False                     # start a rollout by itself when a renewal is imported
    canary_server_id: Optional[int] = None         # the host an automatic rollout tries first
    batch_size: int = 1
    delivery_paused: bool = False                  # stops everything for this certificate


class CertificateGeneration(SQLModel, table=True):
    """One accepted version. The private key is Fernet-encrypted and never leaves the database through any API."""
    id: Optional[int] = Field(default=None, primary_key=True)
    certificate_id: int = Field(foreign_key="certificate.id", index=True)
    number: int
    state: str = "superseded"                      # current | superseded | withdrawn (withdrawn by an explicit rollback)
    leaf_fp: str = Field(index=True)               # SHA-256 of the leaf, hex
    chain_fp: str = ""                             # SHA-256 over the ordered intermediates, hex; changes when the chain does
    key_fp: str = ""                               # SHA-256 of the public key (SPKI)
    subject: str = ""
    issuer: str = ""
    serial: str = ""
    sans: list[str] = Field(default_factory=list, sa_type=JSON)
    key_type: str = ""
    not_before: datetime
    not_after: datetime
    cert_pem: str = ""                             # the leaf (public)
    chain_pem: str = ""                            # the intermediates (public)
    key_enc: Optional[str] = None                  # Fernet-encrypted private key; None once no longer retained
    key_wiped_at: Optional[datetime] = None
    reason: str = "new"                            # new | renewal | chain_changed
    imported_at: datetime = Field(default_factory=utcnow)
    imported_by: str = ""                          # the source name
    rolled_back_at: Optional[datetime] = None
    rolled_back_by: str = ""


class CertificateAssignment(SQLModel, table=True):
    """The operator's explicit authorization for one host. It does not deliver anything in R6.4.2."""
    id: Optional[int] = Field(default=None, primary_key=True)
    certificate_id: int = Field(foreign_key="certificate.id", index=True)
    server_id: int = Field(foreign_key="server.id", index=True)
    consumers: list[str] = Field(default_factory=list, sa_type=JSON)
    authorised_by: str = ""
    authorised_at: datetime = Field(default_factory=utcnow)
    revoked_at: Optional[datetime] = None
    revoked_by: str = ""
    delivery_state: str = "not_enabled"            # see app.certdelivery for the states
    delivered_fp: Optional[str] = None             # leaf the host confirmed
    delivered_chain_fp: Optional[str] = None
    delivered_generation: Optional[int] = None     # its number
    target_generation_id: Optional[int] = None     # what the last attempt was for
    delivery_id: Optional[str] = None              # the id of that attempt, sent to the host
    delivery_reason: str = ""                      # a fixed word: why it failed, waits or is blocked
    attempts: int = 0
    next_attempt_at: Optional[datetime] = None
    last_contact_at: Optional[datetime] = None
    offline_since: Optional[datetime] = None
    verified_at: Optional[datetime] = None
    held_not_after: Optional[datetime] = None      # expiry of what the host really has live
    report: Optional[dict] = Field(default=None, sa_type=JSON)      # the host's last status: words and fingerprints only
    mirror_enabled: bool = False
    mirror_takeover_fp: Optional[str] = None


class CertificateRollout(SQLModel, table=True):
    """One staged distribution of one generation: a canary host first, then waves (R6.4.3)."""
    id: Optional[int] = Field(default=None, primary_key=True)
    certificate_id: int = Field(foreign_key="certificate.id", index=True)
    generation_id: int
    kind: str = "forward"                          # forward | rollback
    state: str = "running"                         # running | paused | completed | cancelled | superseded
    stage: str = "canary"                          # canary | waves
    canary_server_id: Optional[int] = None         # None: the operator chose to go without one
    batch_size: int = 1
    reason: str = ""                               # why it is paused or ended
    automatic: bool = False
    started_by: str = ""
    started_at: datetime = Field(default_factory=utcnow)
    finished_at: Optional[datetime] = None
