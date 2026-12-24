from collections.abc import Generator

from sqlalchemy import event, inspect, text
from sqlmodel import Session, SQLModel, create_engine

from .config import settings

_IS_SQLITE = settings.database_url.startswith("sqlite")

connect_args = {"check_same_thread": False} if _IS_SQLITE else {}
engine = create_engine(
    settings.database_url,
    echo=False,
    connect_args=connect_args,
    # Recycle dead connections rather than surfacing them as request errors.
    pool_pre_ping=True,
    pool_size=settings.db_pool_size,
    max_overflow=settings.db_max_overflow,
    # Fail fast if the pool is ever exhausted. The default is 30s, which turns a
    # connection shortage into a UI that appears to hang; an error surfaces the
    # real problem instead. Reconciliation no longer holds connections across
    # network I/O, so hitting this should mean genuine overload.
    pool_timeout=settings.db_pool_timeout_seconds,
)


if _IS_SQLITE:

    @event.listens_for(engine, "connect")
    def _sqlite_pragmas(dbapi_connection, _connection_record):  # pragma: no cover - driver hook
        """Make SQLite survive concurrent request + reconcile-loop writes.

        With check_same_thread=False and a background sync loop writing while
        requests are served, the stock rollback journal serialises everything and
        a contended write fails immediately with "database is locked". WAL lets
        readers run during a write, and busy_timeout makes writers wait their
        turn instead of erroring out.
        """
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA busy_timeout=10000")
            cursor.execute("PRAGMA synchronous=NORMAL")
            cursor.execute("PRAGMA foreign_keys=ON")
        finally:
            cursor.close()

# Columns added after the first release. create_all() does not ALTER existing
# tables, so we add any missing ones on startup (SQLite-friendly, no Alembic).
_ADDED_COLUMNS = {
    "notificationchannel": {
        "smtp": "JSON",
        "account_mail": "BOOLEAN DEFAULT 0",
    },
    "user": {
        "display_name": "TEXT",
        "created_via": "TEXT",
        "avatar_color": "TEXT",
        "last_login_at": "DATETIME",
        "token_version": "INTEGER DEFAULT 0",
        "totp_secret": "TEXT",
        "totp_enabled": "BOOLEAN DEFAULT 0",
        "totp_recovery": "JSON",
        "totp_last_step": "INTEGER DEFAULT 0",
    },
    "unboundconfig": {
        "install": "JSON",
        "adoption": "JSON",
        "config": "JSON",
        "upstream": "JSON",
        "upstream_rev": "INTEGER DEFAULT 0",
        "dot": "JSON",
        "life": "JSON",
        "life_rev": "INTEGER DEFAULT 0",
    },
    "server": {
        "tls_cert": "TEXT",
        "manage_upstreams": "BOOLEAN DEFAULT 0",
        "manage_filtering": "BOOLEAN DEFAULT 0",
        "manage_settings": "BOOLEAN DEFAULT 0",
        "manage_clients": "BOOLEAN DEFAULT 0",
        "manage_dhcp": "BOOLEAN DEFAULT 0",
        "latest_version": "TEXT",
        "update_available": "BOOLEAN DEFAULT 0",
        "cooldown_until": "TIMESTAMP",
        "auto_update": "BOOLEAN DEFAULT 0",
        "install_method": "TEXT",
        "can_autoupdate": "BOOLEAN DEFAULT 0",
        "update_check_disabled": "BOOLEAN DEFAULT 0",
        "update_state": "TEXT DEFAULT 'idle'",
        "update_attempted_at": "TIMESTAMP",
        "update_attempted_version": "TEXT",
        "update_completed_at": "TIMESTAMP",
        "update_error": "TEXT",
        "agent_id": "INTEGER",
        "dns_port": "INTEGER DEFAULT 53",
        "address6": "TEXT",
        "expose_web_ui": "BOOLEAN DEFAULT 0",
        "web_port": "INTEGER DEFAULT 3000",
        "mgmt_lan_enabled": "BOOLEAN DEFAULT 0",
        "mgmt_lan_port": "INTEGER",
        "mgmt_lan_scheme": "TEXT DEFAULT 'http'",
        "mgmt_lan_trusted": "JSON",
        "mgmt_lan_redirect_port": "INTEGER",
        "agent_state": "JSON",
        "password_hash": "TEXT",
        "password_next_enc": "TEXT",
        "password_next_hash": "TEXT",
        "lb_state": "JSON",
        "stats_snapshot": "JSON",
        "managed_state": "JSON",
    },
    "filterlist": {
        "list_id": "INTEGER",
    },
    "domainlist": {
        "show_on_login": "BOOLEAN DEFAULT 0",
        "note": "TEXT DEFAULT ''",
        "important": "TEXT DEFAULT ''",
        "warning": "TEXT DEFAULT ''",
        "caution": "TEXT DEFAULT ''",
    },
    "zone": {
        "vip": "TEXT",
        "vip6": "TEXT",
        "vrrp_router_id": "INTEGER",
        "vrrp_auth_enc": "TEXT",
        # R6.2.4: management access. Every new column defaults to OFF/empty, so an upgrade never changes what an
        # existing server or zone exposes.
        "mgmt_vip_enabled": "BOOLEAN DEFAULT 0",
        "mgmt_vip_port": "INTEGER",
        "mgmt_hop_port": "INTEGER",
        "mgmt_vip_server_id": "INTEGER",
        "mgmt_vip_failover": "BOOLEAN DEFAULT 0",
        "mgmt_vip_trusted": "JSON",
        "mgmt_vip_scheme": "TEXT DEFAULT 'http'",
        "mgmt_hop_secure": "BOOLEAN DEFAULT 0",
        "mgmt_vip_redirect_port": "INTEGER",
    },
    "dnsrecord": {"zone_ids": "TEXT DEFAULT '[]'", "managed": "BOOLEAN DEFAULT 0"},
    "upstream": {"zone_ids": "TEXT DEFAULT '[]'", "kind": "TEXT DEFAULT 'upstream'"},
    "forwardzone": {"zone_ids": "TEXT DEFAULT '[]'"},
    "provisioningtoken": {
        "unbound": "JSON",
        "config_fetched_at": "TIMESTAMP",
        "key_fetched_at": "TIMESTAMP",
        "auto_update": "BOOLEAN DEFAULT 0",
        "roles": "JSON DEFAULT '[\"adguard\"]'",
        "agent_port": "INTEGER DEFAULT 8443",
        "vrrp_priority": "INTEGER DEFAULT 100",
        "expose_web_ui": "BOOLEAN DEFAULT 0",
        "agent_id": "INTEGER",
        "load_balancer_id": "INTEGER",
        "lb_mode": "TEXT DEFAULT 'dnsdist'",
    },
    "loadbalancer": {
        "mode": "TEXT DEFAULT 'dnsdist'",
        "ipvs_algo": "TEXT DEFAULT 'wlc'",
    },
    "agent": {
        "update_attempted_at": "TIMESTAMP",
        "update_error": "TEXT",
        "encrypted_state": "JSON",
        "admin_state": "JSON",
    },
    # R6.4.3: the R6.4.2 tables existed only on development databases, but an upgrade is an upgrade
    "certificatesource": {
        "importer_state": "TEXT",
        "importer_ok": "BOOLEAN",
        "importer_failures": "INTEGER",
        "importer_interval_s": "INTEGER",
        "importer_version": "TEXT",
        "importer_seen_at": "TIMESTAMP",
    },
    "certificate": {
        "approved_generation_id": "INTEGER",
        "approved_allow_older": "BOOLEAN DEFAULT 0",
        "auto_rollout": "BOOLEAN DEFAULT 0",
        "canary_server_id": "INTEGER",
        "batch_size": "INTEGER DEFAULT 1",
        "delivery_paused": "BOOLEAN DEFAULT 0",
    },
    "certificateassignment": {
        "delivered_chain_fp": "TEXT",
        "delivered_generation": "INTEGER",
        "target_generation_id": "INTEGER",
        "delivery_id": "TEXT",
        "delivery_reason": "TEXT DEFAULT ''",
        "attempts": "INTEGER DEFAULT 0",
        "next_attempt_at": "TIMESTAMP",
        "last_contact_at": "TIMESTAMP",
        "offline_since": "TIMESTAMP",
        "verified_at": "TIMESTAMP",
        "held_not_after": "TIMESTAMP",
        "report": "JSON",
        "mirror_enabled": "BOOLEAN DEFAULT 0",
        "mirror_takeover_fp": "TEXT",
    },
}

# Tables whose old single zone_id should be folded into the new zone_ids list.
_ZONE_ID_BACKFILL = ["dnsrecord", "upstream", "forwardzone"]


def _ensure_columns() -> None:
    inspector = inspect(engine)
    existing_tables = set(inspector.get_table_names())
    with engine.begin() as conn:
        for table, columns in _ADDED_COLUMNS.items():
            if table not in existing_tables:
                continue
            have = {c["name"] for c in inspector.get_columns(table)}
            for col, coltype in columns.items():
                if col not in have:
                    conn.execute(text(f'ALTER TABLE "{table}" ADD COLUMN {col} {coltype}'))


def _backfill_zone_ids() -> None:
    """Migrate legacy single zone_id -> zone_ids list (e.g. 3 -> '[3]')."""
    inspector = inspect(engine)
    existing_tables = set(inspector.get_table_names())
    with engine.begin() as conn:
        for table in _ZONE_ID_BACKFILL:
            if table not in existing_tables:
                continue
            cols = {c["name"] for c in inspector.get_columns(table)}
            if "zone_id" not in cols or "zone_ids" not in cols:
                continue
            conn.execute(text(
                f"UPDATE {table} SET zone_ids = '[' || zone_id || ']' "
                f"WHERE zone_id IS NOT NULL AND (zone_ids IS NULL OR zone_ids = '[]' OR zone_ids = '')"
            ))


def init_db() -> None:
    # Import models so SQLModel registers the tables before create_all.
    from . import models  # noqa: F401

    SQLModel.metadata.create_all(engine)
    _ensure_columns()
    _backfill_zone_ids()


def get_session() -> Generator[Session, None, None]:
    with Session(engine) as session:
        yield session
