
import ipaddress
import sqlite3
import threading
import time
from pathlib import Path


VALID_SCOPES = {"tcp", "tls", "protocol"}
VALID_PROTOCOLS = {"http", "https", "socks4", "socks5"}
MAX_REASON_LENGTH = 256
CLEANUP_INTERVAL = 500


class ScanCache:
    def __init__(self, config):
        if not isinstance(config, dict):
            raise TypeError("Cache configuration must be a dictionary")

        self.enabled = config.get("enabled", True)

        if not isinstance(self.enabled, bool):
            raise ValueError("Cache enabled must be a boolean")

        if not self.enabled:
            raise ValueError("Cannot initialize a disabled scan cache")

        self.ttl_days = config.get("ttl_days", 60)
        self.max_entries = config.get("max_entries", 200000)

        if (
            not isinstance(self.ttl_days, int)
            or isinstance(self.ttl_days, bool)
            or self.ttl_days < 1
        ):
            raise ValueError("Cache ttl_days must be a positive integer")

        if (
            not isinstance(self.max_entries, int)
            or isinstance(self.max_entries, bool)
            or self.max_entries < 1
        ):
            raise ValueError("Cache max_entries must be a positive integer")

        raw_path = config.get(
            "path",
            "output/cache/proxy_scan_cache.sqlite"
        )

        if not isinstance(raw_path, str) or not raw_path.strip():
            raise ValueError("Cache path must be a non-empty string")

        self.path = Path(raw_path.strip()).expanduser()

        if not self.path.is_absolute():
            self.path = Path.cwd() / self.path

        self.path = self.path.resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)

        self.ttl_seconds = self.ttl_days * 86400
        self.lock = threading.RLock()
        self.closed = False
        self.operations_since_cleanup = 0

        self.connection = sqlite3.connect(
            str(self.path),
            timeout=30,
            check_same_thread=False,
            isolation_level=None
        )

        try:
            self.connection.execute("PRAGMA busy_timeout = 30000")
            self.connection.execute("PRAGMA journal_mode = DELETE")
            self.connection.execute("PRAGMA synchronous = NORMAL")

            self.connection.execute("""
                CREATE TABLE IF NOT EXISTS failures (
                    scope TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    protocol TEXT NOT NULL DEFAULT '',
                    discriminator TEXT NOT NULL DEFAULT '',
                    failed_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    reason TEXT NOT NULL DEFAULT '',
                    PRIMARY KEY (
                        scope,
                        ip,
                        port,
                        protocol,
                        discriminator
                    )
                )
            """)

            self.connection.execute("""
                CREATE INDEX IF NOT EXISTS idx_failures_expires_at
                ON failures(expires_at)
            """)

            self.connection.execute("""
                CREATE INDEX IF NOT EXISTS idx_failures_failed_at
                ON failures(failed_at)
            """)

            self.cleanup()

        except Exception:
            self.connection.close()
            self.closed = True
            raise

    def _ensure_open(self):
        if self.closed:
            raise RuntimeError("Scan cache is already closed")

    @staticmethod
    def _validate_scope(scope):
        if scope not in VALID_SCOPES:
            raise ValueError(
                f"Invalid cache scope: {scope}"
            )

    @staticmethod
    def _validate_endpoint(ip, port):
        try:
            address = ipaddress.ip_address(ip)
        except (ValueError, TypeError):
            raise ValueError(f"Invalid IP address: {ip}")

        if not isinstance(address, ipaddress.IPv4Address):
            raise ValueError("Only IPv4 addresses are supported")

        if (
            not isinstance(port, int)
            or isinstance(port, bool)
            or not 1 <= port <= 65535
        ):
            raise ValueError("Port must be an integer between 1 and 65535")

        return str(address)

    @staticmethod
    def _normalize_key(scope, ip, port, protocol, discriminator):
        ScanCache._validate_scope(scope)

        ip = ScanCache._validate_endpoint(ip, port)

        if not isinstance(protocol, str):
            raise ValueError("Protocol must be a string")

        if not isinstance(discriminator, str):
            raise ValueError("Discriminator must be a string")

        protocol = protocol.strip().lower()
        discriminator = discriminator.strip()

        if scope == "tcp":
            if protocol or discriminator:
                raise ValueError(
                    "TCP cache keys cannot contain protocol or discriminator"
                )

        elif scope == "tls":
            if protocol:
                raise ValueError(
                    "TLS cache keys cannot contain a protocol"
                )

            if not discriminator:
                raise ValueError(
                    "TLS cache keys require an SNI discriminator"
                )

            if len(discriminator) > 253:
                raise ValueError("TLS SNI is too long")

        elif scope == "protocol":
            if protocol not in VALID_PROTOCOLS:
                raise ValueError(
                    f"Invalid proxy protocol: {protocol}"
                )

            if discriminator:
                raise ValueError(
                    "Protocol cache keys cannot contain a discriminator"
                )

        return ip, port, protocol, discriminator

    def is_blocked(
        self,
        scope,
        ip,
        port,
        protocol="",
        discriminator=""
    ):
        ip, port, protocol, discriminator = self._normalize_key(
            scope,
            ip,
            port,
            protocol,
            discriminator
        )

        now = int(time.time())

        with self.lock:
            self._ensure_open()

            row = self.connection.execute(
                """
                SELECT expires_at
                FROM failures
                WHERE scope = ?
                  AND ip = ?
                  AND port = ?
                  AND protocol = ?
                  AND discriminator = ?
                """,
                (
                    scope,
                    ip,
                    port,
                    protocol,
                    discriminator
                )
            ).fetchone()

            if row is None:
                return False

            if row[0] <= now:
                self.connection.execute(
                    """
                    DELETE FROM failures
                    WHERE scope = ?
                      AND ip = ?
                      AND port = ?
                      AND protocol = ?
                      AND discriminator = ?
                    """,
                    (
                        scope,
                        ip,
                        port,
                        protocol,
                        discriminator
                    )
                )
                return False

            return True

    def mark_failed(
        self,
        scope,
        ip,
        port,
        protocol="",
        discriminator="",
        reason=""
    ):
        ip, port, protocol, discriminator = self._normalize_key(
            scope,
            ip,
            port,
            protocol,
            discriminator
        )

        if not isinstance(reason, str):
            reason = str(reason)

        reason = reason.replace("\r", " ").replace("\n", " ")
        reason = reason[:MAX_REASON_LENGTH]

        now = int(time.time())
        expires_at = now + self.ttl_seconds

        with self.lock:
            self._ensure_open()

            self.connection.execute(
                """
                INSERT INTO failures (
                    scope,
                    ip,
                    port,
                    protocol,
                    discriminator,
                    failed_at,
                    expires_at,
                    reason
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (
                    scope,
                    ip,
                    port,
                    protocol,
                    discriminator
                )
                DO UPDATE SET
                    failed_at = excluded.failed_at,
                    expires_at = excluded.expires_at,
                    reason = excluded.reason
                """,
                (
                    scope,
                    ip,
                    port,
                    protocol,
                    discriminator,
                    now,
                    expires_at,
                    reason
                )
            )

            self.operations_since_cleanup += 1

            if self.operations_since_cleanup >= CLEANUP_INTERVAL:
                self.cleanup()
                self.operations_since_cleanup = 0

    def cleanup(self):
        now = int(time.time())

        with self.lock:
            self._ensure_open()

            cursor = self.connection.execute(
                "DELETE FROM failures WHERE expires_at <= ?",
                (now,)
            )

            expired_removed = cursor.rowcount

            count = self.connection.execute(
                "SELECT COUNT(*) FROM failures"
            ).fetchone()[0]

            excess = count - self.max_entries
            capacity_removed = 0

            if excess > 0:
                cursor = self.connection.execute(
                    """
                    DELETE FROM failures
                    WHERE rowid IN (
                        SELECT rowid
                        FROM failures
                        ORDER BY failed_at ASC
                        LIMIT ?
                    )
                    """,
                    (excess,)
                )

                capacity_removed = cursor.rowcount

            return {
                "expired_removed": expired_removed,
                "capacity_removed": capacity_removed,
                "entries": max(0, count - capacity_removed)
            }

    def stats(self):
        with self.lock:
            self._ensure_open()

            rows = self.connection.execute(
                """
                SELECT scope, COUNT(*)
                FROM failures
                GROUP BY scope
                """
            ).fetchall()

            counts = {
                scope: count
                for scope, count in rows
            }

            entries = sum(counts.values())

            return {
                "entries": entries,
                "tcp": counts.get("tcp", 0),
                "tls": counts.get("tls", 0),
                "protocol": counts.get("protocol", 0),
                "ttl_days": self.ttl_days,
                "max_entries": self.max_entries,
                "path": str(self.path)
            }

    def close(self):
        with self.lock:
            if self.closed:
                return

            try:
                self.connection.execute("PRAGMA optimize")
            finally:
                self.connection.close()
                self.closed = True

    def __enter__(self):
        self._ensure_open()
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()
