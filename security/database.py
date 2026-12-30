
import os
import json
import sqlite3

from contextlib import contextmanager


DATABASE_FILE = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "netshield.db"
)


def is_postgres():
    return bool(os.environ.get("DATABASE_URL"))


def get_connection():
    """Connect to PostgreSQL or the local SQLite database."""

    if is_postgres():
        import psycopg
        from psycopg.rows import dict_row

        database_url = os.environ["DATABASE_URL"]

        return psycopg.connect(
            database_url,
            row_factory=dict_row,
            connect_timeout=10
        )

    connection = sqlite3.connect(DATABASE_FILE)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")

    return connection


@contextmanager
def get_cursor(connection):
    """Create and safely close a database cursor."""

    cursor = connection.cursor()

    try:
        yield cursor
    finally:
        cursor.close()


def execute(query, params=()):
    """Execute a query and return its results."""

    with get_connection() as connection:
        with get_cursor(connection) as cursor:

            if is_postgres():
                query = query.replace("?", "%s")

            cursor.execute(query, params)

            if cursor.description:
                return cursor.fetchall()

            return []


def init_db():
    """Create required database tables."""

    with get_connection() as connection:
        with get_cursor(connection) as cursor:

            if is_postgres():

                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS users (
                        id BIGSERIAL PRIMARY KEY,
                        username TEXT NOT NULL,
                        email TEXT UNIQUE NOT NULL,
                        password_hash TEXT NOT NULL,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                """)

                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS verified_targets (
                        id BIGSERIAL PRIMARY KEY,
                        user_id BIGINT NOT NULL REFERENCES users(id)
                            ON DELETE CASCADE,
                        target TEXT NOT NULL,
                        verification_method TEXT NOT NULL,
                        verified_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        UNIQUE(user_id, target)
                    )
                """)

                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS scans (
                        id BIGSERIAL PRIMARY KEY,
                        user_id BIGINT REFERENCES users(id)
                            ON DELETE CASCADE,
                        target TEXT NOT NULL,
                        host_status TEXT,
                        scan_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        open_ports TEXT,
                        ports_data TEXT,
                        findings_data TEXT
                    )
                """)

            else:

                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS users (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        username TEXT NOT NULL,
                        email TEXT UNIQUE NOT NULL,
                        password_hash TEXT NOT NULL,
                        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                    )
                """)

                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS verified_targets (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        user_id INTEGER NOT NULL REFERENCES users(id)
                            ON DELETE CASCADE,
                        target TEXT NOT NULL,
                        verification_method TEXT NOT NULL,
                        verified_at TEXT DEFAULT CURRENT_TIMESTAMP,
                        UNIQUE(user_id, target)
                    )
                """)

                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS scans (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        target TEXT NOT NULL,
                        host_status TEXT,
                        open_ports TEXT,
                        scan_date TEXT,
                        ports_data TEXT,
                        findings_data TEXT,
                        user_id INTEGER REFERENCES users(id)
                            ON DELETE CASCADE
                    )
                """)

                columns = [
                    row["name"]
                    for row in cursor.execute(
                        "PRAGMA table_info(users)"
                    ).fetchall()
                ]

                if "username" not in columns:
                    cursor.execute(
                        "ALTER TABLE users ADD COLUMN username TEXT"
                    )

                    cursor.execute("""
                        UPDATE users
                        SET username = substr(
                            email, 1, instr(email, '@') - 1
                        )
                        WHERE username IS NULL
                    """)

                scan_columns = [
                    row["name"]
                    for row in cursor.execute(
                        "PRAGMA table_info(scans)"
                    ).fetchall()
                ]

                if "user_id" not in scan_columns:
                    cursor.execute(
                        "ALTER TABLE scans ADD COLUMN user_id INTEGER"
                    )

                if "ports_data" not in scan_columns:
                    cursor.execute(
                        "ALTER TABLE scans ADD COLUMN ports_data TEXT"
                    )

                if "findings_data" not in scan_columns:
                    cursor.execute(
                        "ALTER TABLE scans ADD COLUMN findings_data TEXT"
                    )

            cursor.execute("""
                CREATE INDEX IF NOT EXISTS idx_scans_user
                ON scans(user_id)
            """)


def register_user(username, email, password_hash):
    """Register a user and return the generated ID."""

    with get_connection() as connection:
        with get_cursor(connection) as cursor:

            if is_postgres():
                cursor.execute("""
                    INSERT INTO users
                    (username, email, password_hash, created_at)
                    VALUES (%s, %s, %s, CURRENT_TIMESTAMP)
                    RETURNING id
                """, (username, email, password_hash))

                return cursor.fetchone()["id"]

            cursor.execute("""
                INSERT INTO users
                (username, email, password_hash, created_at)
                VALUES (?, ?, ?, CURRENT_TIMESTAMP)
            """, (username, email, password_hash))

            return cursor.lastrowid


def get_user_by_email(email):
    rows = execute(
        "SELECT * FROM users WHERE email = ?",
        (email,)
    )

    return rows[0] if rows else None


def get_user_by_id(user_id):
    rows = execute(
        "SELECT * FROM users WHERE id = ?",
        (user_id,)
    )

    return rows[0] if rows else None


def add_verified_target(user_id, target, verification_method):
    with get_connection() as connection:
        with get_cursor(connection) as cursor:

            if is_postgres():
                cursor.execute("""
                    INSERT INTO verified_targets
                    (user_id, target, verification_method)
                    VALUES (%s, %s, %s)
                    ON CONFLICT(user_id, target) DO NOTHING
                """, (user_id, target, verification_method))

            else:
                cursor.execute("""
                    INSERT OR IGNORE INTO verified_targets
                    (user_id, target, verification_method)
                    VALUES (?, ?, ?)
                """, (user_id, target, verification_method))


def get_verified_target(user_id, target):
    rows = execute("""
        SELECT * FROM verified_targets
        WHERE user_id = ? AND target = ?
    """, (user_id, target))

    return rows[0] if rows else None


def get_verified_targets(user_id):
    return execute("""
        SELECT * FROM verified_targets
        WHERE user_id = ?
        ORDER BY verified_at DESC
    """, (user_id,))


def save_scan(scan_result, findings, user_id):
    """Save scan information and findings."""

    ports_json = json.dumps(scan_result.get("ports", []))

    open_ports_json = json.dumps(
        scan_result.get("open_ports", [])
    )

    findings_json = json.dumps(findings)

    with get_connection() as connection:
        with get_cursor(connection) as cursor:

            if is_postgres():
                cursor.execute("""
                    INSERT INTO scans (
                        user_id, target, host_status, scan_date,
                        open_ports, ports_data, findings_data
                    )
                    VALUES (
                        %s, %s, %s,
                        COALESCE(%s, CURRENT_TIMESTAMP),
                        %s, %s, %s
                    )
                    RETURNING id
                """, (
                    user_id,
                    scan_result.get("target", ""),
                    scan_result.get("host_status", "Unknown"),
                    scan_result.get("scan_date"),
                    open_ports_json,
                    ports_json,
                    findings_json
                ))

                return cursor.fetchone()["id"]

            cursor.execute("""
                INSERT INTO scans (
                    user_id, target, host_status, scan_date,
                    open_ports, ports_data, findings_data
                )
                VALUES (
                    ?, ?, ?,
                    COALESCE(?, CURRENT_TIMESTAMP),
                    ?, ?, ?
                )
            """, (
                user_id,
                scan_result.get("target", ""),
                scan_result.get("host_status", "Unknown"),
                scan_result.get("scan_date"),
                open_ports_json,
                ports_json,
                findings_json
            ))

            return cursor.lastrowid


def get_scan_history(user_id, limit=100):
    return execute("""
        SELECT *
        FROM scans
        WHERE user_id = ?
        ORDER BY scan_date DESC
        LIMIT ?
    """, (user_id, limit))


def get_scan_by_id(scan_id, user_id):
    rows = execute("""
        SELECT *
        FROM scans
        WHERE id = ? AND user_id = ?
    """, (scan_id, user_id))

    return rows[0] if rows else None
