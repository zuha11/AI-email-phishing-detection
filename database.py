
import os
from dotenv import load_dotenv
import sqlite3
from pathlib import Path
from typing import Any

import psycopg
from psycopg.rows import dict_row


# =========================================================
# DATABASE CONFIGURATION
# =========================================================

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env", override=True)

DATABASE_URL = os.getenv("DATABASE_URL", "").strip()

AUTH_DB_PATH = os.getenv(
    "AUTH_DB_PATH",
    str(BASE_DIR / "auth_users.sqlite3"),
)

MAIL_DB_PATH = os.getenv(
    "MAIL_DB_PATH",
    str(BASE_DIR / "smartmail_mail.sqlite3"),
)


def using_postgres() -> bool:
    """Return True when a PostgreSQL database is configured."""
    return bool(DATABASE_URL)


# =========================================================
# CONNECTION WRAPPER
# =========================================================

class DatabaseConnection:
    """
    Provides a consistent connection interface for SQLite
    and PostgreSQL.

    Existing application code can continue using:

        with auth_connection() as conn:
            conn.execute(...)
    """

    def __init__(self, connection: Any, postgres: bool):
        self.connection = connection
        self.postgres = postgres
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        try:
            if exc_type is None:
                self.connection.commit()
            else:
                self.connection.rollback()
        finally:
            self.close()

        return False

    def _convert_sql(self, sql: str) -> str:
        """
        Convert SQLite-style ? placeholders to PostgreSQL
        %s placeholders.

        Application SQL should use parameter placeholders,
        never string formatting for user-provided values.
        """
        if self.postgres:
            return sql.replace("?", "%s")

        return sql

    def execute(self, sql: str, params=None):
        if self.closed:
            raise RuntimeError("Database connection is closed.")

        if params is None:
            params = ()

        converted_sql = self._convert_sql(sql)

        return self.connection.execute(converted_sql, params)

    def executemany(self, sql: str, params):
        if self.closed:
            raise RuntimeError("Database connection is closed.")

        converted_sql = self._convert_sql(sql)

        return self.connection.executemany(converted_sql, params)

    def cursor(self):
        if self.closed:
            raise RuntimeError("Database connection is closed.")

        return self.connection.cursor()

    def commit(self):
        self.connection.commit()

    def rollback(self):
        self.connection.rollback()

    def close(self):
        if not self.closed:
            self.connection.close()
            self.closed = True


# =========================================================
# CONNECTION FACTORY
# =========================================================

def get_connection(database: str = "auth") -> DatabaseConnection:
    """
    Open a connection to the configured database.

    Production:
        DATABASE_URL is configured -> PostgreSQL.

    Local development:
        DATABASE_URL is absent -> SQLite.
    """

    if using_postgres():

        postgres_url = DATABASE_URL

        if postgres_url.startswith("postgres://"):
            postgres_url = postgres_url.replace(
                "postgres://",
                "postgresql://",
                1,
            )

        connection = psycopg.connect(
            postgres_url,
            row_factory=dict_row,
            connect_timeout=15,
        )

        return DatabaseConnection(
            connection=connection,
            postgres=True,
        )

    if database == "mail":
        db_path = MAIL_DB_PATH
    else:
        db_path = AUTH_DB_PATH

    Path(db_path).parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    connection = sqlite3.connect(
        db_path,
        timeout=30,
    )

    connection.row_factory = sqlite3.Row

    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 30000")

    return DatabaseConnection(
        connection=connection,
        postgres=False,
    )


# =========================================================
# APPLICATION CONNECTION HELPERS
# =========================================================

def auth_connection() -> DatabaseConnection:
    """Connection used for authentication and user records."""
    return get_connection("auth")


def mail_connection() -> DatabaseConnection:
    """Connection used for drafts and mail-related records."""
    return get_connection("mail")


# =========================================================
# DATABASE STATUS
# =========================================================

def get_database_type() -> str:
    if using_postgres():
        return "postgresql"

    return "sqlite"


def test_database_connection() -> bool:
    """Check whether the configured database is reachable."""

    try:
        with get_connection("auth") as conn:
            conn.execute("SELECT 1")

        return True

    except Exception:
        return False


if __name__ == "__main__":
    print("DATABASE TYPE:", get_database_type())

    if test_database_connection():
        print("DATABASE CONNECTION: SUCCESS")
    else:
        print("DATABASE CONNECTION: FAILED")
