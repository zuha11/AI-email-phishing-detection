import argparse
import os
import sqlite3
from datetime import datetime
from pathlib import Path

import psycopg
from psycopg import sql
from dotenv import load_dotenv

BASE = Path(__file__).resolve().parent.parent

SOURCES = [
    (
        BASE / "auth_users.sqlite3",
        [
            "users",
            "passkey_credentials",
            "password_reset_tokens",
            "threat_scan_history",
            "threat_scan_history_by_user",
            "user_classification_corrections",
            "user_classification_feedback",
            "user_classification_folder_overrides",
            "user_threat_scan_history",
        ],
    ),
    (
        BASE / "gmail_oauth_tokens.sqlite3",
        [
            "gmail_oauth_tokens",
            "gmail_oauth_pkce",
            "gmail_watch_state",
            "gmail_inbox_metadata_cache",
            "gmail_email_body_cache",
            "gmail_body_fetch_jobs",
        ],
    ),
    (
        BASE / "smartmail_mail.sqlite3",
        ["mail_drafts"],
    ),
    (
        BASE.parent / "AI-email-phishing-detection-restored"
        / "poc4_category_cache.sqlite3",
        ["poc4_category_cache"],
    ),
]

VERSION = "sqlite_import_001"

IDENTITY_COLUMNS = {
    "users": "user_id",
    "passkey_credentials": "id",
    "password_reset_tokens": "id",
    "user_classification_feedback": "id",
}


def stop(message):
    raise RuntimeError(message)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()

    load_dotenv(BASE / ".env", override=False)
    database_url = os.getenv("DATABASE_URL", "").strip()

    if not database_url:
        stop("DATABASE_URL is not configured.")

    source_data = {}

    # Read and validate all source databases first.
    for path, tables in SOURCES:
        if not path.is_file():
            stop(f"Source database not found: {path.name}")

        uri = path.resolve().as_uri() + "?mode=ro"

        with sqlite3.connect(uri, uri=True) as source:
            integrity = source.execute(
                "PRAGMA integrity_check"
            ).fetchone()[0]

            if integrity != "ok":
                stop(f"SQLite integrity check failed: {path.name}")

            available = {
                row[0]
                for row in source.execute("""
                    SELECT name FROM sqlite_master
                    WHERE type='table'
                """).fetchall()
            }

            for table in tables:
                if table not in available:
                    stop(f"Missing source table: {table}")

                quoted = table.replace('"', '""')
                columns = [
                    row[1]
                    for row in source.execute(
                        f'PRAGMA table_info("{quoted}")'
                    ).fetchall()
                ]

                rows = source.execute(
                    f'SELECT * FROM "{quoted}"'
                ).fetchall()

                source_data[table] = (columns, rows)

                print(f"SOURCE {table}: {len(rows)} rows")

    with psycopg.connect(database_url, connect_timeout=15) as conn:
        with conn.cursor() as cur:

            cur.execute("""
                CREATE TABLE IF NOT EXISTS data_migrations (
                    version TEXT PRIMARY KEY,
                    applied_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
            """)

            cur.execute(
                "SELECT version FROM data_migrations WHERE version=%s",
                (VERSION,)
            )

            if cur.fetchone():
                stop("Data migration already recorded. Stopping.")

            # Refuse to mix imported data with existing application records.
            for _, tables in SOURCES:
                for table in tables:
                    cur.execute(
                        sql.SQL("SELECT COUNT(*) FROM {}").format(
                            sql.Identifier(table)
                        )
                    )

                    count = cur.fetchone()[0]

                    if count != 0:
                        stop(
                            f"Destination table {table} already "
                            f"contains {count} rows. Nothing imported."
                        )

            # Verify columns and discover PostgreSQL types.
            target_types = {}

            for table, (columns, rows) in source_data.items():
                cur.execute("""
                    SELECT column_name, data_type
                    FROM information_schema.columns
                    WHERE table_schema='public' AND table_name=%s
                """, (table,))

                target = dict(cur.fetchall())

                if set(columns) != set(target):
                    stop(f"Column mismatch detected in {table}.")

                target_types[table] = target

            total = 0

            # Transfer in the predefined foreign-key-safe order.
            for _, tables in SOURCES:
                for table in tables:
                    columns, rows = source_data[table]
                    types = target_types[table]

                    prepared = []

                    for row in rows:
                        values = list(row)

                        for index, column in enumerate(columns):
                            value = values[index]

                            if value is None:
                                continue

                            if (
                                table == "users"
                                and column == "two_factor_enabled"
                            ):
                                values[index] = bool(value)

                            elif (
                                types[column] == "timestamp without time zone"
                                and isinstance(value, str)
                            ):
                                try:
                                    parsed = datetime.fromisoformat(
                                        value.replace("Z", "+00:00")
                                    )

                                    if parsed.tzinfo is not None:
                                        parsed = parsed.replace(tzinfo=None)

                                    values[index] = parsed
                                except ValueError:
                                    stop(
                                        f"Invalid timestamp in "
                                        f"{table}.{column}. Nothing committed."
                                    )

                        prepared.append(tuple(values))

                    if prepared:
                        query = sql.SQL(
                            "INSERT INTO {} ({}) VALUES ({})"
                        ).format(
                            sql.Identifier(table),
                            sql.SQL(", ").join(
                                sql.Identifier(c) for c in columns
                            ),
                            sql.SQL(", ").join(
                                sql.Placeholder() for _ in columns
                            ),
                        )

                        cur.executemany(query, prepared)

                    print(f"TRANSFERRED {table}: {len(prepared)} rows")
                    total += len(prepared)

            if args.apply:
                # Synchronize identity sequences after preserving original IDs.
                for table, column in IDENTITY_COLUMNS.items():
                    cur.execute(
                        sql.SQL("""
                            SELECT setval(
                                pg_get_serial_sequence(%s, %s),
                                COALESCE(MAX({}), 1),
                                MAX({}) IS NOT NULL
                            )
                            FROM {}
                        """).format(
                            sql.Identifier(column),
                            sql.Identifier(column),
                            sql.Identifier(table),
                        ),
                        (f"public.{table}", column),
                    )


            cur.execute(
                "INSERT INTO data_migrations(version) VALUES (%s)",
                (VERSION,)
            )

            if args.apply:
                conn.commit()
                print("\nDATA MIGRATION: COMMITTED")
            else:
                conn.rollback()
                print("\nDRY RUN: PASSED")
                print("All imported rows and migration records rolled back.")

            print("TOTAL SOURCE ROWS:", total)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("\nSTOPPED:", str(exc).splitlines()[0])
        raise SystemExit(1)
