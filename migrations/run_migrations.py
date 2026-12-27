import argparse
import os
from pathlib import Path

import psycopg
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
MIGRATION = BASE_DIR / "migrations" / "versions" / "001_initial_postgresql_schema.sql"
VERSION = "001_initial_postgresql_schema"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()

    load_dotenv(BASE_DIR / ".env", override=False)
    database_url = os.getenv("DATABASE_URL", "").strip()

    if not database_url:
        raise SystemExit("STOP: DATABASE_URL is not configured.")

    if not MIGRATION.is_file():
        raise SystemExit("STOP: Migration SQL file not found.")

    sql = MIGRATION.read_text(encoding="utf-8-sig").strip()
    if not sql:
        raise SystemExit("STOP: Migration SQL file is empty.")

    with psycopg.connect(database_url, connect_timeout=15) as conn:
        with conn.cursor() as cur:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version TEXT PRIMARY KEY,
                    applied_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
            """)

            cur.execute(
                "SELECT version FROM schema_migrations WHERE version = %s",
                (VERSION,)
            )

            if cur.fetchone():
                raise SystemExit("STOP: Migration already recorded. No schema changes made.")

            cur.execute(sql)

            if args.apply:
                cur.execute(
                    "INSERT INTO schema_migrations(version) VALUES (%s)",
                    (VERSION,)
                )
                print("MIGRATION: APPLIED")
            else:
                conn.rollback()
                print("DRY RUN: PASSED")
                print("All schema changes were rolled back.")

    if args.apply:
        print("Migration recorded successfully.")


if __name__ == "__main__":
    main()
