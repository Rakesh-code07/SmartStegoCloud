"""MySQL database connection pool and query helpers for SmartStego Cloud."""

from __future__ import annotations

from contextlib import contextmanager
from typing import Any, Iterator

import mysql.connector
from mysql.connector import pooling

from config import Config

_pool: pooling.MySQLConnectionPool | None = None


def _get_pool() -> pooling.MySQLConnectionPool:
    global _pool
    if _pool is None:
        _pool = pooling.MySQLConnectionPool(
            pool_name="smartstego_pool",
            pool_size=12,
            pool_reset_session=True,
            host=Config.MYSQL_HOST,
            port=Config.MYSQL_PORT,
            user=Config.MYSQL_USER,
            password=Config.MYSQL_PASSWORD,
            database=Config.MYSQL_DATABASE,
            charset="utf8mb4",
            collation="utf8mb4_unicode_ci",
            autocommit=False,
        )
    return _pool


def reset_pool() -> None:
    global _pool
    _pool = None


def init_db(schema_path: str | None = None) -> None:
    """Create database if missing and apply schema.sql idempotently."""
    bootstrap_conn = mysql.connector.connect(
        host=Config.MYSQL_HOST,
        port=Config.MYSQL_PORT,
        user=Config.MYSQL_USER,
        password=Config.MYSQL_PASSWORD,
        charset="utf8mb4",
    )
    try:
        cursor = bootstrap_conn.cursor()
        cursor.execute(
            f"CREATE DATABASE IF NOT EXISTS `{Config.MYSQL_DATABASE}` "
            "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
        )
        bootstrap_conn.commit()
        cursor.close()
    finally:
        bootstrap_conn.close()

    sql_file = schema_path or str(Config.BASE_DIR / "schema.sql")
    with open(sql_file, "r", encoding="utf-8") as fh:
        raw_sql = fh.read()

    # Strip single-line comments and execute each DDL statement
    cleaned_lines = [
        line for line in raw_sql.splitlines() if not line.strip().startswith("--")
    ]
    statements = [stmt.strip() for stmt in "\n".join(cleaned_lines).split(";") if stmt.strip()]

    with get_db() as conn:
        cur = conn.cursor()
        for stmt in statements:
            cur.execute(stmt)
        conn.commit()
        cur.close()


@contextmanager
def get_db() -> Iterator[mysql.connector.MySQLConnection]:
    """Yield a pooled MySQL connection and close it on exit."""
    conn = _get_pool().get_connection()
    try:
        yield conn
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def query_one(sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
    with get_db() as conn:
        cur = conn.cursor(dictionary=True)
        try:
            cur.execute(sql, params)
            row = cur.fetchone()
            return row
        finally:
            cur.close()


def query_all(sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    with get_db() as conn:
        cur = conn.cursor(dictionary=True)
        try:
            cur.execute(sql, params)
            rows = cur.fetchall()
            return rows
        finally:
            cur.close()


def execute(sql: str, params: tuple[Any, ...] = ()) -> int:
    with get_db() as conn:
        cur = conn.cursor()
        try:
            cur.execute(sql, params)
            conn.commit()
            return cur.lastrowid
        finally:
            cur.close()


def execute_many(sql: str, params_list: list[tuple[Any, ...]]) -> int:
    if not params_list:
        return 0
    with get_db() as conn:
        cur = conn.cursor()
        try:
            cur.executemany(sql, params_list)
            conn.commit()
            return cur.rowcount
        finally:
            cur.close()
