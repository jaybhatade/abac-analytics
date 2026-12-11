"""Synthetic tables and trusted demo identities."""

import sqlite3

from .policy import Classification, Resource, Subject
from .store import Table


PERSONAS = {
    "maya": Subject("maya", "northstar", "us", frozenset({"sales"}), Classification.INTERNAL, False),
    "ravi": Subject(
        "ravi", "northstar", "eu", frozenset({"sales", "finance"}), Classification.RESTRICTED, False
    ),
    "jules": Subject("jules", "harbor", "us", frozenset({"sales"}), Classification.INTERNAL, True),
}

CATALOG = {
    "sales_summary": Table(
        Resource("sales", Classification.INTERNAL, partner_shareable=True),
        "tenant_id, region, period, orders",
    ),
    "finance_summary": Table(
        Resource("finance", Classification.RESTRICTED, partner_shareable=False),
        "tenant_id, region, period, net_revenue_cents",
    ),
}


def seed(connection: sqlite3.Connection) -> None:
    connection.executescript("""
        CREATE TABLE sales_summary (
            tenant_id TEXT NOT NULL, region TEXT NOT NULL, period TEXT NOT NULL,
            orders INTEGER NOT NULL, PRIMARY KEY (tenant_id, region, period)
        );
        INSERT INTO sales_summary VALUES
            ('northstar', 'us', '2026-10', 120), ('northstar', 'us', '2026-11', 145),
            ('northstar', 'eu', '2026-11', 82), ('harbor', 'us', '2026-11', 55),
            ('harbor', 'eu', '2026-11', 34);

        CREATE TABLE finance_summary (
            tenant_id TEXT NOT NULL, region TEXT NOT NULL, period TEXT NOT NULL,
            net_revenue_cents INTEGER NOT NULL, PRIMARY KEY (tenant_id, region, period)
        );
        INSERT INTO finance_summary VALUES
            ('northstar', 'us', '2026-11', 8120000), ('northstar', 'eu', '2026-11', 4560000),
            ('harbor', 'us', '2026-11', 2750000);
        PRAGMA query_only = ON;
    """)
