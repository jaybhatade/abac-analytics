"""Run the analytics access demo with python -m abac."""

import argparse
import json
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

from .policy import Environment, Request
from .sample import CATALOG, PERSONAS, seed
from .store import AccessDenied, AnalyticsAccess, AuditLog


def show_access(access, persona, table, tenant, action="read", unmanaged_network=False) -> bool:
    subject = PERSONAS[persona]
    request = Request(action, table, tenant)
    environment = Environment(managed_network=not (subject.external or unmanaged_network))
    try:
        request_id, rows = access.access(subject, request, environment)
    except AccessDenied as error:
        print(error)
        return False
    print(json.dumps({"decision": "allow", "request_id": request_id, "rows": rows}, indent=2))
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description="Demonstrate attribute-based analytics access.")
    parser.add_argument("--audit-db", type=Path, default=Path("data/abac_audit.sqlite3"))
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("demo", help="run the three personas through sample requests")
    commands.add_parser("audit", help="show the 50 most recent policy decisions")
    query = commands.add_parser("query", help="evaluate one request and show any allowed rows")
    query.add_argument("persona", choices=PERSONAS)
    query.add_argument("table", help="sales_summary or finance_summary")
    query.add_argument("--tenant", help="requested tenant (defaults to the persona's tenant)")
    query.add_argument("--action", default="read")
    query.add_argument("--unmanaged-network", action="store_true")
    args = parser.parse_args()

    try:
        audit = AuditLog(args.audit_db)
        if args.command == "audit":
            for event in audit.recent():
                print(json.dumps(event))
            return 0

        with closing(sqlite3.connect(":memory:")) as data:
            seed(data)
            access = AnalyticsAccess(data, CATALOG, audit)
            if args.command == "query":
                tenant = PERSONAS[args.persona].tenant if args.tenant is None else args.tenant
                allowed = show_access(access, args.persona, args.table, tenant,
                                      args.action, args.unmanaged_network)
                return 0 if allowed else 1

            for persona, table, tenant, unmanaged in (
                ("maya", "sales_summary", "northstar", False),
                ("maya", "finance_summary", "northstar", False),
                ("ravi", "finance_summary", "northstar", False),
                ("ravi", "finance_summary", "northstar", True),
                ("jules", "sales_summary", "harbor", True),
                ("jules", "finance_summary", "harbor", True),
                ("jules", "sales_summary", "northstar", True),
            ):
                network = "unmanaged" if unmanaged else "managed"
                print(f"\n{persona} reads {tenant}/{table} from a {network} network")
                show_access(access, persona, table, tenant, unmanaged_network=unmanaged)
    except (OSError, sqlite3.Error):
        print("Analytics data or audit storage is unavailable.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
