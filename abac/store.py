"""Policy enforcement and durable audit logging for the analytics read path."""

import json
import sqlite3
from contextlib import closing
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Mapping
from uuid import uuid4

from .policy import POLICY_VERSION, Environment, Request, Resource, Subject, evaluate


@dataclass(frozen=True)
class Table:
    resource: Resource
    columns: str


class AccessDenied(PermissionError):
    def __init__(self, request_id: str):
        super().__init__(f"Access denied. Request ID {request_id}")


class AuditLog:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self._path = path
        with closing(sqlite3.connect(path)) as connection, connection:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS access_decisions (
                    sequence INTEGER PRIMARY KEY, event TEXT NOT NULL
                )
            """)

    def append(self, event: dict) -> None:
        with closing(sqlite3.connect(self._path)) as connection, connection:
            connection.execute(
                "INSERT INTO access_decisions (event) VALUES (?)", (json.dumps(event),)
            )

    def recent(self) -> list[dict]:
        with closing(sqlite3.connect(self._path)) as connection:
            return [json.loads(event) for (event,) in connection.execute(
                "SELECT event FROM access_decisions ORDER BY sequence DESC LIMIT 50"
            )]


class AnalyticsAccess:
    def __init__(self, data: sqlite3.Connection, catalog: Mapping[str, Table], audit: AuditLog):
        self._data = data
        self._catalog = dict(catalog)
        self._audit = audit

    def access(
        self, subject: Subject, request: Request, environment: Environment
    ) -> tuple[str, list[dict]]:
        table = self._catalog.get(request.table)
        resource = table.resource if table else None
        decision = evaluate(subject, resource, request, environment)
        request_id = uuid4().hex
        self._audit.append({
            "request_id": request_id,
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "policy_version": POLICY_VERSION,
            "subject": {
                "id": subject.id,
                "tenant": subject.tenant,
                "region": subject.region,
                "domains": sorted(subject.domains),
                "clearance": subject.clearance.name.lower(),
                "external": subject.external,
            },
            "request": asdict(request),
            "resource": {
                **asdict(resource), "classification": resource.classification.name.lower(),
            } if resource else None,
            "environment": asdict(environment),
            "decision": "allow" if decision.allowed else "deny",
            "reason": decision.reason,
        })
        if not decision.allowed or table is None:
            raise AccessDenied(request_id)

        # The catalog fixes both SQL identifiers. Bind scope values from the subject.
        cursor = self._data.execute(
            f"SELECT {table.columns} FROM {request.table} "
            "WHERE tenant_id = ? AND region = ? ORDER BY period",
            (subject.tenant, subject.region),
        )
        columns = [column[0] for column in cursor.description]
        return request_id, [dict(zip(columns, row)) for row in cursor]
