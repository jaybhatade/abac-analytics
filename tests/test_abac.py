import sqlite3
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from abac.policy import Classification, Environment, Request
from abac.sample import CATALOG, PERSONAS, seed
from abac.store import AccessDenied, AnalyticsAccess, AuditLog


class AccessTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.audit_path = Path(directory.name) / "audit.sqlite3"
        self.audit = AuditLog(self.audit_path)
        self.data = sqlite3.connect(":memory:")
        self.addCleanup(self.data.close)
        seed(self.data)
        self.statements = []
        self.data.set_trace_callback(self.statements.append)
        self.access = AnalyticsAccess(self.data, CATALOG, self.audit)

    def test_three_personas_read_only_their_tenant_and_region(self):
        for persona, table, metric, expected in (
            ("maya", "sales_summary", "orders", [120, 145]),
            ("ravi", "finance_summary", "net_revenue_cents", [4560000]),
            ("jules", "sales_summary", "orders", [55]),
        ):
            with self.subTest(persona=persona):
                subject = PERSONAS[persona]
                request = Request("read", table, subject.tenant)
                request_id, rows = self.access.access(subject, request, Environment(not subject.external))
                self.assertEqual([row[metric] for row in rows], expected)
                self.assertEqual({(row["tenant_id"], row["region"]) for row in rows},
                                 {(subject.tenant, subject.region)})
                event = AuditLog(self.audit_path).recent()[0]
                self.assertEqual(event["request_id"], request_id)
                self.assertEqual(event["decision"], "allow")
                self.assertEqual(event["subject"]["id"], persona)
                self.assertEqual(event["request"]["table"], table)
                self.assertEqual(event["environment"]["managed_network"], not subject.external)
                self.assertIn("classification", event["resource"])
                self.assertIn("policy_version", event)
                self.assertTrue(event["timestamp_utc"].endswith("+00:00"))
                self.assertNotIn("rows", event)
        self.assertEqual(len(self.audit.recent()), 3)
        self.assertEqual(len(self.statements), 3)

    def test_denials_are_audited_without_running_sql(self):
        maya, ravi, jules = (PERSONAS[name] for name in ("maya", "ravi", "jules"))
        for subject, request, managed, reason in (
            (maya, Request("read", "finance_summary", "northstar"), True, "domain_not_granted"),
            (replace(ravi, clearance=Classification.INTERNAL),
             Request("read", "finance_summary", "northstar"), True, "insufficient_clearance"),
            (ravi, Request("read", "finance_summary", "northstar"), False, "managed_network_required"),
            (jules, Request("read", "finance_summary", "harbor"), False, "partner_access_disabled"),
            (jules, Request("read", "sales_summary", "northstar"), False, "tenant_mismatch"),
            (maya, Request("read", "sales_summary", "northstar' OR 1=1 --"), True, "tenant_mismatch"),
            (maya, Request("read", "sales_summary UNION SELECT 1", "northstar"), True, "unknown_table"),
            (maya, Request("write", "sales_summary", "northstar"), True, "unsupported_action"),
            (replace(maya, region=""), Request("read", "sales_summary", "northstar"), True, "missing_region"),
        ):
            with self.subTest(reason=reason):
                with self.assertRaises(AccessDenied) as error:
                    self.access.access(subject, request, Environment(managed))
                event = self.audit.recent()[0]
                self.assertIn(event["request_id"], str(error.exception))
                self.assertEqual(event["decision"], "deny")
                self.assertEqual(event["reason"], reason)
        self.assertEqual(self.statements, [])

    def test_audit_failure_blocks_data_reads(self):
        request = Request("read", "sales_summary", "northstar")
        with patch.object(self.audit, "append", side_effect=sqlite3.OperationalError("disk full")):
            with self.assertRaises(sqlite3.OperationalError):
                self.access.access(PERSONAS["maya"], request, Environment(True))
        self.assertEqual(self.statements, [])
