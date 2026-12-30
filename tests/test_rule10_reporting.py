# Copyright 2026 Zuhal Karadavut
# SPDX-License-Identifier: Apache-2.0

"""Regression tests for Rule 10's display operator and proof attribution."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from schema_gate import scan_sql_text

from sql_rewrite_scorecard.models import QueryFinding
from tests._helpers import fetch_rows, load_db, multi_rule_schema_conn, run_cli

JSON_KEYS = {
    "rule", "lean_theorem", "source", "statement_index", "line",
    "outer_column", "inner_column", "allowed", "reason", "query",
}


class Rule10ReportingTests(unittest.TestCase):
    def test_operator_and_theorem_for_all_decision_paths(self) -> None:
        conn = multi_rule_schema_conn()
        self.addCleanup(conn.close)
        for template, label, allowed, reason, equality_proof in (
            ("SELECT x FROM m WHERE x {op} x", "m.x", True, "NOT NULL", "rule10_sound_not_null"),
            ("SELECT note FROM m WHERE note {op} note", "m.note", False, "nullable", "rule10_unsound_nullable"),
            (
                "SELECT s.id FROM s LEFT JOIN m ON s.id = m.id WHERE m.x {op} m.x",
                "m.x", False, "outer join", "rule10_unsound_nullable",
            ),
            (
                "SELECT x FROM m WHERE ghost {op} ghost",
                "m.ghost", False, "missing column", "rule10_unsound_nullable",
            ),
        ):
            for op in ("=", ">=", "<="):
                query = template.format(op=op)
                with self.subTest(query=query):
                    findings = scan_sql_text(conn, query, rules="rule10")
                    self.assertEqual(len(findings), 1)
                    finding = findings[0]
                    self.assertEqual(finding.allowed, allowed)
                    self.assertIn(reason, finding.reason)
                    expected = f"{label} {op} {label}"
                    with self.subTest(field="display"):
                        self.assertEqual(finding.display_expression(), expected)
                    proof = equality_proof if op == "=" else ""
                    with self.subTest(field="theorem"):
                        self.assertEqual(finding.lean_theorem, proof)
                    payload = finding.to_dict()
                    self.assertEqual(set(payload), JSON_KEYS)
                    with self.subTest(field="JSON theorem"):
                        self.assertEqual(payload["lean_theorem"], proof)
                    self.assertEqual(payload["allowed"], allowed)
                    self.assertEqual(payload["query"], query)

    def test_legacy_positional_finding(self) -> None:
        old = QueryFinding("source", 1, 2, "m.x", "m.x", True, "ok", "SELECT 1", "rule10", "proof")
        self.assertEqual(old.display_expression(), "m.x = m.x")
        self.assertEqual(set(old.to_dict()), JSON_KEYS)
        count = QueryFinding("source", 1, 2, "m.x", "", True, "ok", "SELECT 1", "rule02")
        self.assertEqual(count.display_expression(), "COUNT(m.x)")

    def test_cli_and_summary_with_multiple_operators(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            schema = Path(tmp) / "schema.sql"
            schema.write_text("CREATE TABLE m (x INT NOT NULL, note INT);", encoding="utf-8")
            query = "SELECT x FROM m WHERE x = x AND note >= note AND x <= x"
            args = ["--schema", str(schema), "--query", query, "--rules", "rule10"]
            expected = {"m.x = m.x": "rule10_sound_not_null", "m.note >= m.note": "-", "m.x <= m.x": "-"}
            code, out, err = run_cli(args)
            self.assertEqual((code, err), (1, ""))
            for expression in expected:
                self.assertIn(f"({expression})", out)
            self.assertEqual(out.count("[rule10_sound_not_null]"), 1)
            self.assertNotIn("[rule10_unsound_nullable]", out)

            summary = Path(tmp) / "summary.md"
            code, out, err = run_cli(
                args + ["--json", "--github-step-summary"],
                env={"GITHUB_STEP_SUMMARY": str(summary)},
            )
            self.assertEqual((code, err), (1, ""))
            report = json.loads(out)
            self.assertEqual((report["checked_count"], report["blocked_count"]), (3, 1))
            self.assertEqual([item["lean_theorem"] for item in report["findings"]],
                             ["rule10_sound_not_null", "", ""])
            self.assertEqual([item["allowed"] for item in report["findings"]], [True, False, True])
            self.assertTrue(all(set(item) == JSON_KEYS for item in report["findings"]))
            lines = summary.read_text(encoding="utf-8").splitlines()
            for expression, theorem in expected.items():
                with self.subTest(expression=expression):
                    row = next((line for line in lines if f"`{expression}`" in line), "")
                    proof = f"`{theorem}`" if theorem != "-" else "-"
                    self.assertIn(f"| `rule10` | {proof} |", row)

    def test_case_when_and_having_self_equality(self) -> None:
        conn = multi_rule_schema_conn()
        self.addCleanup(conn.close)
        cases = (
            ("SELECT CASE WHEN x = x THEN 1 ELSE 0 END FROM m", "m.x", True),
            ("SELECT CASE WHEN note <> note THEN 1 ELSE 0 END FROM m", "m.note", False),
            ("SELECT x FROM m GROUP BY x HAVING x = x", "m.x", True),
            ("SELECT x FROM nullable_t GROUP BY x HAVING x = x", "nullable_t.x", False),
        )
        for query, label, allowed in cases:
            with self.subTest(query=query):
                findings = scan_sql_text(conn, query, rules="rule10")
                self.assertEqual(len(findings), 1)
                self.assertEqual(findings[0].outer_column, label)
                self.assertEqual(findings[0].allowed, allowed)
                self.assertEqual(findings[0].rule, "rule10")

    def test_where_is_not_null_allows_same_scope_nullable_and_outer_join(self) -> None:
        conn = load_db(
            [
                "CREATE TABLE a (id INT NOT NULL, x INT, y INT NOT NULL);",
                "CREATE TABLE b (id INT NOT NULL, x INT);",
                "INSERT INTO a VALUES (1, 10, 1), (2, NULL, 2);",
            ]
        )
        self.addCleanup(conn.close)

        allowed_cases = (
            ("SELECT id FROM a WHERE x = x AND x IS NOT NULL", "a.x", "rule10_sound_not_null", "TRUE"),
            ("SELECT id FROM a WHERE x IS NOT NULL AND x = x", "a.x", "rule10_sound_not_null", "TRUE"),
            ("SELECT id FROM a WHERE x = x AND (x IS NOT NULL)", "a.x", "rule10_sound_not_null", "TRUE"),
            ("SELECT a.id FROM a WHERE a.x = a.x AND a.x IS NOT NULL", "a.x", "rule10_sound_not_null", "TRUE"),
            ("SELECT t.id FROM a AS t WHERE t.x = t.x AND t.x IS NOT NULL", "t.x", "rule10_sound_not_null", "TRUE"),
            ("SELECT id FROM a WHERE x >= x AND x IS NOT NULL", "a.x", "", "TRUE"),
            ("SELECT id FROM a WHERE x <= x AND x IS NOT NULL", "a.x", "", "TRUE"),
            ("SELECT id FROM a WHERE x <> x AND x IS NOT NULL", "a.x", "", "FALSE"),
            ("SELECT id FROM a WHERE x != x AND x IS NOT NULL", "a.x", "", "FALSE"),
            (
                "SELECT a.id FROM a LEFT JOIN b ON a.id = b.id WHERE b.x = b.x AND b.x IS NOT NULL",
                "b.x",
                "rule10_sound_not_null",
                "TRUE",
            ),
        )
        for query, label, theorem, truth in allowed_cases:
            with self.subTest(query=query):
                findings = scan_sql_text(conn, query, rules="rule10")
                self.assertEqual(len(findings), 1)
                self.assertTrue(findings[0].allowed)
                self.assertEqual(findings[0].outer_column, label)
                self.assertEqual(findings[0].lean_theorem, theorem)
                self.assertIn("IS NOT NULL", findings[0].reason)
                self.assertIn(f"is always {truth}.", findings[0].reason)

        # Verify SQLite semantics for equality (TRUE) and inequality (FALSE) under WHERE x IS NOT NULL.
        self.assertEqual(
            fetch_rows(conn, "SELECT id FROM a WHERE x = x AND x IS NOT NULL"),
            fetch_rows(conn, "SELECT id FROM a WHERE x IS NOT NULL"),
        )
        self.assertEqual(
            fetch_rows(conn, "SELECT id FROM a WHERE x <> x AND x IS NOT NULL"),
            fetch_rows(conn, "SELECT id FROM a WHERE 0 AND x IS NOT NULL"),
        )

        # Also cover an outer-joined schema NOT NULL column filtered in WHERE.
        multi = multi_rule_schema_conn()
        self.addCleanup(multi.close)
        outer_where = scan_sql_text(
            multi,
            "SELECT s.id FROM s LEFT JOIN m ON s.id = m.id WHERE m.x = m.x AND m.x IS NOT NULL",
            rules="rule10",
        )
        self.assertEqual(len(outer_where), 1)
        self.assertTrue(outer_where[0].allowed)
        self.assertEqual(outer_where[0].lean_theorem, "rule10_sound_not_null")

    def test_where_is_not_null_does_not_allow_or_non_where_or_wrong_scope(self) -> None:
        conn = load_db(
            [
                "CREATE TABLE a (id INT NOT NULL, x INT, y INT NOT NULL);",
                "CREATE TABLE b (id INT NOT NULL, x INT);",
            ]
        )
        self.addCleanup(conn.close)

        blocked_cases = (
            # Unfiltered nullable column
            "SELECT id FROM a WHERE x = x",
            # OR branches
            "SELECT id FROM a WHERE x = x OR x IS NOT NULL",
            "SELECT id FROM a WHERE (x = x AND x IS NOT NULL) OR y = 1",
            # Non-WHERE clauses: HAVING, JOIN ... ON, CASE WHEN
            "SELECT x FROM a WHERE x IS NOT NULL GROUP BY x HAVING x = x",
            "SELECT a.id FROM a JOIN b ON b.x = b.x AND b.x IS NOT NULL",
            "SELECT a.id FROM a LEFT JOIN b ON a.id = b.id AND b.x = b.x AND b.x IS NOT NULL",
            "SELECT a.id FROM a LEFT JOIN b ON b.x = b.x WHERE b.x IS NOT NULL",
            "SELECT CASE WHEN x = x THEN 1 ELSE 0 END FROM a WHERE x IS NOT NULL",
            # Correlated subqueries and unrelated scopes
            "SELECT a.id FROM a WHERE a.x IS NOT NULL AND EXISTS (SELECT 1 FROM b WHERE a.x = a.x)",
            "SELECT a.id FROM a WHERE EXISTS (SELECT 1 FROM b WHERE a.x = a.x AND x IS NOT NULL)",
            "SELECT a.id FROM a WHERE EXISTS (SELECT 1 FROM b WHERE a.x = a.x AND a.x IS NOT NULL)",
            # Self-join wrong alias and ambiguous unqualified filter in multi-table join
            "SELECT a1.id FROM a AS a1 JOIN a AS a2 ON a1.id = a2.id WHERE a1.x = a1.x AND a2.x IS NOT NULL",
            "SELECT a.id FROM a JOIN b ON a.id = b.id WHERE a.x = a.x AND x IS NOT NULL",
            # Unfiltered outer-join nullable column
            "SELECT a.id FROM a LEFT JOIN b ON a.id = b.id WHERE b.x = b.x",
        )
        for query in blocked_cases:
            with self.subTest(query=query):
                findings = scan_sql_text(conn, query, rules="rule10")
                self.assertEqual(len(findings), 1)
                self.assertFalse(findings[0].allowed)
                self.assertEqual(findings[0].rule, "rule10")
                self.assertEqual(findings[0].lean_theorem, "rule10_unsound_nullable")

        # Self-inequality on a nullable column reports UNKNOWN instead of FALSE, not TRUE.
        neq_blocked = scan_sql_text(conn, "SELECT id FROM a WHERE x <> x", rules="rule10")
        self.assertEqual(len(neq_blocked), 1)
        self.assertFalse(neq_blocked[0].allowed)
        self.assertEqual(neq_blocked[0].lean_theorem, "")
        self.assertIn("instead of FALSE.", neq_blocked[0].reason)
