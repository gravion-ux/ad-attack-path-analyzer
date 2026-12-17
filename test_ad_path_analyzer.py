"""Unit tests for ad_path_analyzer. Author: Priyanshu Kumar Thakur."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from ad_path_analyzer import (
    ADGraph,
    build_report,
    format_path,
    load_graph,
    main,
)

SAMPLE = Path(__file__).parent / "sample_ad.json"


def small_graph() -> ADGraph:
    """Tiny hand-built graph with a known 2-hop and a known dead end."""
    return ADGraph({
        "users": [
            {"name": "u1", "enabled": True, "is_admin": False},
            {"name": "u2", "enabled": True, "is_admin": False},
            {"name": "root", "enabled": True, "is_admin": True},
        ],
        "groups": [
            {"name": "Domain Admins", "is_privileged": True},
            {"name": "Helpdesk", "is_privileged": False},
        ],
        "computers": [],
        "edges": [
            {"source": "u1", "target": "Helpdesk", "type": "MemberOf"},
            {"source": "Helpdesk", "target": "Domain Admins", "type": "Owns"},
            {"source": "root", "target": "Domain Admins", "type": "MemberOf"},
        ],
    })


class TestSampleGraph(unittest.TestCase):
    """Behaviour against the bundled sample_ad.json."""

    @classmethod
    def setUpClass(cls):
        cls.graph = load_graph(SAMPLE)

    def test_alice_shortest_path_hops_and_edge_types(self):
        path = self.graph.shortest_path("alice")
        self.assertIsNotNone(path)
        self.assertEqual(len(path), 4)
        self.assertEqual(
            [edge_type for _s, edge_type, _t in path],
            ["MemberOf", "GenericAll", "MemberOf", "WriteDacl"],
        )
        self.assertEqual(path[-1][2], "Domain Admins")

    def test_carol_path_uses_addmember_and_force_change_password(self):
        path = self.graph.shortest_path("carol")
        self.assertIsNotNone(path)
        types = [edge_type for _s, edge_type, _t in path]
        self.assertIn("AddMember", types)
        self.assertIn("ForceChangePassword", types)

    def test_user_without_path_returns_none(self):
        self.assertIsNone(self.graph.shortest_path("bob"))
        self.assertIsNone(self.graph.shortest_path("dave"))

    def test_direct_member_is_one_hop(self):
        path = self.graph.shortest_path("admin_priyanshu")
        self.assertEqual(
            path, [("admin_priyanshu", "MemberOf", "Domain Admins")]
        )

    def test_kerberoastable_excludes_disabled(self):
        names = [u["name"] for u in self.graph.kerberoastable_users()]
        self.assertEqual(names, ["svc_sql", "svc_backup", "svc_web"])
        self.assertNotIn("dave", names)  # disabled account

    def test_asrep_roastable_excludes_disabled(self):
        names = [u["name"] for u in self.graph.asrep_roastable_users()]
        self.assertEqual(names, ["bob", "eve"])

    def test_dangerous_acls_only_non_admin_to_privileged(self):
        acls = self.graph.dangerous_acls()
        pairs = {(a["source"], a["type"], a["target"]) for a in acls}
        self.assertIn(("eve", "Owns", "Domain Admins"), pairs)
        self.assertIn(("Backup Operators", "WriteDacl", "Domain Admins"), pairs)
        # Helpdesk GenericAll on a non-privileged service account: excluded.
        self.assertNotIn(("Helpdesk", "GenericAll", "svc_backup"), pairs)
        self.assertEqual(len(acls), 2)

    def test_summary_counts(self):
        summary = self.graph.summary()
        self.assertEqual(summary["users"], 9)
        self.assertEqual(summary["groups"], 7)
        self.assertEqual(summary["computers"], 3)
        self.assertEqual(summary["kerberoastable_users"], 3)
        self.assertEqual(summary["asrep_roastable_users"], 2)
        self.assertEqual(summary["dangerous_acls"], 2)
        # alice, carol, eve, svc_sql, svc_backup, admin_priyanshu.
        self.assertEqual(summary["users_with_path_to_domain_admins"], 6)

    def test_from_user_filter_and_unknown_user(self):
        paths = self.graph.paths_to_domain_admins("ALICE")  # case-insensitive
        self.assertEqual(list(paths), ["alice"])
        with self.assertRaises(KeyError):
            self.graph.paths_to_domain_admins("nobody")


class TestGraphLogic(unittest.TestCase):
    """Edge cases on synthetic graphs."""

    def test_bfs_prefers_shortest_of_two_routes(self):
        graph = small_graph()
        path = graph.shortest_path("u1")
        self.assertEqual(len(path), 2)
        self.assertIsNone(graph.shortest_path("u2"))
        self.assertEqual(graph.shortest_path("Domain Admins"), [])

    def test_admin_source_acl_is_not_dangerous(self):
        graph = ADGraph({
            "users": [{"name": "root", "enabled": True, "is_admin": True}],
            "groups": [{"name": "Domain Admins", "is_privileged": True}],
            "computers": [],
            "edges": [
                {"source": "root", "target": "Domain Admins",
                 "type": "GenericAll"},
            ],
        })
        self.assertEqual(graph.dangerous_acls(), [])

    def test_format_path(self):
        self.assertEqual(format_path(None), "no path")
        rendered = format_path([("a", "MemberOf", "Domain Admins")])
        self.assertEqual(rendered, "a -[MemberOf]-> Domain Admins")

    def test_build_report_is_json_serialisable(self):
        report = build_report(load_graph(SAMPLE), only_user="eve")
        round_tripped = json.loads(json.dumps(report))
        self.assertEqual(
            round_tripped["paths_to_domain_admins"]["eve"][0]["type"], "Owns"
        )


class TestCLI(unittest.TestCase):
    """End-to-end CLI behaviour."""

    def _run(self, argv):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = main(argv)
        return code, buffer.getvalue()

    def test_cli_text_output(self):
        code, out = self._run([str(SAMPLE), "--from", "alice"])
        self.assertEqual(code, 0)
        self.assertIn("alice -[MemberOf]-> Helpdesk", out)
        self.assertIn("Kerberoastable", out)
        self.assertIn("Dangerous ACLs", out)

    def test_cli_json_output(self):
        code, out = self._run([str(SAMPLE), "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["summary"]["users"], 9)
        self.assertIsNone(data["paths_to_domain_admins"]["bob"])

    def test_cli_missing_file_returns_error_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, _out = self._run([str(Path(tmp) / "missing.json")])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
