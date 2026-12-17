#!/usr/bin/env python3
"""BloodHound-style Active Directory attack-path analyzer (offline, stdlib only).

Reads a sample AD graph from JSON and reports:
  1. Shortest (BFS) attack path from a user -- or every user -- to the
     ``Domain Admins`` group, with the edge type of each hop.
  2. Kerberoastable accounts (SPN set) and AS-REP roastable accounts
     (Kerberos pre-authentication disabled).
  3. Dangerous ACLs: non-admin principals holding GenericAll, WriteDacl
     or Owns over a privileged object.
  4. Summary counts.

Input JSON shape::

    {
      "users":     [{"name": "alice", "enabled": true, "is_admin": false,
                     "kerberoastable": false, "asrep_roastable": false,
                     "password_age_days": 45, "spn": "HTTP/web01"}],
      "groups":    [{"name": "Domain Admins", "is_privileged": true}],
      "computers": [{"name": "WS01"}],
      "edges":     [{"source": "alice", "target": "Helpdesk",
                     "type": "MemberOf"}]
    }

Edge types understood (any string is accepted; these are the documented
set): MemberOf, AdminTo, GenericAll, WriteDacl, GenericWrite, Owns,
ForceChangePassword, AddMember.

This is a defensive / authorized-assessment analysis tool: it only reads
a local JSON file and never contacts a directory service.

Author: Priyanshu Kumar Thakur
License: MIT
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import deque
from pathlib import Path
from typing import Any

DOMAIN_ADMINS = "Domain Admins"

#: ACL edge types that effectively grant full control of the target object.
DANGEROUS_ACL_TYPES = frozenset({"GenericAll", "WriteDacl", "Owns"})

#: Well-known privileged group names, used when ``is_privileged`` is absent.
PRIVILEGED_GROUP_NAMES = frozenset({
    "domain admins",
    "enterprise admins",
    "schema admins",
    "domain controllers",
    "administrators",
    "account operators",
    "backup operators",
    "server operators",
})


class ADGraph:
    """An in-memory directed graph of AD principals and relationships."""

    def __init__(self, data: dict[str, Any]) -> None:
        """Build the graph from a parsed JSON dict.

        Args:
            data: Dict with optional ``users``, ``groups``, ``computers``
                and ``edges`` lists. Missing sections default to empty.
        """
        self.users: list[dict[str, Any]] = list(data.get("users", []))
        self.groups: list[dict[str, Any]] = list(data.get("groups", []))
        self.computers: list[dict[str, Any]] = list(data.get("computers", []))
        self.edges: list[dict[str, Any]] = list(data.get("edges", []))

        self._users_by_name = {u["name"]: u for u in self.users if "name" in u}
        self._groups_by_name = {g["name"]: g for g in self.groups if "name" in g}

        # Adjacency list: source -> [(target, edge_type), ...] in input order.
        self._adjacency: dict[str, list[tuple[str, str]]] = {}
        for edge in self.edges:
            source, target = edge.get("source"), edge.get("target")
            if source is None or target is None:
                continue
            self._adjacency.setdefault(source, []).append(
                (target, str(edge.get("type", "Unknown")))
            )

    # -- lookups ---------------------------------------------------------

    def user(self, name: str) -> dict[str, Any] | None:
        """Return the user record for ``name`` (exact match), or None."""
        return self._users_by_name.get(name)

    def find_user(self, name: str) -> dict[str, Any] | None:
        """Return a user by exact, then case-insensitive, name match."""
        if name in self._users_by_name:
            return self._users_by_name[name]
        lowered = name.lower()
        for candidate, record in self._users_by_name.items():
            if candidate.lower() == lowered:
                return record
        return None

    def is_privileged_object(self, name: str) -> bool:
        """True if ``name`` is a privileged group or an admin user."""
        group = self._groups_by_name.get(name)
        if group is not None:
            if "is_privileged" in group:
                return bool(group["is_privileged"])
            return name.lower() in PRIVILEGED_GROUP_NAMES
        user = self._users_by_name.get(name)
        if user is not None:
            return bool(user.get("is_admin"))
        return name.lower() in PRIVILEGED_GROUP_NAMES

    def is_admin_principal(self, name: str) -> bool:
        """True if principal ``name`` is already administrative/privileged."""
        user = self._users_by_name.get(name)
        if user is not None:
            return bool(user.get("is_admin"))
        if name in self._groups_by_name:
            return self.is_privileged_object(name)
        return False

    # -- attack paths ----------------------------------------------------

    def shortest_path(
        self, start: str, goal: str = DOMAIN_ADMINS
    ) -> list[tuple[str, str, str]] | None:
        """Breadth-first shortest directed path from ``start`` to ``goal``.

        Returns a list of ``(source, edge_type, target)`` hops, an empty
        list when ``start`` is already ``goal``, or ``None`` when no path
        exists. BFS guarantees the fewest hops.
        """
        if start == goal:
            return []
        visited = {start}
        queue: deque[tuple[str, list[tuple[str, str, str]]]] = deque(
            [(start, [])]
        )
        while queue:
            node, path = queue.popleft()
            for target, edge_type in self._adjacency.get(node, []):
                if target in visited:
                    continue
                new_path = path + [(node, edge_type, target)]
                if target == goal:
                    return new_path
                visited.add(target)
                queue.append((target, new_path))
        return None

    def paths_to_domain_admins(
        self, only_user: str | None = None
    ) -> dict[str, list[tuple[str, str, str]] | None]:
        """Shortest path to Domain Admins for one user, or for all users.

        Args:
            only_user: Restrict to this username (case-insensitive).
                Raises ``KeyError`` if the user is not in the graph.
        """
        if only_user is not None:
            record = self.find_user(only_user)
            if record is None:
                raise KeyError(f"user not found: {only_user}")
            names = [record["name"]]
        else:
            names = [u["name"] for u in self.users if "name" in u]
        return {name: self.shortest_path(name) for name in names}

    # -- roastable accounts ----------------------------------------------

    def kerberoastable_users(self) -> list[dict[str, Any]]:
        """Enabled users flagged kerberoastable (an SPN is set)."""
        return [
            u for u in self.users
            if u.get("kerberoastable") and u.get("enabled", True)
        ]

    def asrep_roastable_users(self) -> list[dict[str, Any]]:
        """Enabled users with Kerberos pre-authentication disabled."""
        return [
            u for u in self.users
            if u.get("asrep_roastable") and u.get("enabled", True)
        ]

    # -- dangerous ACLs ----------------------------------------------------

    def dangerous_acls(self) -> list[dict[str, str]]:
        """Non-admin principals with control ACLs over privileged objects.

        An edge counts when its type is GenericAll, WriteDacl or Owns,
        its target is privileged (privileged group or admin user), and
        its source is not itself an admin/privileged principal.
        """
        findings = []
        for edge in self.edges:
            source, target = edge.get("source"), edge.get("target")
            edge_type = str(edge.get("type", ""))
            if edge_type not in DANGEROUS_ACL_TYPES:
                continue
            if not source or not target:
                continue
            if self.is_admin_principal(source):
                continue
            if not self.is_privileged_object(target):
                continue
            findings.append(
                {"source": source, "type": edge_type, "target": target}
            )
        return findings

    # -- summary -----------------------------------------------------------

    def summary(self) -> dict[str, int]:
        """Headline counts for the graph and its findings."""
        paths = self.paths_to_domain_admins()
        return {
            "users": len(self.users),
            "groups": len(self.groups),
            "computers": len(self.computers),
            "edges": len(self.edges),
            "enabled_users": sum(
                1 for u in self.users if u.get("enabled", True)
            ),
            "admin_users": sum(1 for u in self.users if u.get("is_admin")),
            "kerberoastable_users": len(self.kerberoastable_users()),
            "asrep_roastable_users": len(self.asrep_roastable_users()),
            "dangerous_acls": len(self.dangerous_acls()),
            "users_with_path_to_domain_admins": sum(
                1 for path in paths.values() if path is not None
            ),
        }


def load_graph(path: str | Path) -> ADGraph:
    """Load an :class:`ADGraph` from a JSON file."""
    with open(path, encoding="utf-8") as handle:
        return ADGraph(json.load(handle))


def format_path(path: list[tuple[str, str, str]] | None) -> str:
    """Render a path as ``a -[MemberOf]-> b -[Owns]-> Domain Admins``."""
    if path is None:
        return "no path"
    if not path:
        return DOMAIN_ADMINS + " (already there)"
    parts = [path[0][0]]
    for _source, edge_type, target in path:
        parts.append(f"-[{edge_type}]-> {target}")
    return " ".join(parts)


def _roastable_record(user: dict[str, Any]) -> dict[str, Any]:
    """JSON-friendly view of a roastable account."""
    return {
        "name": user.get("name"),
        "spn": user.get("spn"),
        "password_age_days": user.get("password_age_days"),
        "is_admin": bool(user.get("is_admin")),
    }


def build_report(graph: ADGraph, only_user: str | None = None) -> dict[str, Any]:
    """Assemble the full analysis as a JSON-serialisable dict."""
    paths = graph.paths_to_domain_admins(only_user)
    return {
        "summary": graph.summary(),
        "paths_to_domain_admins": {
            name: (
                None
                if path is None
                else [
                    {"source": s, "type": t, "target": d}
                    for s, t, d in path
                ]
            )
            for name, path in paths.items()
        },
        "kerberoastable": [
            _roastable_record(u) for u in graph.kerberoastable_users()
        ],
        "asrep_roastable": [
            _roastable_record(u) for u in graph.asrep_roastable_users()
        ],
        "dangerous_acls": graph.dangerous_acls(),
    }


def print_report(graph: ADGraph, only_user: str | None = None) -> None:
    """Print the human-readable analysis report."""
    summary = graph.summary()
    print("=== AD Attack-Path Analysis ===")
    print(
        f"Users: {summary['users']} ({summary['enabled_users']} enabled, "
        f"{summary['admin_users']} admin) | Groups: {summary['groups']} | "
        f"Computers: {summary['computers']} | Edges: {summary['edges']}"
    )
    print(
        "Users with a path to Domain Admins: "
        f"{summary['users_with_path_to_domain_admins']}/{summary['users']}"
    )

    print("\n--- Shortest paths to Domain Admins ---")
    for name, path in graph.paths_to_domain_admins(only_user).items():
        hops = "no path" if path is None else f"{len(path)} hop(s)"
        print(f"{name}: {format_path(path)}  [{hops}]")

    print("\n--- Kerberoastable accounts (SPN set, enabled) ---")
    kerberoastable = graph.kerberoastable_users()
    if not kerberoastable:
        print("(none)")
    for user in kerberoastable:
        print(
            f"{user['name']}: SPN={user.get('spn', 'n/a')} "
            f"password_age_days={user.get('password_age_days', 'n/a')}"
        )

    print("\n--- AS-REP roastable accounts (no pre-auth, enabled) ---")
    asrep = graph.asrep_roastable_users()
    if not asrep:
        print("(none)")
    for user in asrep:
        print(
            f"{user['name']}: "
            f"password_age_days={user.get('password_age_days', 'n/a')}"
        )

    print("\n--- Dangerous ACLs (non-admin -> privileged object) ---")
    acls = graph.dangerous_acls()
    if not acls:
        print("(none)")
    for acl in acls:
        print(f"{acl['source']} -[{acl['type']}]-> {acl['target']}")


def main(argv: list[str] | None = None) -> int:
    """CLI entry point. Returns a process exit code."""
    parser = argparse.ArgumentParser(
        description=(
            "Offline BloodHound-style AD attack-path analyzer "
            "(by Priyanshu Kumar Thakur)."
        )
    )
    parser.add_argument("input", help="Path to the AD graph JSON file")
    parser.add_argument(
        "--from",
        dest="from_user",
        metavar="USER",
        default=None,
        help="Only show the attack path starting from this user",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit the report as JSON instead of text",
    )
    args = parser.parse_args(argv)

    try:
        graph = load_graph(args.input)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: cannot load {args.input}: {exc}", file=sys.stderr)
        return 2

    try:
        if args.json:
            print(json.dumps(build_report(graph, args.from_user), indent=2))
        else:
            print_report(graph, args.from_user)
    except KeyError as exc:
        print(f"error: {exc.args[0]}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
