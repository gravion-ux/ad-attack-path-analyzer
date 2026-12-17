# AD Attack-Path Analyzer

**BloodHound-style Active Directory attack-path analysis in pure Python — shortest path to Domain Admins, Kerberoastable and AS-REP-roastable accounts, dangerous ACLs.**

A BloodHound-style Active Directory attack-path analyzer in pure Python
(standard library only, fully offline). It reads an AD graph from a local
JSON file and shows how ordinary accounts can reach **Domain Admins**
through group memberships and ACL abuse — the same graph reasoning
defenders use to find and cut privilege-escalation paths before an
attacker walks them.

> For authorized security assessment and defence only. This tool never
> contacts a domain controller; it analyses a JSON snapshot you supply.

**Author:** Priyanshu Kumar Thakur · **License:** MIT

## What it reports

1. **Shortest attack path to Domain Admins** — breadth-first search from
   one user (`--from USER`) or every user, printing each hop with its
   edge type (`MemberOf`, `AdminTo`, `GenericAll`, `WriteDacl`,
   `GenericWrite`, `Owns`, `ForceChangePassword`, `AddMember`).
2. **Kerberoastable accounts** — enabled users with a Service Principal
   Name (SPN) set.
3. **AS-REP roastable accounts** — enabled users with Kerberos
   pre-authentication disabled.
4. **Dangerous ACLs** — non-admin principals holding `GenericAll`,
   `WriteDacl` or `Owns` over a privileged object (a privileged group
   or an admin user).
5. **Summary counts** — users/groups/computers/edges, roastable totals,
   dangerous ACLs, and how many users have a path to Domain Admins.

## Attack background

### Attack paths (graph abuse)
In AD, privilege is rarely a single permission — it is a *chain*.
A helpdesk user may have `GenericAll` over a service account, that
account may sit in Backup Operators, and Backup Operators may hold
`WriteDacl` on Domain Admins. No single step looks like "domain admin",
yet the chain is a complete escalation path. Modelling principals and
relationships as a directed graph and running BFS from low-privilege
users to Domain Admins surfaces the shortest such chains, which is
exactly what defenders must break (remove the ACL, empty the group,
tier the account).

### Kerberoasting
Any authenticated domain user can request a Kerberos service ticket
(TGS) for an account that has an SPN. Part of that ticket is encrypted
with a key derived from the service account's password, so it can be
cracked offline at leisure — no further interaction with the DC, no
lockout risk. Service accounts with old, human-chosen passwords
(see `password_age_days` in the sample: 720 and 540 days) are prime
targets. Defence: long random (25+ character) or group Managed Service
Account (gMSA) passwords, AES-only encryption, and monitoring for
bulk TGS requests.

### AS-REP roasting
When Kerberos pre-authentication is disabled on an account
(`DONT_REQUIRE_PREAUTH`), anyone — even unauthenticated — can request
an Authentication Service Reply (AS-REP) for it. Part of that reply is
encrypted with the account's password-derived key and can likewise be
cracked offline. Defence: never disable pre-authentication; audit for
the flag and clear it wherever it appears.

### ACL abuse
Every AD object carries a security descriptor. Misconfigured entries
such as `GenericAll` (full control), `WriteDacl` (rewrite the
permissions, then grant yourself full control), `GenericWrite` (write
attributes — e.g. set an SPN to make an account kerberoastable, or add
a shadow credential), `Owns` (the owner can always rewrite the DACL),
`ForceChangePassword`, and `AddMember` (add yourself to a group) turn
low-privilege principals into the owners of privileged ones. This tool
flags the highest-impact subset — `GenericAll` / `WriteDacl` / `Owns`
held by non-admins over privileged objects — for immediate review.

## Usage

```bash
# Full report for every user
python3 ad_path_analyzer.py sample_ad.json

# Shortest path for one user (case-insensitive)
python3 ad_path_analyzer.py sample_ad.json --from alice

# Machine-readable report
python3 ad_path_analyzer.py sample_ad.json --json
python3 ad_path_analyzer.py sample_ad.json --from alice --json
```

Exit code is `0` on success and `2` for an unreadable input file or an
unknown `--from` user.

## Input format

```json
{
  "users": [
    {"name": "alice", "enabled": true, "is_admin": false,
     "kerberoastable": false, "asrep_roastable": false,
     "password_age_days": 45},
    {"name": "svc_sql", "enabled": true, "is_admin": false,
     "kerberoastable": true, "asrep_roastable": false,
     "password_age_days": 720, "spn": "MSSQLSvc/db01.corp.local:1433"}
  ],
  "groups": [
    {"name": "Domain Admins", "is_privileged": true},
    {"name": "Helpdesk", "is_privileged": false}
  ],
  "computers": [{"name": "WS01"}],
  "edges": [
    {"source": "alice", "target": "Helpdesk", "type": "MemberOf"}
  ]
}
```

The bundled `sample_ad.json` (9 users, 7 groups, 3 computers, 16 edges)
contains two multi-hop escalation chains, roastable service accounts, a
disabled roastable account (correctly excluded), and two dangerous ACLs.

## Sample output

```text
$ python3 ad_path_analyzer.py sample_ad.json
=== AD Attack-Path Analysis ===
Users: 9 (8 enabled, 1 admin) | Groups: 7 | Computers: 3 | Edges: 16
Users with a path to Domain Admins: 6/9

--- Shortest paths to Domain Admins ---
alice: alice -[MemberOf]-> Helpdesk -[GenericAll]-> svc_backup -[MemberOf]-> Backup Operators -[WriteDacl]-> Domain Admins  [4 hop(s)]
bob: no path  [no path]
carol: carol -[AddMember]-> IT Support -[GenericWrite]-> svc_sql -[ForceChangePassword]-> admin_priyanshu -[MemberOf]-> Domain Admins  [4 hop(s)]
dave: no path  [no path]
eve: eve -[Owns]-> Domain Admins  [1 hop(s)]
svc_sql: svc_sql -[ForceChangePassword]-> admin_priyanshu -[MemberOf]-> Domain Admins  [2 hop(s)]
svc_backup: svc_backup -[MemberOf]-> Backup Operators -[WriteDacl]-> Domain Admins  [2 hop(s)]
svc_web: no path  [no path]
admin_priyanshu: admin_priyanshu -[MemberOf]-> Domain Admins  [1 hop(s)]

--- Kerberoastable accounts (SPN set, enabled) ---
svc_sql: SPN=MSSQLSvc/db01.corp.local:1433 password_age_days=720
svc_backup: SPN=backup/backup01.corp.local password_age_days=540
svc_web: SPN=HTTP/web01.corp.local password_age_days=90

--- AS-REP roastable accounts (no pre-auth, enabled) ---
bob: password_age_days=210
eve: password_age_days=120

--- Dangerous ACLs (non-admin -> privileged object) ---
Backup Operators -[WriteDacl]-> Domain Admins
eve -[Owns]-> Domain Admins
```

Reading it: `alice` and `carol` look like ordinary users, yet each is
four hops from Domain Admins; `eve` owns the Domain Admins group
outright. Cutting any single edge in a chain breaks that path.

## Tests

```bash
python3 -m unittest discover -v
```

16 unit tests cover BFS shortest paths and edge types, no-path users,
roastable detection (including disabled-account exclusion), dangerous
ACL filtering, summary counts, JSON output, and CLI error handling.
CI (`.github/workflows/ci.yml`) runs the suite on Python 3.12.

## Who is this for

AD auditors and red teamers who want attack-path answers from a graph snapshot without standing up a full BloodHound stack.

**Keywords:** Active Directory attack path, BloodHound alternative, Kerberoasting, AS-REP roasting, dangerous ACL, Domain Admin path, AD privilege escalation.

Built by Priyanshu Kumar Thakur — https://gravion-ux.github.io/portfolio/

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 Priyanshu Kumar Thakur.
