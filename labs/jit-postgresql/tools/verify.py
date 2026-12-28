#!/usr/bin/env python3
"""Independent check of a Bastion Labs evidence export.

Every lab requires at least two physical YubiKeys compatible with Bastion.

This script does not trust the lab runner. It uses only the Python standard
library, needs no AWS access and no network, and can run on any machine that
has the exported folder. Read it in full before relying on it.

    python3 -I tools/verify.py <export-dir> [--seed <words you choose>] [--spot-checks 8]

<export-dir> is the run's `export` folder (it contains `evidence/INDEX.json`).
It writes VERIFY.json and, when --seed is given, SPOT-CHECK.md next to
`evidence/`. Exit status: 0 when every check passes or is not_checked,
1 when any check fails, 2 on bad usage.
"""
import argparse
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone

MIN_YUBIKEYS = 2
# Text that must never appear in exported evidence.
FORBIDDEN = [
    ("aws_access_key_id", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("memory_secret_reference", re.compile(r"LABS_MEMORY_[A-Za-z0-9_]+")),
    ("password_value", re.compile(r'"(password|passwd|secret|token)"\s*:\s*"[^"\[]{6,}"', re.I)),
]
# Acts a named person performs (approvals, certificates, enrolment, migrations, JIT open/revoke); reads are left out.
PERSON_EVENTS = re.compile(r"^(?!.*_(LIST|READ|GET)$).*(APPROV|REVOK|CERT_(CREATE|ISSUE|INSTALL)|ENROLL?MENT_APPROVE|MIGRATION_RUN|SIGN|LICEN|SESSION_OPEN)", re.I)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def load_json(path, default=None):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def check(name, result, detail=None, **extra):
    out = {"name": name, "result": result}
    if detail:
        out["detail"] = detail
    out.update(extra)
    return out


def file_integrity(export_dir, index):
    """Every file in INDEX.json exists with its SHA-256 and size; nothing unlisted."""
    problems, listed = [], set()
    for f in index.get("files", []):
        rel = f.get("path", "")
        if rel.startswith("/") or ".." in rel.split("/"):
            problems.append(f"unsafe path {rel}")
            continue
        listed.add(os.path.normpath(rel))
        full = os.path.join(export_dir, rel)
        if not os.path.isfile(full):
            problems.append(f"missing {rel}")
        elif sha256_file(full) != f.get("sha256") or os.path.getsize(full) != f.get("bytes"):
            problems.append(f"changed {rel}")
    for name in sorted(os.listdir(os.path.join(export_dir, "evidence"))):
        rel = os.path.normpath(os.path.join("evidence", name))
        if name != "INDEX.json" and rel not in listed:
            problems.append(f"unlisted {rel}")
    return check("file_integrity", "fail" if problems else "pass", "; ".join(problems[:20]) or None, files=len(listed))


def read_audit(export_dir):
    path = os.path.join(export_dir, "evidence", "bastion-audit.jsonl")
    records = []
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    records.append(json.loads(line))
    return records


def audit_chain(records, claimed):
    """Per chain epoch: contiguous sequence numbers and prevHash equal to the previous hash."""
    if not records:
        return check("audit_hash_chain", "fail", "no audit records exported")
    ordered = sorted(records, key=lambda r: (r.get("chainEpoch", 0), r.get("seq", 0)))
    breaks = []
    for prev, cur in zip(ordered, ordered[1:]):
        if cur.get("chainEpoch") != prev.get("chainEpoch"):
            continue
        if cur.get("seq") != prev.get("seq", 0) + 1:
            breaks.append(f"gap after {prev.get('seq')}")
        elif cur.get("prevHash") != prev.get("hash"):
            breaks.append(f"prevHash mismatch at {cur.get('seq')}")
    agrees = claimed is None or (claimed.get("records") == len(ordered) and claimed.get("linked") == (not breaks))
    result = "pass" if not breaks and agrees else "fail"
    detail = "; ".join(breaks[:10]) or (None if agrees else "the runner's chain summary disagrees with the records")
    return check("audit_hash_chain", result, detail, records=len(ordered), first_seq=ordered[0].get("seq"), last_seq=ordered[-1].get("seq"))


def payload(record):
    try:
        return json.loads(record.get("payload") or "{}")
    except ValueError:
        return {}


def citations(cases_doc, by_seq):
    """Each observation's cited audit records exist and carry the observation's trace id."""
    obs = cases_doc.get("observations", [])
    cited = [o for o in obs if o.get("audit_seq")]
    problems = []
    for o in cited:
        for seq in o["audit_seq"]:
            r = by_seq.get(seq)
            if r is None:
                problems.append(f"seq {seq} not in export")
            elif payload(r).get("traceId") != o.get("trace_id"):
                problems.append(f"seq {seq} has another trace id")
    uncited = [o.get("operation_id") or o.get("action") for o in obs if not o.get("audit_seq")]
    result = "fail" if problems or not cited else "pass"
    return check("cited_audit_records", result, "; ".join(problems[:20]) or (None if cited else "no observation cites an audit record"),
                 observations=len(obs), cited=len(cited), without_audit_record=uncited[:20])


# Cases a buyer may leave untested (LAB-001). Fixed here, so an export cannot declare a required case optional.
ALL_CASES = [f"JIT-0{n}" for n in range(1, 10)]
OPTIONAL_CASES = {"JIT-05", "JIT-09"}


def case_results(cases_doc, report):
    """Recompute each case from its recorded assertions and compare with the report."""
    problems, recomputed = [], {}
    optional = set(cases_doc.get("optional", []))
    listed = cases_doc.get("required", []) + sorted(optional)
    if optional - OPTIONAL_CASES:
        problems.append(f"declared optional but required: {', '.join(sorted(optional - OPTIONAL_CASES))}")
    if set(ALL_CASES) - set(listed):
        problems.append(f"not listed: {', '.join(sorted(set(ALL_CASES) - set(listed)))}")
    optional &= OPTIONAL_CASES
    for case_id in listed:
        c = cases_doc.get("cases", {}).get(case_id)
        if not c:
            recomputed[case_id] = "not_tested"
            continue
        assertions = [a for a in c.get("assertions", []) if isinstance(a, dict)]
        checks = [x for a in assertions for x in a.get("checks", [])]
        if c.get("result") == "not_tested" or not checks:
            recomputed[case_id] = "not_tested"
        else:
            recomputed[case_id] = "passed" if all(x.get("passed") is True for x in checks) else "failed"
            # An assertion with expected and observed values must agree with its own verdict.
            for x in checks:
                if "expected" in x and "observed" in x and isinstance(x["expected"], dict) and isinstance(x["observed"], dict):
                    shared = [k for k in x["expected"] if k in x["observed"]]
                    same = all(x["observed"][k] == x["expected"][k] for k in shared)
                    if shared and same != bool(x.get("passed")):
                        problems.append(f"{case_id}/{x.get('name')}: verdict disagrees with expected vs observed")
    reported = (report or {}).get("cases", {})
    for case_id, mine in recomputed.items():
        theirs = reported.get(case_id)
        if theirs not in (mine, "invalid"):
            problems.append(f"{case_id}: report says {theirs}, assertions give {mine}")
    untested = sorted(c for c in optional if recomputed.get(c) == "not_tested")
    expected_eval = "failed" if any(r == "failed" for r in recomputed.values()) else \
        "passed" if recomputed and all(r == "passed" or c in untested for c, r in recomputed.items()) else "not_tested"
    if report and report.get("evaluation") not in (expected_eval, "invalid"):
        problems.append(f"evaluation: report says {report.get('evaluation')}, cases give {expected_eval}")
    if report and optional and sorted(report.get("optional_not_tested") or []) != untested and report.get("evaluation") != "invalid":
        problems.append(f"the report does not name the optional cases left untested: {', '.join(untested) or 'none'}")
    return check("case_results", "fail" if problems else "pass", "; ".join(problems[:20]) or None, recomputed=recomputed, optional_not_tested=untested)


def person_only(export_dir, report):
    path = os.path.join(export_dir, "evidence", "agent-actions.jsonl")
    if not os.path.isfile(path):
        return check("person_only_submits", "fail", "agent action log missing")
    dispatched = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                a = json.loads(line)
                if a.get("class") == "person_only" and a.get("decision") == "dispatched":
                    dispatched.append(a.get("role"))
    if dispatched and (report or {}).get("evaluation") != "invalid":
        return check("person_only_submits", "fail", f"agent pressed person-only controls ({len(dispatched)}) but the report is not invalid")
    if dispatched:
        return check("person_only_submits", "fail", f"agent pressed person-only controls in: {', '.join(sorted(set(dispatched)))}")
    return check("person_only_submits", "pass", attribution="the agent action log; who acted is in Bastion's audit log")


def release_identity(report, release_doc):
    r = (release_doc or {}).get("release")
    e = ((release_doc or {}).get("expectations") or {}).get("release")
    problems = []
    if not r:
        problems.append("no release recorded")
    if report and report.get("release") not in (None, r):
        problems.append(f"report release {report.get('release')} differs from {r}")
    if e not in (None, r):
        problems.append(f"expectations are for {e}, run is {r}")
    if e is None:
        problems.append("no pinned expectations for this release")
    return check("release_identity", "fail" if problems else "pass", "; ".join(problems) or None, release=r)


def parse_time(value):
    """CloudTrail EventTime as exported: ISO 8601 text or epoch seconds."""
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, timezone.utc)
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


def cloudtrail_scope(export_dir, release_doc):
    """Write calls by the run principal stay within the approved action set (Bastion builds PostgreSQL
    with its own role, never with this principal); extra reads are a warning. A call an AWS service made
    for the principal counts only for that service and only from its own approved list."""
    events = load_json(os.path.join(export_dir, "evidence", "cloudtrail-run-principal.json"), [])
    if not isinstance(events, list):
        return check("cloudtrail_scope", "not_checked", "CloudTrail events were not available at export")
    allowed = set((release_doc or {}).get("approved_actions") or [])
    allowed |= {"sts:GetCallerIdentity", "signin:ConsoleLogin"}
    action = lambda e: f"{e.get('source', '').split('.')[0]}:{e.get('name')}"
    is_read = lambda a: re.match(r"^[a-z0-9-]+:(Get|List|Describe|Lookup|Search|Head|Simulate)", a)
    by_service = (release_doc or {}).get("approved_service_calls") or {}
    outside = sorted({action(e) for e in events
                      if action(e) not in allowed and action(e) not in (by_service.get(e.get("via")) or [])})
    writes = [a for a in outside if not is_read(a)]
    result = "fail" if writes else "warn" if outside else "pass"
    calls = [f"{action(e)} at {e.get('at')}" for e in events if action(e) in writes]
    return check("cloudtrail_scope", result, ("write calls outside the approved set: " + ", ".join(calls[:20])) if writes
                 else ("read calls outside the approved set: " + ", ".join(outside[:20])) if outside else None,
                 events=len(events))


def hygiene(export_dir, index):
    hits = []
    for f in index.get("files", []):
        full = os.path.join(export_dir, f.get("path", ""))
        if not os.path.isfile(full):
            continue
        with open(full, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        for name, pattern in FORBIDDEN:
            if pattern.search(text):
                hits.append(f"{name} in {f['path']}")
    return check("no_secrets_or_rows", "fail" if hits else "pass", "; ".join(hits[:20]) or None)


def spot_check(export_dir, seed, count, cases_doc, by_seq):
    """Choose cited records with the buyer's seed so the agent cannot pick convenient ones."""
    cited = sorted({s for o in cases_doc.get("observations", []) for s in o.get("audit_seq", []) if s in by_seq})
    person = sorted(s for s, r in by_seq.items() if PERSON_EVENTS.search(str(payload(r).get("eventType") or r.get("eventType") or "")))
    rank = lambda s: hashlib.sha256(f"{seed}|{s}".encode()).hexdigest()
    chosen = []
    # One per case that cites records, one per person-only event class, then fill by seeded rank.
    by_op = {}
    for o in cases_doc.get("observations", []):
        case = (o.get("operation_id") or "").split("-battery")[0][:6]
        by_op.setdefault(case, []).extend(s for s in o.get("audit_seq", []) if s in by_seq)
    for case in sorted(by_op):
        if by_op[case]:
            chosen.append(min(by_op[case], key=rank))
    classes = {}
    for s in person:
        classes.setdefault(str(payload(by_seq[s]).get("eventType") or by_seq[s].get("eventType")), []).append(s)
    for cls in sorted(classes):
        chosen.append(min(classes[cls], key=rank))
    for s in sorted(cited + person, key=rank):
        if len(set(chosen)) >= count:
            break
        chosen.append(s)
    rows = []
    for s in sorted(set(chosen)):
        r, p = by_seq[s], payload(by_seq[s])
        rows.append("| {seq} | {at} | {actor} | {event} | {obj} | `{h}` | |".format(
            seq=s, at=p.get("eventAt") or r.get("occurredAt") or "", actor=p.get("actorDisplay") or r.get("actor") or "",
            event=p.get("eventType") or r.get("eventType") or "", obj=(p.get("eventObjectType") or "") + " " + str(p.get("eventObjectId") or "")[:40],
            h=(r.get("hash") or "")[:12]))
    seed_digest = hashlib.sha256(seed.encode()).hexdigest()[:16]
    chain_doc = load_json(os.path.join(export_dir, "evidence", "bastion-audit-chain.json"), {}) or {}
    seqs = ", ".join(str(s) for s in sorted(set(chosen)))
    text = "\n".join([
        "# SPOT-CHECK",
        "",
        "Every lab requires at least two physical YubiKeys compatible with Bastion.",
        "",
        f"Records chosen with your seed (digest `{seed_digest}`), including one per case that cites records and one per person-only event type.",
        "Before teardown, find each sequence number in the run's audit log group and write `match`, `mismatch` or `not_found` in the last column.",
        "Write `not_checked` for a row you choose not to check; at least eight rows must be checked before an accept.",
        "",
        "Bastion's console shows recent audit only, so read the records in CloudWatch Logs Insights (your account, read-only).",
        f"Log group: `{chain_doc.get('log_group') or 'the workload AuditLogGroup'}`. Query:",
        "",
        "```",
        "fields @timestamp, seq, eventType, hash",
        f"| filter seq in [{seqs}]",
        "| sort seq asc",
        "```",
        "",
        "| Seq | Time | Actor | Event | Object | Hash prefix | Result |",
        "|---|---|---|---|---|---|---|",
        *rows,
        "",
    ])
    with open(os.path.join(export_dir, "SPOT-CHECK.md"), "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(os.path.join(export_dir, "SPOT-CHECK.md"), 0o600)
    return check("spot_check_sheet", "pass", records=len(rows), seed_sha256_prefix=seed_digest)


def main(argv):
    ap = argparse.ArgumentParser(description="Independently verify a Bastion Labs evidence export.")
    ap.add_argument("export_dir")
    ap.add_argument("--seed", help="words you choose; selects the SPOT-CHECK records")
    ap.add_argument("--spot-checks", type=int, default=8)
    args = ap.parse_args(argv)
    export_dir = os.path.realpath(args.export_dir)
    index = load_json(os.path.join(export_dir, "evidence", "INDEX.json"))
    if not isinstance(index, dict):
        print(json.dumps({"error": "evidence/INDEX.json not found or unreadable"}))
        return 2
    cases_doc = load_json(os.path.join(export_dir, "evidence", "cases.json"), {}) or {}
    report = load_json(os.path.join(export_dir, "evidence", "report.json"))
    if isinstance(report, dict) and "missing" in report:
        report = None
    release_doc = load_json(os.path.join(export_dir, "evidence", "release.json"))
    records = read_audit(export_dir)
    by_seq = {r.get("seq"): r for r in records}
    checks = [
        file_integrity(export_dir, index),
        audit_chain(records, load_json(os.path.join(export_dir, "evidence", "bastion-audit-chain.json"))),
        check("audit_record_hashes", "not_checked", "record hashes are linked, not recomputed"),
        citations(cases_doc, by_seq),
        case_results(cases_doc, report),
        person_only(export_dir, report),
        release_identity(report, release_doc),
        cloudtrail_scope(export_dir, release_doc),
        hygiene(export_dir, index),
    ]
    if args.seed:
        checks.append(spot_check(export_dir, args.seed, max(args.spot_checks, 8), cases_doc, by_seq))
    failed = [c["name"] for c in checks if c["result"] == "fail"]
    body = {
        "schema": "labs-verify/1",
        "minimum_physical_yubikeys": MIN_YUBIKEYS,
        "run_id": index.get("run_id"),
        "index_sha256": sha256_file(os.path.join(export_dir, "evidence", "INDEX.json")),
        "verified_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "verifier_sha256": sha256_file(os.path.abspath(__file__)),
        "result": "fail" if failed else "pass",
        "failed": failed,
        "checks": checks,
    }
    body["sha256"] = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    out = os.path.join(export_dir, "VERIFY.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(body, f, indent=1)
        f.write("\n")
    os.chmod(out, 0o600)
    print(json.dumps({"result": body["result"], "failed": failed, "verify_sha256": body["sha256"], "written": "VERIFY.json"}))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
