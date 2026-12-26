import argparse
import csv
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

IST = timezone(timedelta(hours=5, minutes=30))
UTC = timezone.utc
REVIEW_DATE = datetime(2026, 11, 30, tzinfo=IST).date()
DORMANT_SINCE_IST = datetime(2026, 9, 1, tzinfo=IST)
NEVER_USED_CUTOFF = datetime(2026, 10, 31, 23, 59, 59, tzinfo=IST)

ACTIONS = {
    "POST_EXIT_ACTIVITY": (
        "Critical",
        "Escalate to the security lead today as a possible incident. Disable all of the person's accounts. Keep all logs. Do not contact the former employee.",
    ),
    "LEAVER_ENABLED": ("High", "Disable within 1 working day."),
    "CONTRACTOR_EXPIRED": ("High", "Disable within 1 working day and tell the sponsor."),
    "UNMATCHED_ACCOUNT": ("High", "Disable within 1 working day unless an owner is found and recorded."),
    "SOD_CONFLICT": ("High", "Remove one of the two roles, or record a signed exception with a compensating control."),
    "EXCESS_ROLE": ("Medium", "Remove the extra roles within 5 working days."),
    "UNREGISTERED_SERVICE": (
        "Medium",
        "Register with an owner within 5 working days, or disable. In finance, replace the shared login with named accounts.",
    ),
    "ORPHANED_OWNER": ("Medium", "Assign a new owner within 5 working days."),
    "DORMANT": ("Low", "Ask the manager to confirm the need; disable if there is no reply in 10 working days."),
}


def read_csv(path: Path):
    if not path.exists():
        return []
    with path.open(newline="", encoding="utf-8-sig") as f:
        return [{k.strip(): (v or "").strip() for k, v in r.items()} for r in csv.DictReader(f)]


def parse_date(val: str):
    for fmt in ("%Y-%m-%d", "%d/%m/%Y", "%d-%m-%Y"):
        try:
            return datetime.strptime((val or "").strip(), fmt).date()
        except Exception:
            pass
    return None


def parse_dt(val: str, default_tz=UTC):
    if not val:
        return None
    s = val.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(s)
        return (dt.replace(tzinfo=default_tz) if dt.tzinfo is None else dt).astimezone(IST)
    except Exception:
        pass
    for fmt in ("%d/%m/%Y %H:%M", "%d/%m/%Y %H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=default_tz).astimezone(IST)
        except Exception:
            pass
    return None


def norm_name(name: str) -> str:
    name = re.sub(r"\s+", " ", name.strip().lower())
    if "," in name:
        last, first = [p.strip() for p in name.split(",", 1)]
        name = f"{first} {last}"
    return name


def norm_email(email: str) -> str:
    return email.strip().lower().replace("@ghatpathcoaches.example", "@ghatpath.example")


def split_roles(raw: str) -> set[str]:
    if not raw or raw.strip().lower() in {"", "none", "n/a"}:
        return set()
    return {r.strip() for r in re.split(r"[;|,]", raw) if r.strip()}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--data-dir", default=".")
    p.add_argument("--out-dir", default="output")
    args = p.parse_args()

    root, out_dir = Path(args.data_dir), Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    hr_by_id, name_to_people = {}, defaultdict(set)
    for r in read_csv(root / "hr/hr_roster.csv"):
        eid = r.get("employee_id", "")
        if not eid:
            continue
        jd = parse_date(r.get("join_date", "")) or datetime(1900, 1, 1).date()
        if eid not in hr_by_id or jd >= hr_by_id[eid]["_jd"]:
            hr_by_id[eid] = {**r, "_jd": jd}
    for eid, r in hr_by_id.items():
        name_to_people[norm_name(r.get("full_name", ""))].add(("employee", eid))

    contractors, email_to_ctr = {}, {}
    for r in read_csv(root / "hr/contractors.csv"):
        cid = r.get("contractor_id", "")
        if not cid:
            continue
        contractors[cid] = r
        em = norm_email(r.get("work_email", ""))
        if em:
            email_to_ctr[em] = cid
        name_to_people[norm_name(r.get("full_name", ""))].add(("contractor", cid))

    def is_leaver(eid):
        r = hr_by_id.get(eid)
        ed = parse_date(r.get("exit_date", "")) if r else None
        return bool(r and r.get("status", "").lower() == "left" and ed and ed <= REVIEW_DATE)

    def is_exp_ctr(cid):
        r = contractors.get(cid)
        ed = parse_date(r.get("access_end", "")) if r else None
        return bool(ed and ed < REVIEW_DATE)

    def cutoff(person):
        k, pid = person
        raw = hr_by_id[pid].get("exit_date", "") if k == "employee" else contractors[pid].get("access_end", "")
        d = parse_date(raw)
        return datetime.combine(d, datetime.max.time(), tzinfo=IST) if d else None

    role_matrix = {}
    for r in read_csv(root / "policy/role_matrix.csv"):
        rk = (r.get("role_or_title") or r.get("job_title") or r.get("contractor_role") or "").lower()
        role_matrix[(rk, r.get("system", "").lower())] = split_roles(r.get("allowed_roles", "") or r.get("roles", ""))

    sod_rules = read_csv(root / "policy/sod_rules.csv")
    svc_reg = {
        (r.get("system", "").lower(), r.get("account", "").lower()): r
        for r in read_csv(root / "policy/service_accounts_register.csv")
    }

    latest_vpn = {}
    for s in read_csv(root / "exports/vpn_sessions.csv"):
        u = s.get("username", "").lower()
        dt = parse_dt(s.get("start_utc", ""), UTC)
        if u and dt and (u not in latest_vpn or dt > latest_vpn[u]):
            latest_vpn[u] = dt

    email_to_person, user_to_person, findings = {}, {}, []
    blocked, roles_by_person, bc_accts, fin_accts = set(), defaultdict(set), defaultdict(list), defaultdict(list)
    dir_accts_by_person = defaultdict(list)

    def add(ftype, rule, system, acct, pid, ev):
        sev, act = ACTIONS[ftype]
        findings.append({
            "finding_id": f"F-{len(findings)+1:03d}",
            "finding_type": ftype,
            "rule_ref": rule,
            "system": system,
            "account": acct,
            "person_id": pid,
            "evidence": ev,
            "severity": sev,
            "action": act,
        })

    def resolve_dir(r):
        eid = r.get("employee_id", "")
        if eid.startswith("GCL-") and eid in hr_by_id:
            return ("employee", eid)
        if eid.startswith("CTR-") and eid in contractors:
            return ("contractor", eid)
        em = norm_email(r.get("email", ""))
        if em in email_to_ctr:
            return ("contractor", email_to_ctr[em])
        m = name_to_people.get(norm_name(r.get("display_name", "")), set())
        return next(iter(m)) if len(m) == 1 else None

    for r in read_csv(root / "exports/directory_accounts.csv"):
        acct = r.get("username", "") or r.get("email", "")
        atype = r.get("account_type", "user").lower()
        enabled = r.get("enabled", "").upper() == "TRUE"
        if atype != "user":
            if enabled:
                reg = svc_reg.get(("directory", acct.lower()))
                if not reg:
                    add("UNREGISTERED_SERVICE", "AR-7", "directory", acct, "", f"Unregistered {atype} account '{acct}'.")
                else:
                    own = reg.get("owner_employee_id", "")
                    if own not in hr_by_id or is_leaver(own):
                        add("ORPHANED_OWNER", "AR-8", "directory", acct, own, f"Owner '{own}' missing or left.")
            continue
        person = resolve_dir(r)
        em = norm_email(r.get("email", ""))
        if person:
            if acct:
                dir_accts_by_person[person].append(acct)
            if em:
                email_to_person[em] = person
            if r.get("username"):
                user_to_person[r["username"].lower()] = person
        last_dt, created_dt = parse_dt(r.get("last_logon_utc", ""), UTC), parse_dt(r.get("created_utc", ""), UTC)
        c = cutoff(person) if person else None
        if c and last_dt and last_dt > c:
            add("POST_EXIT_ACTIVITY", "AR-2", "directory", acct, person[1], f"Login at {last_dt:%Y-%m-%d %H:%M IST} after exit.")
        if not enabled:
            continue
        if not person:
            add("UNMATCHED_ACCOUNT", "AR-6", "directory", acct, "", f"Unmatched account '{acct}'.")
            continue
        k, pid = person
        if k == "employee" and is_leaver(pid):
            blocked.add(person)
            add("LEAVER_ENABLED", "AR-1", "directory", acct, pid, f"Enabled for leaver {pid}.")
            continue
        if k == "contractor" and is_exp_ctr(pid):
            blocked.add(person)
            add("CONTRACTOR_EXPIRED", "AR-3", "directory", acct, pid, f"Enabled for expired contractor {pid}.")
            continue
        if (last_dt and last_dt < DORMANT_SINCE_IST) or (not last_dt and created_dt and created_dt <= NEVER_USED_CUTOFF):
            add("DORMANT", "AR-5", "directory", acct, pid, f"Dormant account '{acct}'.")

    for r in read_csv(root / "exports/booking_console_users.csv"):
        acct = r.get("login_email", "")
        utype, enabled = r.get("user_type", "staff").lower(), r.get("status", "").lower() in {"active", "locked"}
        roles = split_roles(r.get("roles", ""))
        if utype != "staff":
            if enabled and not svc_reg.get(("booking_console", acct.lower())):
                add("UNREGISTERED_SERVICE", "AR-7", "booking_console", acct, "", f"Unregistered {utype} account '{acct}'.")
            continue
        em = norm_email(acct)
        person = email_to_person.get(em) or (("contractor", email_to_ctr[em]) if em in email_to_ctr else None)
        last_dt = parse_dt(r.get("last_login_ist", ""), IST)
        c = cutoff(person) if person else None
        if c and last_dt and last_dt > c:
            add("POST_EXIT_ACTIVITY", "AR-2", "booking_console", acct, person[1], f"Login at {last_dt:%Y-%m-%d %H:%M IST} after exit.")
        if not enabled:
            continue
        if not person:
            add("UNMATCHED_ACCOUNT", "AR-6", "booking_console", acct, "", f"Unmatched account '{acct}'.")
            continue
        k, pid = person
        if k == "employee" and is_leaver(pid):
            blocked.add(person)
            add("LEAVER_ENABLED", "AR-1", "booking_console", acct, pid, f"Enabled for leaver {pid}.")
            continue
        if k == "contractor" and is_exp_ctr(pid):
            blocked.add(person)
            add("CONTRACTOR_EXPIRED", "AR-3", "booking_console", acct, pid, f"Enabled for expired contractor {pid}.")
            continue
        roles_by_person[person].update(roles)
        bc_accts[person].append(acct)
        title = (hr_by_id[pid].get("job_title", "") if k == "employee" else contractors[pid].get("contractor_role", "")).lower()
        extra = sorted(roles - role_matrix.get((title, "booking_console"), set()))
        if extra:
            add("EXCESS_ROLE", "AR-4", "booking_console", acct, pid, f"Excess roles: {', '.join(extra)}.")
        jd = parse_date(hr_by_id[pid].get("join_date", "") if k == "employee" else contractors[pid].get("access_start", ""))
        if (last_dt and last_dt < DORMANT_SINCE_IST) or (not last_dt and jd and jd <= NEVER_USED_CUTOFF.date()):
            add("DORMANT", "AR-5", "booking_console", acct, pid, f"Dormant account '{acct}'.")

    for r in read_csv(root / "exports/finance_users.csv"):
        acct = r.get("user_code", "")
        ftype, enabled = r.get("type", "named").lower(), r.get("active", "").upper() == "Y"
        roles = split_roles(r.get("roles", ""))
        if ftype != "named":
            if enabled:
                msg = "Shared finance login prohibited." if ftype == "shared" else f"Unregistered finance account '{acct}'."
                if ftype == "shared" or not svc_reg.get(("finance", acct.lower())):
                    add("UNREGISTERED_SERVICE", "AR-7", "finance", acct, "", msg)
            continue
        m = re.fullmatch(r"GCL(\d{4})", acct.upper())
        eid = f"GCL-{m.group(1)}" if m else ""
        person = ("employee", eid) if eid in hr_by_id else None
        last_dt = parse_dt(r.get("last_login", ""), UTC)
        c = cutoff(person) if person else None
        if c and last_dt and last_dt > c:
            add("POST_EXIT_ACTIVITY", "AR-2", "finance", acct, eid, f"Login at {last_dt:%Y-%m-%d %H:%M IST} after exit.")
        if not enabled:
            continue
        if not person:
            add("UNMATCHED_ACCOUNT", "AR-6", "finance", acct, "", f"Unmatched account '{acct}'.")
            continue
        if is_leaver(eid):
            blocked.add(person)
            add("LEAVER_ENABLED", "AR-1", "finance", acct, eid, f"Active for leaver {eid}.")
            continue
        roles_by_person[person].update(roles)
        fin_accts[person].append(acct)
        title = hr_by_id[eid].get("job_title", "").lower()
        extra = sorted(roles - role_matrix.get((title, "finance"), set()))
        if extra:
            add("EXCESS_ROLE", "AR-4", "finance", acct, eid, f"Excess roles: {', '.join(extra)}.")
        jd = parse_date(hr_by_id[eid].get("join_date", ""))
        if (last_dt and last_dt < DORMANT_SINCE_IST) or (not last_dt and jd and jd <= NEVER_USED_CUTOFF.date()):
            add("DORMANT", "AR-5", "finance", acct, eid, f"Dormant account '{acct}'.")

    for r in read_csv(root / "exports/vpn_accounts.csv"):
        acct = r.get("username", "")
        enabled = r.get("enabled", "").lower() == "yes"
        person = user_to_person.get(acct.lower())
        last_dt = latest_vpn.get(acct.lower())
        cd = parse_date(r.get("created_on", ""))
        groups = split_roles(r.get("groups", "") or r.get("vpn_group", ""))
        c = cutoff(person) if person else None
        if c and last_dt and last_dt > c:
            add("POST_EXIT_ACTIVITY", "AR-2", "vpn", acct, person[1], f"Session at {last_dt:%Y-%m-%d %H:%M IST} after exit.")
        if not enabled:
            continue
        if not person:
            add("UNMATCHED_ACCOUNT", "AR-6", "vpn", acct, "", f"Unmatched VPN '{acct}'.")
            continue
        k, pid = person
        if k == "employee" and is_leaver(pid):
            blocked.add(person)
            add("LEAVER_ENABLED", "AR-1", "vpn", acct, pid, f"Enabled for leaver {pid}.")
            continue
        if k == "contractor" and is_exp_ctr(pid):
            blocked.add(person)
            add("CONTRACTOR_EXPIRED", "AR-3", "vpn", acct, pid, f"Enabled for expired contractor {pid}.")
            continue
        roles_by_person[person].update(groups)
        title = (hr_by_id[pid].get("job_title", "") if k == "employee" else contractors[pid].get("contractor_role", "")).lower()
        extra = sorted(groups - role_matrix.get((title, "vpn"), set()))
        if extra:
            add("EXCESS_ROLE", "AR-4", "vpn", acct, pid, f"Excess VPN groups: {', '.join(extra)}.")
        if not last_dt and cd and cd <= NEVER_USED_CUTOFF.date():
            add("DORMANT", "AR-5", "vpn", acct, pid, f"Dormant VPN '{acct}'.")

    for person, roles in roles_by_person.items():
        if person in blocked:
            continue
        _, pid = person
        for rule in sod_rules:
            rid = rule.get("rule_id") or rule.get("rule_ref") or "SOD"
            r1, r2 = rule.get("role_a", "").strip(), rule.get("role_b", "").strip()
            if r1 in roles and r2 in roles:
                if rid == "SOD-4" and bc_accts[person] and fin_accts[person]:
                    sys_name = "booking_console+finance"
                    acct_str = f"{bc_accts[person][0]}; {fin_accts[person][0]}"
                else:
                    sys_name = rule.get("system", "directory")
                    if sys_name == "directory" and dir_accts_by_person[person]:
                        acct_str = dir_accts_by_person[person][0]
                    elif sys_name == "booking_console" and bc_accts[person]:
                        acct_str = bc_accts[person][0]
                    elif sys_name == "finance" and fin_accts[person]:
                        acct_str = fin_accts[person][0]
                    else:
                        acct_str = (
                            dir_accts_by_person[person][0]
                            if dir_accts_by_person[person]
                            else (bc_accts[person][0] if bc_accts[person] else (fin_accts[person][0] if fin_accts[person] else pid))
                        )
                add("SOD_CONFLICT", rid, sys_name, acct_str, pid, f"Conflicting roles '{r1}' and '{r2}'.")

    csv_path = out_dir / "findings.csv"
    headers = ["finding_id", "finding_type", "rule_ref", "system", "account", "person_id", "evidence", "severity", "action"]
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=headers)
        w.writeheader()
        w.writerows(findings)

    top = next((x for x in findings if x["finding_type"] == "POST_EXIT_ACTIVITY"), findings[0] if findings else None)
    lines = [
        "# Task 2: Quarterly User Access Review",
        "",
        "| person | system | problem | what to do |",
        "| :--- | :--- | :--- | :--- |",
    ]
    for x in findings:
        lines.append(
            f"| {x['person_id'] or 'Unmatched'} | {x['system']} | {x['finding_type']} ({x['rule_ref']}) — {x['evidence']} | {x['action']} |"
        )
    lines += [
        "",
        "## Message to IT Team",
        "Hi IT team,",
        "",
        f"Most urgent item: **{top['finding_type']}** on `{top['system']}` (`{top['account']}`): {top['evidence']}"
        if top
        else "No findings.",
        "Please prioritize post-exit activity and enabled leaver/expired contractor accounts first. Thanks!",
    ]
    (out_dir / "SUBMISSION_REPORT.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Wrote {len(findings)} findings to {csv_path}")


if __name__ == "__main__":
    main()