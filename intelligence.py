"""Daily public feed snapshots. All matching happens in Prism."""

import csv, gzip, json, re, io, datetime as dt
from urllib.request import urlopen
from platform_db import db

urls = {
    "KEV": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "EPSS": "https://epss.cyentia.com/epss_scores-current.csv.gz",
}
cve = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
defaults = {"Critical": 7, "High": 30, "Medium": 60, "Low": 90}


def parse(name, raw):
    if name == "KEV":
        data = json.loads(raw)
        rows = [
            (v["cveID"], v["dateAdded"], v["requiredAction"])
            for v in data["vulnerabilities"]
        ]
        if len(rows) != data["count"]:
            raise ValueError("Incomplete catalog")
        published = data["dateReleased"][:10]
    else:
        with gzip.open(io.BytesIO(raw), "rt") as stream:
            published = stream.readline().split("score_date:")[1][:10]
            rows = [(v["cve"], float(v["epss"])) for v in csv.DictReader(stream)]
    if not rows or any(not cve.fullmatch(r[0]) for r in rows):
        raise ValueError("Invalid CVE data")
    return dt.date.fromisoformat(published), rows


def refresh(name):
    url = urls[name]
    try:
        with urlopen(url, timeout=60) as response:
            published, rows = parse(name, response.read())
        with db() as c:
            old = c.execute(
                "select published,total from feeds where name=%s", (name,)
            ).fetchone()
            if old and old[0] and (published < old[0] or len(rows) < old[1] * 0.9):
                raise ValueError("Unexpected snapshot regression")
            table = "kev" if name == "KEV" else "epss"
            if not old or old[:2] != (published, len(rows)):
                c.execute("delete from " + table)
                with c.cursor().copy("copy " + table + " from stdin") as copy:
                    for row in rows:
                        copy.write_row(row)
            c.execute(
                """insert into feeds values(%s,%s,now(),%s,null) on conflict(name) do update
            set published=excluded.published,checked=now(),total=excluded.total,error=null""",
                (name, published, len(rows)),
            )
        return True
    except Exception as exc:
        with db() as c:
            c.execute(
                """insert into feeds(name,error) values(%s,%s) on conflict(name)
                do update set error=excluded.error""",
                (name, type(exc).__name__),
            )
        return False


def enrich(rows, assets, events, targets, kev, epss, exceptions, now):
    context = {a["id"]: a for a in assets}
    latest = {}
    for event in events:
        if event["state"] in ("Open", "Reopened"):
            oid = event["observation"]
            latest[oid] = max(latest.get(oid, event["at"]), event["at"])
    active = {
        e["observation"]: e
        for e in exceptions
        if not e["revoked"] and e["expires"] > now.date()
    }
    for r in rows:
        a = context[r["asset_id"]]
        ids = sorted(set(cve.findall(r["code"].upper())))
        matched = [dict(cve=i, epss=epss.get(i), kev=kev.get(i)) for i in ids]
        probability = max((epss[i] for i in ids if i in epss), default=None)
        start = latest.get(r["id"], r["first_seen"])
        days = targets.get(r["severity"])
        due = start + dt.timedelta(days=days) if days else None
        exception = active.get(r["id"])
        if exception and exception["created"] < start:
            exception = None
        status = (
            "Resolved"
            if r["state"] == "Resolved"
            else "Accepted"
            if exception
            else "No target"
            if not due
            else "Overdue"
            if due <= now
            else "Due soon"
            if due <= now + dt.timedelta(days=7)
            else "On track"
        )
        factors = {
            "Severity": {"Critical": 40, "High": 30, "Medium": 20, "Low": 10}.get(
                r["severity"], 0
            ),
            "CISA KEV": 25 if any(i in kev for i in ids) else 0,
            "EPSS": round(15 * (probability or 0), 2),
            "Critical asset": 10 if a.get("critical") else 0,
            "Internet facing": 10 if a.get("exposed") else 0,
        }
        r.update(
            intel=matched,
            score=round(sum(factors.values()), 2),
            factors=factors,
            due=due,
            sla=status,
        )


def snapshot(c, read, rows, assets, events):
    ids = list({i for r in rows for i in cve.findall(r["code"].upper())})
    kev = {
        i: dict(added=d, action=a)
        for i, d, a in c.execute("select * from kev where cve=any(%s::text[])", (ids,))
    }
    epss = dict(
        c.execute("select * from epss where cve=any(%s::text[])", (ids,)).fetchall()
    )
    targets = dict(c.execute("select * from targets").fetchall())
    exceptions = read("select * from exceptions order by id desc")
    enrich(
        rows,
        assets,
        events,
        targets,
        kev,
        epss,
        exceptions,
        dt.datetime.now(dt.timezone.utc),
    )
    return dict(
        rows=rows,
        assets=assets,
        events=events,
        targets=targets,
        exceptions=exceptions,
        feeds=read("select * from feeds order by name"),
    )
