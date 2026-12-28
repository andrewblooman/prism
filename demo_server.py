"""Read-only React preview. Uses only the built-in sample generator."""

import datetime as dt
import random, intelligence
from pathlib import Path
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
import app as samples

app = FastAPI(openapi_url=None)
dist = Path(__file__).parent / "ui/dist"


@app.get("/api/data")
def demo():
    rng = random.Random(102)
    now = dt.datetime.now(dt.timezone.utc)
    assets = {}
    rows = []
    events = []

    def add(source, items):
        for r in items:
            key = source, r["asset"]
            a = assets.setdefault(
                key,
                dict(
                    id=len(assets) + 1,
                    name=r["asset"],
                    external_id=r["asset"],
                    area=r["area"],
                    source=source,
                    platform=r["platform"],
                    canonical=None,
                ),
            )
            oid = len(rows) + 1
            age = rng.randrange(1, 125)
            first = now - dt.timedelta(days=age, hours=rng.randrange(24))
            last = now

            def record(state, at):
                events.append(
                    dict(id=len(events) + 1, observation=oid, state=state, at=at)
                )

            record("Open", first)
            status = "Open"
            if age > 7 and rng.random() < 0.42:
                status = "Resolved"
                last = first + dt.timedelta(days=rng.randrange(1, age - 1))
                record(status, last)
                if rng.random() < 0.17:
                    status = "Reopened"
                    record(status, last + dt.timedelta(days=1))
                    last = now
            rows.append(
                dict(
                    **r,
                    id=oid,
                    asset_id=a["id"],
                    component=None,
                    first_seen=first,
                    last_seen=last,
                    state=status,
                )
            )

    samples.seed(add)
    providers = [
        dict(source=s, mode="Simulated", stamp=now, error="") for s in samples.sources
    ]
    for a in assets.values():
        a.update(
            owner="",
            team=["Payments", "Platform", "Workplace", ""][a["id"] % 4],
            business_unit="Technology",
            tags="demo",
            cloud_tags="",
            environment="Production" if a["id"] % 2 else "Test",
            critical=a["id"] % 4 == 0,
            exposed=a["id"] % 5 == 0,
        )
    ids = sorted({i for r in rows for i in intelligence.cve.findall(r["code"])})
    exceptions = [
        dict(
            id=1,
            observation=next(r["id"] for r in rows if r["state"] == "Open"),
            reason="Simulated maintenance window",
            created=now,
            expires=now.date() + dt.timedelta(days=10),
            revoked=None,
        )
    ]
    intelligence.enrich(
        rows,
        list(assets.values()),
        events,
        intelligence.defaults,
        {i: dict(added=now.date(), action="Simulated advisory") for i in ids[:2]},
        {i: rng.random() for i in ids},
        exceptions,
        now,
    )
    plans = []
    history = []
    for i, area in enumerate(["Servers", "Code", "Workstations"]):
        items = [
            r["id"] for r in rows if r["area"] == area and r["state"] != "Resolved"
        ][:5]
        plans.append(
            dict(
                id=i + 1,
                title=[
                    "Patch production servers",
                    "Review input validation",
                    "Update Windows endpoints",
                ][i],
                team=["Platform", "Engineering", "Workplace"][i],
                owner=["Sam", "Alex", "Morgan"][i],
                status=["In progress", "Blocked", "Planned"][i],
                due=now.date() + dt.timedelta(days=i * 5 - 2),
                items=items,
            )
        )
        history.append(
            dict(
                id=i + 1,
                plan=i + 1,
                actor="Demo",
                at=now,
                note="Simulated plan for " + area,
            )
        )
    expected = [
        dict(
            source=a["source"],
            external_id=a["external_id"],
            name=a["name"],
            assessed=now.date() - dt.timedelta(days=a["id"] % 10)
            if a["id"] % 8
            else None,
        )
        for a in assets.values()
        if a["area"] != "AI"
    ]
    expected.append(
        dict(
            source="AWS Inspector",
            external_id="pending-01",
            name="pending-01",
            assessed=None,
        )
    )
    return dict(
        plans=plans,
        history=history,
        expected=expected,
        targets=intelligence.defaults,
        feeds=[],
        exceptions=exceptions,
        role="Demo",
        rules=[],
        providers=providers,
        assets=list(assets.values()),
        rows=rows,
        events=sorted(events, key=lambda e: e["at"], reverse=True),
        runs=[],
        audit=[],
    )


@app.get("/")
def home():
    return HTMLResponse(
        (dist / "index.html").read_text().replace("<html ", '<html data-demo="true" '),
        headers={"Cache-Control": "no-store"},
    )


app.mount("/", StaticFiles(directory=dist))
