import remediation
import os, secrets, threading, time
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI, Depends, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.exceptions import RequestValidationError
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel, SecretStr
from typing import Literal
from platform_db import migrate, db, reconcile, dict_row
from sources import sources
import re, ownership
import vault, intelligence, datetime as dt

lock = threading.Lock()


def sync(source):
    key, fetch = sources[provider(source)]
    with db() as c:
        if (source not in sources or not os.getenv(key)) and not c.execute(
            "select 1 from connectors where source=%s", (source,)
        ).fetchone():
            return
        run = c.execute(
            "insert into runs(source) values(%s) returning id", (source,)
        ).fetchone()[0]
    try:
        with db() as c:
            config = vault.load(c, source)
        rows = list(fetch(config) if config else fetch())
        with db() as c:
            count = reconcile(c, source, rows)
            c.execute(
                "update runs set result='Success',finished=now(),total=%s where id=%s",
                (count, run),
            )
            c.execute(
                """insert into sync values(%s,now()::text,'') on conflict(source)
                do update set stamp=excluded.stamp,error=''""",
                (source,),
            )
    except Exception as e:
        with db() as c:
            error = type(e).__name__
            c.execute(
                "update runs set result=%s,finished=now() where id=%s", (error, run)
            )
            c.execute(
                "insert into sync values(%s,'',%s) on conflict(source) do update set error=excluded.error",
                (source, error),
            )
        return False
    return True


def provider(source):
    base, sep, label = source.partition(" / ")
    if base not in sources or (
        sep and not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9 ._-]{0,49}", label)
    ):
        raise HTTPException(400, "Invalid connector name.")
    return base


def connections(c):
    stored = dict(c.execute("select source,updated_at from connectors").fetchall())
    schedules = {
        n: (h, p, e)
        for n, h, p, e in c.execute("select source,hour,paused,expires from schedules")
    }
    status = {s: (t, e) for s, t, e in c.execute("select * from sync")}
    running = {
        s for (s,) in c.execute("select source from runs where finished is null")
    }
    result = []
    for name in dict.fromkeys(
        [*sources, *sorted(stored), *sorted(status), *sorted(schedules)]
    ):
        base = name.split(" / ")[0]
        if base not in sources:
            continue
        mode = (
            "Encrypted"
            if name in stored
            else "Environment"
            if name == base and os.getenv(sources[base][0])
            else "Unconfigured"
        )
        hour, paused, expires = schedules.get(name, (0, False, None))
        stamp, error = status.get(name, ("", "Pending"))
        result.append(
            dict(
                source=name,
                mode=mode,
                hour=hour,
                paused=paused,
                expires=expires,
                updated=stored.get(name),
                stamp=stamp,
                error=error,
                running=name in running,
            )
        )
    return result


def schedule(stop):
    import logging

    first = True
    refreshed = None
    while not stop.is_set():
        now = dt.datetime.now(dt.timezone.utc)
        try:
            with db() as c:
                providers = connections(c)
                last = dict(
                    c.execute(
                        "select source,max(started) from runs group by source"
                    ).fetchall()
                )
            for item in providers:
                source = item["source"]
                if item["paused"] or item["mode"] == "Unconfigured":
                    continue
                slot = now.replace(hour=item["hour"], minute=0, second=0, microsecond=0)
                if slot > now:
                    slot -= dt.timedelta(days=1)
                if first or source not in last or last[source] < slot:
                    with lock:
                        sync(source)
            first = False
            if refreshed != now.date():
                for name in intelligence.urls:
                    intelligence.refresh(name)
                refreshed = now.date()
        except Exception:
            logging.error("Scheduled job failed. Retrying in one minute.")
        stop.wait(60)


@asynccontextmanager
async def lifespan(app):
    migrate()
    stop = threading.Event()
    threading.Thread(target=schedule, args=(stop,), daemon=True).start()
    yield
    stop.set()


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"])


@app.middleware("http")
async def secure(request: Request, call_next):
    if request.method == "POST" and (
        request.headers.get("origin") != "http://" + request.headers.get("host", "")
        or request.headers.get("content-type") != "application/json"
    ):
        return JSONResponse({}, 403)
    response = await call_next(request)
    response.headers.update(
        {
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        }
    )
    return response


@app.exception_handler(RequestValidationError)
async def invalid(request, exc):
    return JSONResponse({"detail": "Invalid fields"}, 400)


def role(authorization: str = Header(default="")):
    for name in ["admin", "viewer"]:
        if secrets.compare_digest(
            authorization.encode(),
            ("Bearer " + vault.local_secret(name + ".token", False)).encode(),
        ):
            return name
    raise HTTPException(401, "Invalid token")


def admin(user=Depends(role)):
    if user != "admin":
        raise HTTPException(403, "Administrator only")


@app.get("/api/data")
def snapshot(user=Depends(role)):
    with db() as c:
        c.execute("set transaction isolation level repeatable read")

        def read(q):
            return c.cursor(row_factory=dict_row).execute(q).fetchall()

        return dict(
            role=user,
            providers=connections(c),
            plans=read(
                "select p.*,array_agg(i.observation order by i.observation) items from plans p join plan_items i on i.plan=p.id group by p.id order by due,p.id"
            ),
            history=read("select * from plan_history order by id desc"),
            expected=read("select * from expected_assets order by source,name"),
            rules=read("select * from ownership_rules order by id"),
            **intelligence.snapshot(
                c,
                read,
                read("select * from observations order by id"),
                read("select * from assets order by name"),
                read("select * from events order by id desc"),
            ),
            runs=read("select * from runs order by id desc limit 200"),
            audit=read("select * from audit order by id desc limit 100")
            if user == "admin"
            else [],
        )


app.post("/api/plans", dependencies=[Depends(admin)])(remediation.create)
app.post("/api/plans/{pid}", dependencies=[Depends(admin)])(remediation.edit)


@app.post("/api/inventory", dependencies=[Depends(admin)])
def inventory(body: remediation.Inventory):
    with db() as c:
        if body.source not in {p["source"] for p in connections(c)}:
            raise HTTPException(400, "Unknown account.")
        return remediation.inventory(body, c)


app.post("/api/ownership", dependencies=[Depends(admin)])(ownership.update)
app.post("/api/rules/{rule_id}/remove", dependencies=[Depends(admin)])(ownership.remove)


class Schedule(BaseModel):
    source: str
    hour: int
    paused: bool
    expires: dt.date | None = None


@app.post("/api/schedule", dependencies=[Depends(admin)])
def set_schedule(body: Schedule):
    provider(body.source)
    if not 0 <= body.hour <= 23:
        raise HTTPException(400, "Choose an hour between 0 and 23 UTC.")
    with db() as c:
        c.execute(
            """insert into schedules values(%s,%s,%s,%s) on conflict(source) do update set hour=excluded.hour,paused=excluded.paused,expires=excluded.expires""",
            (body.source, body.hour, body.paused, body.expires),
        )
        c.execute(
            "insert into audit(source,action) values (%s,%s)",
            (
                body.source,
                "Paused daily imports"
                if body.paused
                else f"Daily at {body.hour}:00 UTC",
            ),
        )
    return {"message": "Schedule updated."}


class Change(BaseModel):
    action: Literal["save", "remove", "sync", "test", "create"]
    source: str
    config: dict[str, SecretStr] = {}


@app.post("/api/config", dependencies=[Depends(admin)])
def change(body: Change):
    source = body.source
    base = provider(source)
    if not lock.acquire(False):
        raise HTTPException(409, "Sync in progress. Try again later.")
    try:
        with db() as c:
            if body.action == "test":
                cfg = (
                    {k: v.get_secret_value() for k, v in body.config.items()}
                    if body.config
                    else vault.load(c, source)
                )
                try:
                    if cfg:
                        vault.validate(source, cfg)
                    elif source != base or not os.getenv(sources[base][0]):
                        raise ValueError
                    fetch = sources[base][1]
                    total = sum(1 for _ in (fetch(cfg) if cfg else fetch()))
                except Exception as e:
                    raise HTTPException(
                        400,
                        "Connection test failed ("
                        + type(e).__name__
                        + "). Check credentials, permissions and scope.",
                    )
                return {
                    "message": f"Read succeeded. {total} observations returned. Nothing saved."
                }
            if body.action in ("save", "create"):
                if body.action == "create" and (
                    source == base or any(s["source"] == source for s in connections(c))
                ):
                    raise HTTPException(409, "Use a unique account name.")
                try:
                    vault.store(
                        c,
                        source,
                        {k: v.get_secret_value() for k, v in body.config.items()},
                    )
                except ValueError:
                    raise HTTPException(
                        400, "Check fields, regions, HTTPS URL and project paths."
                    )
            elif body.action == "remove":
                c.execute("delete from connectors where source=%s", (source,))
            if body.action != "sync":
                c.execute("update sync set error='Pending' where source=%s", (source,))
            c.execute(
                "insert into audit(source,action) values(%s,%s)", (source, body.action)
            )
        if body.action == "sync" and not sync(source):
            return {"message": "Import failed. Check sync history."}
        return {
            "message": {
                "create": "Account added.",
                "save": "Saved. Run a sync to import findings.",
                "remove": "Removed. Existing records retained.",
                "sync": "Import complete.",
            }[body.action]
        }
    finally:
        lock.release()


class Link(BaseModel):
    canonical: str


@app.post("/api/assets/{asset_id}", dependencies=[Depends(admin)])
def link(asset_id: int, body: Link):
    canonical = body.canonical.strip()
    if len(canonical) > 128:
        raise HTTPException(400, "Use a shorter identifier")
    with db() as c:
        row = c.execute(
            "update assets set canonical=%s where id=%s returning source",
            (canonical or None, asset_id),
        ).fetchone()
        if not row:
            raise HTTPException(404, "Asset not found")
        c.execute(
            "insert into audit(source,action) values(%s,%s)",
            (row[0], f"Asset {asset_id} mapping updated"),
        )
    return {"message": "Mapping updated."}


class Context(BaseModel):
    critical: bool
    exposed: bool


@app.post("/api/context/{asset_id}", dependencies=[Depends(admin)])
def context(asset_id: int, body: Context):
    with db() as c:
        if not c.execute(
            "update assets set critical=%s, exposed=%s where id=%s returning id",
            (body.critical, body.exposed, asset_id),
        ).fetchone():
            raise HTTPException(404, "Unknown asset")
        c.execute(
            "insert into audit(source,action) values('Risk',%s)",
            (f"Asset {asset_id}: critical={body.critical}, exposed={body.exposed}",),
        )
    return {"message": "Asset context updated."}


@app.post("/api/targets", dependencies=[Depends(admin)])
def targets(body: dict[str, int]):
    if body.keys() != intelligence.defaults.keys() or not all(
        1 <= n <= 3650 for n in body.values()
    ):
        raise HTTPException(400, "Set each target to 1–3650 days.")
    with db() as c:
        for severity, days in body.items():
            c.execute("update targets set days=%s where severity=%s", (days, severity))
        c.execute("insert into audit(source,action) values('SLA',%s)", (str(body),))
    return {"message": "Remediation targets updated."}


class Acceptance(BaseModel):
    expires: dt.date
    reason: str


@app.post("/api/accept/{oid}", dependencies=[Depends(admin)])
def accept(oid: int, body: Acceptance):
    if (
        not 1 <= len(body.reason.strip()) <= 1000
        or body.expires <= dt.datetime.now(dt.timezone.utc).date()
    ):
        raise HTTPException(400, "Enter a reason and a future expiry date.")
    with db() as c:
        if not c.execute(
            "select id from observations where id=%s and state!='Resolved' for update",
            (oid,),
        ).fetchone():
            raise HTTPException(409, "Observation no longer open.")
        c.execute(
            "update exceptions set revoked=now() where observation=%s and revoked is null and expires>(now() at time zone 'UTC')::date",
            (oid,),
        )
        c.execute(
            "insert into exceptions(observation,reason,expires) values(%s,%s,%s)",
            (oid, body.reason.strip(), body.expires),
        )
        c.execute(
            "insert into audit(source,action) values('Risk',%s)",
            (f"Accepted observation {oid} until {body.expires}",),
        )
    return {"message": "Risk acceptance recorded."}


@app.post("/api/revoke/{eid}", dependencies=[Depends(admin)])
def revoke(eid: int):
    with db() as c:
        if not c.execute(
            "update exceptions set revoked=now() where id=%s and revoked is null returning id",
            (eid,),
        ).fetchone():
            raise HTTPException(409, "Exception no longer available.")
        c.execute(
            "insert into audit(source,action) values('Risk',%s)",
            (f"Revoked exception {eid}",),
        )
    return {"message": "Acceptance revoked."}


app.mount(
    "/",
    StaticFiles(
        directory=Path(__file__).parent / "ui/dist", html=True, check_dir=False
    ),
)
