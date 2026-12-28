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
import vault, intelligence, datetime as dt

lock = threading.Lock()


def sync(source):
    key, fetch = sources[source]
    with db() as c:
        if (
            not os.getenv(key)
            and not c.execute(
                "select 1 from connectors where source=%s", (source,)
            ).fetchone()
        ):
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


def schedule(stop):
    while not stop.is_set():
        for source in sources:
            try:
                with lock:
                    sync(source)
            except Exception:
                import logging

                logging.error("Database unavailable for %s", source)
        for name in intelligence.urls:
            try:
                intelligence.refresh(name)
            except Exception:
                import logging

                logging.error("Feed refresh failed for %s", name)
        stop.wait(86400 - time.time() % 86400)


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

        configured = {s for (s,) in c.execute("select source from connectors")}
        status = {row["source"]: row for row in read("select * from sync")}
        providers = []
        for name, (key, _) in sources.items():
            mode = (
                "Encrypted"
                if name in configured
                else "Environment"
                if os.getenv(key)
                else "Unconfigured"
            )
            providers.append(
                dict(
                    **status.get(name, dict(source=name, stamp="", error="Pending")),
                    mode=mode,
                )
            )
        return dict(
            role=user,
            providers=providers,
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


class Change(BaseModel):
    action: Literal["save", "remove", "sync"]
    source: str
    config: dict[str, SecretStr] = {}


@app.post("/api/config", dependencies=[Depends(admin)])
def change(body: Change):
    source = body.source
    if source not in sources:
        raise HTTPException(400, "Unknown source")
    if not lock.acquire(False):
        raise HTTPException(409, "Sync in progress. Try again later.")
    try:
        with db() as c:
            if body.action == "save":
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
