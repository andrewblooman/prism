import csv, io, datetime as dt
from pydantic import BaseModel, Field, ConfigDict
from fastapi import HTTPException
from platform_db import db


class Plan(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    title: str = Field(min_length=1, max_length=160)
    owner: str = Field(default="", max_length=120)
    team: str = Field(default="", max_length=120)
    due: dt.date
    items: list[int] = Field(min_length=1, max_length=5000)
    note: str = Field(default="", max_length=4000)
    status: str = Field(default="Planned", min_length=1, max_length=50)


def log(c, pid, note, actor="Admin"):
    c.execute(
        "insert into plan_history(plan,actor,note) values (%s,%s,%s)",
        (pid, actor, note),
    )
    c.execute(
        "insert into audit(source,action) values('Remediation',%s)",
        (f"{actor} updated plan {pid}",),
    )


def write(body, pid=None):
    if not body.owner and not body.team:
        raise HTTPException(400, "Assign a team or owner.")
    ids = sorted(set(body.items))
    with db() as c:
        rows = c.execute(
            "select id,state from observations where id=any(%s) order by id for update",
            (ids,),
        ).fetchall()
        if len(rows) != len(ids):
            raise HTTPException(409, "Refresh the finding list.")
        remaining = any(state != "Resolved" for _, state in rows)
        fields = (body.title, body.owner, body.team, body.due, body.status)
        if pid is None:
            if not remaining or body.status != "Planned":
                raise HTTPException(400, "Select open findings for a new plan.")
            pid = c.execute(
                "insert into plans(title,owner,team,due,status) values(%s,%s,%s,%s,%s) returning id",
                fields,
            ).fetchone()[0]
            c.execute(
                "insert into plan_items select %s,unnest(%s::bigint[])", (pid, ids)
            )
        else:
            old = c.execute(
                "select status from plans where id=%s for update", (pid,)
            ).fetchone()
            if not old:
                raise HTTPException(404, "Plan not found.")
            if ids != [
                i
                for (i,) in c.execute(
                    "select observation from plan_items where plan=%s order by observation",
                    (pid,),
                )
            ]:
                raise HTTPException(409, "Plan membership cannot be changed.")
            if body.status == "Verified" and (remaining or not body.note):
                raise HTTPException(
                    409, "Resolve every finding and record verification evidence."
                )
            if not remaining and body.status not in (
                "Verified",
                "Awaiting verification",
            ):
                raise HTTPException(
                    409, "Plan is ready for verification. Refresh to review."
                )
            if remaining and body.status not in (
                "Planned",
                "In progress",
                "Blocked",
                "Reopened",
            ):
                raise HTTPException(400, "Select a work status.")
            c.execute(
                "update plans set title=%s,owner=%s,team=%s,due=%s,status=%s where id=%s",
                (*fields, pid),
            )
        log(
            c,
            pid,
            f"{body.title} · {body.status} · {body.owner or 'No owner'} · {body.team or 'No team'} · Due {body.due}"
            + ("\n" + body.note if body.note else ""),
        )
    return {"message": f"Plan #{pid} saved."}


def create(body: Plan):
    return write(body)


def edit(pid: int, body: Plan):
    return write(body, pid)


def reconcile_plans(c, source):
    plans = c.execute(
        """select id,status from plans where id in
        (select pi.plan from plan_items pi join observations o on pi.observation=o.id
         join assets a on o.asset_id=a.id where a.source=%s) order by id for update""",
        (source,),
    ).fetchall()
    for pid, status in plans:
        remaining = c.execute(
            "select 1 from plan_items pi join observations o on o.id=pi.observation where pi.plan=%s and o.state!='Resolved' limit 1",
            (pid,),
        ).fetchone()
        if not remaining and status not in ("Verified", "Awaiting verification"):
            new = "Awaiting verification"
        elif remaining and status in ("Verified", "Awaiting verification"):
            new = "Reopened"
        else:
            continue
        c.execute("update plans set status=%s where id=%s", (new, pid))
        log(c, pid, f"{source} · {new}", "Sync")


class Inventory(BaseModel):
    source: str
    content: str = Field(max_length=2000000)
    replace: bool = False


def inventory(body: Inventory, c):
    rows = {}
    today = dt.datetime.now(dt.timezone.utc).date()
    try:
        for line in csv.reader(io.StringIO(body.content), strict=True):
            if not line or line == ["external_id", "name", "assessed"]:
                continue
            if not 1 <= len(line) <= 3:
                raise ValueError
            key, name, when = [s.strip() for s in line + [""] * (3 - len(line))]
            assessed = dt.date.fromisoformat(when) if when else None
            if (
                not key
                or key in rows
                or (assessed and assessed > today)
                or max(map(len, line)) > 512
            ):
                raise ValueError
            rows[key] = (body.source, key, name or key, assessed)
    except (ValueError, csv.Error):
        raise HTTPException(
            400,
            "Use unique asset IDs, optional names and past or current YYYY-MM-DD dates.",
        )
    if not rows:
        raise HTTPException(400, "Provide at least one asset.")
    if body.replace:
        c.execute("delete from expected_assets where source=%s", (body.source,))
    c.cursor().executemany(
        """insert into expected_assets values (%s,%s,%s,%s)
        on conflict(source,external_id) do update set name=excluded.name,assessed=excluded.assessed""",
        list(rows.values()),
    )
    msg = (
        ("Replaced inventory with " if body.replace else "Updated ")
        + str(len(rows))
        + " expected assets."
    )
    c.execute("insert into audit(source,action) values(%s,%s)", (body.source, msg))

    return {"message": msg}
