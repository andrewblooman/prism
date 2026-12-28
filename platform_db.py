import os, json
import psycopg
from psycopg.rows import dict_row
from sqlalchemy import create_engine
from alembic import command
from alembic.config import Config
from pathlib import Path
import vault


def db():
    return psycopg.connect(os.environ["DATABASE_URL"])


def migrate():
    engine = create_engine("postgresql+psycopg://", creator=db)
    cfg = Config()
    cfg.set_main_option("script_location", str(Path(__file__).parent / "migrations"))
    with engine.connect() as conn:
        cfg.attributes["connection"] = conn
        command.upgrade(cfg, "head")
    engine.dispose()
    with db() as c:
        vault.setup(c)
        vault.local_secret("viewer.token", True)
        if c.execute("select to_regclass('findings')").fetchone()[0]:
            for (source,) in c.execute("select distinct source from findings"):
                rows = (
                    c.cursor(row_factory=dict_row)
                    .execute("select * from findings where source=%s", (source,))
                    .fetchall()
                )
                reconcile(c, source, rows)
            c.execute("alter table findings rename to legacy_findings")
        c.execute(
            "update runs set result='Interrupted',finished=now() where finished is null"
        )


def reconcile(c, source, rows):
    from ownership import apply

    assets = {}
    observed = set()
    for r in rows:
        key = r.get("resource") or r["asset"]
        if key not in assets:
            assets[key] = c.execute(
                """insert into assets(source,external_id,name,area,platform,cloud_tags) values(%s,%s,%s,%s,%s,%s)
                on conflict(source,external_id) do update set name=excluded.name,area=excluded.area,platform=excluded.platform,cloud_tags=excluded.cloud_tags
                returning id""",
                (
                    source,
                    key,
                    r["asset"],
                    r["area"],
                    r["platform"],
                    r.get("cloud_tags", ""),
                ),
            ).fetchone()[0]
        ident = r.get("native") or json.dumps([r["code"], r["title"]])
        oid, state, first = c.execute(
            """insert into observations(asset_id,external_id,code,title,severity,detail,component,cvss,guidance,software)
            values(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
            on conflict(asset_id,external_id) do update set last_seen=now(),severity=excluded.severity,
            title=excluded.title,detail=excluded.detail,code=excluded.code,component=excluded.component,cvss=excluded.cvss,guidance=excluded.guidance,software=excluded.software,
            resolved_at=null,state=case when observations.state='Resolved' then 'Reopened' else observations.state end
            returning id,state,first_seen=now()""",
            (
                assets[key],
                ident,
                r["code"],
                r["title"],
                r["severity"],
                r["detail"],
                r.get("component"),
                r.get("cvss"),
                r.get("guidance"),
                r.get("software"),
            ),
        ).fetchone()
        if oid not in observed and (first or state == "Reopened"):
            c.execute(
                """insert into events(observation,state) select %s,%s where
                (select state from events where observation=%s order by id desc limit 1) is distinct from %s""",
                (oid, state, oid, state),
            )
        observed.add(oid)
    c.execute(
        """with gone as (update observations o set state='Resolved',resolved_at=now()
        from assets a where a.id=o.asset_id and a.source=%s and o.state!='Resolved' and not(o.id=any(%s::bigint[]))
        returning o.id) insert into events(observation,state) select id,'Resolved' from gone""",
        (source, list(observed)),
    )
    from remediation import reconcile_plans

    reconcile_plans(c, source)
    apply(c, source)
    return len(observed)
