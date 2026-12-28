from fastapi import HTTPException
from psycopg import sql
from psycopg.types.json import Jsonb
from pydantic import BaseModel, Field
from typing import Literal
from platform_db import db


class Update(BaseModel):
    ids: list[int] = Field(default_factory=list, max_length=5000)
    values: dict[Literal["owner", "business_unit", "team", "environment", "tags"], str]
    selector: Literal["name", "cloud_tags"] | None = None
    pattern: str = ""


def apply(c, source=None):
    for selector, pattern, values in c.execute(
        "select selector,pattern,properties from ownership_rules order by id"
    ):
        for field, value in values.items():
            c.execute(
                sql.SQL("""update assets set {field}=%s where {field}='' and
                    strpos(lower({selector}),lower(%s))>0 and (%s::text is null or source=%s)""").format(
                    field=sql.Identifier(field), selector=sql.Identifier(selector)
                ),
                (value, pattern, source, source),
            )


def update(body: Update):
    values = {k: v.strip() for k, v in body.values.items()}
    if not values or any(len(v) > 256 for v in values.values()):
        raise HTTPException(
            400, "Provide at least one field, up to 256 characters each."
        )
    with db() as c:
        if body.selector:
            if (
                not body.pattern.strip()
                or len(body.pattern) > 120
                or not all(values.values())
            ):
                raise HTTPException(
                    400, "Rules need a match and a non-empty assignment."
                )
            c.execute(
                "insert into ownership_rules(selector,pattern,properties) values(%s,%s,%s)",
                (body.selector, body.pattern.strip(), Jsonb(values)),
            )
            apply(c)
            msg = "Created rule and filled matching unassigned fields."
        else:
            if not body.ids:
                raise HTTPException(400, "Select assets first.")
            for field, value in values.items():
                count = c.execute(
                    sql.SQL("update assets set {}=%s where id=any(%s)").format(
                        sql.Identifier(field)
                    ),
                    (value, body.ids),
                ).rowcount
            if count != len(set(body.ids)):
                raise HTTPException(409, "Refresh the asset list.")
            msg = f"Updated {count} assets."
        c.execute(
            "insert into audit(source,action) values ('Ownership',%s)",
            (msg + " Fields: " + ", ".join(values),),
        )
    return {"message": msg}


def remove(rule_id: int):
    with db() as c:
        c.execute("delete from ownership_rules where id=%s", (rule_id,))
        c.execute(
            "insert into audit(source,action) values ('Ownership',%s)",
            (f"Removed rule {rule_id}",),
        )
    return {"message": "Rule removed. Existing assignments retained."}
