import os, uuid, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
import api, vault
from sources import finding


@unittest.skipUnless(os.getenv("DATABASE_URL"), "Requires PostgreSQL")
class Platform(unittest.TestCase):
    def setUp(self):
        self.schema = "test_" + uuid.uuid4().hex
        with api.db() as c:
            c.execute("create schema " + self.schema)
        self.addCleanup(self.drop)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        for context in (
            patch.dict(
                os.environ,
                PGOPTIONS="-c search_path=" + self.schema,
                AWS_REGIONS="test",
            ),
            patch.object(vault, "directory", Path(temp.name)),
        ):
            context.start()
            self.addCleanup(context.stop)
        with api.db() as c:
            c.execute(
                "create table findings(source text,asset text,area text,platform text,code text,title text,severity text,detail text)"
            )
            c.execute(
                "insert into findings values ('AWS Inspector','a','Servers','Linux','CVE-2024-1234','title','High','description')"
            )
        api.migrate()
        api.migrate()

    def drop(self):
        with api.db() as c:
            c.execute("drop schema " + self.schema + " cascade")

    def test_history(self):
        source = "AWS Inspector"
        row = finding("a", "Servers", "Linux", "CVE-2024-1234", "title", "High")

        def run(rows):
            with patch.dict(api.sources, {source: ("AWS_REGIONS", lambda: iter(rows))}):
                return api.sync(source)

        self.assertTrue(run([row, row]))
        self.assertFalse(run(None))
        self.assertEqual(api.snapshot("viewer")["rows"][0]["state"], "Open")
        self.assertTrue(run([]))
        self.assertTrue(run([row]))
        self.assertTrue(run([row]))
        data = api.snapshot("viewer")
        self.assertEqual(len(data["rows"]), 1)
        self.assertEqual(
            [e["state"] for e in data["events"]], ["Reopened", "Resolved", "Open"]
        )
        self.assertEqual(len(data["runs"]), 5)

    def test_risk(self):
        import datetime as dt

        with api.db() as c:
            c.execute("insert into kev values ('CVE-2024-1234',current_date,'Fix it')")
            c.execute("insert into epss values ('CVE-2024-1234',0.4)")

        def current():
            return api.snapshot("admin")["rows"][0]

        r = current()
        self.assertEqual(r["score"], 61)
        api.context(r["asset_id"], api.Context(critical=True, exposed=True))
        self.assertEqual(current()["score"], 81)
        today = dt.datetime.now(dt.timezone.utc).date()
        body = api.Acceptance(
            expires=today + dt.timedelta(days=1), reason="planned maintenance"
        )
        api.accept(r["id"], body)
        self.assertEqual(current()["sla"], "Accepted")
        api.revoke(api.snapshot("admin")["exceptions"][0]["id"])
        self.assertEqual(current()["sla"], "On track")
        api.accept(r["id"], body)
        with api.db() as c:
            api.reconcile(c, "AWS Inspector", [])
        self.assertEqual(current()["sla"], "Resolved")
        with api.db() as c:
            api.reconcile(
                c,
                "AWS Inspector",
                [finding("a", "Servers", "Linux", "CVE-2024-1234", "title", "High")],
            )
        self.assertEqual(current()["sla"], "On track")
        api.revoke(api.snapshot("admin")["exceptions"][0]["id"])
        with api.db() as c:
            c.execute("update events set at=now()-interval '40 days'")
        self.assertEqual(current()["sla"], "Overdue")
