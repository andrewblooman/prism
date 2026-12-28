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

    def test_named_accounts(self):
        account = "GitLab / Finance"
        config = dict(
            GITLAB_URL="https://gitlab.example",
            GITLAB_PROJECTS="team/project",
            GITLAB_TOKEN="example",
        )

        def read(cfg):
            if cfg["GITLAB_TOKEN"] != "example":
                raise ValueError("private")
            yield finding("team/project", "Code", "GitLab", "CWE-79", "Example", "High")

        with patch.dict(api.sources, {"GitLab": ("GITLAB_PROJECTS", read)}):
            api.change(api.Change(action="test", source=account, config=config))
            self.assertFalse(api.snapshot("admin")["runs"])
            for source, action in [("GitLab", "save"), (account, "create")]:
                api.change(api.Change(action=action, source=source, config=config))
                self.assertTrue(api.sync(source))
            with self.assertRaises(api.HTTPException):
                api.change(
                    api.Change(
                        action="test",
                        source=account,
                        config={**config, "GITLAB_TOKEN": "invalid"},
                    )
                )
            with api.db() as c:
                self.assertEqual(vault.load(c, account), config)
                api.reconcile(c, account, [])
            api.set_schedule(api.Schedule(source=account, hour=8, paused=True))
            data = api.snapshot("admin")
            self.assertTrue(
                next(s for s in data["providers"] if s["source"] == account)["paused"]
            )
            self.assertEqual(
                [r["state"] for r in data["rows"] if r["code"] == "CWE-79"],
                ["Open", "Resolved"],
            )

    def test_assignments(self):
        import ownership

        oid = api.snapshot("viewer")["assets"][0]["id"]
        ownership.update(ownership.Update(ids=[oid], values={"owner": "Sam"}))
        ownership.update(
            ownership.Update(
                selector="name", pattern="a", values={"owner": "Alex", "team": "Ops"}
            )
        )
        ownership.update(
            ownership.Update(
                selector="cloud_tags",
                pattern="env=prod",
                values={"environment": "Production"},
            )
        )
        with api.db() as c:
            api.reconcile(
                c,
                "AWS Inspector",
                [
                    finding(
                        "a",
                        "Servers",
                        "Linux",
                        "CVE-2024-1234",
                        "title",
                        "High",
                        cloud_tags="Env=Prod",
                        cvss=7.5,
                    )
                ],
            )
        data = api.snapshot("viewer")
        a = data["assets"][0]
        self.assertEqual(
            (a["owner"], a["team"], a["environment"]), ("Sam", "Ops", "Production")
        )
        self.assertEqual(data["rows"][0]["cvss"], 7.5)

    def test_remediation_lifecycle(self):
        import remediation as rm
        import datetime as dt

        def snap():
            return api.snapshot("admin")

        plan = rm.Plan(
            title="Patch servers",
            owner="Sam",
            due=dt.date.today(),
            items=[snap()["rows"][0]["id"]],
        )
        rm.create(plan)
        pid = snap()["plans"][0]["id"]
        plan.status = "Verified"
        with self.assertRaises(api.HTTPException):
            rm.edit(pid, plan)
        with api.db() as c:
            api.reconcile(c, "AWS Inspector", [])
        self.assertEqual(snap()["plans"][0]["status"], "Awaiting verification")
        with self.assertRaises(api.HTTPException):
            rm.edit(pid, plan)
        plan.note = "Validated updated version"
        rm.edit(pid, plan)
        self.assertEqual(snap()["plans"][0]["status"], "Verified")
        with api.db() as c:
            api.reconcile(
                c,
                "AWS Inspector",
                [finding("a", "Servers", "Linux", "CVE-2024-1234", "title", "High")],
            )
        data = snap()
        self.assertEqual(data["plans"][0]["status"], "Reopened")
        self.assertEqual(len(data["history"]), 4)
        self.assertEqual(data["history"][0]["actor"], "Sync")

    def test_expected_inventory(self):
        from remediation import Inventory

        def send(text):
            api.inventory(Inventory(source="AWS Inspector", content=text, replace=True))

        send("external_id,name,assessed\na,Server,2020-01-01\nb")
        for invalid in ("a\na", "a,Server,9999-01-01", ""):
            with self.assertRaises(api.HTTPException):
                send(invalid)
        self.assertEqual(len(api.snapshot("viewer")["expected"]), 2)
        send("c")
        self.assertEqual(api.snapshot("viewer")["expected"][0]["external_id"], "c")
        self.assertEqual(len(api.snapshot("viewer")["rows"]), 1)
