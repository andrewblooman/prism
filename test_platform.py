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
