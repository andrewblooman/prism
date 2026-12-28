import os, unittest, tempfile, uuid
from pathlib import Path
from unittest.mock import patch
from cryptography.exceptions import InvalidTag
import vault


@unittest.skipUnless(os.getenv("DATABASE_URL"), "Requires PostgreSQL")
class VaultTests(unittest.TestCase):
    def test_roundtrip(self):
        import psycopg

        with (
            tempfile.TemporaryDirectory() as d,
            patch.object(vault, "directory", Path(d)),
            psycopg.connect(os.environ["DATABASE_URL"]) as c,
        ):
            schema = "test_" + uuid.uuid4().hex
            c.execute("create schema " + schema)
            c.execute("set local search_path to " + schema)
            c.execute("create table sync(source text,error text)")
            vault.setup(c)
            for name, fields in vault.fields.items():
                config = dict(
                    zip(
                        fields,
                        {
                            "GitLab": ["https://gitlab.com", "org/repo", "fake-token"],
                            "AWS Inspector": ["eu-west-2", "fake-id", "fake-secret"],
                            "Defender for Endpoint": ["tenant", "app", "fake-secret"],
                        }[name],
                    )
                )
                vault.store(c, name, config)
                self.assertEqual(config, vault.load(c, name))
            for (blob,) in c.execute("select encrypted from connectors"):
                self.assertNotIn(b"fake-", bytes(blob))
            c.execute("update connectors set encrypted=encrypted || 'x'::bytea")
            with self.assertRaises(InvalidTag):
                vault.load(c, "GitLab")
            c.rollback()
