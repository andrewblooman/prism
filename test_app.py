import json, unittest, tempfile
from unittest.mock import patch
import app, sources


class Tests(unittest.TestCase):
    def test_replace(self):
        with (
            tempfile.TemporaryDirectory() as path,
            patch.object(app, "root", app.Path(path)),
            patch.object(app, "live", False),
        ):
            app.initialize()
            before = json.loads(app.snapshot())["rows"]
            self.assertTrue(before)
            app.save("GitLab", [])
            self.assertEqual(
                json.loads(app.snapshot())["rows"],
                [r for r in before if r["source"] != "GitLab"],
            )

    @patch.dict(
        sources.env,
        AWS_REGIONS="eu-west-2",
        MDE_CLIENT="x",
        MDE_SECRET="x",
        MDE_TENANT="x",
        GITLAB_PROJECTS="org/repo",
        GITLAB_TOKEN="x",
    )
    def test_import(self):
        f = dict(
            type="PACKAGE_VULNERABILITY",
            title="test",
            severity="HIGH",
            resources=[dict(type="AWS_EC2_INSTANCE", id="i-1")],
        )
        with patch(
            "sources.subprocess.check_output",
            return_value=json.dumps(dict(findings=[f])),
        ):
            self.assertEqual(next(sources.inspector())["area"], "Servers")
        with patch(
            "sources.request",
            side_effect=[
                dict(access_token="x"),
                dict(value=[dict(id="a", osPlatform="Windows11")]),
                dict(
                    value=[
                        dict(
                            machineId="a",
                            cveId="CVE-X",
                            productName="test",
                            severity="High",
                        )
                    ]
                ),
            ],
        ):
            self.assertEqual(next(sources.defender())["area"], "Workstations")
        v = dict(
            title="test",
            severity="LOW",
            description="",
            identifiers=[dict(name="CWE-79")],
        )
        page = dict(nodes=[v], pageInfo=dict(hasNextPage=False))
        with patch(
            "sources.request",
            return_value=dict(data=dict(project=dict(vulnerabilities=page))),
        ):
            self.assertEqual(next(sources.gitlab())["code"], "CWE-79")
