import json, os, subprocess, re
from urllib.parse import urlencode, urlsplit, quote
from urllib.request import Request, build_opener, HTTPRedirectHandler

env = os.environ
levels = ["Critical", "High", "Medium", "Low", "Info", "Unknown"]


def finding(asset, area, platform, code, title, severity, detail="", **extra):
    level = str(severity).title()
    if level in ("Informational", "Negligible"):
        level = "Info"
    return dict(
        **extra,
        asset=asset,
        area=area,
        platform=platform,
        code=code,
        title=title,
        severity=level if level in levels else "Unknown",
        detail=detail or "",
    )


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def request(url, headers=None, body=None):
    if urlsplit(url).scheme != "https":
        raise ValueError("HTTPS required")
    with build_opener(NoRedirect).open(
        Request(url, body, headers or {}), timeout=60
    ) as response:
        return json.load(response)


def inspector(env=env):
    for region in env["AWS_REGIONS"].split(","):
        data = subprocess.check_output(
            [
                "aws",
                "inspector2",
                "list-findings",
                "--region",
                region.strip(),
                "--filter-criteria",
                '{"findingStatus":[{"comparison":"EQUALS","value":"ACTIVE"}]}',
                "--output",
                "json",
                "--no-cli-pager",
            ],
            timeout=1800,
            stderr=subprocess.DEVNULL,
            env=None
            if env is os.environ
            else dict(
                env,
                PATH=os.environ["PATH"],
                AWS_CONFIG_FILE=os.devnull,
                AWS_SHARED_CREDENTIALS_FILE=os.devnull,
                AWS_EC2_METADATA_DISABLED="true",
            ),
        )
        for f in json.loads(data)["findings"]:
            pkg = f.get("packageVulnerabilityDetails", {})
            code = (
                pkg.get("vulnerabilityId")
                or " ".join(f.get("codeVulnerabilityDetails", {}).get("cwes", []))
                or f["type"]
            )
            for r in f["resources"]:
                platform = (
                    r.get("details", {}).get("awsEc2Instance", {}).get("platform")
                    or r["type"]
                )
                yield finding(
                    r["id"],
                    "Servers" if r["type"] == "AWS_EC2_INSTANCE" else "Other",
                    platform,
                    code,
                    f["title"],
                    f["severity"],
                    f.get("description"),
                    native=f.get("findingArn"),
                    cloud_tags=", ".join(
                        f"{k}={v}" for k, v in (r.get("tags") or {}).items()
                    ),
                    cvss=max(
                        (
                            x["baseScore"]
                            for x in pkg.get("cvss", [])
                            if x.get("baseScore") is not None
                        ),
                        default=None,
                    ),
                    guidance=f.get("remediation", {})
                    .get("recommendation", {})
                    .get("text"),
                    software=", ".join(
                        (p.get("name", "") + " " + p.get("version", "")).strip()
                        for p in pkg.get("vulnerablePackages", [])
                    ),
                    component=",".join(
                        sorted(
                            {
                                p["name"].lower()
                                for p in pkg.get("vulnerablePackages", [])
                                if p.get("name")
                            }
                        )
                    ),
                )


def defender(env=env):
    token = request(
        "https://login.microsoftonline.com/"
        + quote(env["MDE_TENANT"], safe="")
        + "/oauth2/v2.0/token",
        body=urlencode(
            dict(
                client_id=env["MDE_CLIENT"],
                client_secret=env["MDE_SECRET"],
                scope="https://api.securitycenter.microsoft.com/.default",
                grant_type="client_credentials",
            )
        ).encode(),
    )
    base = "https://api.security.microsoft.com/api/"

    def pages(path):
        url = base + path
        while url:
            if not url.startswith(base):
                raise ValueError("Unexpected next link")
            page = request(url, {"Authorization": "Bearer " + token["access_token"]})
            yield from page["value"]
            url = page.get("@odata.nextLink")

    machines = {m["id"]: m for m in pages("machines")}
    for v in pages("vulnerabilities/machinesVulnerabilities"):
        m = machines.get(v["machineId"], {})
        platform = m.get("osPlatform") or "Unknown"
        area = "Other"
        if (
            re.search(
                "server|linux|ubuntu|debian|centos|redhat|suse|rhel", platform, re.I
            )
            or m.get("deviceType") == "Server"
        ):
            area = "Servers"
        elif platform.startswith("Windows"):
            area = "Workstations"
        yield finding(
            m.get("computerDnsName") or v["machineId"],
            area,
            platform,
            v["cveId"],
            v["productName"] + " " + (v.get("productVersion") or ""),
            v["severity"],
            v.get("fixingKbId"),
            resource=v["machineId"],
            software=v["productName"] + " " + (v.get("productVersion") or ""),
            guidance=("Fixing KB: " + str(v["fixingKbId"]))
            if v.get("fixingKbId")
            else None,
            native=json.dumps(
                [
                    v["cveId"],
                    v.get("productVendor"),
                    v["productName"],
                    v.get("productVersion"),
                ]
            ),
            component=v["productName"].lower(),
        )


def gitlab(env=env):
    query = """query($path:ID!, $after:String){
      project(fullPath:$path){vulnerabilities(first:100,after:$after, states:[DETECTED,CONFIRMED]){
        pageInfo{hasNextPage endCursor}
        nodes{id title description severity identifiers{name value}}
      }}
    }"""
    for path in env["GITLAB_PROJECTS"].split(","):
        path = path.strip()
        cursor = None
        while True:
            result = request(
                env.get("GITLAB_URL", "https://gitlab.com").rstrip("/")
                + "/api/graphql",
                {
                    "Authorization": "Bearer " + env["GITLAB_TOKEN"],
                    "Content-Type": "application/json",
                },
                json.dumps(
                    dict(query=query, variables=dict(path=path, after=cursor))
                ).encode(),
            )
            if result.get("errors"):
                raise ValueError("GitLab query failed")
            page = result["data"]["project"]["vulnerabilities"]
            for v in page["nodes"]:
                ids = [i["name"] or i["value"] for i in v["identifiers"]]
                yield finding(
                    path,
                    "Code",
                    "GitLab",
                    " · ".join(ids) or "GitLab",
                    v["title"],
                    v["severity"],
                    v["description"],
                    native=v.get("id"),
                    resource=env.get("GITLAB_URL", "https://gitlab.com").rstrip("/")
                    + "/"
                    + path,
                )
            if not page["pageInfo"]["hasNextPage"]:
                break
            cursor = page["pageInfo"]["endCursor"]


sources = {
    "AWS Inspector": ("AWS_REGIONS", inspector),
    "Defender for Endpoint": ("MDE_TENANT", defender),
    "GitLab": ("GITLAB_PROJECTS", gitlab),
}
