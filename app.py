import datetime as dt, sqlite3, random
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from contextlib import closing
from sources import finding, levels, env, sources, json

root = Path(__file__).parent
live = False

if env.get("DATABASE_URL") and __name__ == "__main__":
    raise SystemExit("Use ./run-local.sh for PostgreSQL")
port = int(env.get("PORT", 8765))


def db():
    return sqlite3.connect(root / "demo.db", timeout=30)


def sql(c, q, args=()):
    return c.execute(q.replace("?", "%s") if live else q, args)


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def save(source, rows):
    stamp = now()
    with closing(db()) as c:
        sql(c, "delete from findings where source=?", (source,))
        c.cursor().executemany(
            "insert into findings values ("
            + ",".join(["%s" if live else "?"] * 8)
            + ")",
            [
                (
                    source,
                    r["asset"],
                    r["area"],
                    r["platform"],
                    r["code"],
                    r["title"],
                    r["severity"],
                    r["detail"],
                )
                for r in rows
            ],
        )
        sql(
            c,
            "insert into sync values (?,?,?) on conflict(source) do update set stamp=excluded.stamp,error=''",
            (source, stamp, ""),
        )
        c.commit()


def seed(write=save):
    rng = random.Random(47)
    examples = [
        ("CVE-2021-44228", "Log4j remote code execution"),
        ("CVE-2023-4863", "WebP buffer overflow"),
        ("CVE-2024-6387", "OpenSSH signal handler race condition"),
        ("CVE-2023-38545", "curl heap buffer overflow"),
        ("CVE-2024-38063", "Windows TCP/IP remote code execution"),
        ("CVE-2023-23397", "Outlook elevation of privilege"),
        ("CWE-89", "SQL injection"),
        ("CWE-79", "Cross-site scripting"),
        ("CWE-798", "Hard-coded credentials"),
        ("CWE-22", "Path traversal"),
        ("CWE-918", "Server-side request forgery"),
        ("CWE-502", "Unsafe deserialization"),
    ]
    for source, area, platform, assets, choices in [
        (
            "AWS Inspector",
            "Servers",
            "Ubuntu 22.04",
            [
                "prod-api",
                "payments-db",
                "edge-proxy",
                "auth-prod",
                "build-runner",
                "cache",
            ],
            examples[:4],
        ),
        (
            "Defender for Endpoint",
            "Workstations",
            "Windows 11",
            ["LON-FIN", "LON-ENG", "NYC-OPS", "LON-HR", "NYC-IT", "LON-MKT"],
            examples[4:6] + examples[1:2],
        ),
        (
            "GitLab",
            "Code",
            "GitLab",
            [
                "core/payments",
                "web/portal",
                "infra/deploy",
                "core/identity",
                "data/ingest",
                "web/store",
            ],
            examples[6:],
        ),
        (
            "AI inventory",
            "AI",
            "Model service",
            ["inference", "assistant"],
            examples[8:],
        ),
    ]:
        rows = []
        for i in range({"Servers": 48, "Workstations": 84, "Code": 18, "AI": 4}[area]):
            server = area == "Workstations" and i % 7 == 0
            asset = (
                ("WIN-SRV" if server else assets[i % len(assets)])
                + "-"
                + str(i + 1).zfill(3)
            )
            for code, title in rng.sample(choices, rng.randint(1, len(choices))):
                rows.append(
                    finding(
                        asset,
                        "Servers" if server else area,
                        "Windows Server 2022" if server else platform,
                        code,
                        title,
                        rng.choices(levels[:4], [6, 24, 44, 26])[0],
                        "Illustrative finding. Severity and affected assets are simulated.",
                    )
                )
        write(source, rows)


def initialize():
    with closing(db()) as c:
        c.execute(
            "create table if not exists findings(source text, asset text, area text, platform text, code text, title text, severity text, detail text)"
        )
        c.execute(
            "create table if not exists sync(source text primary key, stamp text, error text)"
        )
        c.commit()
    if not live:
        seed()


def snapshot():
    with closing(db()) as c:
        if live:
            c.execute("set transaction isolation level repeatable read")
        else:
            c.execute("begin")
        statuses = {
            s: dict(stamp=t, error=e) for s, t, e in c.execute("select * from sync")
        }
        stored = (
            {s for (s,) in c.execute("select source from connectors")}
            if live
            else set()
        )
        for s, (key, _) in sources.items():
            statuses.setdefault(
                s,
                dict(
                    stamp="",
                    error="Pending" if env.get(key) or s in stored else "Unconfigured",
                ),
            )
            statuses[s]["stored"] = s in stored
            if live and not env.get(key) and s not in stored:
                statuses[s]["error"] = "Unconfigured"
        cur = c.execute("select * from findings")
        names = [d[0] for d in cur.description]
        return json.dumps(
            dict(
                live=live,
                statuses=statuses,
                levels=levels,
                rows=[dict(zip(names, r)) for r in cur],
            )
        ).encode()


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.headers.get("Host") not in (f"localhost:{port}", f"127.0.0.1:{port}"):
            return self.send_error(403)
        if self.path not in ("/", "/data"):
            return self.send_error(404)
        api = self.path == "/data"
        data = snapshot() if api else (root / "index.html").read_bytes()
        self.send_response(200)
        self.send_header(
            "Content-Type",
            ("application/json" if api else "text/html") + "; charset=utf-8",
        )
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors 'none'",
        )
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    initialize()
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.serve_forever()
