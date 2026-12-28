import json, os, re, secrets
from pathlib import Path
from urllib.parse import urlsplit
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

fields = {
    "AWS Inspector": ["AWS_REGIONS", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"],
    "Defender for Endpoint": ["MDE_TENANT", "MDE_CLIENT", "MDE_SECRET"],
    "GitLab": ["GITLAB_URL", "GITLAB_PROJECTS", "GITLAB_TOKEN"],
}
directory = Path.home() / ".config" / "prism"


def local_secret(name, create):
    path = directory / name
    if create and not path.exists():
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            f.write(secrets.token_hex(32) + "\n")
    if path.is_symlink() or path.stat().st_mode & 0o077:
        raise PermissionError("Restrict Prism key files to owner only")
    value = path.read_text().strip()
    if not re.fullmatch("[a-f0-9]{64}", value):
        raise ValueError("Invalid local key")
    return value


def setup(c):
    c.execute("""create table if not exists connectors(
      source text primary key check(source in ('AWS Inspector','Defender for Endpoint','GitLab')),
      encrypted bytea not null, updated_at timestamptz not null default now())""")
    fresh = not c.execute("select 1 from connectors limit 1").fetchone()
    local_secret("master.key", fresh)
    local_secret("admin.token", True)


def cipher():
    return AESGCM(bytes.fromhex(local_secret("master.key", False)))


def validate(source, config):
    source = source.split(" / ", 1)[0]
    if not isinstance(config, dict) or set(config) != set(fields[source]):
        raise ValueError
    for v in config.values():
        if (
            not isinstance(v, str)
            or not v.strip()
            or len(v) > 8192
            or not v.isprintable()
            or v != v.strip()
        ):
            raise ValueError
    if source == "AWS Inspector":
        if not all(
            re.fullmatch("[a-z]{2}(-[a-z]+)+-[0-9]+", r.strip())
            for r in config["AWS_REGIONS"].split(",")
        ):
            raise ValueError
    elif source == "GitLab":
        url = urlsplit(config["GITLAB_URL"])
        if (
            url.scheme != "https"
            or not url.hostname
            or url.username is not None
            or url.query
            or url.fragment
            or "\\" in url.geturl()
        ):
            raise ValueError
        if not all(
            re.fullmatch(r"[\w.-]+(?:/[\w.-]+)+", p.strip())
            for p in config["GITLAB_PROJECTS"].split(",")
        ):
            raise ValueError
    else:
        if not all(re.fullmatch(r"[\w.-]+", config[k]) for k in fields[source][:2]):
            raise ValueError


def store(c, source, config):
    validate(source, config)
    nonce = os.urandom(12)
    blob = nonce + cipher().encrypt(nonce, json.dumps(config).encode(), source.encode())
    c.execute(
        """insert into connectors(source,encrypted) values(%s,%s)
        on conflict(source) do update set encrypted=excluded.encrypted, updated_at=now()""",
        (source, blob),
    )
    c.execute("update sync set error='Pending' where source=%s", (source,))


def load(c, source):
    row = c.execute(
        "select encrypted from connectors where source=%s", (source,)
    ).fetchone()
    if row is None:
        return None
    blob = bytes(row[0])
    config = json.loads(cipher().decrypt(blob[:12], blob[12:], source.encode()))
    validate(source, config)
    return config
