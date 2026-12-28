# prism
Vulnerability Management and Exposure Management Platform

Prism aggregates AWS Inspector, Microsoft Defender for Endpoint and GitLab reports. Explore CVEs and CWEs across Windows workstations, servers and repositories. The AI environment currently has sample coverage only.

![Prism overview with simulated findings](docs/overview.png)

## Try the read-only demo

Install Python 3.10+ and Node 24, then run the following from the repository root.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
npm ci
npm run build
.venv/bin/uvicorn demo_server:app --port 8766
```

Open http://127.0.0.1:8766. The demo generates synthetic observations and activity in memory. It runs independently of PostgreSQL and provider accounts.

## Investigating findings

- Select a severity, environment or age range. Search by CVE, CWE, component, asset or repository. Combine these with source, platform and lifecycle filters.
- Use Save view to keep a search. Saved views include the query and filters in browser storage shared by the same local role. Avoid sensitive search text on shared devices.
- Select a finding to inspect source reports and lifecycle events. Previous and Next move through the results. Escape closes the panel. Asset profiles include linked identities, priority findings, affected components and recent events.
- The 7, 30 and 90 day chart uses all source observations before correlation or filters. Each reopening begins a new interval. Mean time to resolution averages intervals ending inside the period. The current UTC day is partial. Finding age measures time from first detection, including time before a reopening.

## Live dashboard

Use a trusted workstation with Docker Compose, Python 3.10+, Node 24 and npm. From this directory:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
npm ci
npm run build
./run-local.sh
```

Open http://127.0.0.1:8765. Read one token in a private terminal and enter it at sign-in.

```bash
cat ~/.config/prism/admin.token
# Or for read-only access
cat ~/.config/prism/viewer.token
```

Admin can configure providers, run imports, see the administration history and map assets. Viewer can read findings, assets, source status and sync history. The browser keeps the token in memory until sign-out or reload. These are shared local roles. They do not identify individuals. Keep the server on loopback. Anyone with this OS account can read both tokens. Rotate a token by replacing its file with 32 random bytes encoded as 64 lowercase hexadecimal characters, mode 0600.

The launcher generates a .env with a random database password if absent. Keep this file with the database volume. For an external PostgreSQL database set DATABASE_URL and start `.venv/bin/uvicorn api:app --host 127.0.0.1 --port 8765 --no-access-log`. Run a single process. Rebuild with npm run build after frontend edits.

Startup applies Alembic migrations. Back up existing databases before upgrades. On the first upgrade current snapshot rows become observations with first seen set to migration time. The original table is retained as legacy_findings. Provider identifiers missing from legacy data can lead to one-time close and open events on reimport.

## Providers

Open Data sources as administrator. Enter all fields to replace a provider. Save validates structure. Use Sync now to check the actual import. The scheduler runs on startup and at 00:00 UTC while the service is running. Refresh the dashboard to see new results.

* AWS Inspector needs AWS CLI v2 on PATH, comma-separated regions and access keys with inspector2:ListFindings. Environment fallback uses AWS_REGIONS and the CLI credential chain.
* Defender for Endpoint uses tenant ID, client ID and secret. Environment fallback uses MDE_TENANT, MDE_CLIENT, MDE_SECRET. Configure Machine.Read.All and Vulnerability.Read.All application access.
* GitLab uses an HTTPS base URL, comma-separated namespace/project paths and a PAT with read_api and access to vulnerability reports. Verify the destination before saving. Environment fallback uses GITLAB_URL (default https://gitlab.com), GITLAB_PROJECTS and GITLAB_TOKEN.

Stored credentials override environment settings. Removing them restores fallback and retains findings. PostgreSQL stores AES-256-GCM encrypted provider documents with a fresh nonce and provider name as associated data. Back up ~/.config/prism/master.key separately. Losing it prevents decryption. Do not share that file.

## Interpreting results

Each successful import updates observations and logs Open, Resolved and Reopened transitions. Resolved means absent from the latest successful source snapshot. Verify permissions and scope before inferring a fix. A narrower scan can also cause disappearances. Failed imports leave observations untouched.

In Asset inventory assign an identical shared ID to verified aliases. Clear it to unlink. The dashboard combines matching shared ID, CVE and component within the current filters and lifecycle view. It displays the highest severity and preserves individual evidence. Counts in inventory are per-source observations. The browser currently loads all observations and events. Recent history shows the last 200 runs and 100 admin actions.

## Tests and legacy preview

Prism.html is a standalone sample using the previous interface. Regenerate with `python3 preview.py` without DATABASE_URL. Run `PORT=8769 python3 app.py` to serve that demo with SQLite.

Run `npm test` for historical calculations. Run `.venv/bin/python -m unittest` with DATABASE_URL pointing to a test database for migration, reconciliation and vault tests in isolated schemas. Without it only fixture tests run. Build the live UI with `npm run build`. For the legacy sample test install jsdom@25.0.1 with npm --no-save and run node test.cjs.
