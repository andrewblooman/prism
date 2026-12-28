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

Open Data sources as administrator. Use Configure for the default account or Add account for a separate account, tenant or GitLab instance. A named connection has independent credentials, import history and asset identities. Choose a stable label. To rotate credentials, re-enter all fields on the same connection. Test connection reads the entire scope without saving settings or importing findings. Save validates structure only.

Enabled accounts import on startup and daily at a configurable UTC hour (default midnight). New accounts can import on the next scheduler check. Pausing skips automatic imports. Sync now still works when paused. Check Sync history for in-progress and failed runs. Refresh for current results. Data sources flags snapshots older than 36 hours and shows a reminder within 14 days of the manually entered credential expiry. This is a reminder, not automatic rotation.

* AWS Inspector needs AWS CLI v2 on PATH, comma-separated regions and access keys with inspector2:ListFindings. Environment fallback uses AWS_REGIONS and the CLI credential chain.
* Defender for Endpoint uses tenant ID, client ID and secret. Environment fallback uses MDE_TENANT, MDE_CLIENT, MDE_SECRET. Configure Machine.Read.All and Vulnerability.Read.All application access.
* GitLab uses an HTTPS base URL, comma-separated namespace/project paths and a PAT with read_api and access to vulnerability reports. Verify the destination before saving. Environment fallback uses GITLAB_URL (default https://gitlab.com), GITLAB_PROJECTS and GITLAB_TOKEN.

Stored credentials override environment settings. Removing credentials retains findings. Only default connections can use environment fallback. PostgreSQL stores AES-256-GCM encrypted provider documents with a fresh nonce and provider name as associated data. Back up ~/.config/prism/master.key separately. Losing it prevents decryption. Do not share that file.

## Catalogue and ownership

Vulnerabilities groups identifiers across providers. Choose CVEs or CWEs, filter by domain, team or lifecycle, and expand an identifier to see assets, references and events. The catalogue counts linked aliases once and keeps source reports separate. It uses the highest observed risk and severity. CVSS, versions and remediation guidance depend on provider evidence. An observation containing multiple identifiers appears under each match and once in CSV exports.

Asset inventory supports team and environment filters. Admins can select up to 5,000 visible assets and assign an owner, team, business unit, environment or tags. These fields belong to each source asset and do not grant permissions. Name and AWS tag rules match case-insensitive substrings, fill blank fields in creation order and run again on import. Rules apply across accounts. Removing a rule preserves prior assignments. Only use provider tags suitable for all Prism viewers.

## Interpreting results

Each successful import updates observations and logs Open, Resolved and Reopened transitions. Resolved means absent from the latest successful source snapshot. Verify permissions and scope before inferring a fix. A narrower scan can also cause disappearances. Failed imports leave observations untouched.

In Asset inventory assign an identical shared ID to verified aliases. Clear it to unlink. The dashboard combines matching shared ID, CVE and component within the current filters and lifecycle view. It displays the highest severity and preserves individual evidence. Counts in inventory are per-source observations. The browser currently loads all observations and events. Recent history shows the last 200 runs and 100 admin actions.

## Tests and legacy preview

Prism.html is a standalone sample using the previous interface. Regenerate with `python3 preview.py` without DATABASE_URL. Run `PORT=8769 python3 app.py` to serve that demo with SQLite.

Run `npm test` for historical calculations. Run `.venv/bin/python -m unittest` with DATABASE_URL pointing to a test database for migration, reconciliation and vault tests in isolated schemas. Without it only fixture tests run. Build the live UI with `npm run build`. For the legacy sample test install jsdom@25.0.1 with npm --no-save and run node test.cjs.

## Risk and reporting

Prism downloads the [CISA Known Exploited Vulnerabilities catalogue](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and [FIRST EPSS data](https://www.first.org/epss/data_stats) at startup and after daily provider imports. It matches CVE identifiers locally. The last successful snapshot remains available after a failed refresh. Threat intelligence shows feed publication dates and refresh errors. Refresh the dashboard to see updates.

Scores are a local prioritisation heuristic. Severity contributes 40/30/20/10 for Critical/High/Medium/Low. KEV membership adds 25. The highest matched EPSS probability contributes up to 15. Business criticality and internet exposure each add 10. Set those flags on individual source assets in Asset inventory. Missing signals contribute zero. A low score with missing inputs should be reviewed. The score is not an exploitation probability.

SLA compliance measures currently open source observations before correlation. Defaults are 7/30/60/90 calendar days from first detection or most recent reopening. An admin can change targets for all open observations. Info and Unknown have no deadline. Due soon covers seven days. The within-target percentage excludes active acceptances. It is a point-in-time backlog measure, not historical compliance.

Administrators can accept an individual observation with a reason and expiry date, or revoke the acceptance. The exception ends at the start of the expiry date in UTC. The original deadline still applies after expiry. Resolution ends acceptance and reopening starts a new SLA interval. The shared admin role provides no individual attribution or second approver.

Executive report supports browser print or Save as PDF. CSV exports contain one row per matching source observation, including evidence behind correlated findings. Treat exports as sensitive. The read-only demo uses synthetic scores and dates.

## Remediation and coverage

Migration 004 adds plans, linked source observations, plan history and expected inventory. Existing findings are preserved. Administrators can start a plan from the investigation panel or use Remediation to select up to 5,000 open observations. Assign a team or owner, set a due date and record investigation notes. Membership is fixed at creation. Remediation dates track the work plan separately from severity-based SLAs. The shared admin role and automatic sync changes appear in plan history. All signed-in users can read notes.

Successful imports move a plan to Awaiting verification once all linked observations are resolved. Check that the source scope still covers the asset and verify the fix independently. An administrator must record evidence before setting Verified. If a linked observation reappears, the plan reopens automatically.

Coverage compares expected inventory with source records by account and exact external ID. Administrators can paste CSV per account, using the external ID shown in each asset profile. Use a dated assessment from an authoritative inventory or leave the date blank when unknown.

```csv
external_id,name,assessed
asset-001,Payments server,2026-12-01
asset-002,Unconfirmed device,
```

Import updates the listed rows, including clearing assessment dates when blank. Replace removes other expected rows for that account after confirmation. Neither operation changes findings. Coverage uses calendar days in UTC including today. It is unknown until expected inventory is supplied. Missing findings do not establish a clean scan. Possible duplicate flags use matching names across distinct identities and require manual review.
