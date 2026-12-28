import { useState } from "react";
import type { Snapshot } from "./main";
import { Download, Printer } from "lucide-react";
import { Trends } from "./Trends";

export type Analysis = {
  score: number;
  factors: Record<string, number>;
  sla: string;
  due: string | null;
  intel: {
    cve: string;
    epss: number | null;
    kev: null | { added: string; action: string };
  }[];
};
export type Policy = {
  targets: Record<string, number>;
  feeds: {
    name: string;
    checked: string | null;
    published: string | null;
    total: number | null;
    error: string | null;
  }[];
  exceptions: {
    id: number;
    observation: number;
    created: string;
    expires: string;
    reason: string;
    revoked: string | null;
  }[];
};
type Entry = Snapshot["rows"][number];
type Props = {
  data: Snapshot;
  busy: boolean;
  load: (path: string, body: unknown) => Promise<void>;
};
const date = (d: string | null) =>
  d ? new Date(d).toLocaleDateString("en-GB") : "—";
const pct = (n: number | null) =>
  n == null ? "—" : (n * 100).toFixed(2) + "%";
const kev = (r: Entry) => r.intel.some((i) => i.kev);
const probability = (r: Entry) =>
  r.intel.reduce<number | null>(
    (v, i) => (i.epss == null ? v : Math.max(v ?? 0, i.epss)),
    null,
  );
function csvCell(value: unknown) {
  const raw = String(value ?? "");
  return (
    '"' +
    (/^[\s\u0000]*[=+@-]/.test(raw) ? "'" : "") +
    raw.replaceAll('"', '""') +
    '"'
  );
}
export function exportRows(rows: Entry[], data: Snapshot) {
  const assets = new Map(data.assets.map((a) => [a.id, a]));
  const content = [
    [
      "Observation",
      "Source",
      "Asset",
      "Environment",
      "Identifier",
      "Title",
      "Severity",
      "Risk",
      "KEV matches",
      "Max EPSS probability",
      "State",
      "SLA",
      "Due UTC",
      "First seen",
      "Last seen",
    ],
    ...rows.map((r) => {
      const a = assets.get(r.asset_id)!;
      return [
        r.id,
        a.source,
        a.name,
        a.area,
        r.code,
        r.title,
        r.severity,
        r.score,
        r.intel
          .filter((i) => i.kev)
          .map((i) => i.cve)
          .join("; "),
        probability(r),
        r.state,
        r.sla,
        r.due,
        r.first_seen,
        r.last_seen,
      ];
    }),
  ]
    .map((row) => row.map(csvCell).join(","))
    .join("\r\n");
  const a = document.createElement("a");
  a.href = URL.createObjectURL(
    new Blob([content], { type: "text/csv;charset=utf-8" }),
  );
  a.download =
    "prism-" +
    data.role.toLowerCase() +
    "-" +
    new Date().toISOString().slice(0, 10) +
    ".csv";
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
export function RiskDetail({ r, data, load, busy }: Props & { r: Entry }) {
  const exception = data.exceptions.find(
    (e) => e.observation === r.id && !e.revoked,
  );
  return (
    <div className="risk-detail">
      <div className="line">
        <strong>Risk {r.score} / 100</strong>
        <span className={"tag " + (r.sla === "Overdue" ? "late" : "")}>
          {r.sla}
        </span>
      </div>
      <p>
        {r.due ? "Due " + new Date(r.due).toLocaleString() : "No deadline"} ·{" "}
        {r.severity}
      </p>
      <details>
        <summary>Score breakdown</summary>
        {Object.entries(r.factors).map(([name, value]) => (
          <p className="line" key={name}>
            <span>{name}</span>
            <b>+{value}</b>
          </p>
        ))}
        <p>
          Missing signals add zero points. Scores prioritise review and are not
          probabilities.
        </p>
      </details>
      {r.intel.map((i) => (
        <p key={i.cve}>
          <b>{i.cve}</b> · EPSS {pct(i.epss)}
          {i.kev && (
            <>
              <br />
              <b>CISA KEV · {i.kev.added}</b>
              <br />
              {i.kev.action}
            </>
          )}
        </p>
      ))}
      {r.sla === "Accepted" && exception && (
        <p>
          Accepted until {exception.expires} UTC · {exception.reason}
        </p>
      )}
      {data.role === "admin" &&
        r.state !== "Resolved" &&
        (r.sla === "Accepted" && exception ? (
          <button
            disabled={busy}
            onClick={() => load("revoke/" + exception.id, {})}
          >
            Revoke acceptance
          </button>
        ) : (
          <details>
            <summary>Accept risk</summary>
            <form
              onSubmit={(e) => {
                e.preventDefault();
                load(
                  "accept/" + r.id,
                  Object.fromEntries(new FormData(e.currentTarget)),
                );
              }}
            >
              <label>
                Reason
                <input
                  name="reason"
                  required
                  maxLength={1000}
                  pattern=".*\S.*"
                />
              </label>
              <label>
                Expires at midnight UTC
                <input
                  type="date"
                  required
                  name="expires"
                  min={new Date(Date.now() + 86400000)
                    .toISOString()
                    .slice(0, 10)}
                />
              </label>
              <button className="primary" disabled={busy}>
                Confirm acceptance
              </button>
            </form>
          </details>
        ))}
    </div>
  );
}
export function RiskPage({ data, load, busy, page }: Props & { page: number }) {
  const [mode, choose] = useState(page === 12 ? "Accepted" : "All"),
    [q, search] = useState(""),
    [limit, show] = useState(20),
    [selected, pick] = useState<number>();
  const assets = new Map(data.assets.map((a) => [a.id, a]));
  const open = data.rows
    .filter((r) => r.state !== "Resolved")
    .sort((a, b) => b.score - a.score);
  const metrics = ["All", "KEV", "Overdue", "Due soon", "Accepted"];
  const matches = (r: Entry, m: string) =>
    m === "All" || (m === "KEV" ? kev(r) : r.sla === m);
  const rows = open.filter(
    (r) =>
      matches(r, mode) &&
      [r.code, r.title, assets.get(r.asset_id)?.name, r.severity]
        .join(" ")
        .toLowerCase()
        .includes(q.trim().toLowerCase()),
  );
  const admin = data.role === "admin",
    report = page === 13;
  const breakdown = Object.keys(data.targets).map((level) => {
    const items = open.filter((r) => r.severity === level);
    const covered = items.filter((r) => r.sla !== "Accepted");
    const overdue = covered.filter((r) => r.sla === "Overdue").length;
    return {
      level,
      total: items.length,
      accepted: items.length - covered.length,
      overdue,
      within: covered.length ? pct(1 - overdue / covered.length) : "—",
    };
  });
  return (
    <div className="risk-page">
      <div className="line">
        <p>
          {data.role === "Demo"
            ? "Simulated intelligence and observations"
            : "Open source observations · before cross-source grouping"}{" "}
          · {new Date().toLocaleDateString("en-GB")}
        </p>
        <div className="flex no-print">
          <button className="flex" onClick={() => exportRows(rows, data)}>
            <Download size={16} />
            Export CSV
          </button>
          {report && (
            <button className="primary flex" onClick={() => window.print()}>
              <Printer size={16} />
              Print / save PDF
            </button>
          )}
        </div>
      </div>
      <div className="domain-metrics">
        {metrics.map((m) => (
          <button
            className="metric"
            key={m}
            aria-pressed={m === mode}
            disabled={report}
            onClick={() => {
              choose(m);
              show(20);
              pick(undefined);
            }}
          >
            {m === "All"
              ? "Open observations"
              : m === "KEV"
                ? "Known exploited"
                : m}
            <strong>{open.filter((r) => matches(r, m)).length}</strong>
          </button>
        ))}
      </div>
      {(page === 10 || report) && (
        <section>
          <h2>Threat intelligence</h2>
          <p>
            CISA KEV identifies CVEs with known exploitation. FIRST EPSS
            estimates exploitation probability over 30 days. Each observation
            uses the highest matched probability.
          </p>
          {data.role !== "Demo" &&
            ["KEV", "EPSS"].map((name) => {
              const f = data.feeds.find((f) => f.name === name);
              return (
                <p key={name}>
                  <b>{name}</b> · {f?.total?.toLocaleString() ?? "No"} records ·
                  published {f?.published ?? "—"} · last successful check{" "}
                  {date(f?.checked ?? null)}{" "}
                  {f?.error
                    ? " · Refresh failed: " + f.error
                    : f?.checked &&
                        Date.now() - Date.parse(f.checked) > 48 * 3600000
                      ? " · Stale"
                      : !f
                        ? " · Waiting for first refresh"
                        : ""}
                </p>
              );
            })}
          <p>
            Priority score out of 100 · severity up to 40, KEV 25, EPSS up to
            15, critical asset 10, internet facing 10. Missing signals add zero.
          </p>
        </section>
      )}
      {report && <Trends events={data.events} />}
      {(page === 11 || report) && (
        <section>
          <h2>Remediation targets</h2>
          <p>
            Days from detection or most recent reopening. Accepted risks are
            excluded from the within-target percentage. Due soon means within
            seven days.
          </p>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              load(
                "targets",
                Object.fromEntries(new FormData(e.currentTarget)),
              );
            }}
          >
            <div className="scroll">
              <table>
                <thead>
                  <tr>
                    {[
                      "Severity",
                      "Days",
                      "Open",
                      "Overdue",
                      "Accepted",
                      "Within target",
                    ].map((l) => (
                      <th key={l}>{l}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {breakdown.map((b) => (
                    <tr key={b.level}>
                      <td>{b.level}</td>
                      <td>
                        {admin && !report ? (
                          <input
                            aria-label={b.level + " days"}
                            name={b.level}
                            type="number"
                            min={1}
                            max={3650}
                            required
                            defaultValue={data.targets[b.level]}
                          />
                        ) : (
                          data.targets[b.level]
                        )}
                      </td>
                      <td>{b.total}</td>
                      <td>{b.overdue}</td>
                      <td>{b.accepted}</td>
                      <td>{b.within}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {admin && !report && (
              <button className="primary" disabled={busy}>
                Save targets
              </button>
            )}
          </form>
        </section>
      )}
      {page === 12 && (
        <section>
          <h2>Exception history</h2>
          <p>
            Acceptances apply to one source observation. Expiry, revocation or
            resolution ends the exception. Select Open observations to review
            other findings.
          </p>
          {data.exceptions.map((e) => {
            const r = data.rows.find((r) => r.id === e.observation);
            return (
              <p key={e.id}>
                <b>
                  {r?.code} · {r && assets.get(r.asset_id)?.name}
                </b>{" "}
                · {date(e.created)} to {e.expires} UTC ·{" "}
                {e.revoked
                  ? "Revoked"
                  : r?.sla === "Accepted"
                    ? "Active"
                    : r?.state === "Resolved"
                      ? "Resolved"
                      : "Ended"}
                <br />
                {e.reason}
              </p>
            );
          })}
        </section>
      )}
      <section>
        <div className="line">
          <h2>
            {report
              ? "Highest priority observations"
              : mode + " · " + rows.length + " observations"}
          </h2>
          {!report && (
            <input
              aria-label="Search observations"
              type="search"
              value={q}
              placeholder="Search CVE, asset or finding…"
              onChange={(e) => {
                search(e.target.value);
                show(20);
              }}
            />
          )}
        </div>
        <div className="scroll">
          <table>
            <thead>
              <tr>
                {[
                  "Risk",
                  "Identifier",
                  "Asset",
                  "Severity",
                  "KEV",
                  "EPSS",
                  "Due",
                  "Status",
                ].map((l) => (
                  <th key={l}>{l}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.slice(0, report ? 10 : limit).map((r) => (
                <RiskRow
                  key={r.id}
                  {...{ data, r, load, busy }}
                  name={assets.get(r.asset_id)!.name}
                  expanded={selected === r.id}
                  toggle={() => pick(selected === r.id ? undefined : r.id)}
                />
              ))}
            </tbody>
          </table>
        </div>
        {!rows.length && <p>No matching observations.</p>}
        {!report && rows.length > limit && (
          <button onClick={() => show(limit + 20)}>Show more</button>
        )}
      </section>
    </div>
  );
}
function RiskRow({
  data,
  r,
  name,
  expanded,
  toggle,
  busy,
  load,
}: Props & { r: Entry; name: string; expanded: boolean; toggle: () => void }) {
  return (
    <>
      <tr onClick={toggle}>
        <td>
          <b>{r.score}</b>
        </td>
        <td>
          <button aria-expanded={expanded}>{r.code}</button>
        </td>
        <td>{name}</td>
        <td>{r.severity}</td>
        <td>
          {kev(r)
            ? "Yes"
            : data.role !== "Demo" &&
                !data.feeds.find((f) => f.name === "KEV" && f.checked)
              ? "—"
              : r.intel.length
                ? "No"
                : "—"}
        </td>
        <td>{pct(probability(r))}</td>
        <td>{date(r.due)}</td>
        <td className={r.sla === "Overdue" ? "late" : ""}>{r.sla}</td>
      </tr>
      {expanded && (
        <tr className="no-print">
          <td colSpan={8}>
            <h2>
              {r.title} · {data.assets.find((a) => a.id === r.asset_id)?.source}
            </h2>
            <RiskDetail {...{ data, r, busy, load }} />
          </td>
        </tr>
      )}
    </>
  );
}
