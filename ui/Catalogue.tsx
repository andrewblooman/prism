import { useState } from "react";
import type { Snapshot } from "./main";
import { exportRows } from "./Risk";
type Entry = Snapshot["rows"][number];
type Asset = Snapshot["assets"][number];
type Props = {
  data: Snapshot;
  busy: boolean;
  load: (path: string, body: unknown) => Promise<void>;
};
const unique = (items: string[]) => [...new Set(items.filter(Boolean))].sort();
const date = (v: string) => new Date(v).toLocaleDateString("en-GB");
export function Catalogue({
  data,
  q,
  pick,
}: {
  data: Snapshot;
  q: string;
  pick: (a: Asset) => void;
}) {
  const [kind, change] = useState("CVE"),
    [team, choose] = useState(""),
    [kev, known] = useState(false),
    [area, filter] = useState(""),
    [active, expand] = useState(""),
    [limit, more] = useState(25),
    [mode, show] = useState("Open");
  const assets = new Map(data.assets.map((a) => [a.id, a]));
  const entries = new Map<string, Entry[]>();
  for (const row of data.rows) {
    const a = assets.get(row.asset_id)!;
    if (
      (area && a.area !== area) ||
      (team && (a.team || "Unassigned") !== team)
    )
      continue;
    for (const code of new Set(
      row.code.toUpperCase().match(/\b(?:CVE-\d{4}-\d{4,}|CWE-\d+)\b/g) || [],
    )) {
      if (!code.startsWith(kind)) continue;
      const rows = entries.get(code) || [];
      rows.push(row);
      entries.set(code, rows);
    }
  }
  const groups = [...entries]
    .map(([code, history]) => {
      const rows = history.filter(
        (r) =>
          mode === "All" || (r.state === "Resolved") === (mode === "Resolved"),
      );
      const affected = new Set(
        rows.map((r) => {
          const a = assets.get(r.asset_id)!;
          return a.canonical ? "shared:" + a.canonical : "id:" + a.id;
        }),
      );
      const intel = history.flatMap((r) => r.intel).find((i) => i.cve === code);
      const score = rows.reduce((s, r) => Math.max(s, r.score), 0);
      const cvss = rows.reduce(
        (v, r) => (r.cvss == null ? v : Math.max(v, r.cvss)),
        -1,
      );
      const severity = [
        "Critical",
        "High",
        "Medium",
        "Low",
        "Info",
        "Unknown",
      ].find((l) => rows.some((r) => r.severity === l));
      return { code, history, rows, affected, intel, score, cvss, severity };
    })
    .filter(
      (g) =>
        g.rows.length &&
        (!kev || g.intel?.kev) &&
        g.rows.some((r) =>
          [
            g.code,
            r.title,
            r.software,
            ...Object.values(assets.get(r.asset_id)!),
          ]
            .join(" ")
            .toLowerCase()
            .includes(q.trim().toLowerCase()),
        ),
    )
    .sort((a, b) => b.score - a.score || b.affected.size - a.affected.size);
  const evidence = [...new Set(groups.flatMap((g) => g.rows))];
  return (
    <>
      <p>
        {groups.length} unique {kind}s · {evidence.length} source observations ·{" "}
        {data.role === "Demo"
          ? "Simulated data"
          : "Highest observed severity and risk"}
      </p>
      <section className="panel">
        <div className="flex tools">
          <select
            aria-label="Identifier type"
            value={kind}
            onChange={(e) => {
              change(e.target.value);
              known(false);
            }}
          >
            <option value="CVE">Vulnerabilities (CVE)</option>
            <option value="CWE">Weaknesses (CWE)</option>
          </select>
          <select
            aria-label="Status"
            value={mode}
            onChange={(e) => show(e.target.value)}
          >
            {["Open", "Resolved", "All"].map((s) => (
              <option key={s}>{s}</option>
            ))}
          </select>
          <select
            aria-label="Environment domain"
            value={area}
            onChange={(e) => filter(e.target.value)}
          >
            <option value="">All domains</option>
            {unique(data.assets.map((a) => a.area)).map((a) => (
              <option key={a}>{a}</option>
            ))}
          </select>
          <select
            aria-label="Team"
            value={team}
            onChange={(e) => choose(e.target.value)}
          >
            <option value="">All teams</option>
            {unique(data.assets.map((a) => a.team || "Unassigned")).map((t) => (
              <option key={t}>{t}</option>
            ))}
          </select>
          {kind === "CVE" && (
            <button
              aria-pressed={kev}
              className={kev ? "primary" : ""}
              onClick={() => known(!kev)}
            >
              KEV only
            </button>
          )}
          <button onClick={() => exportRows(evidence, data)}>Export CSV</button>
        </div>
        <div className="wide">
          <table>
            <thead>
              <tr>
                {[
                  kind,
                  "Severity",
                  ...(kind === "CVE" ? ["CVSS", "EPSS", "KEV"] : []),
                  "Assets",
                  "Reports",
                  "Risk",
                ].map((h) => (
                  <th key={h}>{h}</th>
                ))}
              </tr>
            </thead>
            {groups.slice(0, limit).map((g) => (
              <tbody key={g.code}>
                <tr onClick={() => expand(active === g.code ? "" : g.code)}>
                  <td>
                    <button
                      aria-expanded={active === g.code}
                      className="asset-link"
                    >
                      {g.code}
                    </button>
                  </td>
                  <td>{g.severity}</td>
                  {kind === "CVE" && (
                    <>
                      <td>{g.cvss < 0 ? "—" : g.cvss.toFixed(1)}</td>
                      <td>
                        {g.intel?.epss == null
                          ? "—"
                          : (100 * g.intel.epss).toFixed(2) + "%"}
                      </td>
                      <td>
                        {g.intel?.kev
                          ? "Yes"
                          : data.feeds.some(
                                (f) => f.name === "KEV" && f.checked,
                              ) || data.role === "Demo"
                            ? "No"
                            : "—"}
                      </td>
                    </>
                  )}
                  <td>{g.affected.size}</td>
                  <td>{g.rows.length}</td>
                  <td>
                    <b>{g.score}</b>
                  </td>
                </tr>
                {active === g.code && (
                  <tr>
                    <td colSpan={kind === "CVE" ? 8 : 5}>
                      <h2>{g.rows[0].title}</h2>
                      <p>
                        First detected{" "}
                        {date(g.history.map((r) => r.first_seen).sort()[0])} ·
                        Last seen{" "}
                        {date(
                          g.history
                            .map((r) => r.last_seen)
                            .sort()
                            .at(-1)!,
                        )}{" "}
                        ·{" "}
                        {g.history.filter((r) => r.state === "Resolved").length}{" "}
                        resolved observations
                      </p>
                      <a
                        target="_blank"
                        rel="noreferrer"
                        href={
                          kind === "CVE"
                            ? "https://nvd.nist.gov/vuln/detail/" + g.code
                            : "https://cwe.mitre.org/data/definitions/" +
                              g.code.slice(4) +
                              ".html"
                        }
                      >
                        Reference for {g.code} ↗
                      </a>
                      {g.intel?.kev && <p>CISA · {g.intel.kev.action}</p>}
                      {unique(g.rows.map((r) => r.guidance || "")).map((t) => (
                        <p key={t}>{t}</p>
                      ))}
                      <h2>Affected assets</h2>
                      {g.rows.map((r) => {
                        const a = assets.get(r.asset_id)!;
                        return (
                          <div className="line evidence" key={r.id}>
                            <button onClick={() => pick(a)}>{a.name}</button>
                            <span>
                              {r.software || r.component || a.platform}
                            </span>
                            <span>
                              {a.team || "Unassigned"} · {a.source}
                            </span>
                            <span>
                              {r.state} · {r.sla}
                            </span>
                          </div>
                        );
                      })}
                      <details>
                        <summary>Exposure history</summary>
                        {data.events
                          .filter((e) =>
                            g.history.some((r) => r.id === e.observation),
                          )
                          .map((e) => (
                            <p key={e.id}>
                              {date(e.at)} · {e.state} ·{" "}
                              {
                                assets.get(
                                  g.history.find((r) => r.id === e.observation)!
                                    .asset_id,
                                )?.name
                              }
                            </p>
                          ))}
                      </details>
                    </td>
                  </tr>
                )}
              </tbody>
            ))}
          </table>
        </div>
        {!groups.length && <p>No matching identifiers in this view.</p>}
        {groups.length > limit && (
          <button onClick={() => more(limit + 25)}>Show more</button>
        )}
      </section>
    </>
  );
}

export const attributes = {
  team: "Team",
  owner: "Owner",
  business_unit: "Business unit",
  environment: "Environment",
  tags: "Tags",
};
export function Assign({
  data,
  busy,
  load,
  ids,
  single = false,
}: Props & { ids: number[]; single?: boolean }) {
  const [key, field] = useState("team"),
    [rule, selector] = useState(""),
    [value, set] = useState("");
  if (data.role !== "admin") return null;
  return (
    <details>
      <summary>
        {single ? "Edit ownership" : "Bulk assignment and classification rules"}
      </summary>
      <form
        className="flex tools"
        onSubmit={(e) => {
          e.preventDefault();
          const form = new FormData(e.currentTarget);
          if (
            !rule &&
            ids.length > 1 &&
            !confirm("Update " + ids.length + " selected assets?")
          )
            return;
          load("ownership", {
            ids: rule ? [] : ids,
            values: { [key]: value },
            selector: rule || null,
            pattern: form.get("pattern") || "",
          });
        }}
      >
        {!single && (
          <select
            value={rule}
            aria-label="Assignment method"
            onChange={(e) => selector(e.target.value)}
          >
            <option value="">Selected assets ({ids.length})</option>
            <option value="name">Name contains</option>
            <option value="cloud_tags">AWS tag contains</option>
          </select>
        )}
        {rule && (
          <input
            name="pattern"
            required
            maxLength={120}
            placeholder="Match text"
          />
        )}
        <select
          aria-label="Field"
          value={key}
          onChange={(e) => {
            field(e.target.value);
            set("");
          }}
        >
          {Object.entries(attributes).map(([k, label]) => (
            <option key={k} value={k}>
              {label}
            </option>
          ))}
        </select>
        <input
          aria-label="New value"
          value={value}
          onChange={(e) => set(e.target.value)}
          placeholder="New value"
          required={!!rule}
          maxLength={256}
        />
        <button disabled={busy || (!rule && !ids.length)}>
          {rule ? "Create rule" : value.trim() ? "Assign" : "Clear field"}
        </button>
      </form>
      {!single && (
        <>
          <p>
            Rules fill empty fields across all sources on creation and during
            imports. The oldest matching rule wins. Removing a rule keeps
            existing assignments.
          </p>
          {data.rules.map((r) => (
            <p key={r.id}>
              {r.selector} contains “{r.pattern}” →{" "}
              {Object.entries(r.properties)
                .map(([k, v]) => k + " = " + v)
                .join(", ")}{" "}
              <button
                disabled={busy}
                onClick={() => load("rules/" + r.id + "/remove", {})}
              >
                Remove rule
              </button>
            </p>
          ))}
        </>
      )}
    </details>
  );
}
export function Inventory({
  data,
  busy,
  load,
  inventory,
  pick,
}: Props & { inventory: Asset[]; pick: (a: Asset) => void }) {
  const [ids, select] = useState<number[]>([]),
    [team, choose] = useState(""),
    [environment, filter] = useState("");
  const rows = inventory.filter(
    (a) =>
      (!team || (a.team || "Unassigned") === team) &&
      (!environment || (a.environment || "Unassigned") === environment),
  );
  const admin = data.role === "admin";
  const selected = rows.filter((a) => ids.includes(a.id)).map((a) => a.id);
  const counts = new Map<number, number>();
  for (const r of data.rows)
    if (r.state !== "Resolved")
      counts.set(r.asset_id, (counts.get(r.asset_id) || 0) + 1);
  return (
    <section className="panel">
      <div className="line">
        <h2>{rows.length} source assets</h2>
        <div className="flex">
          <select
            aria-label="Team"
            value={team}
            onChange={(e) => choose(e.target.value)}
          >
            <option value="">All teams</option>
            {unique(data.assets.map((a) => a.team || "Unassigned")).map((t) => (
              <option key={t}>{t}</option>
            ))}
          </select>
          <select
            aria-label="Environment"
            value={environment}
            onChange={(e) => filter(e.target.value)}
          >
            <option value="">All environments</option>
            {unique(data.assets.map((a) => a.environment || "Unassigned")).map(
              (t) => (
                <option key={t}>{t}</option>
              ),
            )}
          </select>
        </div>
      </div>
      <p>Select an asset to open its profile.</p>
      <Assign {...{ data, busy, load }} ids={selected} />
      <div className="wide">
        <table>
          <thead>
            <tr>
              {admin && (
                <th>
                  <input
                    type="checkbox"
                    aria-label="Select visible assets"
                    checked={!!rows.length && selected.length === rows.length}
                    onChange={(e) =>
                      select(e.target.checked ? rows.map((a) => a.id) : [])
                    }
                  />
                </th>
              )}
              {[
                "Asset",
                "Platform",
                "Team / owner",
                "Environment",
                "Source",
                "Shared ID",
                "Open",
              ].map((h) => (
                <th key={h}>{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map((a) => (
              <tr key={a.id} onClick={() => pick(a)}>
                {admin && (
                  <td onClick={(e) => e.stopPropagation()}>
                    <input
                      type="checkbox"
                      aria-label={"Select " + a.name}
                      checked={ids.includes(a.id)}
                      onChange={(e) =>
                        select(
                          e.target.checked
                            ? [...ids, a.id]
                            : ids.filter((id) => id !== a.id),
                        )
                      }
                    />
                  </td>
                )}
                <td>
                  <button>{a.name}</button>
                </td>
                <td>{a.platform}</td>
                <td>
                  {a.team || "Unassigned"}
                  <p>{a.owner}</p>
                </td>
                <td>{a.environment || "—"}</td>
                <td>{a.source}</td>
                <td>{a.canonical || "—"}</td>
                <td>{counts.get(a.id) || 0}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
