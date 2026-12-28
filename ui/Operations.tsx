import { useState } from "react";
import type { Snapshot } from "./main";
type Plan = {
  id: number;
  title: string;
  owner: string;
  team: string;
  status: string;
  due: string;
  items: number[];
};
type Expected = {
  source: string;
  external_id: string;
  name: string;
  assessed: string | null;
};
type Asset = Snapshot["assets"][number];
export type Operations = {
  plans: Plan[];
  history: {
    id: number;
    plan: number;
    actor: string;
    note: string;
    at: string;
  }[];
  expected: Expected[];
};
type Props = {
  data: Snapshot;
  busy: boolean;
  load: (path: string, body: unknown) => Promise<void>;
  pick: (a: Asset) => void;
};
const day = 86400000;
const today = () => new Date().toISOString().slice(0, 10);
const date = (d: string) => new Date(d).toLocaleString("en-GB");
const text = (q: string, values: unknown[]) =>
  values.join(" ").toLowerCase().includes(q.trim().toLowerCase());
export function Remediation({
  data,
  busy,
  load,
  pick,
  seed,
  initial,
}: Props & { seed: number[]; initial: number }) {
  const [open, set] = useState(initial),
    [q, search] = useState(""),
    [filter, choose] = useState("All"),
    [ids, check] = useState(seed),
    [query, find] = useState(""),
    [limit, show] = useState(30);
  const admin = data.role === "admin";
  const plan = data.plans.find((p) => p.id === open);
  const assets = new Map(data.assets.map((a) => [a.id, a]));
  const rows = new Map(data.rows.map((r) => [r.id, r]));
  const remaining = (p: Plan) =>
    p.items.filter((id) => rows.get(id)?.state !== "Resolved").length;
  const late = (p: Plan) => p.status !== "Verified" && p.due < today();
  const match = (p: Plan, m: string) =>
    m === "All" ||
    (m === "Overdue"
      ? late(p)
      : m === "Active"
        ? !["Awaiting verification", "Verified"].includes(p.status)
        : p.status === m);
  const plans = data.plans.filter(
    (p) =>
      match(p, filter) &&
      text(q, [
        p.title,
        p.team,
        p.owner,
        p.status,
        ...p.items.map((id) => rows.get(id)?.code),
      ]),
  );
  const options = plan
    ? plan.items.map((i) => rows.get(i)!)
    : data.rows.filter(
        (r) =>
          r.state !== "Resolved" &&
          text(query, [
            r.title,
            r.code,
            r.severity,
            assets.get(r.asset_id)?.name,
            assets.get(r.asset_id)?.source,
            assets.get(r.asset_id)?.team,
          ]),
      );
  const creating = open === -1 && admin;
  const statuses =
    plan && remaining(plan) === 0
      ? ["Awaiting verification", "Verified"]
      : [
          "Planned",
          "In progress",
          "Blocked",
          ...(plan?.status === "Reopened" ? ["Reopened"] : []),
        ];
  function start() {
    check([]);
    find("");
    show(30);
    set(-1);
  }
  return (
    <>
      <div className="line">
        <p>
          {data.role === "Demo" ? "Simulated plans · " : ""}Track individual or
          grouped findings through verification.
        </p>
        {admin && (
          <button onClick={start} className="primary">
            New plan
          </button>
        )}
      </div>
      <div className="domain-metrics">
        {["All", "Active", "Overdue", "Awaiting verification", "Verified"].map(
          (m) => (
            <button
              key={m}
              className="metric"
              aria-pressed={filter === m}
              onClick={() => {
                choose(m);
                set(0);
              }}
            >
              {m}
              <strong>{data.plans.filter((p) => match(p, m)).length}</strong>
            </button>
          ),
        )}
      </div>
      {plan || creating ? (
        <section className="panel" key={open}>
          <div className="line">
            <h2>
              {plan
                ? "#" + plan.id + " · " + plan.title
                : "New remediation plan"}
            </h2>
            <button onClick={() => set(0)}>Back to plans</button>
          </div>
          {plan && (
            <p>
              {plan.status} · {plan.owner || "No individual owner"} ·{" "}
              {plan.team || "No team"} · Due {plan.due} · {remaining(plan)} of{" "}
              {plan.items.length} outstanding
            </p>
          )}
          {admin && (
            <form
              className="workform"
              key={JSON.stringify(plan) + data.history.length}
              onSubmit={async (e) => {
                e.preventDefault();
                const fields = Object.fromEntries(
                  new FormData(e.currentTarget),
                );
                await load(plan ? "plans/" + plan.id : "plans", {
                  ...fields,
                  items: plan?.items || ids,
                });
              }}
            >
              <div className="fields">
                <label>
                  Plan title
                  <input
                    name="title"
                    required
                    maxLength={160}
                    defaultValue={plan?.title}
                  />
                </label>
                <label>
                  Owner
                  <input
                    name="owner"
                    maxLength={120}
                    defaultValue={plan?.owner}
                  />
                </label>
                <label>
                  Team
                  <input
                    name="team"
                    maxLength={120}
                    defaultValue={plan?.team}
                  />
                </label>
                <label>
                  Due date
                  <input
                    type="date"
                    required
                    name="due"
                    defaultValue={plan?.due}
                  />
                </label>
                {plan && (
                  <label>
                    Status
                    <select name="status" defaultValue={plan.status}>
                      {statuses.map((s) => (
                        <option key={s}>{s}</option>
                      ))}
                    </select>
                  </label>
                )}
              </div>
              <label>
                {plan && !remaining(plan)
                  ? "Verification evidence or note"
                  : "Investigation note"}
                <textarea name="note" maxLength={4000} rows={2} />
              </label>
              <p>
                Assign an owner or team. Verification requires all linked
                observations to be resolved and a note confirming the fix.
              </p>
              <button
                className="primary"
                disabled={busy || (creating && !ids.length)}
              >
                {plan ? "Save changes" : "Create plan"}
              </button>
            </form>
          )}
          <div className="line panel">
            <h2>{creating ? ids.length + " selected" : "Linked findings"}</h2>
            {creating && (
              <>
                <input
                  type="search"
                  aria-label="Search open findings"
                  value={query}
                  onChange={(e) => {
                    find(e.target.value);
                    show(30);
                  }}
                  placeholder="Filter open findings…"
                />
                <button
                  disabled={!options.length || options.length > 5000}
                  onClick={() =>
                    check([...new Set([...ids, ...options.map((r) => r.id)])])
                  }
                >
                  Select all {options.length} matches
                </button>
                <button onClick={() => check([])}>Clear selection</button>
              </>
            )}
          </div>
          <div className="wide">
            <table>
              <thead>
                <tr>
                  {["Identifier", "Finding", "Asset", "Severity", "Status"].map(
                    (c) => (
                      <th key={c}>{c}</th>
                    ),
                  )}
                </tr>
              </thead>
              <tbody>
                {options.slice(0, limit).map((r) => {
                  const a = assets.get(r.asset_id)!;
                  return (
                    <tr key={r.id}>
                      <td>
                        {creating ? (
                          <label>
                            <input
                              type="checkbox"
                              checked={ids.includes(r.id)}
                              onChange={(e) =>
                                check(
                                  e.target.checked
                                    ? [...ids, r.id]
                                    : ids.filter((i) => i !== r.id),
                                )
                              }
                            />{" "}
                            {r.code}
                          </label>
                        ) : (
                          r.code
                        )}
                      </td>
                      <td>
                        {r.title}
                        <p>{a.source}</p>
                      </td>
                      <td>
                        <button onClick={() => pick(a)}>{a.name}</button>
                      </td>
                      <td>{r.severity}</td>
                      <td>{r.state}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          {options.length > limit && (
            <button onClick={() => show(limit + 30)}>Show more</button>
          )}
          {plan && (
            <>
              <h2>Plan history</h2>
              {data.history
                .filter((h) => h.plan === plan.id)
                .map((h) => (
                  <div key={h.id} className="log">
                    <b>
                      {h.actor} · {date(h.at)}
                    </b>
                    <p>{h.note}</p>
                  </div>
                ))}
            </>
          )}
        </section>
      ) : (
        <section className="panel">
          <div className="line">
            <h2>{filter} plans</h2>
            <input
              type="search"
              aria-label="Search plans"
              placeholder="Search title, team, owner or CVE…"
              value={q}
              onChange={(e) => search(e.target.value)}
            />
          </div>
          <div className="wide">
            <table>
              <thead>
                <tr>
                  {["Plan", "Owner / team", "Resolved", "Due", "Status"].map(
                    (l) => (
                      <th key={l}>{l}</th>
                    ),
                  )}
                </tr>
              </thead>
              <tbody>
                {plans.map((p) => (
                  <tr
                    key={p.id}
                    onClick={() => {
                      set(p.id);
                      show(30);
                    }}
                  >
                    <td>
                      <button className="asset-link">{p.title}</button>
                    </td>
                    <td>
                      {p.owner}
                      <p>{p.team}</p>
                    </td>
                    <td>
                      {p.items.length - remaining(p)} / {p.items.length}
                    </td>
                    <td className={late(p) ? "late" : ""}>{p.due}</td>
                    <td>
                      <span className="tag">{p.status}</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {!plans.length && <p>No matching plans.</p>}
        </section>
      )}
    </>
  );
}
export function Coverage({ data, load, busy, pick }: Props) {
  const [source, scope] = useState(""),
    [windowDays, days] = useState(7),
    [mode, choose] = useState("Expected"),
    [query, search] = useState(""),
    [limit, more] = useState(30);
  const key = (a: Asset | Expected) =>
    JSON.stringify([a.source, a.external_id]);
  const assets = data.assets.filter((a) => !source || a.source === source);
  const known = new Map(assets.map((a) => [key(a), a]));
  const expected = data.expected.filter((a) => !source || a.source === source);
  const expectedIds = new Set(expected.map(key));
  const lastSeen = new Map<number, string>();
  for (const r of data.rows)
    if (
      Date.parse(r.last_seen) >
      Date.parse(lastSeen.get(r.asset_id) || "1970-01-01")
    )
      lastSeen.set(r.asset_id, r.last_seen);
  const names = new Map<string, Set<string>>();
  for (const a of assets) {
    const n = a.name.trim().toLowerCase();
    if (!names.has(n)) names.set(n, new Set());
    names.get(n)!.add(a.canonical ? "shared:" + a.canonical : "id:" + a.id);
  }
  const rows = [
    ...expected,
    ...assets
      .filter((a) => !expectedIds.has(key(a)))
      .map((a) => ({ ...a, assessed: null })),
  ].map((e) => {
    const a = known.get(key(e)),
      flags: string[] = [];
    if (expectedIds.has(key(e))) {
      flags.push("Expected");
      if (!e.assessed) flags.push("Unconfirmed");
      else
        flags.push(
          Date.parse(today()) - Date.parse(e.assessed) < windowDays * day
            ? "Assessed"
            : "Stale",
        );
      if (!a) flags.push("No findings history");
    } else flags.push("Outside inventory");
    if (a && !a.team && !a.owner) flags.push("Unassigned");
    if (a && names.get(a.name.trim().toLowerCase())!.size > 1)
      flags.push("Possible duplicates");
    return { e, a, flags };
  });
  const count = (flag: string) =>
    rows.filter((r) => r.flags.includes(flag)).length;
  const selected = rows.filter(
    (r) =>
      r.flags.includes(mode) &&
      text(query, [
        r.e.name,
        r.e.external_id,
        r.e.source,
        r.a?.name,
        r.a?.team,
        r.a?.owner,
      ]),
  );
  return (
    <>
      <div className="line">
        <p>
          {data.role === "Demo" ? "Simulated inventory · " : ""}
          {expected.length
            ? Math.round((count("Assessed") * 100) / expected.length) +
              "% of expected assets have a recent assessment."
            : "No expected inventory supplied. Assessment coverage is unknown."}
        </p>
        <div className="flex">
          <select
            aria-label="Account"
            value={source}
            onChange={(e) => scope(e.target.value)}
          >
            <option value="">All accounts</option>
            {[
              ...new Set(
                [...data.providers, ...data.assets, ...data.expected].map(
                  (a) => a.source,
                ),
              ),
            ].map((s) => (
              <option key={s}>{s}</option>
            ))}
          </select>
          <select
            aria-label="Assessment window"
            value={windowDays}
            onChange={(e) => days(Number(e.target.value))}
          >
            {[1, 7, 14, 30, 90].map((n) => (
              <option key={n} value={n}>
                Last {n} {n === 1 ? "day" : "days"}
              </option>
            ))}
          </select>
        </div>
      </div>
      <div className="domain-metrics coverage-grid">
        {[
          "Expected",
          "Assessed",
          "Unconfirmed",
          "Stale",
          "No findings history",
          "Outside inventory",
          "Unassigned",
          "Possible duplicates",
        ].map((m) => (
          <button
            className="metric"
            key={m}
            aria-pressed={m === mode}
            onClick={() => {
              choose(m);
              more(30);
            }}
          >
            {m}
            <strong>{count(m)}</strong>
          </button>
        ))}
      </div>
      <section>
        <h2>Connector health</h2>
        <p>
          Import success and last finding dates do not establish assessment
          coverage. Only dated evidence in the expected inventory counts towards
          coverage.
        </p>
        {data.providers
          .filter((p) => !source || source === p.source)
          .map((p) => (
            <div className="line log connector-row" key={p.source}>
              <b>{p.source}</b>
              <span>
                {p.running
                  ? "Running"
                  : p.paused
                    ? "Paused"
                    : p.mode === "Unconfigured"
                      ? "Unconfigured"
                      : p.error ||
                        (!p.stamp
                          ? "Pending"
                          : Date.now() - Date.parse(p.stamp) > 36 * 3600000
                            ? "Stale"
                            : "Current")}
              </span>
              <span>{p.stamp ? date(p.stamp) : "No successful import"}</span>
            </div>
          ))}
        {data.role === "admin" && (
          <details>
            <summary>Import expected inventory</summary>
            <form
              className="workform"
              onSubmit={(e) => {
                e.preventDefault();
                const f = new FormData(e.currentTarget);
                if (
                  f.has("replace") &&
                  !confirm("Replace all expected inventory for this account?")
                )
                  return;
                load("inventory", {
                  source: f.get("source"),
                  content: f.get("content"),
                  replace: f.has("replace"),
                });
              }}
            >
              <label>
                Source account{" "}
                <select name="source" required>
                  {data.providers.map((p) => (
                    <option key={p.source}>{p.source}</option>
                  ))}
                </select>
              </label>
              <p>
                Paste CSV with one asset per line. Use the exact external ID
                from the asset profile. Name and last assessment date are
                optional. Blank dates clear prior evidence for those IDs.
              </p>
              <label>
                Inventory CSV
                <textarea
                  name="content"
                  required
                  rows={5}
                  placeholder={
                    "external_id,name,assessed\nasset-001,Payments server,YYYY-MM-DD"
                  }
                />
              </label>
              <label>
                <input name="replace" type="checkbox" /> Replace this account’s
                expected inventory
              </label>
              <button disabled={busy} className="primary">
                Import inventory
              </button>
            </form>
          </details>
        )}
      </section>
      <section className="panel">
        <div className="line">
          <h2>
            {mode} · {selected.length}
          </h2>
          <input
            aria-label="Search coverage"
            type="search"
            value={query}
            onChange={(e) => search(e.target.value)}
            placeholder="Search asset, owner or team…"
          />
        </div>
        <p>
          Coverage counts account and external ID pairs. Possible duplicates
          share a name but have separate identities. Unassigned assets have
          neither an owner nor a team.
        </p>
        <div className="wide">
          <table>
            <thead>
              <tr>
                {[
                  "Asset",
                  "Account",
                  "Assessment",
                  "Last finding",
                  "Owner / team",
                  "Flags",
                ].map((l) => (
                  <th key={l}>{l}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {selected.slice(0, limit).map(({ e, a, flags }) => (
                <tr key={key(e)}>
                  <td>
                    {a ? (
                      <button className="asset-link" onClick={() => pick(a)}>
                        {a.name}
                      </button>
                    ) : (
                      e.name
                    )}
                    <p>{e.external_id}</p>
                  </td>
                  <td>{e.source}</td>
                  <td>{e.assessed || "Unknown"}</td>
                  <td>
                    {a && lastSeen.has(a.id) ? date(lastSeen.get(a.id)!) : "—"}
                  </td>
                  <td>{a?.owner || a?.team || "—"}</td>
                  <td>{flags.filter((f) => f !== "Expected").join(" · ")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {selected.length > limit && (
          <button onClick={() => more(limit + 30)}>Show more</button>
        )}
      </section>
    </>
  );
}
