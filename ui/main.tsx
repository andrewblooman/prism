import { Remediation, Coverage, type Operations } from "./Operations";
import { ListChecks, ScanLine } from "lucide-react";
import { Catalogue, Inventory, Assign, attributes } from "./Catalogue";
import { BookOpen } from "lucide-react";
import {
  RiskDetail,
  RiskPage,
  exportRows,
  type Policy,
  type Analysis,
} from "./Risk";
import { Radar, Timer, FileCheck, ChartColumn } from "lucide-react";
import { useState, useEffect, useRef, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import {
  BookmarkPlus,
  X,
  ArrowUpDown,
  ShieldCheck,
  AlertTriangle,
  LayoutDashboard,
  ShieldAlert,
  Boxes,
  Monitor,
  Server,
  Code,
  Sparkles,
  Layers,
  Database,
  History,
  Sun,
  Moon,
  LogOut,
  RefreshCw,
} from "lucide-react";
import "./style.css";
import { Trends } from "./Trends";
const demo = document.documentElement.dataset.demo === "true";
const ages = ["0–7 days", "8–30 days", "31–90 days", "91+ days"];
function age(r: Row) {
  const d = Math.floor((Date.now() - Date.parse(r.first_seen)) / 86400000);
  return d <= 7 ? 0 : d <= 30 ? 1 : d <= 90 ? 2 : 3;
}
type View = {
  name: string;
  page: number;
  q: string;
  severity: string;
  source: string;
  resolved: boolean;
  group: string;
  scope: number[];
  ageFilter: string;
  platform: string;
  order: string;
  reopened: boolean;
};
function views(role: string): View[] {
  try {
    return JSON.parse(localStorage.getItem("prism.views." + role) || "[]");
  } catch {
    return [];
  }
}

type Asset = Record<keyof typeof attributes, string> & {
  cloud_tags: string;
  critical: boolean;
  exposed: boolean;
  id: number;
  name: string;
  source: string;
  external_id: string;
  canonical: string | null;
  area: string;
  platform: string;
};
type Row = Analysis & {
  cvss: number | null;
  guidance: string | null;
  software: string | null;
  id: number;
  asset_id: number;
  code: string;
  title: string;
  detail: string;
  severity: string;
  state: string;
  component: string | null;
  first_seen: string;
  last_seen: string;
};
type Evidence = Row & { asset: Asset };
export type Snapshot = Operations &
  Policy & {
    role: string;
    assets: Asset[];
    rows: Row[];
    rules: {
      id: number;
      selector: string;
      pattern: string;
      properties: Record<string, string>;
    }[];
    providers: {
      hour: number;
      paused: boolean;
      expires: string | null;
      updated: string | null;
      running: boolean;
      source: string;
      mode: string;
      error: string;
      stamp: string;
    }[];
    events: { id: number; observation: number; state: string; at: string }[];
    runs: {
      id: number;
      source: string;
      result: string;
      started: string;
      finished: string;
      total: number;
    }[];
    audit: { id: number; source: string; action: string; at: string }[];
  };
const levels = ["Critical", "High", "Medium", "Low", "Info", "Unknown"],
  colors = ["#ed5076", "#f9934a", "#ecba39", "#699afa", "#40bfbd", "#8997ae"];
const pages = [
  "Overview",
  "Findings",
  "Asset inventory",
  "Workstations",
  "Servers",
  "Code",
  "AI",
  "Other",
  "Data sources",
  "Sync history",
  "Threat intelligence",
  "SLA compliance",
  "Risk exceptions",
  "Executive report",
  "Vulnerabilities",
  "Remediation",
  "Coverage",
];
const domains: Record<
  number,
  { unit: string; plural: string; facet: string; search: string }
> = {
  3: {
    unit: "Workstation",
    plural: "Workstations",
    facet: "Windows version",
    search: "Search Windows devices, CVEs or software…",
  },
  4: {
    unit: "Server",
    plural: "Servers",
    facet: "Operating system",
    search: "Search servers, CVEs or packages…",
  },
  5: {
    unit: "Repository",
    plural: "Repositories",
    facet: "Repository",
    search: "Search repositories, CWEs or CVEs…",
  },
  6: {
    unit: "AI asset",
    plural: "AI assets",
    facet: "Service type",
    search: "Search AI services or findings…",
  },
  7: {
    unit: "Resource",
    plural: "Resources",
    facet: "Resource type",
    search: "Search resources or findings…",
  },
};
function defaultGroup(page: number) {
  return page === 5 ? "Repositories" : domains[page] ? "Assets" : "";
}
function osFamily(value: string) {
  if (/windows/i.test(value)) return "Windows";
  if (
    /linux|ubuntu|debian|centos|red.?hat|suse|rhel|rocky|alma|fedora|alpine|amzn|bottlerocket/i.test(
      value,
    )
  )
    return "Linux";
  return "Unspecified";
}
function facetValue(a: Asset, page: number) {
  if (page === 5) return a.name;
  if (page === 4 && a.platform === "AWS_EC2_INSTANCE") return "Unknown OS";
  if (page === 3 || page === 4)
    return a.platform
      .replace(/_/g, " ")
      .replace(/windows(?=server|[0-9])/i, "Windows ")
      .replace(/server(?=\d)/i, "Server ");
  return a.platform;
}
const icons = [
  LayoutDashboard,
  ShieldAlert,
  Boxes,
  Monitor,
  Server,
  Code,
  Sparkles,
  Layers,
  Database,
  History,
  Radar,
  Timer,
  FileCheck,
  ChartColumn,
  BookOpen,
  ListChecks,
  ScanLine,
];
const fields: Record<string, string[][]> = {
  "AWS Inspector": [
    ["AWS_REGIONS", "Regions", "eu-west-2, us-east-1"],
    ["AWS_ACCESS_KEY_ID", "Access key ID"],
    ["AWS_SECRET_ACCESS_KEY", "Secret access key"],
  ],
  "Defender for Endpoint": [
    ["MDE_TENANT", "Tenant ID", "Directory ID"],
    ["MDE_CLIENT", "Client ID", "Application ID"],
    ["MDE_SECRET", "Client secret value"],
  ],
  GitLab: [
    ["GITLAB_URL", "GitLab URL", "https://gitlab.com"],
    ["GITLAB_PROJECTS", "Project paths", "group/repo, group/other"],
    ["GITLAB_TOKEN", "Personal access token"],
  ],
};
const date = (s: string) => (s ? new Date(s).toLocaleString() : "—");
function Table({ cols, children }: { cols: string[]; children: ReactNode }) {
  return (
    <div style={{ overflow: "auto" }}>
      <table>
        <thead>
          <tr>
            {cols.map((c) => (
              <th key={c}>{c}</th>
            ))}
          </tr>
        </thead>
        <tbody>{children}</tbody>
      </table>
    </div>
  );
}
function Modal({
  close,
  children,
}: {
  close: () => void;
  children: ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    ref.current?.showModal();
  }, []);
  return (
    <dialog ref={ref} onClose={close}>
      <button style={{ float: "right" }} onClick={close}>
        Close
      </button>
      {children}
    </dialog>
  );
}
function App() {
  const [dark, theme] = useState(
    localStorage.theme
      ? localStorage.theme === "dark"
      : matchMedia("(prefers-color-scheme:dark)").matches,
  );
  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
    localStorage.theme = dark ? "dark" : "light";
  }, [dark]);
  const [seed, seedPlan] = useState<number[]>([]),
    [initial, openPlan] = useState(0);
  const [data, set] = useState<Snapshot>(),
    [busy, wait] = useState(false),
    [msg, say] = useState(""),
    [page, go] = useState(0),
    [q, search] = useState(""),
    [severity, sev] = useState(""),
    [source, src] = useState(""),
    [resolved, state] = useState(false),
    [group, by] = useState(""),
    [start, offset] = useState(0),
    [config, edit] = useState(""),
    [selected, select] = useState<Evidence[]>([]),
    [asset, pick] = useState<Asset>(),
    [scope, filter] = useState<number[]>([]);
  const token = useRef("");
  const [ageFilter, setAge] = useState(""),
    [platform, setPlatform] = useState(""),
    [order, sort] = useState("Severity"),
    [reopened, onlyReopened] = useState(false),
    [saved, store] = useState<View[]>([]),
    [saving, showSave] = useState(false);
  useEffect(() => {
    if (demo) load();
  }, []);
  useEffect(() => {
    store(data ? views(data.role) : []);
  }, [data?.role]);
  useEffect(() => {
    select([]);
  }, [
    q,
    severity,
    source,
    resolved,
    group,
    scope,
    ageFilter,
    platform,
    order,
    reopened,
    page,
    data,
  ]);
  useEffect(() => {
    const escape = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !document.querySelector("dialog[open]"))
        select([]);
    };
    window.addEventListener("keydown", escape);
    return () => window.removeEventListener("keydown", escape);
  }, []);

  function reset(target = page) {
    setAge("");
    setPlatform("");
    sort("Severity");
    onlyReopened(false);
    showSave(false);
    search("");
    sev("");
    src("");
    state(false);
    by(defaultGroup(target));
    offset(0);
    filter([]);
  }
  function navigate(i: number) {
    seedPlan([]);
    openPlan(0);
    reset(i);
    go(i);
    say("");
    select([]);
    pick(undefined);
    edit("");
  }
  async function load(path = "", body?: unknown) {
    wait(true);
    say("");
    try {
      async function call(endpoint: string, payload?: unknown) {
        const r = await fetch("/api/" + endpoint, {
          method: payload ? "POST" : "GET",
          headers: {
            Authorization: "Bearer " + token.current,
            "Content-Type": "application/json",
          },
          body: JSON.stringify(payload),
        });
        if (r.status === 401) {
          token.current = "";
          set(undefined);
          throw Error(
            "This token did not match the running Prism server. Use its current admin.token or viewer.token.",
          );
        }
        if (!r.ok) throw Error((await r.json()).detail || "Request failed");
        return r.json();
      }
      if (path) {
        const result = await call(path, body);
        say(result.message);
        if (path === "plans") {
          seedPlan([]);
          openPlan(0);
        }
        if (path === "config" && (body as { action: string }).action === "test")
          return;
        edit("");
        pick(undefined);
      }
      set(await call("data"));
    } catch (e) {
      say((e as Error).message);
    } finally {
      wait(false);
    }
  }
  const toggle = (
    <button aria-label="Switch theme" onClick={() => theme(!dark)}>
      {dark ? <Sun size={17} /> : <Moon size={17} />} {dark ? "Light" : "Dark"}
    </button>
  );
  function signIn(value: string) {
    if (busy) return;
    const key = value
      .trim()
      .replace(/^Bearer\s+/i, "")
      .replace(/\s/g, "");
    if (!/^[0-9a-f]{64}$/.test(key)) {
      say(
        "Expected 64 hexadecimal characters. Paste only the token value or select the token file.",
      );
      return;
    }
    token.current = key;
    load();
  }
  if (!data && demo)
    return <section className="login">{msg || "Loading demo…"}</section>;
  if (!data)
    return (
      <section className="login">
        <div className="line">
          <h1>
            <img src="/prism.svg" alt="" width="34" height="34" /> Prism
          </h1>
          {toggle}
        </div>
        <p>Sign in with a local access token.</p>
        <form
          method="post"
          onSubmit={(e) => {
            e.preventDefault();
            const value = String(
              new FormData(e.currentTarget).get("token"),
            ).trim();
            e.currentTarget.reset();
            signIn(value);
          }}
        >
          <label>
            Access token
            <input name="token" type="password" required autoComplete="off" />
          </label>
          <button disabled={busy} className="primary">
            Sign in
          </button>
        </form>
        <p role="alert">{msg}</p>
        <label>
          Or sign in with a token file
          <input
            type="file"
            accept=".token"
            disabled={busy}
            onChange={async (e) => {
              const file = e.currentTarget.files?.[0];
              e.currentTarget.value = "";
              if (!file) return;
              if (
                !["admin.token", "viewer.token"].includes(file.name) ||
                file.size > 128
              ) {
                say(
                  "Choose admin.token or viewer.token from the Prism server.",
                );
                return;
              }
              try {
                signIn(await file.text());
              } catch {
                say("Could not read the selected token file.");
              }
            }}
          />
        </label>
        <p>
          Choose <code>admin.token</code> or <code>viewer.token</code> from{" "}
          <code>~/.config/prism/</code> on the machine running Prism.
        </p>
      </section>
    );
  const admin = data.role === "admin",
    assets = new Map(data.assets.map((a) => [a.id, a]));
  const domain = domains[page];
  const domainAssets = data.assets.filter(
    (a) => !domain || a.area === pages[page],
  );
  const providers = data.providers.filter(
    (p) => !domain || domainAssets.some((a) => a.source === p.source),
  );
  const platforms = [
    ...new Set(domainAssets.map((a) => facetValue(a, page))),
  ].sort();
  const saveViews = (items: View[]) => {
    try {
      localStorage.setItem("prism.views." + data.role, JSON.stringify(items));
      store(items);
    } catch {
      say("Browser storage unavailable.");
    }
  };
  const restore = (v: View) => {
    navigate(v.page);
    search(v.q);
    sev(v.severity);
    src(
      !domains[v.page] ||
        data.assets.some(
          (a) => a.area === pages[v.page] && a.source === v.source,
        )
        ? v.source
        : "",
    );
    state(v.resolved);
    by(v.group && domains[v.page] ? defaultGroup(v.page) : v.group);
    filter(v.scope);
    setAge(v.ageFilter);
    const oldPlatform = data.assets.find(
      (a) => a.platform === v.platform && a.area === pages[v.page],
    );
    setPlatform(
      v.page === 5 && v.platform === "GitLab"
        ? ""
        : oldPlatform
          ? facetValue(oldPlatform, v.page)
          : v.platform,
    );
    sort(v.order);
    onlyReopened(v.reopened);
  };
  const rank = (r: Row) => levels.indexOf(r.severity);
  const candidates = data.rows
    .map((r) => ({ ...r, asset: assets.get(r.asset_id)! }))
    .filter(
      (r) =>
        (page < 3 || r.asset.area === pages[page]) &&
        (!scope.length || scope.includes(r.asset_id)) &&
        (!ageFilter || ages[age(r)] === ageFilter) &&
        (!platform ||
          facetValue(r.asset, page) === platform ||
          (page === 4 &&
            "family:" + osFamily(r.asset.platform) === platform)) &&
        (!reopened || r.state === "Reopened") &&
        (!source || source === r.asset.source) &&
        resolved === (r.state === "Resolved") &&
        (!group || (group === "Repositories") === (r.asset.area === "Code")) &&
        [r.code, r.title, r.detail, r.component, ...Object.values(r.asset)]
          .join(" ")
          .toLowerCase()
          .includes(q.trim().toLowerCase()),
    )
    .sort((a, b) => rank(a) - rank(b));
  const correlated = new Map<string, Evidence[]>();
  for (const r of candidates) {
    const k =
      r.asset.area !== "Code" &&
      r.asset.canonical &&
      r.component &&
      /^CVE-\d{4}-\d+$/i.test(r.code)
        ? JSON.stringify([r.asset.canonical, r.code.toUpperCase(), r.component])
        : String(r.id);
    const entries = correlated.get(k) || [];
    entries.push(r);
    correlated.set(k, entries);
  }
  const allRecords = [...correlated.values()];
  const summary = levels.map(
    (l) => allRecords.filter(([r]) => r.severity === l).length,
  );
  const records = allRecords.filter(
      ([r]) => !severity || r.severity === severity,
    ),
    visible = records.flat(),
    n = records.length;
  const groups = new Map<string, Evidence[]>();
  const groupKey = (r: Evidence) =>
    page === 5
      ? "repo:" + r.asset.id
      : r.asset.canonical
        ? "shared:" + r.asset.canonical
        : "id:" + r.asset.id;
  const members = new Map<string, Set<number>>();
  for (const items of records) {
    const r = items[0];
    const k = groupKey(r);
    const ids = members.get(k) || new Set<number>();
    items.forEach((item) => ids.add(item.asset_id));
    members.set(k, ids);
    const a = groups.get(k) || [];
    a.push(r);
    groups.set(k, a);
  }
  const counts = levels.map(
    (l) => records.filter(([r]) => r.severity === l).length,
  );
  let angle = 0;
  const gradient = counts
    .map(
      (v, i) =>
        colors[i] +
        " " +
        angle +
        "deg " +
        (angle += (360 * v) / (n || 1)) +
        "deg",
    )
    .join(",");
  const bars = [...new Set(records.map(([r]) => r.asset.area))]
    .map((area) => ({
      area,
      count: records.filter(([r]) => r.asset.area === area).length,
    }))
    .sort((a, b) => b.count - a.count);
  const inventory = data.assets.filter(
    (a) =>
      (!source || source === a.source) &&
      (!scope.length || scope.includes(a.id)) &&
      Object.values(a).join(" ").toLowerCase().includes(q.toLowerCase()),
  );
  const list = group ? [...groups.values()] : records;
  if (domain && group && order === "Severity") {
    const totals = new Map(
      list.map((items) => [
        items,
        levels.map((l) => items.filter((r) => r.severity === l).length),
      ]),
    );
    list.sort((a, b) => {
      const left = totals.get(a)!,
        right = totals.get(b)!;
      for (let i = 0; i < left.length; i++)
        if (left[i] !== right[i]) return right[i] - left[i];
      return a[0].asset.name.localeCompare(b[0].asset.name);
    });
  } else if (order === "Most findings")
    list.sort((a, b) => b.length - a.length);
  else if (order !== "Severity")
    list.sort(([a], [b]) =>
      order === "Asset"
        ? a.asset.name.localeCompare(b.asset.name)
        : (Date.parse(a.first_seen) - Date.parse(b.first_seen)) *
          (order === "Oldest first" ? 1 : -1),
    );
  const active = list.findIndex((a) => a[0].id === selected[0]?.id);
  function move(direction: number) {
    const i = active + direction;
    select(list[i]);
    offset(Math.floor(i / 12) * 12);
  }
  const related = asset
    ? data.assets.filter(
        (a) =>
          a.id === asset.id ||
          (asset.canonical && asset.canonical === a.canonical),
      )
    : [];
  const profile = data.rows.filter((r) =>
    related.some((a) => a.id === r.asset_id),
  );
  const profileOpen = profile.filter((r) => r.state !== "Resolved");
  const agesCount = ages.map(
    (_, i) => records.filter(([r]) => age(r) === i).length,
  );
  const columns = levels.filter((l, i) => i < 4 || summary[i] > 0);
  function drill(items: Evidence[], level = "") {
    if (page === 5) {
      setPlatform(items[0].asset.name);
      filter([]);
    } else filter([...members.get(groupKey(items[0]))!]);
    if (order === "Most findings") sort("Severity");
    if (level) sev(level);
    by("");
    offset(0);
  }
  const currentScope = scope.length
    ? [...new Set(scope.map((id) => assets.get(id)?.name))].join(", ")
    : "";

  return (
    <>
      <aside>
        <div className="logo">
          <img src="/prism.svg" alt="" width="34" height="34" />
          Prism
        </div>
        {[0, 14, 1, 2, 3, 4, 5, 6, 7, 10, 15, 11, 12, 13, 16, 8, 9].map((i) => {
          const p = pages[i];
          const Icon = icons[i];
          return (
            <div key={p} style={{ display: "contents" }}>
              {i === 3 && <small>Environments</small>}
              {i === 10 && <small>Risk & reports</small>}
              {i === 8 && <small>Management</small>}
              <button
                className={i === page ? "active" : ""}
                onClick={() => navigate(i)}
              >
                <Icon size={18} />
                {p}
              </button>
            </div>
          );
        })}
      </aside>
      <main className={selected.length ? "inspecting" : ""}>
        <header>
          {page < 8 || page === 14 ? (
            <input
              type="search"
              aria-label="Search"
              value={q}
              placeholder={
                domain?.search || "Search CVE, CWE, asset or repository…"
              }
              onChange={(e) => {
                search(e.target.value);
                offset(0);
              }}
            />
          ) : (
            <b>Prism / {page >= 10 ? "Risk & reports" : "Management"}</b>
          )}
          <div className="flex">
            <span className="tag">{data.role}</span>
            <button aria-label="Refresh" disabled={busy} onClick={() => load()}>
              <RefreshCw size={16} />
            </button>
            {toggle}
            {!demo && (
              <button
                disabled={busy}
                onClick={() => {
                  token.current = "";
                  navigate(0);
                  set(undefined);
                }}
              >
                <LogOut size={16} />
                Sign out
              </button>
            )}
          </div>
        </header>
        <article>
          <div className="line">
            <h1>{page === 0 ? "Executive overview" : pages[page]}</h1>
            {page < 8 && (
              <div className="flex">
                {page !== 2 && (
                  <>
                    <select
                      aria-label="Saved views"
                      value=""
                      onChange={(e) => {
                        if (e.target.value)
                          restore(saved[Number(e.target.value)]);
                      }}
                    >
                      <option value="">Saved views ({saved.length})</option>
                      {saved.map((v, i) => (
                        <option key={v.name} value={i}>
                          {v.name}
                        </option>
                      ))}
                    </select>
                    <button className="flex" onClick={() => showSave(true)}>
                      <BookmarkPlus size={16} />
                      Save view
                    </button>
                  </>
                )}
                <button onClick={() => reset()}>Reset filters</button>
              </div>
            )}
          </div>
          {(msg || busy) && (
            <div className="notice" role="status">
              {busy ? "Working…" : msg}
            </div>
          )}
          {page === 15 ? (
            <Remediation
              key={initial + "-" + seed.join(",") + "-" + data.plans.length}
              {...{ data, busy, load, pick, seed, initial }}
            />
          ) : page === 16 ? (
            <Coverage {...{ data, busy, load, pick }} />
          ) : page === 14 ? (
            <Catalogue {...{ data, q, pick }} />
          ) : page >= 10 ? (
            <RiskPage key={page} {...{ data, page, load, busy }} />
          ) : page === 8 ? (
            <>
              <p>
                Enabled accounts import on startup and daily in UTC. Failed
                imports retain the previous snapshot. Connection tests read the
                full configured scope without storing findings.
              </p>
              {data.providers.map((s) => (
                <section key={s.source} className="panel">
                  <div className="line">
                    <div>
                      <h2>{s.source}</h2>
                      <p>
                        {s.mode} ·{" "}
                        {s.running
                          ? "Running"
                          : s.paused
                            ? "Paused"
                            : s.mode === "Unconfigured"
                              ? "Setup needed"
                              : s.error || "Imported"}{" "}
                        · Last success {date(s.stamp)}
                        {s.stamp &&
                          Date.now() - Date.parse(s.stamp) > 36 * 3600000 &&
                          " · Stale data"}
                      </p>
                      <p>
                        Daily at {String(s.hour ?? 0).padStart(2, "0")}:00 UTC{" "}
                        {s.updated &&
                          "· Credentials updated " + date(s.updated)}{" "}
                        {s.expires && "· Expiry " + s.expires}
                      </p>
                      {s.expires &&
                        Date.parse(s.expires) < Date.now() + 14 * 86400000 && (
                          <p className="late">
                            {Date.parse(s.expires) <= Date.now()
                              ? "Credentials past recorded expiry"
                              : "Credentials expire within 14 days"}
                          </p>
                        )}
                    </div>
                    {admin && (
                      <div className="flex">
                        {s.mode === "Encrypted" && (
                          <button
                            disabled={busy}
                            onClick={() =>
                              confirm(
                                "Remove credentials and retain findings? Default accounts may fall back to environment settings.",
                              ) &&
                              load("config", {
                                source: s.source,
                                action: "remove",
                              })
                            }
                          >
                            Remove
                          </button>
                        )}
                        {s.mode !== "Unconfigured" && (
                          <>
                            <button
                              disabled={busy}
                              onClick={() =>
                                load("config", {
                                  source: s.source,
                                  action: "test",
                                })
                              }
                            >
                              Test saved settings
                            </button>
                            <button
                              disabled={busy}
                              onClick={() =>
                                load("config", {
                                  source: s.source,
                                  action: "sync",
                                })
                              }
                            >
                              Sync now
                            </button>
                          </>
                        )}
                        <button
                          className="primary"
                          disabled={busy}
                          onClick={() => {
                            say("");
                            edit(s.source);
                          }}
                        >
                          Configure
                        </button>
                        {fields[s.source] && (
                          <button
                            disabled={busy}
                            onClick={() => {
                              say("");
                              edit(s.source + " / ");
                            }}
                          >
                            Add account
                          </button>
                        )}
                      </div>
                    )}
                  </div>
                  {admin && (
                    <details>
                      <summary>Schedule and credential reminders</summary>
                      <form
                        className="flex tools"
                        onSubmit={(e) => {
                          e.preventDefault();
                          const f = new FormData(e.currentTarget);
                          load("schedule", {
                            source: s.source,
                            hour: Number(f.get("hour")),
                            paused: f.has("paused"),
                            expires: f.get("expires") || null,
                          });
                        }}
                      >
                        <label>
                          Daily hour (UTC){" "}
                          <select name="hour" defaultValue={s.hour}>
                            {Array.from({ length: 24 }, (_, i) => (
                              <option key={i} value={i}>
                                {String(i).padStart(2, "0")}:00
                              </option>
                            ))}
                          </select>
                        </label>
                        <label>
                          <input
                            name="paused"
                            type="checkbox"
                            defaultChecked={s.paused}
                          />{" "}
                          Pause imports
                        </label>
                        <label>
                          Credential expiry{" "}
                          <input
                            type="date"
                            name="expires"
                            defaultValue={s.expires || ""}
                          />
                        </label>
                        <button disabled={busy}>Save schedule</button>
                      </form>
                    </details>
                  )}
                </section>
              ))}
              {admin && (
                <section className="panel">
                  <h2>Administration history</h2>
                  {data.audit.map((a) => (
                    <p key={a.id}>
                      {date(a.at)} · {a.source} · {a.action}
                    </p>
                  ))}
                </section>
              )}
            </>
          ) : page === 9 ? (
            <section className="panel">
              <Table
                cols={[
                  "Source",
                  "Started",
                  "Finished",
                  "Observations",
                  "Result",
                ]}
              >
                {data.runs.map((r) => (
                  <tr key={r.id}>
                    <td>{r.source}</td>
                    <td>{date(r.started)}</td>
                    <td>{date(r.finished)}</td>
                    <td>{r.total ?? "—"}</td>
                    <td>{r.result}</td>
                  </tr>
                ))}
              </Table>
              {!data.runs.length && <p>No imports yet.</p>}
            </section>
          ) : page === 2 ? (
            <Inventory {...{ data, inventory, pick, busy, load }} />
          ) : (
            <>
              <p>
                {currentScope && (
                  <span title={currentScope}>
                    {domain
                      ? currentScope
                      : "Asset selection (" + new Set(scope).size + ")"}{" "}
                    ·{" "}
                  </span>
                )}
                {domain ? (
                  <>
                    {n} {reopened ? "reopened" : resolved ? "resolved" : "open"}{" "}
                    findings across {groups.size}{" "}
                    {groups.size === 1
                      ? domain.unit.toLowerCase()
                      : domain.plural.toLowerCase()}
                    {page === 3 ? " · Windows" : ""}
                  </>
                ) : (
                  <>
                    {visible.length} source observations · {n}{" "}
                    {resolved ? "resolved" : "open"} findings
                  </>
                )}
              </p>
              {page === 0 && (
                <button className="health" onClick={() => navigate(8)}>
                  <ShieldCheck size={15} />
                  {demo
                    ? "Simulated data"
                    : data.providers.filter(
                        (s) =>
                          s.stamp &&
                          Date.now() - Date.parse(s.stamp) < 36 * 3600000 &&
                          !s.paused &&
                          s.mode !== "Unconfigured" &&
                          !s.error,
                      ).length +
                      " of " +
                      data.providers.length +
                      " sources reporting"}{" "}
                  · Data sources →
                </button>
              )}
              {page === 6 && !demo && (
                <p>AI inventory is available in the sample dashboard only.</p>
              )}
              {page === 0 && !data.rows.length && (
                <button className="notice" onClick={() => navigate(8)}>
                  Connect a data source to import findings →
                </button>
              )}
              {domain ? (
                <div className="domain-metrics">
                  {["Total", ...columns].map((l, i) => (
                    <button
                      key={l}
                      className="metric"
                      aria-pressed={i === 0 ? !severity : severity === l}
                      onClick={() => {
                        sev(i === 0 || l === severity ? "" : l);
                        offset(0);
                      }}
                    >
                      <span>
                        {i > 0 && (
                          <i
                            style={{ background: colors[levels.indexOf(l)] }}
                          />
                        )}
                        {l}
                      </span>
                      <strong>
                        {i ? summary[levels.indexOf(l)] : allRecords.length}
                      </strong>
                    </button>
                  ))}
                </div>
              ) : (
                <div className="grid">
                  {[
                    resolved ? "Resolved findings" : "Open findings",
                    "Critical",
                    "High severity",
                    "Assets & repos",
                  ].map((label, i) => (
                    <button
                      key={label}
                      className="metric"
                      onClick={() => {
                        offset(0);
                        if (i === 3) {
                          navigate(2);
                          filter([...new Set(visible.map((r) => r.asset_id))]);
                        } else sev(levels[i - 1] || "");
                      }}
                    >
                      <span className="line">
                        {label}
                        <span className={"metric-icon m" + i}>
                          {
                            [
                              <ShieldAlert size={19} />,
                              <AlertTriangle size={19} />,
                              <Layers size={19} />,
                              <Boxes size={19} />,
                            ][i]
                          }
                        </span>
                      </span>
                      <strong>
                        {[n, counts[0], counts[1], groups.size][i]}
                      </strong>
                    </button>
                  ))}
                </div>
              )}
              {page === 0 && (
                <div className="grid analytics">
                  <Trends events={data.events} />
                  <section>
                    <h2>Age since first detection</h2>
                    <p>Filtered findings · includes reopened items</p>
                    {ages.map((label, i) => (
                      <button
                        className="line age"
                        key={label}
                        onClick={() => {
                          setAge(ageFilter === label ? "" : label);
                          offset(0);
                        }}
                      >
                        <span>{label}</span>
                        <span className="track">
                          <span
                            style={{
                              background: [
                                "#5ec7bc",
                                "#8296fa",
                                "#f6aa58",
                                "#ed5076",
                              ][i],
                              width: (100 * agesCount[i]) / (n || 1) + "%",
                            }}
                          />
                        </span>
                        <b>{agesCount[i]}</b>
                      </button>
                    ))}
                    <p>
                      {n
                        ? Math.round(
                            (100 * (agesCount[2] + agesCount[3])) / n,
                          ) + "% first detected over 30 days ago."
                        : "No findings in this view."}
                    </p>
                  </section>
                </div>
              )}
              {page === 0 && (
                <div className="grid charts">
                  <section>
                    <h2>Findings by severity</h2>
                    <div className="line">
                      <div
                        className="ring"
                        style={{
                          background: n
                            ? "conic-gradient(" + gradient + ")"
                            : "#8793aa33",
                        }}
                      >
                        <div>
                          {n}
                          <p>Total</p>
                        </div>
                      </div>
                      <div className="legend">
                        {levels.map(
                          (l, i) =>
                            (counts[i] > 0 || i < 4) && (
                              <button
                                key={l}
                                className="line"
                                onClick={() => {
                                  sev(l);
                                  offset(0);
                                }}
                              >
                                <span>
                                  <i style={{ background: colors[i] }} />
                                  {l}
                                </span>
                                {counts[i]}
                              </button>
                            ),
                        )}
                      </div>
                    </div>
                  </section>
                  <section>
                    <h2>Exposure by environment</h2>
                    {!bars.length && <p>No matching findings.</p>}
                    {bars.map((b) => (
                      <button
                        key={b.area}
                        className="line bar"
                        onClick={() => {
                          const next = pages.indexOf(b.area);
                          go(next);
                          by(defaultGroup(next));
                          setPlatform(
                            next === 5 || !platform
                              ? ""
                              : facetValue(
                                  data.assets.find(
                                    (a) => a.platform === platform,
                                  )!,
                                  next,
                                ),
                          );
                          offset(0);
                        }}
                      >
                        <span>{b.area}</span>
                        <span className="track">
                          <span
                            style={{
                              width: (100 * b.count) / bars[0].count + "%",
                              background: "#8170ee",
                            }}
                          />
                        </span>
                        <b>{b.count}</b>
                      </button>
                    ))}
                  </section>
                </div>
              )}
              <section className="table">
                <div className="line tools">
                  <h2>{group ? domain?.plural || group : "Findings"}</h2>
                  <button onClick={() => exportRows(visible, data)}>
                    Export CSV
                  </button>
                  {domain &&
                    (scope.length > 0 ||
                      (page === 5 && !group && platform)) && (
                      <button
                        onClick={() => {
                          filter([]);
                          if (page === 5) setPlatform("");
                          by(defaultGroup(page));
                          offset(0);
                        }}
                      >
                        ← All {domain.plural.toLowerCase()}
                      </button>
                    )}
                  <div className="flex">
                    <select
                      aria-label="Lifecycle"
                      value={
                        reopened ? "Reopened" : resolved ? "Resolved" : "Open"
                      }
                      onChange={(e) => {
                        state(e.target.value === "Resolved");
                        onlyReopened(e.target.value === "Reopened");
                        offset(0);
                      }}
                    >
                      <option>Open</option>
                      <option>Reopened</option>
                      <option>Resolved</option>
                    </select>
                    <select
                      aria-label="Severity"
                      value={severity}
                      onChange={(e) => {
                        sev(e.target.value);
                        offset(0);
                      }}
                    >
                      <option value="">All severities</option>
                      {levels.map((l) => (
                        <option key={l}>{l}</option>
                      ))}
                    </select>
                    {(!domain || providers.length > 1 || source) && (
                      <select
                        aria-label="Source"
                        value={source}
                        onChange={(e) => {
                          src(e.target.value);
                          offset(0);
                        }}
                      >
                        <option value="">All sources</option>
                        {providers.map((s) => (
                          <option key={s.source}>{s.source}</option>
                        ))}
                      </select>
                    )}
                    <select
                      aria-label="Age"
                      value={ageFilter}
                      onChange={(e) => {
                        setAge(e.target.value);
                        offset(0);
                      }}
                    >
                      <option value="">All ages</option>
                      {ages.map((l) => (
                        <option key={l}>{l}</option>
                      ))}
                    </select>
                    <select
                      aria-label={domain?.facet || "Platform"}
                      value={platform}
                      onChange={(e) => {
                        setPlatform(e.target.value);
                        offset(0);
                      }}
                    >
                      <option value="">
                        {page === 5
                          ? "All repositories"
                          : page === 4
                            ? "All operating systems"
                            : page === 3
                              ? "All Windows versions"
                              : domain
                                ? "All " + domain.facet.toLowerCase() + "s"
                                : "All platforms"}
                      </option>
                      {page === 4 &&
                        ["Windows", "Linux"]
                          .filter((f) =>
                            platforms.some((p) => osFamily(p) === f),
                          )
                          .map((f) => (
                            <option key={f} value={"family:" + f}>
                              {f} servers
                            </option>
                          ))}
                      {platforms.map((l) => (
                        <option key={l}>{l}</option>
                      ))}
                    </select>
                    <label className="flex">
                      <ArrowUpDown size={14} />
                      <select
                        aria-label="Sort by"
                        value={order}
                        onChange={(e) => {
                          sort(e.target.value);
                          offset(0);
                        }}
                      >
                        {[
                          "Severity",
                          ...(domain && group ? ["Most findings"] : []),
                          "Oldest first",
                          "Newest first",
                          "Asset",
                        ].map((l) => (
                          <option key={l} value={l}>
                            {l === "Asset" && domain ? domain.unit : l}
                          </option>
                        ))}
                      </select>
                    </label>
                    <select
                      aria-label="Group"
                      value={group}
                      onChange={(e) => {
                        if (domain && e.target.value) filter([]);
                        if (order === "Most findings") sort("Severity");
                        by(e.target.value);
                        offset(0);
                      }}
                    >
                      <option value="">All findings</option>
                      {domain ? (
                        <option value={defaultGroup(page)}>
                          By {domain.unit.toLowerCase()}
                        </option>
                      ) : (
                        <>
                          <option>Assets</option>
                          <option>Repositories</option>
                        </>
                      )}
                    </select>
                  </div>
                </div>
                {domain && group ? (
                  <Table
                    cols={[
                      domain.unit,
                      ...(page === 5 ? [] : [domain.facet]),
                      "Total",
                      ...columns,
                    ]}
                  >
                    {list.slice(start, start + 12).map((items) => {
                      const r = items[0];
                      return (
                        <tr key={groupKey(r)} onClick={() => drill(items)}>
                          <td>
                            <button className="asset-link">
                              {page === 5
                                ? r.asset.name
                                : r.asset.canonical || r.asset.name}
                            </button>
                          </td>
                          {page !== 5 && (
                            <td>
                              {[
                                ...new Set(
                                  [...members.get(groupKey(r))!].map((id) =>
                                    facetValue(assets.get(id)!, page),
                                  ),
                                ),
                              ].join(", ")}
                            </td>
                          )}
                          <td>
                            <strong>{items.length}</strong>
                          </td>
                          {columns.map((l) => {
                            const count = items.filter(
                              (r) => r.severity === l,
                            ).length;
                            return (
                              <td key={l}>
                                {count ? (
                                  <button
                                    className="count-pill"
                                    style={{
                                      borderColor:
                                        colors[levels.indexOf(l)] + "77",
                                      background:
                                        colors[levels.indexOf(l)] + "22",
                                    }}
                                    aria-label={
                                      r.asset.name + " " + l + " " + count
                                    }
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      drill(items, l);
                                    }}
                                  >
                                    {count}
                                  </button>
                                ) : (
                                  <span className="muted">0</span>
                                )}
                              </td>
                            );
                          })}
                        </tr>
                      );
                    })}
                  </Table>
                ) : (
                  <Table
                    cols={
                      group
                        ? [
                            "Highest severity",
                            "Asset / Repository",
                            "Findings",
                            "Sources",
                          ]
                        : [
                            "Severity",
                            "Identifier",
                            "Finding",
                            domain?.unit || "Asset / Repository",
                            "Source",
                          ]
                    }
                  >
                    {list.slice(start, start + 12).map((items) => {
                      const r = items[0];
                      return (
                        <tr
                          key={r.id}
                          className={selected[0]?.id === r.id ? "chosen" : ""}
                          onClick={() => {
                            if (group) {
                              drill(items);
                            } else select(items);
                          }}
                        >
                          <td>
                            <span
                              className="badge"
                              style={{
                                borderLeft: "4px solid " + colors[rank(r)],
                                background: colors[rank(r)] + "22",
                              }}
                            >
                              {r.severity}
                            </span>
                          </td>
                          <td>
                            <button>
                              {group
                                ? r.asset.canonical || r.asset.name
                                : r.code}
                            </button>
                          </td>
                          <td>
                            {group ? (
                              items.length
                            ) : (
                              <>
                                {r.title}
                                <p>
                                  Risk {Math.max(...items.map((i) => i.score))}{" "}
                                  ·{" "}
                                  {items.some((i) => i.intel.some((c) => c.kev))
                                    ? "KEV · "
                                    : ""}
                                  {[...new Set(items.map((i) => i.sla))].join(
                                    ", ",
                                  )}
                                </p>
                              </>
                            )}
                          </td>
                          {!group && (
                            <td>
                              <button
                                onClick={(e) => {
                                  e.stopPropagation();
                                  pick(r.asset);
                                }}
                              >
                                {r.asset.canonical || r.asset.name}
                              </button>
                            </td>
                          )}
                          <td>
                            {[
                              ...new Set(items.map((i) => i.asset.source)),
                            ].join(", ")}
                          </td>
                        </tr>
                      );
                    })}
                  </Table>
                )}
                <div className="line tools">
                  <p>
                    {list.length
                      ? start +
                        1 +
                        "–" +
                        Math.min(list.length, start + 12) +
                        " of " +
                        list.length
                      : "No matching results"}
                  </p>
                  <div className="flex">
                    <button
                      disabled={!start}
                      onClick={() => offset(start - 12)}
                    >
                      Previous
                    </button>
                    <button
                      disabled={start + 12 >= list.length}
                      onClick={() => offset(start + 12)}
                    >
                      Next
                    </button>
                  </div>
                </div>
              </section>
            </>
          )}
        </article>
      </main>
      {config && (
        <Modal close={() => edit("")}>
          <h2>{config}</h2>
          <p>
            Enter all fields to save settings. Saved values are never displayed.
          </p>
          <form
            method="post"
            autoComplete="off"
            onSubmit={(e) => {
              e.preventDefault();
              const form = new FormData(e.currentTarget);
              const create = config.endsWith(" / ");
              const account = String(form.get("account") || "").trim();
              form.delete("account");
              load("config", {
                source: create ? config + account : config,
                action:
                  (e.nativeEvent as SubmitEvent).submitter?.getAttribute(
                    "value",
                  ) === "test"
                    ? "test"
                    : create
                      ? "create"
                      : "save",
                config: Object.fromEntries(form),
              });
            }}
          >
            {config.endsWith(" / ") && (
              <label>
                Account name
                <input
                  name="account"
                  required
                  maxLength={50}
                  placeholder="Production"
                />
              </label>
            )}
            {fields[config.split(" / ")[0]].map(([k, label, hint]) => (
              <label key={k}>
                {label}
                <input
                  required
                  name={k}
                  type={hint ? "text" : "password"}
                  placeholder={hint || "Write only"}
                  defaultValue={k === "GITLAB_URL" ? "https://gitlab.com" : ""}
                />
              </label>
            ))}
            <button className="primary" disabled={busy}>
              Save encrypted
            </button>
            <button value="test" disabled={busy}>
              Test connection
            </button>
            <p>{busy ? "Working…" : msg}</p>
          </form>
        </Modal>
      )}
      {saving && (
        <Modal close={() => showSave(false)}>
          <h2>Saved views</h2>
          <p>
            Stores the current search, environment, grouping and filters in this
            browser for this role. Reusing a name replaces the view.
          </p>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              const name = String(
                new FormData(e.currentTarget).get("name"),
              ).trim();
              if (!name) return;
              saveViews([
                ...saved.filter((v) => v.name !== name),
                {
                  name,
                  page,
                  q,
                  severity,
                  source,
                  resolved,
                  group,
                  scope,
                  ageFilter,
                  platform,
                  order,
                  reopened,
                },
              ]);
              showSave(false);
            }}
          >
            <label>
              View name
              <input
                name="name"
                required
                maxLength={60}
                placeholder="Critical Windows findings"
              />
            </label>
            <button className="primary">Save current view</button>
          </form>
          {saved.map((v) => (
            <div className="line panel" key={v.name}>
              <button onClick={() => restore(v)}>{v.name}</button>
              <button
                onClick={() =>
                  saveViews(saved.filter((i) => i.name !== v.name))
                }
              >
                Delete
              </button>
            </div>
          ))}
        </Modal>
      )}
      {asset && (
        <Modal close={() => pick(undefined)}>
          <span className="tag">{asset.area}</span>
          <h2>{asset.name}</h2>
          <b>{asset.platform}</b>
          <div className="trendstats">
            {[
              ["Open", profileOpen.length],
              [
                "Critical",
                profileOpen.filter((r) => r.severity === "Critical").length,
              ],
              ["Resolved", profile.length - profileOpen.length],
            ].map(([title, value]) => (
              <div key={title}>
                {title}
                <strong>{value}</strong>
              </div>
            ))}
          </div>
          <h2>Source observations</h2>
          {related.map((a) => (
            <p key={a.id}>
              {a.source} · {a.name}
            </p>
          ))}
          <details open>
            <summary>Priority findings</summary>
            {profileOpen
              .sort((a, b) => rank(a) - rank(b))
              .slice(0, 5)
              .map((r) => (
                <p key={r.id}>
                  {r.severity} · {r.code} · {r.title}
                </p>
              ))}
            {!profileOpen.length && <p>No open findings.</p>}
          </details>
          <details>
            <summary>Affected components</summary>
            <p>
              {[
                ...new Set(profile.map((r) => r.component).filter(Boolean)),
              ].join(", ") || "No components reported."}
            </p>
          </details>
          <details>
            <summary>Recent activity</summary>
            {data.events
              .filter((e) => profile.some((r) => r.id === e.observation))
              .slice(0, 20)
              .map((e) => (
                <p key={e.id}>
                  {date(e.at)} · {e.state} ·{" "}
                  {profile.find((r) => r.id === e.observation)?.code}
                </p>
              ))}
          </details>
          <h2>Ownership</h2>
          {Object.entries(attributes).map(([k, label]) => (
            <p key={k}>
              {label} · {asset[k as keyof typeof attributes] || "Unassigned"}
            </p>
          ))}
          {asset.cloud_tags && <p>AWS tags · {asset.cloud_tags}</p>}
          <Assign {...{ data, busy, load }} ids={[asset.id]} single />
          <h2>Asset context</h2>
          {admin ? (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                const form = new FormData(e.currentTarget);
                load("context/" + asset.id, {
                  critical: form.has("critical"),
                  exposed: form.has("exposed"),
                });
              }}
            >
              <label>
                <input
                  type="checkbox"
                  name="critical"
                  defaultChecked={asset.critical}
                />{" "}
                Business critical
              </label>
              <label>
                <input
                  type="checkbox"
                  name="exposed"
                  defaultChecked={asset.exposed}
                />{" "}
                Internet facing
              </label>
              <button disabled={busy}>Save context</button>
            </form>
          ) : (
            <p>
              {[
                asset.critical && "Business critical",
                asset.exposed && "Internet facing",
              ]
                .filter(Boolean)
                .join(" · ") || "No risk flags set"}
            </p>
          )}
          <h2>Source identity</h2>
          <p>
            {asset.external_id} · {asset.source}
          </p>
          {admin && (
            <form
              method="post"
              onSubmit={(e) => {
                e.preventDefault();
                load("assets/" + asset.id, {
                  canonical: new FormData(e.currentTarget).get("id"),
                });
              }}
            >
              <label>
                Shared asset ID
                <input
                  name="id"
                  maxLength={128}
                  defaultValue={asset.canonical || ""}
                />
              </label>
              <p>
                Use the same ID only for verified matches. Identical CVE and
                component reports will be grouped. Clear to unlink.
              </p>
              <button disabled={busy}>Save mapping</button>
              <p>{msg}</p>
            </form>
          )}
          <button
            className="primary"
            onClick={() => {
              navigate(1);
              filter(
                data.assets
                  .filter(
                    (a) =>
                      a.id === asset.id ||
                      (asset.canonical && a.canonical === asset.canonical),
                  )
                  .map((a) => a.id),
              );
            }}
          >
            View findings
          </button>
        </Modal>
      )}
      {selected.length > 0 && active >= 0 && (
        <section
          className="investigate"
          aria-label="Finding investigation"
          key={selected[0].id}
        >
          <div className="line">
            <span className="tag">
              Finding {active + 1} of {list.length}
            </span>
            <div className="flex">
              <button disabled={active === 0} onClick={() => move(-1)}>
                Previous
              </button>
              <button
                disabled={active === list.length - 1}
                onClick={() => move(1)}
              >
                Next
              </button>
              <button
                aria-label="Close investigation"
                onClick={() => select([])}
              >
                <X size={16} />
              </button>
            </div>
          </div>
          <h2>{selected[0].code}</h2>
          {selected.map((r) => (
            <article key={r.id}>
              <h2>{r.title}</h2>
              <p>
                {r.asset.source} · {r.asset.name} · {r.state}
              </p>
              <button onClick={() => pick(r.asset)}>Asset profile →</button>
              <p>
                {r.severity} · {r.asset.platform}
                {r.component ? " · " + r.component : ""}
              </p>
              <div className="flex panel">
                {data.plans
                  .filter((p) => p.items.includes(r.id))
                  .map((p) => (
                    <button
                      key={p.id}
                      onClick={() => {
                        navigate(15);
                        openPlan(p.id);
                      }}
                    >
                      {p.title} · {p.status}
                    </button>
                  ))}
                {admin && r.state !== "Resolved" && (
                  <button
                    onClick={() => {
                      navigate(15);
                      seedPlan([r.id]);
                      openPlan(-1);
                    }}
                  >
                    Plan remediation
                  </button>
                )}
              </div>
              <RiskDetail {...{ r, data, load, busy }} />
              {r.software && <p>Software · {r.software}</p>}
              {r.guidance && <p>Remediation · {r.guidance}</p>}
              <p>{r.detail || "No additional description provided."}</p>
              <p>
                First seen {date(r.first_seen)}
                <br />
                Last seen {date(r.last_seen)}
              </p>
              <b>Activity</b>
              {data.events
                .filter((e) => e.observation === r.id)
                .map((e) => (
                  <p key={e.id}>
                    {date(e.at)} · {e.state}
                  </p>
                ))}
            </article>
          ))}
        </section>
      )}
    </>
  );
}
createRoot(document.getElementById("root")!).render(<App />);
