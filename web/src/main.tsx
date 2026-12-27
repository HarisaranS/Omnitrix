import { createContext, useContext, useLayoutEffect, useId, useEffect, useRef, useState } from "react";
import type { FormEvent, ReactNode } from "react";
import { flushSync } from "react-dom";
import { createRoot } from "react-dom/client";
import "./style.css";
import "./console.css";
import "./interiors.css";
import { DelayPlots, UsageCard, ActivityBins, ReceiptAge, Freshness, Comparison, EvidenceGauge, trendPath, countAxis, Distribution, SeverityMix, severityLevels } from "./charts";
import { AuditHandoff } from "./audit-handoff";

type Membership = { subject: string; tenant: string; role: "analyst" | "viewer" | "delegated"; scopes: string[]; dashboard_teams?: string[]; provider?: string; native_oidc?: boolean; native_saml?: boolean };
type TriagePriority = { score: number; factors: { label: string; points: number }[] };
type LinkedCaseTriage = { status: CaseStatus; assigned_to?: string; sla_deadline?: string; sla_status: Case["sla_status"] };
type Alert = {
  id: string;
  title: string;
  severity: string;
  case_id?: string;
  created_at: string;
  rule_id: string;
  rule_version: number;
  group_key?: string;
  group_actor?: string;
  group_source?: string;
  triage_priority?: TriagePriority;
  linked_case?: LinkedCaseTriage;
};
type EventRecord = {
  id: string;
  alert_id?: string;
  source: string;
  source_event_id: string;
  received_at: string;
  archived_at?: string;
  event: { time: number; actor?: string; message?: string; endpoint?: EndpointEvidence; firewall?: FirewallEvidence };
  raw?: string;
};
type IOCMatch = {
  kind: string; value: string; feed: string; confidence: number; fields: string[]; matched_at: string;
};
type Evidence = Alert & Omit<EventRecord, "id"> & { event_id: string; ioc_matches?: IOCMatch[]; behavior?: boolean; signin_sequence?: boolean; sequence_events?: { id: string; source_event_id: string; time: number; source: string }[] };
type Investigation = {
  actor?: string;
  entity_id?: string;
  entity_ids?: string[];
  seed: EventRecord;
  window_minutes: number;
  related: EventRecord[];
  truncated: boolean;
};
type CaseStatus = "open" | "investigating" | "confirmed" | "benign";
type Case = {
  id: string;
  alert_id: string;
  title: string;
  severity: string;
  status: CaseStatus;
  note: string;
  revision: number;
  assigned_to?: string;
  sla_deadline?: string;
  sla_escalated_at?: string;
  sla_status: "pending" | "within_sla" | "overdue" | "met" | "missed";
  has_endpoint_evidence?: boolean;
  disposition_held?: boolean;
  priority_review?: boolean;
  triage_priority?: TriagePriority;
  updated_at: string;
};

type Section = "connectors" | "vulnerabilities" | "behavior" | "automation" | "alerts" | "cases" | "events" | "compliance" | "operations" | "rules" | "notifications" | "setup" | "dashboard" | "assets" | "intel";
type Selection = { section: "alerts" | "cases" | "events" | "audit"; id: string; initialTab?: InvestigationTab };
type Page<T> = { items: T[]; next?: string; as_of?: string };
const statusLabels: Record<CaseStatus, string> = {
  open: "Open",
  investigating: "Investigating",
  confirmed: "Confirmed",
  benign: "Benign",
};
const dateFormat = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });

function formatDate(value: string | number) {
  return dateFormat.format(new Date(value));
}

class APIError extends Error {
  constructor(message: string, readonly loginURL?: string, readonly samlEnabled = false) {
    super(message);
  }
}

async function api<T>(path: string, options: RequestInit = {}): Promise<T> {
  const response = await fetch("/api/v1/" + path, {
    ...options,
    credentials: "same-origin",
    headers: {
      Accept: "application/json",
      ...(options.body ? { "Content-Type": "application/json" } : {}),
      ...(options.method && options.method !== "GET" ? { "X-Omnitrix-Request": "analyst-console" } : {}),
    },
  });
  if (!response.headers.get("content-type")?.includes("application/json")) {
    throw new Error("The console could not reach the API. Check your session and try again.");
  }
  const body = await response.json();
  if (!response.ok) throw new APIError(body.error ?? "The request failed.", body.login_url === "/auth/login" ? body.login_url : undefined, body.saml_enabled === true);
  return body as T;
}

function message(error: unknown) {
  return error instanceof Error ? error.message : "The request failed.";
}

function useRecord<T>(path: string, refresh: number) {
  const visible=useContext(ViewVisible);
  const [data, setData] = useState<T>();
  const [error, setError] = useState("");
  const [login, setLogin] = useState<string>();
  const [samlEnabled, setSamlEnabled] = useState(false);
  useEffect(() => {
    if (!path || !visible) return;
    const request = new AbortController();
    setError("");
    setLogin(undefined);
    setSamlEnabled(false);
    api<T>(path, { signal: request.signal }).then(
      (value) => { if (!request.signal.aborted) setData(value); },
      (failure: unknown) => {
        if (request.signal.aborted) return;
        setData(undefined);
        setError(message(failure));
        if (failure instanceof APIError) { setLogin(failure.loginURL); setSamlEnabled(failure.samlEnabled); }
      },
    );
    return () => request.abort();
  }, [path, refresh, visible]);
  return { data, error, login, samlEnabled, setData };
}

function Severity({ level }: { level: string }) {
  return <span className={"severity severity-" + level}>{level}</span>;
}

function evidenceLocation() {
  const params = new URLSearchParams(window.location.search);
  const id = params.get("id") ?? "";
  const kind = params.get("evidence");
  const tenant = params.get("tenant") ?? "";
  if (!tenant || !/^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(id)) return undefined;
  switch (kind) {
    case "alert": return { tenant, id, section: "alerts" as const };
    case "case": return { tenant, id, section: "cases" as const };
    case "event": return { tenant, id, section: "events" as const };
    case "audit": return { tenant, id, section: "audit" as const };
  }
}

const sections = [
  { id: "alerts", label: "Alerts", heading: "Alert queue", scope: "alerts:read" },
  { id: "notifications", label: "Notifications", heading: "Case notifications", scope: "cases:coordinate" },
  { id: "cases", label: "Cases", heading: "Cases", scope: "cases:read" },
  { id: "events", label: "Events", heading: "Event search", scope: "events:read" },
  { id: "behavior", label: "Behavior", heading: "User and device behavior", scope: "events:read" },
  { id: "vulnerabilities", label: "Vulnerabilities", heading: "Vulnerability management", scope: "assets:read" },
  { id: "assets", label: "Assets", heading: "Asset inventory", scope: "assets:read" },
  { id:"automation", label:"Automation", heading:"SOAR automation", scope:"cases:read" },
  { id: "rules", label: "Rules", heading: "Detection rules", scope: "rules:read" },
  { id: "setup", label: "Setup", heading: "Workspace setup", scope: "tenant:setup" },
  { id: "dashboard", label: "Dashboards", heading: "Command center", scope: "operations:read" },
  { id: "intel", label: "Threat intel", heading: "Threat intelligence", scope: "operations:read" },
  { id:"connectors", label:"Connectors", heading:"Connectors", scope:"operations:read" },
  { id: "operations", label: "Operations", heading: "Ingestion operations", scope: "operations:read" },
  { id: "compliance", label: "Compliance", heading: "Compliance evidence", scope: "compliance:read" },
] as const;

const sectionSubtitles: Record<Section, string> = {
  alerts: "Prioritized detections from connected telemetry sources",
  notifications: "Assignment handoffs and SLA escalations for your cases",
  cases: "Investigate, coordinate, and document security incidents",
  events: "Threat hunting and event search across connected sources",
  behavior: "UEBA · Last 24 hourly windows · Risk scores of 60 or more create alerts",
  vulnerabilities: "Prioritize exposure, assign fixes and verify remediation",
  assets: "Inventory and ownership for monitored hosts",
  automation:"Build defensive playbooks, review requests and track response actions",
  rules: "Author, test, and publish detection logic",
  setup: "Workspace access, connectors, aliases, and data policy",
  dashboard: "Live case workload, detection trends and source health",
  intel: "Threat feeds, indicators, and matching context",
  connectors:"Monitor event delivery, provider polls and recovery",
  operations: "Pipeline health, source freshness, and failed records",
  compliance: "Evidence, audit history, and scheduled assurance reports",
};

const navGroups: { label: string; ids: Section[] }[] = [
  { label: "Overview", ids: ["dashboard"] },
  { label: "Triage", ids: ["alerts", "cases", "notifications"] },
  { label: "Investigate", ids: ["events", "assets", "vulnerabilities", "behavior", "intel"] },
  { label: "Detection & response", ids: ["rules","automation"] },
  { label: "Platform", ids: ["connectors","operations", "compliance", "setup"] },
];

function SectionGlyph({ id }: { id: Section }) {
  const props = {
    width: 16, height: 16, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor",
    strokeWidth: 1.8, strokeLinecap: "round" as const, strokeLinejoin: "round" as const, "aria-hidden": true as const,
  };
  switch (id) {
    case "dashboard":
      return <svg {...props}><rect x="3" y="3" width="7" height="9" rx="1.5" /><rect x="14" y="3" width="7" height="5" rx="1.5" /><rect x="14" y="12" width="7" height="9" rx="1.5" /><rect x="3" y="16" width="7" height="5" rx="1.5" /></svg>;
    case "alerts":
      return <svg {...props}><path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z" /><path d="M12 9v4" /><path d="M12 17h.01" /></svg>;
    case "cases":
      return <svg {...props}><rect x="2" y="7" width="20" height="14" rx="2" /><path d="M16 21V5a2 2 0 0 0-2-2h-4a2 2 0 0 0-2 2v16" /></svg>;
    case "events":
      return <svg {...props}><path d="M22 12h-4l-3 9L9 3l-3 9H2" /></svg>;
    case "automation":
      return <svg {...props}><rect x="2" y="3" width="7" height="6" rx="1"/><rect x="15" y="15" width="7" height="6" rx="1"/><path d="M5 9v9h10M9 6h10v9"/></svg>;
    case "rules":
      return <svg {...props}><path d="m16 18 6-6-6-6" /><path d="m8 6-6 6 6 6" /></svg>;
    case "intel":
      return <svg {...props}><circle cx="12" cy="12" r="10" /><path d="M2 12h20" /><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z" /></svg>;
    case "behavior":
      return <svg {...props}><path d="M2 12h5l3-9 4 18 3-9h5"/></svg>;
    case "vulnerabilities":
      return <svg {...props}><path d="M12 2 3 6v6c0 5 5 8 9 10 4-2 9-5 9-10V6zM12 7v6m0 3v.2"/></svg>;
    case "assets":
      return <svg {...props}><rect x="2" y="3" width="20" height="14" rx="2" /><path d="M8 21h8" /><path d="M12 17v4" /></svg>;
    case "connectors": return <svg {...props}><path d="M8 3v5m8-5v5M5 8h14v3a7 7 0 0 1-14 0zM12 18v4"/></svg>;
    case "operations":
      return <svg {...props}><ellipse cx="12" cy="5" rx="9" ry="3" /><path d="M21 12c0 1.7-4 3-9 3s-9-1.3-9-3" /><path d="M3 5v14c0 1.7 4 3 9 3s9-1.3 9-3V5" /></svg>;
    case "compliance":
      return <svg {...props}><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" /><path d="m9 12 2 2 4-4" /></svg>;
    case "notifications":
      return <svg {...props}><path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9" /><path d="M13.7 21a2 2 0 0 1-3.4 0" /></svg>;
    case "setup":
      return <svg {...props}><circle cx="12" cy="12" r="3" /><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" /></svg>;
  }
}

function RefreshGlyph() {
  return <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M21 12a9 9 0 1 1-2.64-6.36" /><path d="M21 3v6h-6" /></svg>;
}

function SunGlyph() {
  return <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4" /><path d="M12 2v2" /><path d="M12 20v2" /><path d="m4.93 4.93 1.41 1.41" /><path d="m17.66 17.66 1.41 1.41" /><path d="M2 12h2" /><path d="M20 12h2" /><path d="m6.34 17.66-1.41 1.41" /><path d="m19.07 4.93-1.41 1.41" /></svg>;
}

function MoonGlyph() {
  return <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9z" /></svg>;
}

type Theme = "light" | "dark";
const THEME_STORAGE_KEY = "omnitrix-theme";

function readTheme(): Theme {
  if (typeof document !== "undefined") {
    const attribute = document.documentElement.dataset.theme;
    if (attribute === "light" || attribute === "dark") return attribute;
  }
  try { return localStorage.getItem(THEME_STORAGE_KEY) === "light" ? "light" : "dark"; } catch { return "dark"; }
}

function kindsTitle(kind: Selection["section"]) {
  return {alerts:"Alert details",cases:"Case details",events:"Event details",audit:"Audit record"}[kind];
}

// Only named, read-only destinations go in the fragment. Never serialize
// queries, drafts, credentials or generated reports into browser history.
function useConsoleView<T extends string>(scope:string, initial:T, choices:readonly T[]):[T,(value:T)=>void] {
  const [view,setView]=useState<T>(() => {
    const key=new URLSearchParams(location.hash.slice(1)).get(scope);
    return choices.find(choice=>choice===key) ?? initial;
  });
  return [view, next=>{
    if(next===view)return;
    setView(next);
    const fragment=choices.includes(next)?"#"+new URLSearchParams({[scope]:next}):"";
    const destination=location.pathname+location.search+fragment;
    if(destination!==location.pathname+location.search+location.hash)
      history.pushState({consolePage:true},"",destination);
  }];
}

function consoleLocation() {
  const params = new URLSearchParams(location.search);
  const linked = evidenceLocation();
  const page = sections.find(item => item.id === params.get("page"))?.id;
  const tenant = params.get("tenant") ?? "";
  const evidence = params.has("evidence") || params.has("id");
  const duplicate = ["tenant","evidence","id","page"].some(key=>params.getAll(key).length>1);
  const invalid = evidence ? !linked || params.has("page") : params.has("page") && (!page || !tenant);
  return { linked, page, tenant, invalid:invalid || duplicate };
}

function ThemeToggle() {
  const [theme, setTheme] = useState<Theme>(readTheme);
  useLayoutEffect(() => {
    document.documentElement.dataset.theme = theme;
    try { localStorage.setItem(THEME_STORAGE_KEY, theme); } catch { /* storage unavailable */ }
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute("content", theme === "dark" ? "#0a0f1c" : "#ffffff");
  }, [theme]);
  return <button
    type="button"
    className="theme-toggle"
    onClick={() => setTheme(theme === "light" ? "dark" : "light")}
    aria-label={theme === "light" ? "Switch to dark theme" : "Switch to light theme"}
    title={theme === "light" ? "Switch to dark theme" : "Switch to light theme"}
  >
    {theme === "light" ? <MoonGlyph /> : <SunGlyph />}
  </button>;
}

function App() {
  const [retry, setRetry] = useState(0);
  const { data: memberships, error, login, samlEnabled } = useRecord<Membership[]>("session", retry);
  const [route, setRoute] = useState(consoleLocation);
  const [visit,setVisit] = useState(0);
  useEffect(() => {
    const restore = () => {
      if (location.hash === "#main" && !history.state?.consolePage) return;
      setVisit(n=>n+1);
      setRoute(consoleLocation());
    };
    window.addEventListener("popstate", restore);
    return () => window.removeEventListener("popstate", restore);
  }, []);
  const { linked:link, tenant } = route;
  const membership = route.invalid ? undefined : tenant ? memberships?.find(item=>item.tenant===tenant) : memberships?.[0];
  const signedIn = membership ?? memberships?.[0];
  const initials = signedIn?.subject ? signedIn.subject.replace(/^[^a-z0-9]+/i, "").slice(0, 2).toUpperCase() || "OP" : "OP";

  const [signOutError, setSignOutError] = useState("");
  const samlError = new URLSearchParams(window.location.search).get("saml_error");
  const samlMessage = samlError === "membership" ? "Your identity provider signed you in, but you have no active SCIM membership in this workspace."
    : samlError === "workspace" ? "SAML sign-in is unavailable for this workspace. Check the workspace ID and try again."
    : samlError === "response" ? "SAML sign-in expired or could not be verified. Try again." : "";
  async function signOut() {
    try {
      const response = await fetch("/auth/logout", {
        method: "POST", credentials: "same-origin", headers: { "X-Omnitrix-Request": "analyst-console" },
      });
      if (!response.ok) throw new Error("Sign-out failed. Try again.");
      window.location.assign("/");
    } catch {
      setSignOutError("Sign-out failed. Try again.");
    }
  }

  return (
    <>
      <a href="#main" className="skip">Skip to content</a>
      <header className="topbar">
        <a href="/" className="brand" aria-label="Omnitrix home">
          <span className="brand-mark" aria-hidden="true">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
              <path d="m12 8 .9 2.2L15 11l-2.1.8L12 14l-.9-2.2L9 11l2.1-.8L12 8z" />
            </svg>
          </span>
          <span className="brand-text"><strong>Omnitrix</strong><small>Security Operations</small></span>
        </a>
        <div className="topbar-actions">
          <ThemeToggle />
          {signedIn ? (
            <div className="identity">
              <label htmlFor="workspace">Workspace</label>
              <select id="workspace" value={signedIn.tenant} onChange={(event) => { history.pushState(null,"","/?"+new URLSearchParams({tenant:event.target.value,page:"dashboard"}));
                setRoute(consoleLocation()); }}>
                {memberships?.map((item) => <option key={item.tenant}>{item.tenant}</option>)}
              </select>
              <span className="role">{signedIn.provider ? "MSSP · " + signedIn.provider : signedIn.role}</span>
              <span className="avatar" aria-hidden="true" title={signedIn.subject}>{initials}</span>
              {(signedIn.native_oidc || signedIn.native_saml) && <button type="button" className="btn-quiet" onClick={signOut}>Sign out</button>}
            </div>
          ) : <span className="topbar-meta">Unified SOC workspace</span>}
        </div>
      </header>
      <main id="main" tabIndex={-1} className="app-main">
        {signOutError && <p role="alert" className="global-alert">{signOutError}</p>}
        {membership ? <Workspace key={membership.tenant+":"+visit} membership={membership} linked={link} requested={route.page} /> : (
          <section className="auth-shell">
            <div className="auth-card">
              <div className="auth-brand">
                <span className="brand-mark" aria-hidden="true">
                  <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
                    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                    <path d="m12 8 .9 2.2L15 11l-2.1.8L12 14l-.9-2.2L9 11l2.1-.8L12 8z" />
                  </svg>
                </span>
                <span className="eyebrow">Enterprise SOC Platform</span>
                <h1>Analyst console</h1>
                <p className="page-subtitle">Sign in to triage detections, investigate incidents, and keep your workspace audit-ready.</p>
              </div>
              {error ? <>
                <p role="alert" className="form-alert">{samlMessage || error}</p>
                {login && <a className="auth-link" href={link || route.page ? login + "?return_to=" + encodeURIComponent("/" + window.location.search) : login}>Sign in with SSO</a>}
                {samlEnabled && <form className="saml-signin" onSubmit={(event) => {
                  event.preventDefault();
                  const workspace = String(new FormData(event.currentTarget).get("workspace") ?? "").trim();
                  if (!workspace) return;
                  const params = new URLSearchParams({ workspace });
                  if (link || route.page) params.set("return_to", "/" + window.location.search);
                  window.location.assign("/auth/saml/login?" + params);
                }}>
                  <label htmlFor="saml-workspace">Workspace ID</label>
                  <input id="saml-workspace" name="workspace" required maxLength={128} defaultValue={tenant}
                    autoCapitalize="none" spellCheck={false} />
                  <button type="submit" className="primary">Sign in with SAML</button>
                </form>}
                {!login && !samlEnabled && <button type="button" onClick={() => setRetry(retry + 1)}>Try again</button>}
              </> : memberships && (tenant || route.invalid) ? <><p role="alert" className="form-alert">{route.invalid ? "This page or evidence link is invalid." : "This evidence workspace is unavailable."}</p><a href="/">Open your workspace</a></>
                : <p role="status" className="auth-loading"><span className="spinner" aria-hidden="true" /> Loading your workspaces…</p>}
            </div>
          </section>
        )}
      </main>
    </>
  );
}

const toolKeywords: Partial<Record<Section, string>> = {
  dashboard: "executive overview ciso metrics coverage",
  events: "logs query hunt siem",
  cases: "tickets kanban queue response",
  rules: "mitre attack sequence correlation",
  automation: "soar approval rollback",
  connectors: "integrations sources misp tenable",
  intel: "ioc misp indicators",
  behavior: "anomalies users devices",
  vulnerabilities: "cve tenable remediation",
  operations: "ingestion throughput replay retry",
  compliance: "soc 2 iso 27001 export",
  setup: "admin team permissions retention quotas"
};

function QuickNavigation({items,go}:{items:readonly (typeof sections)[number][];go:(s:Section)=>void}){
  const ref=useRef<HTMLDialogElement>(null);
  const [query,setQuery]=useState("");
  const terms=query.trim().toLowerCase().split(/\s+/);
  const results=items.filter(item=>{
    const text=[item.label,item.heading,sectionSubtitles[item.id],toolKeywords[item.id]].join(" ").toLowerCase();
    return terms.every(term=>text.includes(term));
  });
  function move(event: React.KeyboardEvent<HTMLDialogElement>){
    if(!["ArrowDown","ArrowUp"].includes(event.key)||event.nativeEvent.isComposing)return;
    const targets=Array.from(event.currentTarget.querySelectorAll<HTMLElement>("input,.ops-result"));
    const current=targets.indexOf(event.target as HTMLElement);
    if(current<0)return;
    event.preventDefault();
    targets[(current+(event.key==="ArrowDown"?1:-1)+targets.length)%targets.length]?.focus();
  }
  function open(){
    if(document.querySelector("dialog[open]"))return;
    setQuery("");ref.current?.showModal();ref.current?.querySelector("input")?.focus();
  }
  useEffect(()=>{
    function shortcut(e:KeyboardEvent){
      if((e.metaKey||e.ctrlKey)&&e.key.toLowerCase()==="k"){e.preventDefault();open();}
    }
    document.addEventListener("keydown",shortcut);
    return ()=>document.removeEventListener("keydown",shortcut);
  },[]);
  function choose(id:Section){ref.current?.close();go(id);}
  return <>
    <button className="quick-launch" title="Find a tool" type="button" onClick={open} aria-keyshortcuts="Control+k Meta+k">
      <svg width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.6" aria-hidden="true"><circle cx="8" cy="8" r="5.7"/><path d="m12 12 5 5"/></svg>
      Find a tool <kbd>Ctrl K</kbd>
    </button>
    <dialog className="ops-dialog tool-search" ref={ref} aria-label="Find a tool" onKeyDown={move}>
      <header><h2>Find a tool</h2><button onClick={()=>ref.current?.close()}>Close</button></header>
      <input aria-label="Search tools" type="text" placeholder="Try MITRE, SOC 2 or failed records" value={query} onChange={e=>setQuery(e.target.value)}
        onKeyDown={e=>{if(e.key==="Escape"){e.preventDefault();ref.current?.close();}if(!e.nativeEvent.isComposing&&e.key==="Enter"&&results[0])choose(results[0].id);}}/>
      <div className="search-hint"><span role="status">{results.length} of {items.length} tools</span><span>↑ ↓ Navigate · Enter Open</span></div>
      <div className="tool-results" key={query}>
      {results.map(i=><button className="ops-result" key={i.id} onClick={()=>choose(i.id)}><SectionGlyph id={i.id}/><span>{i.label}<small>{sectionSubtitles[i.id]}</small></span></button>)}
      {!results.length && <p>No matching tools in this workspace.</p>}
      </div>
    </dialog>
  </>;
}

function ShiftBrief({base,actions,refresh}:{base:string;actions:CommandActions;refresh:number}){
  const dialog=useRef<HTMLDialogElement>(null);
  const [open,setOpen]=useState(false);
  const {current,error,loading,loadMore}=usePage<Case>(open?base+"/cases?status=active&sort=priority":"",refresh);
  const w=actions.summary;
  return <>
    <button className="brief-launch" onClick={()=>{setOpen(true);dialog.current?.showModal();}}>Shift handover ↗</button>
    <dialog className="ops-dialog" ref={dialog} aria-label="Shift handover" onClose={()=>setOpen(false)}>
      <header><h2>Shift handover</h2><button onClick={()=>dialog.current?.close()}>Close</button></header>
      {w && <><small>Queue snapshot · {formatDate(w.as_of)}</small>
        <div className="brief-counts">{([["Active",w.active],["Unassigned",w.unassigned],["Due in 1h",w.due_soon],["Overdue",w.overdue]] as const).map(([label,n])=><span key={label}><b>{n}</b>{label}</span>)}</div></>}
      <p>Open a case to review evidence, discuss next steps or transfer ownership.</p>
      {error && <p role="alert">{error}</p>}
      {open&&!error&&!current && <p role="status">Loading active incidents…</p>}
      {current?.items.length===0 && <p>No active incidents.</p>}
      {current?.items.map(c=><button key={c.id} className="ops-result" onClick={()=>{dialog.current?.close();actions.openCase(c.id);}}>
        <strong className={"cc-score "+c.severity}>{c.triage_priority?.score ?? "—"}</strong>
        <span>{c.title} · {c.id.slice(0,8)}<small>{c.assigned_to || "Unassigned"} · {slaLabels[c.sla_status]} {c.sla_deadline && formatDate(c.sla_deadline)}</small>
        <small>{c.disposition_held?"Disposition on hold · ":""}{c.priority_review?"Priority review · ":""}{c.note || "No disposition note"}</small></span>
      </button>)}
      {current?.next && <button disabled={loading} onClick={loadMore}>Load more incidents</button>}
    </dialog>
  </>;
}

function CaseDiscussion({path,item,membership,writable,saved}:{path:string;item:Case;membership:Membership;writable:boolean;saved:()=>void}){
  const dialog=useRef<HTMLDialogElement>(null);
  const [open,setOpen]=useState(false);
  const [draft,setDraft]=useState("");
  const [busy,setBusy]=useState(false);
  const [failure,setFailure]=useState("");
  const [revision,reload]=useState(0);
  const [older,setOlder]=useState(false);
  const {current,error,loading,loadMore}=usePage<CaseActivityEntry>(open?path+"/timeline?view=discussion":"",revision);
  useEffect(()=>{
    if(!open||older)return;
    const timer=window.setInterval(()=>{if(!document.hidden)reload(v=>v+1);},15000);
    return ()=>window.clearInterval(timer);
  },[open,older]);
  async function post(){
    if(busy||!draft.trim())return;
    setBusy(true);setFailure("");
    try{
      await api(path+"/timeline",{method:"POST",body:JSON.stringify({kind:"note",note:draft.trim()})});
      setDraft("");setOlder(false);reload(v=>v+1);saved();
    }catch(err){setFailure(message(err));}finally{setBusy(false);}
  }
  return <>
    <button type="button" onClick={()=>{setOpen(true);setOlder(false);reload(v=>v+1);dialog.current?.showModal();}}>Case discussion</button>
    <dialog ref={dialog} className="ops-dialog discussion" aria-label="Case discussion" onClose={()=>setOpen(false)}>
      <header><h2>Case discussion</h2><button onClick={()=>dialog.current?.close()}>Close</button></header>
      <strong>{item.title} · {item.id.slice(0,8)}</strong>
      <small>Visible to case readers · Messages are retained as analyst notes</small>
      {writable && <form onSubmit={e=>{e.preventDefault();void post();}}>
        <textarea aria-label="Message" maxLength={4000} rows={3} placeholder="Share a finding or ask the next shift to follow up…" value={draft} disabled={busy} onChange={e=>setDraft(e.target.value)}
          onKeyDown={e=>{if(e.key==="Enter"&&(e.ctrlKey||e.metaKey)){e.preventDefault();void post();}}}/>
        <footer><small>Ctrl or ⌘ + Enter</small><button className="primary" disabled={busy||!draft.trim()}>Send message</button></footer>
      </form>}
      {(failure||error)&&<p role="alert">{failure||error}</p>}
      <footer><small>{older?"Updates paused while reading history":"Newest first · Updates every 15s"}</small>
        <button onClick={()=>{setOlder(false);reload(v=>v+1);}}>Latest messages</button></footer>
      {open&&!current&&!error && <p role="status">Loading messages…</p>}
      {current?.items.length===0 && <p>No analyst notes yet.</p>}
      <div aria-live="polite">{current?.items.map(m=><article key={m.id} data-own={m.actor==="user:"+membership.subject}>
        <footer><b>{m.actor?.replace(/^user:/,"")}</b><small>{formatDate(m.created_at)}</small></footer><p>{m.detail.note}</p>
      </article>)}</div>
      {current?.next && <button disabled={loading} onClick={()=>{setOlder(true);void loadMore();}}>Older messages</button>}
    </dialog>
  </>;
}

function Workspace({ membership, linked, requested }: { membership: Membership; linked?: Selection; requested?:Section }) {
  const permitted = sections.filter((item) => membership.scopes.includes(item.scope) && (item.id!=="behavior" || (membership.scopes.includes("alerts:read") && membership.scopes.includes("cases:read"))) && (item.id!=="automation" || membership.scopes.some(s=>s==="response:request"||s==="response:review")));
  const maySeeAlert = membership.scopes.includes("alerts:read") && membership.scopes.includes("events:read");
  const maySeeLink = !linked || (linked.section === "alerts" ? maySeeAlert
    : membership.scopes.includes(linked.section === "audit" ? "compliance:read" : linked.section === "cases" ? "cases:read" : "events:read"));
  const [deniedLink, setDeniedLink] = useState(!maySeeLink);
  const [active, setActive] = useState<Section | undefined>(maySeeLink ? linked?.section === "audit" ? "compliance" : linked?.section ?? requested : undefined);
  const [selection, setSelection] = useState<Selection | undefined>(maySeeLink ? linked : undefined);
  const [expanded, setExpanded] = useState(false);
  const [trail, setTrail] = useState<{ section: Section; selection: Selection }[]>([]);
  const [feedPivot,setFeedPivot]=useState("");
  const [assetPivot,setAssetPivot]=useState("");
  const [lens, setLens] = useState<WorkLens>();
  const heading = useRef<HTMLHeadingElement>(null);
  const detail = useRef<HTMLElement>(null);
  const queueOrigin = useRef<HTMLButtonElement>(null);
  const moveFocus = useRef(false);
  useEffect(() => {
    if (!selection) return;
    detail.current?.scrollTo(0, 0);
    if (moveFocus.current) {
      moveFocus.current = false;
      detail.current?.focus();
      return;
    }
    if (window.matchMedia("(max-width: 1100px)").matches) {
      detail.current?.scrollIntoView({ block: "start" });
    }
  }, [selection]);
  function clearDetail() {
    setExpanded(false);
    setSelection(undefined);
    setTrail([]);
  }
  const restoreFocus = useRef(false);
  function closeDetail() {
    restoreFocus.current = true;
    clearDetail();
  }
  useLayoutEffect(() => {
    if (selection || !restoreFocus.current) return;
    restoreFocus.current = false;
    const origin = queueOrigin.current;
    (origin?.isConnected ? origin : heading.current)?.focus();
    queueOrigin.current = null;
  },[selection]);
  function backToEvidence() {
    const previous = trail.at(-1);
    if (!previous) return;
    setTrail(trail.slice(0, -1));
    setActive(previous.section);
    moveFocus.current = true;
    setSelection(previous.selection);
  }
  const [refresh, setRefresh] = useState(0);
  const base = "tenants/" + encodeURIComponent(membership.tenant);
  const [huntInterval,setHuntInterval] = useState<Hunt>();
  const current = permitted.find((item) => item.id === active) ?? permitted.find(item=>item.id==="dashboard") ?? permitted[0];
  const lastAddress = useRef<string | undefined>(undefined);
  useEffect(()=>{
    if (!current || deniedLink) return;
    const params = new URLSearchParams({ tenant:membership.tenant });
    if (selection) {
      const kinds = { alerts:"alert", cases:"case", events:"event", audit:"audit" };
      params.set("evidence",kinds[selection.section]);
      params.set("id",selection.id);
    } else params.set("page",current.id);
    const address = "/?" + params;
    document.title = (selection ? kindsTitle(selection.section) + " · " : "") + current.heading + " | Omnitrix";
    if (lastAddress.current===address) return;
    if (lastAddress.current) {
      if (location.hash==="#main") history.replaceState({consolePage:true},"",lastAddress.current);
      history.pushState({consolePage:true},"",address);
    }
    else if (requested || linked) history.replaceState({consolePage:true},"",address+location.hash);
    lastAddress.current=address;
  },[current,deniedLink,membership.tenant,selection,requested,linked]);
  const caseAccess = membership.scopes.includes("cases:read");
  const summary=useRecord<WorkSummary>(caseAccess && ["dashboard","cases"].includes(current?.id ?? "") ? base+"/case-workload" : "",refresh);
  const navKey = "omnitrix.compactNav:" + JSON.stringify([membership.tenant, membership.subject]);
  const [compactNav,setCompactNav] = useState(() => dashboardPreference(navKey) === "true");
  const densityKey = "omnitrix.density:" + JSON.stringify([membership.tenant,membership.subject]);
  const [dense,setDense] = useState(()=>dashboardPreference(densityKey)==="compact");
  const [autoRefresh,setAutoRefresh] = useState(false);
  useEffect(()=>{
    if (!autoRefresh || current?.id!=="dashboard") return;
    const timer=window.setInterval(()=>{
      if (!document.hidden && !document.querySelector(".overview form")) setRefresh(value=>value+1);
    },60000);
    return ()=>window.clearInterval(timer);
  },[autoRefresh,current?.id]);
  const navigation=useRef<HTMLElement>(null);
  useEffect(()=>{
    const nav=navigation.current;
    const active=nav?.querySelector<HTMLElement>("[aria-current]");
    if (!nav || !active || nav.scrollWidth<=nav.clientWidth) return;
    const offset=active.getBoundingClientRect().left-nav.getBoundingClientRect().left;
    if(offset<0 || offset+active.offsetWidth>nav.clientWidth)
      nav.scrollLeft+=offset-(nav.clientWidth-active.offsetWidth)/2;
  },[current?.id]);
  const mayWriteCase = membership.scopes.includes("cases:write");

  if (!current) return <p role="status" className="notice">This workspace has no analyst permissions.</p>;
  const section = current.id;
  const currentGroup = navGroups.find((group) => group.ids.includes(section))?.label ?? "Workspace";

  function pivot(next: Selection, destination = section) {
    if (selection?.section === next.section && selection.id === next.id) return;
    if (selection) setTrail((items) => [...items.slice(-19), { section, selection }]);
    if (destination !== section) setActive(destination);
    moveFocus.current = true;
    setSelection(next);
  }
  function showCase(id: string, initialTab?: InvestigationTab) {
    pivot({ section: "cases", id, initialTab }, "cases");
    setRefresh((count) => count + 1);
  }
  function showEvent(id: string) {
    pivot({ section: "events", id });
  }
  function showAlert(id: string) {
    pivot({ section: "alerts", id });
  }
  return (
    <div className="soc-shell" data-rail={compactNav} data-density={dense ? "compact" : "standard"}>
      <aside className="sidebar">
        <button type="button" className="rail-switch" aria-expanded={!compactNav} aria-label={compactNav ? "Expand navigation" : "Collapse navigation"}
          title={compactNav ? "Expand navigation" : "Collapse navigation"} onClick={() => {
            dashboardPreference(navKey, String(!compactNav));
            setCompactNav(!compactNav);
          }}>
          <svg width="17" height="17" viewBox="0 0 20 20" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.6"><rect x="2" y="3" width="16" height="14" rx="2"/><path d="M8 3v14M14 8l-2 2 2 2"/></svg>
          <span>Navigation</span>
        </button>
        <QuickNavigation items={permitted} go={id=>{
          queueOrigin.current=null;setLens(undefined);setHuntInterval(undefined);setDeniedLink(false);
          setActive(id);clearDetail();requestAnimationFrame(()=>heading.current?.focus());
        }}/>
        <nav ref={navigation} className="sections" aria-label="Analyst tools">
          {navGroups.map((group) => {
            const items = group.ids.map((id) => permitted.find((item) => item.id === id)).filter(Boolean) as (typeof sections)[number][];
            if (!items.length) return null;
            return <div className="nav-group" key={group.label}>
              <span className="nav-group-label">{group.label}</span>
              {items.map((item) => (
                <button key={item.id} title={item.label} type="button" aria-current={section === item.id ? "page" : undefined}
                  onClick={() => { queueOrigin.current = null; setLens(undefined); setHuntInterval(undefined); setDeniedLink(false); setAssetPivot(""); setActive(item.id); clearDetail(); }}>
                  <span className="nav-glyph"><SectionGlyph id={item.id} /></span>
                  <span className="nav-label">{item.label}</span>
                  {item.id === "notifications" && <NotificationIndicator base={base} refresh={refresh} />}
                </button>
              ))}
            </div>;
          })}
        </nav>
        <button className="density-action" type="button" aria-pressed={dense} title="Compact layout" onClick={()=>{
          dashboardPreference(densityKey,dense?"standard":"compact");setDense(!dense);
        }}>
          <svg width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
            <path d="M2 7h16M2 13h16M7 1l3 3 3-3M7 19l3-3 3 3"/>
          </svg><span>Compact layout</span><i aria-hidden="true"/>
        </button>
        <div className="sidebar-foot">
          <span className="status-dot" aria-hidden="true" />
          <div>
            <strong>{membership.subject}</strong>
            <span>{membership.provider ? "MSSP · " + membership.provider : membership.role} · {membership.tenant}</span>
          </div>
        </div>
      </aside>
      <div className="soc-content" data-page={section}>
        {deniedLink && <div className="panel notice alert-panel">
          <p role="alert">Your workspace role cannot open this evidence link.</p>
          <button type="button" onClick={() => setDeniedLink(false)}>Dismiss</button>
        </div>}
        <div className="heading">
          <div className="heading-copy">
            <div className="page-icon"><SectionGlyph id={section}/></div>
            <p className="eyebrow">{currentGroup}</p>
            <h1 tabIndex={-1} ref={heading}>{current.heading}</h1>
            <p className="page-subtitle">{sectionSubtitles[section]}</p>
          </div>
          {section !== "events" && section !== "compliance" && section !== "rules" && section !== "setup" && section !== "assets" &&
            <div className="heading-actions">
              {section==="dashboard" && <button type="button" aria-pressed={autoRefresh}
                onClick={()=>setAutoRefresh(value=>!value)}>Auto-refresh · 1 min</button>}
              <button type="button" className="btn-secondary" onClick={() => setRefresh((count) => count + 1)}><RefreshGlyph /> Refresh</button></div>}
        </div>
        {membership.scopes.includes("cases:read") && section === "cases" &&
          <Workload data={summary.data} error={summary.error} active={lens}
            open={key => {
              queueOrigin.current = null;
              clearDetail();
              setLens(key);
              setActive("cases");
              setRefresh(count => count + 1);
            }} />}
        <div className={selection ? "workspace with-detail" : "workspace"} data-expanded={expanded}>
          {section === "compliance" ? <CompliancePanel base={base} tenant={membership.tenant} /> : section === "dashboard" ? (
            <DashboardWorkspace base={base} refresh={refresh} membership={membership} actions={{
              summary:summary.data, workloadError:summary.error, caseAccess,
              openCase:id=>{setLens(undefined);showCase(id);},
              openLens:key=>{setLens(key);setActive("cases");},
              openQueue:()=>{setLens("active");setActive("cases");},
              operations:()=>setActive("operations"),
              hunt:membership.scopes.includes("events:read") ? interval=>{setHuntInterval(interval);setActive("events");}:undefined
            }}/>
          ) : section === "behavior" ? (
            <BehaviorPanel base={base} tenant={membership.tenant} refresh={refresh}/>
          ) : section === "vulnerabilities" ? (
            <FindingWorkspace manage={membership.scopes.includes("tenant:setup")} key={base} base={base} refresh={refresh} writable={membership.scopes.includes("cases:coordinate")}
              openAsset={id=>{setAssetPivot(id);setActive("assets");}}/>
          ) : section === "assets" ? (
            <AssetInventory base={base} membership={membership} initial={assetPivot} />
          ) : section === "setup" ? (
            <TenantSetup base={base} tenant={membership.tenant} />
          ) : section === "notifications" ? (
            <NotificationInbox base={base} refresh={refresh} changed={() => setRefresh((count) => count + 1)} openCase={showCase} />
          ) : section === "automation" ? (
            <AutomationWorkspace base={base} membership={membership} refresh={refresh} changed={()=>setRefresh(n=>n+1)}/>
          ) : section === "rules" ? (
            <DetectionPanel base={base} membership={membership} />
          ) : section === "intel" ? (
            <ThreatIntelligence initialFeed={feedPivot} base={base} refresh={refresh} canImport={membership.scopes.includes("tenant:setup")} />
          ) : section === "connectors" ? (
            <Connections selectFeed={feed=>{setFeedPivot(feed);setActive("intel");}} base={base} membership={membership} refresh={refresh} hunt={source=>{setHuntInterval({...initialHunt,source});setActive("events");}}/>
          ) : section === "operations" ? (
            <OperationsPanel localMonitor={membership.tenant==="local"&&membership.role==="analyst"} base={base} refresh={refresh} tenant={membership.tenant} canReplay={membership.scopes.includes("tenant:setup")} />
          ) : section === "events" ? (
            <EventSearch initial={huntInterval} base={base} selected={selection?.section === "events" ? selection.id : undefined}
              onSelect={showEvent} onSearch={clearDetail} />
          ) : (
            <Queue key={section} base={base} section={section} refresh={refresh}
              lens={section === "cases" ? lens : undefined} clearLens={() => setLens(undefined)}
              selected={selection?.section === section ? selection.id : undefined}
              onSelect={section === "cases" || maySeeAlert ? (id, origin, keyboard) => {
                queueOrigin.current = origin;
                moveFocus.current = keyboard;
                setTrail([]);
                setSelection({ section, id });
              } : undefined}
              onFilter={() => { queueOrigin.current = null; clearDetail(); }}
              canSlaFilter={section === "cases" || membership.scopes.includes("cases:read")}
              openGroupedCase={section === "alerts" && mayWriteCase && maySeeAlert && membership.scopes.includes("cases:read") ? showCase : undefined} />
          )}
          {selection && (
            <section className="panel detail" aria-label="Investigation details" ref={detail} tabIndex={-1}
              onKeyDown={(event) => {
                if (event.key === "Escape" && (event.target === event.currentTarget ||
                  (event.target instanceof HTMLElement && event.target.closest(".detail-toolbar")))) {
                  event.preventDefault();
                  closeDetail();
                }
              }}>
              <div className="detail-toolbar">
                <span className="detail-toolbar-title">{kindsTitle(selection.section)}</span>
                <div className="detail-navigation">
                  <button type="button" className="btn-sm pane-expand" aria-pressed={expanded}
                    onClick={()=>setExpanded(!expanded)}>{expanded?"Show list":"Expand details"}</button>
                  {!!trail.length && <button type="button" className="btn-sm" onClick={backToEvidence}>Back to previous evidence</button>}
                  <button type="button" className="btn-sm" onClick={closeDetail}>Close</button>
                </div>
              </div>
              {selection.section === "alerts" ? (
                <AlertDetail key={selection.id} path={base + "/alerts/" + selection.id} tenant={membership.tenant} refresh={refresh}
                  writable={mayWriteCase} base={base} membership={membership} saved={() => setRefresh(count => count + 1)} showCase={showCase} showEvent={showEvent} />
              ) : selection.section === "cases" ? (
                <CaseDetail initialTab={selection.initialTab} key={selection.id} path={base + "/cases/" + selection.id} refresh={refresh}
                  writable={mayWriteCase} base={base} membership={membership} showEvent={maySeeAlert ? showEvent : undefined} saved={() => setRefresh((count) => count + 1)}
                  showAlert={maySeeAlert ? showAlert : undefined} />
              ) : selection.section === "audit" ? (
                <AuditDetail path={base + "/compliance/audit/" + selection.id} />
              ) : (
                <EventDetail key={selection.id} path={base + "/events/" + selection.id} tenant={membership.tenant}
                  showAlert={maySeeAlert ? showAlert : undefined} />
              )}
            </section>
          )}
        </div>
      </div>
    </div>
  );
}

type ComplianceEvidence = { id: string; kind: string; time: string; label: string; href: string };
type ComplianceReport = {
  framework: keyof typeof frameworkLabel; edition: string; tenant: string; from: string; to: string;
  generated_at: string; scope: string; version: number;
  sections: { control: string; title: string; evidence: ComplianceEvidence[]; truncated: boolean }[];
};
type AuditEvidence = { id: string; time: string; actor: string; action: string; resource?: string };
const frameworkLabel = {
  soc2: "SOC 2", iso27001: "ISO 27001", pcidss: "PCI DSS", hipaa: "HIPAA", nistcsf: "NIST CSF",
};
function FrameworkOptions() {
  return <>{Object.entries(frameworkLabel).map(([id,label]) => <option key={id} value={id}>{label}</option>)}</>;
}

function downloadReport(report: ComplianceReport) {
  const title = frameworkLabel[report.framework] + " evidence report";
  const doc = document.implementation.createHTMLDocument(title);
  const charset = doc.createElement("meta");
  charset.setAttribute("charset", "utf-8");
  doc.head.prepend(charset);
  function append(parent: HTMLElement, tag: string, value: string) {
    const child = doc.createElement(tag);
    child.textContent = value;
    parent.append(child);
    return child;
  }
  append(doc.body, "h1", title);
  append(doc.body, "p", report.edition + " · Mapping version " + report.version);
  append(doc.body, "p", "Tenant " + report.tenant + " · " + report.from + " to " + report.to);
  append(doc.body, "p", "Generated " + report.generated_at);
  append(doc.body, "p", report.scope);
  for (const section of report.sections) {
    append(doc.body, "h2", section.control + " · " + section.title);
    if (!section.evidence.length) append(doc.body, "p", "No matching evidence in this window.");
    if (section.truncated) append(doc.body, "p", "Showing the latest 50 evidence records.");
    const list = append(doc.body, "ul", "");
    for (const item of section.evidence) {
      const row = append(list, "li", item.kind + " · " + item.time + " · ");
      const link = append(row, "a", item.label) as HTMLAnchorElement;
      link.href = new URL(item.href, window.location.origin).href;
    }
  }
  const url = URL.createObjectURL(new Blob(["<!doctype html>\n", doc.documentElement.outerHTML], { type: "text/html;charset=utf-8" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = "omnitrix-" + report.framework + "-evidence.html";
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

const slaLabels: Record<Case["sla_status"], string> = {
  pending: "SLA pending", within_sla: "Within SLA", overdue: "SLA overdue", met: "SLA met", missed: "SLA missed",
};
const notificationLabels = { assigned: "Case assigned", handoff: "Case handed off", sla_breached: "SLA deadline missed" };

type CaseNotification = {
  id: string; case_id: string; title: string; kind: keyof typeof notificationLabels; created_at: string; read_at?: string;
};

function NotificationIndicator({ base, refresh }: { base: string; refresh: number }) {
  const [tick, setTick] = useState(0);
  useEffect(() => {
    const timer = window.setInterval(() => { if(!document.hidden)setTick(count=>count+1); }, 15000);
    return () => window.clearInterval(timer);
  }, []);
  const { data } = useRecord<{ unread: boolean }>(base + "/notifications/unread", tick + refresh);
  return data?.unread ? <span className="notification-dot" aria-hidden="true" /> : null;
}

function EmptyPanel({icon,title,children}:{icon:Section;title:string;children:ReactNode}){
  return <div className="empty-panel"><span><SectionGlyph id={icon}/></span><strong>{title}</strong><p>{children}</p></div>;
}

function NotificationInbox({ base, refresh, changed, openCase }: {
  base: string; refresh: number; changed: () => void; openCase: (id: string) => void;
}) {
  const { current, error, loading, loadMore } = usePage<CaseNotification>(base + "/notifications", refresh);
  const [updateError, setUpdateError] = useState("");
  const [marking, setMarking] = useState("");
  async function markRead(id: string) {
    setMarking(id);
    setUpdateError("");
    try {
      await api(base + "/notifications/" + id + "/read", { method: "POST", body: "{}" });
      changed();
    } catch (err) {
      setUpdateError(message(err));
    } finally {
      setMarking("");
    }
  }
  return <section className="panel notice inbox" aria-label="Case notifications">
    <div className="resource-head"><h2>Inbox</h2>{current && <span>{current.items.filter(item=>!item.read_at).length} unread of {current.items.length} loaded</span>}</div>
    {error && <p role="alert">{error}</p>}
    {updateError && <p role="alert">{updateError}</p>}
    {!current && !error && <p role="status">Loading notifications…</p>}
    {current?.items.length === 0 && <EmptyPanel icon="notifications" title="No case notifications.">Assignments, handoffs and missed deadlines will appear here.</EmptyPanel>}
    {current && current.items.length>1 && <Comparison label="Loaded notifications by reason"
      items={Object.entries(notificationLabels).map(([key,name])=>({name,count:current.items.filter(item=>item.kind===key).length,
        color:key==="sla_breached"?"var(--sev-high)":"var(--series-events)"}))}/>}
    {current && <ul className="entity-events">
      {current.items.map((item) => <li key={item.id} data-unread={!item.read_at}>
        <strong>{notificationLabels[item.kind]}</strong>
        <time>{formatDate(item.created_at)} · {item.read_at ? "Read" : "Unread"}</time>
        <div className="form-actions">
          <button onClick={() => openCase(item.case_id)}>{item.title}</button>
          {!item.read_at && <button disabled={!!marking} onClick={() => void markRead(item.id)}>Mark as read</button>}
        </div>
      </li>)}
    </ul>}
    {current?.next && <button disabled={loading} onClick={loadMore}>Load more notifications</button>}
  </section>;
}

type SetupMember = { subject: string; role: string; managed: boolean; source?: "scim" };
type SetupConnector = {
  source: string; provider: string; defender_tenant_id?: string; secret_ref?: string; stale_after_minutes: number; active: boolean; managed: boolean;
  poll_state?: ConnectorPollState; poll_error?: string; poll_at?: string;
  first_event_id?: string; first_event_at?: string; first_event_alert_id?: string; recent_alert_id?: string;
};
type ConnectorPollState = "healthy" | "retrying" | "error";
type SetupState = {
  team: SetupMember[]; connectors: SetupConnector[];
  test?: { event_id: string; alert_id?: string; pending: boolean };
};

function TenantSetup({ base, tenant }: { base: string; tenant: string }) {
  const [step, setStep] = useConsoleView("setup","team",["team","connectors","verify","data","aliases"] as const);
  const [refresh, setRefresh] = useState(0);
  const [testID, setTestID] = useState("");
  const [waiting, setWaiting] = useState(false);
  const [timedOut, setTimedOut] = useState(false);
  const path = base + "/setup";
  const { data, error } = useRecord<SetupState>(path + (testID ? "?test=" + encodeURIComponent(testID) : ""), refresh);
  const test = testID && data?.test?.event_id !== testID ? undefined : data?.test;
  const changed = () => setRefresh((count) => count + 1);
  useEffect(() => {
    if (step !== "verify" || !waiting) return;
    const timer = window.setInterval(() => setRefresh((count) => count + 1), 1500);
    const timeout = window.setTimeout(() => { setWaiting(false); setTimedOut(true); }, 20000);
    return () => { window.clearInterval(timer); window.clearTimeout(timeout); };
  }, [step, waiting, testID]);
  useEffect(() => {
    if (test && !test.pending) { setWaiting(false); setTimedOut(false); }
  }, [test]);
  return <section className="panel notice settings">
    <nav className="sections" aria-label="Setup steps">
      <button aria-current={step === "team" ? "step" : undefined} onClick={() => setStep("team")}>Team roles</button>
      <button aria-current={step === "connectors" ? "step" : undefined} onClick={() => setStep("connectors")}>Connector setup</button>
      <button aria-current={step === "aliases" ? "step" : undefined} onClick={() => setStep("aliases")}>Entity aliases</button>
      <button aria-current={step === "data" ? "step" : undefined} onClick={() => setStep("data")}>Data policy</button>
      <button aria-current={step === "verify" ? "step" : undefined} onClick={() => setStep("verify")}>Verify pipeline</button>
    </nav>
    {error && <p role="alert">{error}</p>}
    {!data && !error && <p role="status">Loading setup…</p>}
    {data && step === "team" && <>
      <SetupTeam path={path} team={data.team} changed={changed} />
      <button onClick={() => setStep("connectors")}>Continue to connectors</button>
    </>}
    {data && step === "connectors" && <>
      <SetupConnectors tenant={tenant} path={path} connectors={data.connectors} changed={changed} />
      <button onClick={() => setStep("verify")}>Continue to verification</button>
    </>}
    {data && step === "aliases" && <WorkspaceAliases key={tenant} tenant={tenant} path={path} />}
    {data && step === "data" && <WorkspaceDataPolicy path={path + "/data-policy"} />}
    {data && step === "verify" &&
      <SetupVerify path={path} tenant={tenant} test={test} waiting={waiting} timedOut={timedOut}
        refresh={changed} queued={(id) => { setTestID(id); setTimedOut(false); setWaiting(true); changed(); }} />}
  </section>;
}

type EntityAlias = { source: string; actor?: string; device_id?: string; provider_tenant_id?: string };
type WorkspaceEntity = { id: string; aliases: EntityAlias[]; revision?: string; conflict?: boolean };
type AliasEditorRow = EntityAlias & { key: number; kind: "identity" | "device" };

function WorkspaceAliases({ path, tenant }: { path: string; tenant: string }) {
  const [refresh, setRefresh] = useState(0);
  const [editing, setEditing] = useState<WorkspaceEntity | null>(null);
  const [status, setStatus] = useState("");
  const { data, error } = useRecord<{ items: WorkspaceEntity[] }>(path + "/aliases", refresh);
  function changed(result: string) {
    setEditing(null);
    setStatus(result);
    setRefresh((count) => count + 1);
  }
  return <section aria-label="Entity alias management">
    <h3>Entity aliases</h3>
    <p>Map exact collector actors or Defender device IDs to a shared entity for rules and investigations.</p>
    {error && <p role="alert">{error}</p>}
    {!data && !error && <p role="status">Loading entity aliases…</p>}
    {status && <p role="status">{status}</p>}
    {data && !editing && <button onClick={() => { setStatus(""); setEditing({ id: "", aliases: [] }); }}>New entity</button>}
    {editing && <EntityAliasForm key={editing.id} path={path + "/aliases"} entity={editing} changed={changed}
      cancel={() => setEditing(null)} />}
    <AliasSuggestions path={path + "/alias-suggestions"} tenant={tenant} refresh={refresh} applied={changed} />
    {data?.items.length === 0 && <p>No entities configured.</p>}
    {data && <ul className="entity-events" aria-label="Alias groups">
      {data.items.map((entity) => <li key={(entity.revision ? "workspace:" : "config:") + entity.id}>
        <strong>{entity.id}</strong>
        {!entity.revision && <span>Deployment configuration</span>}
        {entity.conflict && <span role="status">Inactive because this group conflicts with deployment configuration.</span>}
        {entity.revision && <button disabled={!!editing} onClick={() => { setStatus(""); setEditing(entity); }}>
          Edit {entity.id}
        </button>}
        <ul>{entity.aliases.map((alias, index) => <li key={index}>
          {alias.source} · {alias.actor ? "Identity " + alias.actor : "Device " + alias.device_id + " · Microsoft tenant " + alias.provider_tenant_id}
        </li>)}</ul>
      </li>)}
    </ul>}
  </section>;
}

type AliasObservation = { alias: EntityAlias; event_id: string; source_event_id: string; time: number };
type AliasSuggestion = { evidence: [AliasObservation, AliasObservation]; entity_id?: string; revision?: string };

function AliasSuggestions({ path, tenant, refresh, applied }: {
  path: string; tenant: string; refresh: number; applied: (status: string) => void;
}) {
  const [open, setOpen] = useState(false);
  return <details onToggle={(event) => setOpen(event.currentTarget.open)}>
    <summary>Review alias suggestions</summary>
    {open && <>
      <AliasSuggestionList path={path} tenant={tenant} refresh={refresh} applied={applied} />
      <AliasSuggestionHistory path={path + "/history"} tenant={tenant} refresh={refresh} changed={applied} />
    </>}
  </details>;
}

function AliasObservationLinks({ evidence, tenant }: { evidence: AliasObservation[]; tenant: string }) {
  return <ul>{evidence.map((observation) => <li key={observation.event_id}>
    <a href={evidenceURL(tenant, "event", observation.event_id)} target="_blank" rel="noreferrer">
      {observation.source_event_id}
    </a>
    {" · "}{observation.alias.source} · {formatDate(observation.time)}
  </li>)}</ul>;
}

function AliasSuggestionList({ path, tenant, refresh, applied }: {
  path: string; tenant: string; refresh: number; applied: (status: string) => void;
}) {
  const [reload, setReload] = useState(0);
  const [reviewing, setReviewing] = useState("");
  const { data, error } = useRecord<{ items: AliasSuggestion[] }>(path, refresh + reload);
  return <section aria-label="Observed alias suggestions">
    <p>Suggestions use matching values across collectors in recent events. Open both observations and verify they refer to the same entity before approving.</p>
    <button onClick={() => { setReviewing(""); setReload((count) => count + 1); }}>Refresh suggestions</button>
    {error && <p role="alert">{error}</p>}
    {!data && !error && <p role="status">Loading alias suggestions…</p>}
    {data?.items.length === 0 && <p>No alias suggestions in the recent event sample.</p>}
    {data && <ul className="entity-events" aria-label="Suggested aliases">
      {data.items.map((item) => {
        const first = item.evidence[0];
        const value = first.alias.actor ?? first.alias.device_id;
        const key = JSON.stringify(item.evidence.map((entry) => [entry.event_id, entry.alias]));
        return <li key={key} aria-label={"Suggestion for " + value}>
          <strong>{first.alias.actor ? "Identity" : "Defender device"} · {value}</strong>
          {first.alias.provider_tenant_id && <span>Microsoft tenant {first.alias.provider_tenant_id}</span>}
          <AliasObservationLinks evidence={item.evidence} tenant={tenant} />
          {reviewing === key ? <AliasSuggestionReview path={path} tenant={tenant} suggestion={item}
            cancel={() => setReviewing("")} decided={(status) => { setReviewing(""); applied(status); }} /> :
            <button onClick={() => setReviewing(key)}>Review suggestion</button>}
        </li>;
      })}
    </ul>}
  </section>;
}

type AliasImpactEvent = {
  id: string; source: string; source_event_id: string; time: number; evidence?: AliasImpactEvent[];
};
type AliasImpact = {
  from: string; to: string; scanned: number; truncated: boolean; evaluated: number;
  rules: { id: string; version: number; title: string; state: string; gained: number; lost: number;
    gain_examples: AliasImpactEvent[]; loss_examples: AliasImpactEvent[] }[];
};

function useAliasImpact() {
  const [preview, setPreview] = useState<AliasImpact>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  function clear() { setPreview(undefined); setError(""); }
  async function load(path: string, options?: RequestInit) {
    clear();
    setBusy(true);
    try {
      setPreview(await api<AliasImpact>(path, options));
    } catch (error) {
      setError(message(error));
    } finally {
      setBusy(false);
    }
  }
  return { preview, busy, error, clear, load };
}

function AliasImpactExamples({ tenant, label, examples }: {
  tenant: string; label: string; examples: AliasImpactEvent[];
}) {
  function link(event: AliasImpactEvent) {
    return <a href={evidenceURL(tenant, "event", event.id)} target="_blank" rel="noreferrer">
      {event.source_event_id}
    </a>;
  }
  return <ul aria-label={label}>{examples.map((event) => <li key={event.id}>
    {link(event)} · {event.source} · {formatDate(event.time)}
    {!!event.evidence?.length && <ul aria-label="Earlier sequence events">
      {event.evidence.map((item) => <li key={item.id}>{link(item)} · {item.source}</li>)}
    </ul>}
  </li>)}</ul>;
}

function AliasImpactResult({ impact, tenant }: { impact: ReturnType<typeof useAliasImpact>; tenant: string }) {
  const data = impact.preview;
  return <section aria-label="Alias impact preview">
    {impact.busy && <p role="status">Comparing historical rule matches…</p>}
    {impact.error && <p role="alert">{impact.error}</p>}
    {data && <>
      <p role="status">{data.evaluated} mapped rule versions checked across {data.scanned} recent events.</p>
      <p className="muted">Past 24 hours · Before alert suppression{data.truncated ? " · Limited to the newest 2,000 events" : ""}.
        {' '}{formatDate(data.from)} to {formatDate(data.to)}</p>
      {data.rules.length === 0 && <p>No rules gain or lose a match in this sample.</p>}
      {data.rules.map((rule) => <section key={rule.id + ":" + rule.version} aria-label={rule.title + " impact"}>
        <h4>{rule.title} · v{rule.version} {rule.state}</h4>
        <p>{rule.gained} gained · {rule.lost} lost</p>
        {!!rule.gain_examples.length && <AliasImpactExamples tenant={tenant} label="Gained matches" examples={rule.gain_examples} />}
        {!!rule.loss_examples.length && <AliasImpactExamples tenant={tenant} label="Lost matches" examples={rule.loss_examples} />}
      </section>)}
    </>}
  </section>;
}

function AliasSuggestionReview({ path, tenant, suggestion, cancel, decided }: {
  path: string; tenant: string; suggestion: AliasSuggestion; cancel: () => void; decided: (status: string) => void;
}) {
  const [id, setID] = useState(suggestion.entity_id ?? "");
  const [rejecting, setRejecting] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const impact = useAliasImpact();
  const evidence = suggestion.evidence.map(({ event_id, alias }) => ({ event_id, alias }));
  const approval = { entity_id: id, revision: suggestion.revision, evidence };
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!rejecting && !impact.preview) return;
    setBusy(true);
    setError("");
    try {
      await api(path + (rejecting ? "/reject" : "/approve"), { method: "POST", body: JSON.stringify(rejecting ?
        { reason: reason.trim(), evidence } :
        approval) });
      decided(rejecting ? "Alias suggestion rejected." : "Alias suggestion approved.");
    } catch (error) {
      setError(message(error));
    } finally {
      setBusy(false);
    }
  }
  return <form className="notice search-form" onSubmit={submit}>
    {rejecting ? <>
      <label>Rejection reason<textarea value={reason} maxLength={500} required
        onChange={(event) => setReason(event.target.value)} /></label>
      <button disabled={busy || !reason.trim()}>Confirm rejection</button>
      <button type="button" disabled={busy} onClick={() => { setRejecting(false); setError(""); }}>Back to review</button>
    </> : <>
      <label>Entity ID<input value={id} readOnly={!!suggestion.entity_id} maxLength={128} required
        disabled={impact.busy || busy} onChange={(event) => { setID(event.target.value); impact.clear(); }} /></label>
      <button type="button" disabled={busy || impact.busy || !id.trim()} onClick={() => void impact.load(path + "/preview",
        { method: "POST", body: JSON.stringify(approval) })}>Preview impact</button>
      <AliasImpactResult impact={impact} tenant={tenant} />
      <button disabled={busy || !impact.preview}>Approve alias suggestion</button>
      <button type="button" disabled={busy || impact.busy} onClick={() => { setRejecting(true); setError(""); impact.clear(); }}>Reject alias suggestion</button>
    </>}
    <button type="button" disabled={busy} onClick={cancel}>Cancel review</button>
    {error && <p role="alert">{error}</p>}
  </form>;
}

type AliasDecision = {
  id: string; created_at: string; actor: string; decision: "approved" | "rejected" | "reopened" | "rolled_back";
  evidence: [AliasObservation, AliasObservation]; reason?: string; entity_id?: string; can_reopen: boolean; can_rollback: boolean;
};

const aliasDecisionLabels = { approved: "Approved", rejected: "Rejected", reopened: "Reopened", rolled_back: "Rolled back" };

function AliasSuggestionHistory({ path, tenant, refresh, changed }: {
  path: string; tenant: string; refresh: number; changed: (status: string) => void;
}) {
  const [open, setOpen] = useState(false);
  return <details onToggle={(event) => setOpen(event.currentTarget.open)}>
    <summary>Alias decision history</summary>
    {open && <AliasDecisionPage path={path} tenant={tenant} refresh={refresh} changed={changed} />}
  </details>;
}

function AliasDecisionPage({ path, tenant, refresh, changed }: {
  path: string; tenant: string; refresh: number; changed: (status: string) => void;
}) {
  const [cursor, setCursor] = useState("");
  const { data, error } = useRecord<{ items: AliasDecision[]; next?: string }>(
    path + (cursor ? "?before=" + encodeURIComponent(cursor) : ""), refresh);
  return <section aria-label="Alias decision history">
    {error && <p role="alert">{error}</p>}
    {!data && !error && <p role="status">Loading alias decisions…</p>}
    {data?.items.length === 0 && <p>No alias decisions recorded.</p>}
    {data?.items.length ? <ul className="entity-events" aria-label="Alias decisions">
      {data.items.map((item) => <li key={item.id}>
        <strong>{aliasDecisionLabels[item.decision]} · {
          item.evidence[0].alias.actor ?? item.evidence[0].alias.device_id
        }</strong>
        <span>{item.actor} · {formatDate(item.created_at)}</span>
        {item.entity_id && <span>Entity {item.entity_id}</span>}
        {item.reason && <p>{item.reason}</p>}
        <AliasObservationLinks evidence={item.evidence} tenant={tenant} />
        {item.can_reopen && <AliasHistoryAction path={path + "/" + item.id + "/reopen"} action="reopen" tenant={tenant}
          saved={() => { setCursor(""); changed("Alias suggestion reopened for review."); }} />}
        {item.can_rollback && <AliasHistoryAction path={path + "/" + item.id + "/rollback"} action="rollback" tenant={tenant}
          saved={() => { setCursor(""); changed("Alias approval rolled back."); }} />}
        {item.decision === "approved" && !item.can_rollback && <span>Rollback unavailable for this approval</span>}
      </li>)}
    </ul> : null}
    {cursor && <button onClick={() => setCursor("")}>Newest decisions</button>}
    {data?.next && <button onClick={() => setCursor(data.next!)}>Older decisions</button>}
  </section>;
}

function AliasHistoryAction({ path, tenant, action, saved }: {
  path: string; tenant: string; action: "reopen" | "rollback"; saved: () => void;
}) {
  const [editing, setEditing] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const impact = useAliasImpact();
  const undo = action === "rollback";
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (undo && !impact.preview) return;
    setBusy(true);
    setError("");
    try {
      await api(path, { method: "POST", body: JSON.stringify({ reason: reason.trim() }) });
      setEditing(false);
      saved();
    } catch (error) {
      setError(message(error));
    } finally {
      setBusy(false);
    }
  }
  if (!editing) return <button onClick={() => setEditing(true)}>
    {undo ? "Roll back alias approval" : "Reopen alias suggestion"}
  </button>;
  return <form className="notice search-form" onSubmit={submit}>
    <label>{undo ? "Rollback reason" : "Reopening reason"}<textarea value={reason} required maxLength={500}
      onChange={(event) => setReason(event.target.value)} /></label>
    {undo && <>
      <button type="button" disabled={busy || impact.busy} onClick={() => void impact.load(path + "-preview")}>Preview impact</button>
      <AliasImpactResult impact={impact} tenant={tenant} />
    </>}
    <button disabled={busy || !reason.trim() || (undo && !impact.preview)}>{undo ? "Confirm rollback" : "Confirm reopening"}</button>
    <button type="button" disabled={busy} onClick={() => { setEditing(false); setReason(""); setError(""); impact.clear(); }}>{undo ? "Cancel rollback" : "Cancel reopening"}</button>
    {error && <p role="alert">{error}</p>}
  </form>;
}

function EntityAliasForm({ path, entity, changed, cancel }: {
  path: string; entity: WorkspaceEntity; changed: (message: string) => void; cancel: () => void;
}) {
  const [id, setID] = useState(entity.id);
  const [rows, setRows] = useState<AliasEditorRow[]>(() =>
    (entity.aliases.length ? entity.aliases : [{ source: "" }, { source: "" }]).map((alias, key) => ({
      ...alias, key, kind: alias.device_id ? "device" : "identity",
    })));
  const [nextKey, setNextKey] = useState(rows.length);
  const [busy, setBusy] = useState(false);
  const [removing, setRemoving] = useState(false);
  const [error, setError] = useState("");
  function change(key: number, patch: Partial<AliasEditorRow>) {
    setRows(rows.map((row) => row.key === key ? { ...row, ...patch } : row));
  }
  async function save(remove = false) {
    const aliases = rows.map<EntityAlias>((row) => row.kind === "identity" ?
      { source: row.source, actor: row.actor } :
      { source: row.source, device_id: row.device_id, provider_tenant_id: row.provider_tenant_id });
    setBusy(true);
    setError("");
    try {
      await api(path + "/" + encodeURIComponent(id), {
        method: remove ? "DELETE" : "PUT",
        body: JSON.stringify({ revision: entity.revision, aliases: remove ? undefined : aliases }),
      });
      changed(remove ? "Entity deleted." : "Entity saved.");
    } catch (error) {
      setError(message(error));
    } finally {
      setBusy(false);
    }
  }
  return <form className="notice search-form record-editor alias-editor" aria-label="Entity editor"
    onSubmit={(event) => { event.preventDefault(); if (!removing) void save(); }}>
    <label>Entity ID<input value={id} onChange={(e) => setID(e.target.value)}
      readOnly={!!entity.revision} maxLength={128} required /></label>
    {rows.map((row, index) => <fieldset key={row.key} disabled={busy || removing}>
      <legend>Alias {index + 1}</legend>
      <label>Alias type<select value={row.kind} onChange={(e) => change(row.key, { kind: e.target.value as AliasEditorRow["kind"] })}>
        <option value="identity">Identity</option><option value="device">Defender device</option>
      </select></label>
      <label>Collector source<input value={row.source} onChange={(e) => change(row.key, { source: e.target.value })}
        maxLength={128} required /></label>
      {row.kind === "identity" ?
        <label>Normalized actor<input value={row.actor ?? ""} onChange={(e) => change(row.key, { actor: e.target.value })}
          maxLength={256} required /></label> : <>
          <label>Defender device ID<input value={row.device_id ?? ""} onChange={(e) => change(row.key, { device_id: e.target.value })}
            maxLength={128} required /></label>
          <label>Microsoft tenant ID<input value={row.provider_tenant_id ?? ""}
            onChange={(e) => change(row.key, { provider_tenant_id: e.target.value })} maxLength={36} required /></label>
        </>}
      <button type="button" disabled={rows.length <= 2} onClick={() => setRows(rows.filter((alias) => alias.key !== row.key))}>
        Remove alias {index + 1}
      </button>
    </fieldset>)}
    <div className="editor-actions">{removing ? <>
      <p>Delete {entity.id}? Future correlation will use the remaining entity mappings.</p>
      <button type="button" disabled={busy} onClick={() => void save(true)}>Confirm delete</button>
      <button type="button" disabled={busy} onClick={() => setRemoving(false)}>Keep entity</button>
    </> : <>
      <button type="button" disabled={busy || rows.length >= 16} onClick={() => {
        setRows([...rows, { key: nextKey, source: "", kind: "identity" }]);
        setNextKey(nextKey + 1);
      }}>Add alias</button>
      <button type="submit" className="primary" disabled={busy}>Save entity</button>
      {entity.revision && <button type="button" disabled={busy} onClick={() => setRemoving(true)}>Delete entity</button>}
      <button type="button" disabled={busy} onClick={cancel}>Cancel</button>
    </>}</div>
    {error && <p role="alert">{error}</p>}
  </form>;
}

type DataPolicy = { daily_events: number; daily_bytes: number; retention_days: number };
type DataPolicyView = { policy: DataPolicy; usage: { day: string; accepted_events: number; accepted_bytes: number } };

function WorkspaceDataPolicy({ path }: { path: string }) {
  const [refresh, setRefresh] = useState(0);
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState("");
  const [saveError, setSaveError] = useState("");
  const { data, error } = useRecord<DataPolicyView>(path, refresh);
  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const policy = { daily_events: Number(form.get("daily_events")), daily_bytes: Number(form.get("daily_bytes")),
      retention_days: Number(form.get("retention_days")) };
    setBusy(true); setSaveError(""); setStatus("");
    try {
      await api(path, { method: "PUT", body: JSON.stringify(policy) });
      setStatus("Data policy saved.");
      setRefresh((count) => count + 1);
    } catch (err) { setSaveError(message(err)); }
    finally { setBusy(false); }
  }
  if (!data) return <p role={error ? "alert" : "status"}>{error || "Loading data policy…"}</p>;
  return <>
    <h2>Ingestion quotas and retention</h2>
    <p>{data.usage.day} UTC · {data.usage.accepted_events.toLocaleString()} accepted events · {data.usage.accepted_bytes.toLocaleString()} accepted bytes</p>
    <div className="usage-grid">
      <UsageCard name="Daily events" used={data.usage.accepted_events} limit={data.policy.daily_events}/>
      <UsageCard name="Daily bytes" used={data.usage.accepted_bytes} limit={data.policy.daily_bytes}/>
      <div className="usage-card"><span>Automatic expiry</span>
        <b>{data.policy.retention_days ? data.policy.retention_days+" days" : "Off"}</b>
        <small>Processed events</small>
      </div>
    </div>
    <p>Use 0 for an unlimited daily quota or to disable automatic expiry. Retention moves expired processed events to cold storage. Alert evidence and events linked to cases are preserved.</p>
    <form key={refresh} className="search-form notice" onSubmit={save}>
      <label>Daily event quota<input type="number" name="daily_events" min={0} max={10000000000} defaultValue={data.policy.daily_events} required /></label>
      <label>Daily byte quota<input type="number" name="daily_bytes" min={0} max={1000000000000000} defaultValue={data.policy.daily_bytes} required /></label>
      <label>Retention days<input type="number" name="retention_days" min={0} max={3650} defaultValue={data.policy.retention_days} required /></label>
      <button disabled={busy}>Save data policy</button>
    </form>
    {status && <p role="status">{status}</p>}
    {saveError && <p role="alert">{saveError}</p>}
  </>;
}

function SetupTeam({ path, team, changed }: { path: string; team: SetupMember[]; changed: () => void }) {
  const [query,search]=useState("");
  const input=useRef<HTMLInputElement>(null);
  const members=team.filter(p=>p.subject.toLowerCase().includes(query.toLowerCase().trim()));
  const [subject, setSubject] = useState("");
  const [role, setRole] = useState("analyst");
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");
  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true); setError(""); setStatus("");
    try {
      await api(path + "/team", { method: "PUT", body: JSON.stringify({ subject, role }) });
      changed(); setStatus("Team role saved.");
    } catch (err) { setError(message(err)); }
    finally { setBusy(false); }
  }
  return <>
    <h2>Team roles</h2>
    <div className="facts"><span>{team.length} members</span><span>{team.filter(person => person.source === "scim").length} SCIM managed</span></div>
    {team.length>0 && <Distribution label="Workspace roles" items={Array.from(new Set(team.map(member=>member.role))).sort().map((role,i)=>({
      name:role,count:team.filter(member=>member.role===role).length,color:["var(--series-events)","var(--sev-low)","var(--sev-medium)"][i] ?? "var(--muted)"
    }))}/>}
    <div className="admin-split"><aside className="admin-editor"><h3>Manage access</h3><p>Use the immutable subject from your identity provider. Analysts can investigate and update cases. Viewers have read-only access.</p>
    <form className="search-form notice" onSubmit={save}>
      <label>Identity subject<input ref={input} value={subject} onChange={(event) => setSubject(event.target.value)} required maxLength={255} /></label>
      <label>Workspace role<select value={role} onChange={(event) => setRole(event.target.value)}>
        <option value="analyst">Analyst</option><option value="viewer">Viewer</option><option value="remove">Remove access</option>
      </select></label>
      <button disabled={busy}>Save team role</button>
    </form>
    {status && <p role="status">{status}</p>}
    {error && <p role="alert">{error}</p>}
    </aside><section><h3>Member directory</h3>
    <input type="search" aria-label="Search team" placeholder="Search identity subjects" value={query} onChange={e=>search(e.target.value)}/>
    {!members.length&&<p>No matching members</p>}
    <ul className="entity-events" aria-label="Workspace team">
      {members.map((person) => <li key={person.subject}>
        <span>{person.subject} · {person.role}{person.source === "scim" ? " · SCIM managed" : person.managed ? "" : " · Deployment managed"}</span>
        {person.managed && <button onClick={() => { setSubject(person.subject); setRole(person.role); input.current?.focus(); }}>Edit {person.subject}</button>}
      </li>)}
    </ul></section></div>
  </>;
}

const providerSetup: Record<string, { binary: string; permission: string; guide: string }> = {
  misp: { binary: "misp-connector", permission: "Use a read-only MISP API key and a curated tag for published IDS indicators.", guide: "MISP deployment guide (deploy/MISP.md)" },
  entra: { binary: "entra-connector", permission: "Grant the tenant-specific Entra application Microsoft Graph AuditLog.Read.All and administrator consent.", guide: "Entra deployment guide (deploy/PILOT.md)" },
  cloudtrail: { binary: "cloudtrail-connector", permission: "Use an AWS workload role in the configured account with cloudtrail:LookupEvents. Select the Region containing the management events.", guide: "CloudTrail deployment guide (deploy/CLOUDTRAIL.md)" },
  defender: { binary: "defender-connector", permission: "Grant the Microsoft tenant application Microsoft Graph SecurityAlert.Read.All and administrator consent.", guide: "Defender deployment guide (deploy/DEFENDER.md)" },
};

function SetupConnectors({ path, tenant, connectors, changed, inventory }: {
  inventory?:[string,(value:string)=>void];
  tenant: string; path: string; connectors: SetupConnector[]; changed: () => void;
}) {
  const localSearch=useState("");
  const [inventoryQuery,searchInventory]=inventory??localSearch;
  const [limit,setLimit]=useState(12);
  const formRef=useRef<HTMLFormElement>(null);
  const needle=inventoryQuery.trim().toLowerCase();
  const matches=connectors.filter(c=>!needle||[c.source,c.provider].some(v=>v.toLowerCase().includes(needle)));
  const [credential, setCredential] = useState<{ source: string; token: string }>();
  const [editing, setEditing] = useState<SetupConnector>();
  const [providerChoice, setProviderChoice] = useState("webhook");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function save(action: string, source: string, provider = "", reference = "", minutes = 0, defenderTenant = "") {
    setBusy(true); setError(""); setCredential(undefined);
    try {
      const result = await api<{ token?: string }>(path + "/connectors", { method: "POST",
        body: JSON.stringify({ action, source, provider, secret_ref: reference, stale_after_minutes: minutes, defender_tenant_id: defenderTenant }) });
      if(action==="register"){
        formRef.current?.reset();
        searchInventory("");
        setLimit(12);
      }
      if (result.token) setCredential({ source, token: result.token });
      setEditing(undefined);
      changed();
    } catch (err) { setError(message(err)); }
    finally { setBusy(false); }
  }
  function register(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    void save(editing ? "update" : "register", editing?.source ?? String(form.get("source")), String(form.get("provider") ?? ""),
      String(form.get("reference")), Number(form.get("freshness")), String(form.get("defender_tenant") ?? ""));
  }
  return <>
    <div className="connector-layout"><section>
    <h2>Connectors</h2>
    <div className="facts"><span>{connectors.length} registered</span><span>{connectors.filter(item => item.active).length} active credentials</span><span>{connectors.filter(item => !item.active).length} revoked</span></div>
    <p>Store the collector token in your secret manager. The reference records where your runner should obtain the token. Send events to <code>/api/v1/ingest/events</code>.</p>
    <form ref={formRef} className="search-form notice" key={editing?.source ?? "new"} onSubmit={register}>
      {editing ? <p>Settings for {editing.source}</p> : <>
        <label>Source name<input name="source" required maxLength={128} /></label>
        <label>Connector type<select name="provider" value={providerChoice} onChange={(event) => setProviderChoice(event.target.value)}>
          <option value="webhook">Generic webhook</option><option value="entra">Microsoft Entra</option><option value="cloudtrail">AWS CloudTrail</option><option value="defender">Microsoft Defender for Endpoint</option><option value="misp">MISP threat intelligence</option>
        </select></label>
        {providerChoice === "defender" && <label>Microsoft Entra tenant ID<input name="defender_tenant" required maxLength={36} /></label>}
      </>}
      {!editing && providerSetup[providerChoice] && <p>{providerSetup[providerChoice].permission}</p>}
      <label>Secret reference<input name="reference" placeholder="secret://workspace/collector" defaultValue={editing?.secret_ref} required maxLength={209} /></label>
      <label>Stale after minutes<input name="freshness" type="number" min={1} max={10080} required defaultValue={editing?.stale_after_minutes ?? 60} /></label>
      <button disabled={busy}>{editing ? "Save connector settings" : "Register connector"}</button>
      {editing && <button type="button" onClick={() => setEditing(undefined)}>Cancel settings</button>}
    </form>
    {error && <p role="alert">{error}</p>}
    {credential && <section className="notice" aria-label="New collector token">
      <p>Save this one-time token for {credential.source} before leaving this step.</p>
      <label>Collector token<input value={credential.token} readOnly autoComplete="off" spellCheck={false} /></label>
      <button onClick={() => setCredential(undefined)}>Hide token</button>
    </section>}
    </section><section>
    <div className="section-line"><h3>Source inventory</h3><button onClick={changed}>Refresh connector verification</button></div>
    <label className="inventory-search">Find a registered source
      <input type="search" placeholder="Name or provider" value={inventoryQuery} onChange={e=>{searchInventory(e.target.value);setLimit(12);}}/>
    </label>
    <ul className="entity-events" aria-label="Workspace connectors">
      {matches.slice(0,limit).map((item) => <li key={(item.managed ? "managed:" : "deployment:") + item.source}>
        <strong>{item.source} · {item.provider}</strong>
        <span>{item.active ? "Credential active" : "Credential revoked"} · Stale after {item.stale_after_minutes} minutes</span>
        {item.defender_tenant_id && <span>Microsoft tenant {item.defender_tenant_id}</span>}
        {item.secret_ref && <code>{item.secret_ref}</code>}
        {item.active && providerSetup[item.provider] && <p>Configure the <code>{providerSetup[item.provider]?.binary}</code> job with the saved collector token and provider credentials. Run it once to check access, then schedule recurring collection. See {providerSetup[item.provider]?.guide}.</p>}
        {item.poll_state ? <span>Last provider poll · {connectorStates[item.poll_state]}{item.poll_at && " · " + formatDate(item.poll_at)}
          {item.poll_error && " · " + (connectorErrors[item.poll_error] ?? "Check the collector job")}
        </span> : item.active && providerSetup[item.provider] && <span>Waiting for provider poll</span>}
        {item.provider === "misp" ? <span>Review indicator counts and sync freshness in Threat intel.</span> : item.first_event_id ? <div className="form-actions">
          <a href={evidenceURL(tenant, "event", item.first_event_id)}>First retained event</a>
          {item.first_event_at && <time>{formatDate(item.first_event_at)}</time>}
          {item.first_event_alert_id && <a href={evidenceURL(tenant, "alert", item.first_event_alert_id)}>Alert from first event</a>}
          {item.recent_alert_id && item.recent_alert_id !== item.first_event_alert_id &&
            <a href={evidenceURL(tenant, "alert", item.recent_alert_id)}>Alert from recent events</a>}
        </div> : item.active && <span>Waiting for first event</span>}
        {item.managed && <div className="form-actions">
          <button disabled={busy} onClick={() => { setEditing(item); requestAnimationFrame(()=>formRef.current?.querySelector("input")?.focus()); }}>Edit {item.source}</button>
          <button disabled={busy} onClick={() => void save("rotate", item.source)}>Rotate {item.source} token</button>
          {item.active && <button disabled={busy} onClick={() => void save("revoke", item.source)}>Revoke {item.source} token</button>}
        </div>}
      </li>)}
    </ul>
    {matches.length>limit&&<button onClick={()=>setLimit(n=>n+12)}>Show more sources ({matches.length-limit} remaining)</button>}
    {needle&&!matches.length&&<p role="status">No matching sources</p>}
    {!connectors.length && <p className="muted">No sources registered yet.</p>}
    </section></div>
  </>;
}

function SetupVerify({ path, tenant, test, waiting, timedOut, refresh, queued }: {
  path: string; tenant: string; test?: SetupState["test"]; waiting: boolean; timedOut: boolean; refresh: () => void; queued: (id: string) => void;
}) {
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  function link(kind: string, id: string) {
    return "/?" + new URLSearchParams({ evidence: kind, id, tenant });
  }
  async function send() {
    setBusy(true); setError("");
    try {
      const result = await api<{ event_id: string }>(path + "/test", { method: "POST", body: "{}" });
      queued(result.event_id);
    }
    catch (err) { setError(message(err)); }
    finally { setBusy(false); }
  }
  return <>
    <h2>Verify pipeline</h2>
    <p>Send a synthetic failed sign-in to verify durable intake, event search, and detection. Check real collector freshness in Operations after the runner sends data.</p>
    <button disabled={busy} onClick={() => void send()}>Send pipeline test</button>
    {error && <p role="alert">{error}</p>}
    {!timedOut && (waiting || test?.pending) && <p role="status">Waiting for detection…</p>}
    {timedOut && <p role="status">Detection has not finished. Check again or review the queue in Operations.</p>}
    {(timedOut || test?.pending) && <button onClick={refresh}>Refresh test result</button>}
    {test && <p><a href={link("event", test.event_id)}>Open test event</a></p>}
    {test?.alert_id && <p><a href={link("alert", test.alert_id)}>Open test alert</a></p>}
    {test && !test.pending && !test.alert_id && <p>The test was processed without an alert. Check that the failed sign-in rule is installed.</p>}
  </>;
}

type CaseDelivery = {
  id: string;
  kind: "slack" | "jira";
  state: "pending" | "working" | "retrying" | "delivered" | "failed";
  attempt: number;
  next_attempt_at?: string;
  error_code?: string;
  issue_key?: string;
  issue_url?: string;
};

const deliveryStates = { pending: "Queued", working: "Sending", retrying: "Retry scheduled", delivered: "Delivered", failed: "Delivery failed" };
const deliveryErrors: Record<string, string> = {
  rate_limited: "Provider rate limit", transport: "Provider connection failed",
  provider_unavailable: "Provider temporarily unavailable", provider_rejected: "Provider rejected the request",
  credential: "Integration credential needs attention", configuration: "Integration configuration changed",
  unexpected_response: "Unexpected provider response", awaiting_reconciliation: "Checking Jira for the original request",
  delivery_unknown: "Jira could not confirm the original request. Check the project before creating a ticket manually.",
  attempt_limit: "Retry limit reached",
};

function CaseIntegrations({ path, canCreate }: { path: string; canCreate: boolean }) {
  const [open, setOpen] = useState(false);
  return <details onToggle={(event) => setOpen(event.currentTarget.open)}>
    <summary>Slack and Jira</summary>
    {open && <CaseIntegrationStatus path={path} canCreate={canCreate} />}
  </details>;
}

function CaseIntegrationStatus({ path, canCreate }: { path: string; canCreate: boolean }) {
  const [refresh, setRefresh] = useState(0);
  const [sending, setSending] = useState(false);
  const [local, setLocal] = useState<CaseDelivery>();
  const [error, setError] = useState("");
  const { data, error: loadError } = useRecord<{ jira_enabled: boolean; items: CaseDelivery[]; jira_sync?: { checked_at?: string; error_code?: string } }> (path, refresh);

  const visible=useContext(ViewVisible);
  useEffect(() => {
    if(!visible)return;
    const timer=window.setInterval(()=>{if(!document.hidden)setRefresh(value=>value+1);},5000);
    return ()=>window.clearInterval(timer);
  }, [visible]);
  async function createTicket() {
    setSending(true);
    setError("");
    try {
      setLocal(await api<CaseDelivery>(path + "/jira", { method: "POST", body: "{}" }));
      setRefresh((value) => value + 1);
    } catch (err) {
      setError(message(err));
    } finally {
      setSending(false);
    }
  }
  const slack = data?.items.find((entry) => entry.kind === "slack");
  const jira = data?.items.find((entry) => entry.kind === "jira") ?? local;
  return <div>
    {(error || loadError) && <p role="alert">{error || loadError}</p>}
    {!data && !loadError && <p role="status">Loading integrations…</p>}
    {data && <>
      {slack && <DeliverySummary delivery={slack} />}
      {jira && <DeliverySummary delivery={jira} />}
      {canCreate && data.jira_enabled && !jira && <button disabled={sending} onClick={() => void createTicket()}>
        Create Jira ticket
      </button>}
      {data.jira_sync && <div>
        <p>Jira sync · {data.jira_sync.error_code ? jiraSyncErrors[data.jira_sync.error_code] || "Retry scheduled" :
          data.jira_sync.checked_at ? "Connected" : "Awaiting first check"}</p>
        {data.jira_sync.checked_at && <p className="muted">Checked {formatDate(data.jira_sync.checked_at)}</p>}
        {canCreate && <JiraCommentForm path={path + "/jira/comments"} />}
      </div>}
      {!slack && !jira && !(canCreate && data.jira_enabled) && <p>No external deliveries for this case.</p>}
    </>}
  </div>;
}

const jiraSyncErrors: Record<string, string> = {
  disposition_held: "Waiting for the disposition hold to end",
  unmapped_status: "Jira status is outside the configured mapping",
  transition_unavailable: "Jira workflow transition unavailable",
  account_mismatch: "Jira service account needs attention",
  issue_mismatch: "Linked Jira issue needs attention",
  credential: "Jira credential needs attention",
  rate_limited: "Provider rate limit. Retry scheduled",
};

function JiraCommentForm({ path }: { path: string }) {
  const [note, setNote] = useState("");
  const [requestID, setRequestID] = useState("");
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const id = requestID || crypto.randomUUID();
    setRequestID(id);
    setBusy(true); setStatus(""); setError("");
    try {
      await api(path, { method: "POST", body: JSON.stringify({ request_id: id, note }) });
      setNote(""); setRequestID(""); setStatus("Jira comment queued.");
    } catch (err) { setError(message(err)); }
    finally { setBusy(false); }
  }
  return <form onSubmit={submit}>
    <label>Comment to share with Jira<textarea value={note} maxLength={4000} required disabled={busy}
      onChange={(event) => { setNote(event.target.value); setRequestID(""); }} /></label>
    <button disabled={busy}>Send Jira comment</button>
    {status && <p role="status">{status}</p>}
    {error && <p role="alert">{error}</p>}
  </form>;
}

function DeliverySummary({ delivery }: { delivery: CaseDelivery }) {
  return <div>
    <strong>{delivery.kind === "jira" ? "Jira" : "Slack escalation"} · {deliveryStates[delivery.state]}</strong>
    {delivery.issue_url && <p><a href={delivery.issue_url} target="_blank" rel="noreferrer">{delivery.issue_key}</a></p>}
    {delivery.attempt > 0 && <p className="muted">Attempt {delivery.attempt}
      {delivery.next_attempt_at && <> · Next retry {formatDate(delivery.next_attempt_at)}</>}
    </p>}
    {delivery.error_code && <p>{deliveryErrors[delivery.error_code] ?? "Delivery needs attention"}</p>}
    {delivery.state === "failed" && <p className="muted">Delivery reference {delivery.id}</p>}
  </div>;
}

type CaseAssignment = {
  revision: number; actor: string; previous_owner?: string; new_owner?: string; note: string; created_at: string;
};

function CaseAssignments({ path, base, item, refresh, canAssign, saved }: {
  path: string; base: string; item: Case; refresh: number; canAssign: boolean; saved: (item: Case) => void;
}) {
  const [open, setOpen] = useState(false);
  const active = item.status === "open" || item.status === "investigating";
  return <>
    <div className="case-owner-panel">
      <dl>
        <dt>Assignee</dt><dd>{item.assigned_to || "Unassigned"}</dd>
        <dt>SLA deadline</dt><dd>{item.sla_deadline ? formatDate(item.sla_deadline) : "Pending"} · {slaLabels[item.sla_status]}</dd>
        {item.sla_escalated_at && <><dt>Escalated</dt><dd>{formatDate(item.sla_escalated_at)}</dd></>}
      </dl>
      {canAssign && active && !open && <button type="button" className="btn-sm owner-action" onClick={() => setOpen(true)}>Assign an owner</button>}
    </div>
    <details open={open} onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary>Assignment and handoffs</summary>
      {open && <>
        {canAssign && active && <CaseAssignmentForm key={item.revision} path={path} base={base} item={item} saved={saved} />}
        <AssignmentHistory path={path} refresh={refresh} />
      </>}
    </details>
  </>;
}

function CaseAssignmentForm({ path, base, item, saved }: {
  path: string; base: string; item: Case; saved: (item: Case) => void;
}) {
  const [filter, setFilter] = useState("");
  const [assignee, setAssignee] = useState(item.assigned_to ?? "");
  const [note, setNote] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const roster = useRecord<{ items: string[]; truncated: boolean }>(base + "/case-assignees?q=" + encodeURIComponent(filter), 0);
  const options = new Set([...(assignee ? [assignee] : []), ...(roster.data?.items ?? [])]);
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      saved(await api<Case>(path + "/assignment", { method: "PATCH",
        body: JSON.stringify({ assignee, note, revision: item.revision }) }));
    } catch (err) {
      setError(message(err));
    } finally {
      setBusy(false);
    }
  }
  return <form className="search-form notice record-editor" onSubmit={submit}>
    <label>Filter analyst IDs<input type="search" value={filter} maxLength={255} onChange={(event) => setFilter(event.target.value)} /></label>
    {roster.data?.truncated && <p>Enter a prefix to narrow the analyst list.</p>}
    <label>Case assignee<select value={assignee} onChange={(event) => setAssignee(event.target.value)}>
      <option value="">Unassigned</option>
      {[...options].map((name) => <option key={name}>{name}</option>)}
    </select></label>
    <label>Handoff note<textarea value={note} onChange={(event) => setNote(event.target.value)} maxLength={1000}
      required={!!item.assigned_to && assignee !== item.assigned_to} /></label>
    <button type="submit" className="primary" disabled={busy || assignee === (item.assigned_to ?? "") || !!roster.error}>Save assignment</button>
    {(error || roster.error) && <p role="alert">{error || roster.error}</p>}
  </form>;
}

function AssignmentHistory({ path, refresh }: { path: string; refresh: number }) {
  const [before, setBefore] = useState<number>();
  const { data, error } = useRecord<{ items: CaseAssignment[]; next?: number }>(
    path + "/assignments" + (before ? "?before=" + before : ""), refresh);
  return <section aria-label="Assignment history">
    <h3>Assignment history</h3>
    {error && <p role="alert">{error}</p>}
    {!data && !error && <p role="status">Loading assignment history…</p>}
    {data?.items.length === 0 && <p>No assignment changes yet.</p>}
    {data && <ul className="entity-events">
      {data.items.map((entry) => <li key={entry.revision}>
        <strong>{entry.previous_owner || "Unassigned"} → {entry.new_owner || "Unassigned"}</strong>
        <time>{formatDate(entry.created_at)} · {entry.actor}</time>
        {entry.note && <p>{entry.note}</p>}
      </li>)}
    </ul>}
    {before && <button onClick={() => setBefore(undefined)}>Latest assignments</button>}
    {data?.next && <button onClick={() => setBefore(data.next)}>Older assignments</button>}
  </section>;
}

type DetectionStep = { class_uid: number; activity_id?: number; status_id?: number; source?: string; count: number };
type DetectionExample = { id: string; source: string; source_event_id: string; time: number; evidence?: DetectionExample[] };
const sequenceKeys = { actor: "Exact actor", identity: "Mapped identity", device: "Mapped device" };

type DetectionDefinition = {
  sequence?: { correlation_key?: keyof typeof sequenceKeys; window_minutes: number; steps: DetectionStep[] };
  title: string; severity: string; class_uid: number; source?: string; activity_id?: number;
  status_id?: number; attack_techniques?: string[]; suppression_minutes: number; enabled: boolean;
};
type DetectionRun = {
  from: string; to: string; scanned: number; matched: number; truncated: boolean;
  examples: DetectionExample[];
};
type DetectionVersion = {
  id: string; version: number; definition: DetectionDefinition; author: string; reviewer?: string;
  state: "draft" | "published" | "superseded" | "rejected";
  created_at:string; decided_at?:string; tested_at?: string; last_dry_run?: DetectionRun;
};

function AttackPicker({path, initial}: {path:string;initial?:string[]}) {
  const {data,error}=useRecord<DashboardData["attack_matrix"]>(path.slice(0,path.lastIndexOf("/rules"))+"/rules?catalog=attack",0);
  const [text,setText]=useState(initial?.join(", ") ?? "");
  const [query,setQuery]=useState("");
  const [tactic,setTactic]=useState("");
  const ids=text.toUpperCase().split(/[\s,]+/).filter(Boolean);
  const choices=data?.techniques.filter(t=>(!tactic || t.tactics.includes(tactic)) &&
    (t.id+" "+t.name).toLowerCase().includes(query.trim().toLowerCase())) ?? [];
  const invalid=ids.length>16 || new Set(ids).size!==ids.length || (data && ids.some(id=>!data.techniques.some(t=>t.id===id)));
  return <fieldset className="rule-map">
    <legend>MITRE ATT&CK mapping · {ids.length}/16</legend>
    <label>MITRE ATT&CK technique IDs<input name="attack" maxLength={256} placeholder="T1566, T1566.001" value={text} onChange={e=>setText(e.target.value)} /></label>
    <label>Tactic<select value={tactic} onChange={e=>setTactic(e.target.value)}>
      <option value="">All tactics</option>{data?.tactics.map(t=><option key={t.id} value={t.id}>{t.name}</option>)}
    </select></label>
    <label>Find technique<input type="search" value={query} placeholder="Name or ID" onChange={e=>setQuery(e.target.value)}/></label>
    {error && <p role="alert">{error}</p>}
    {invalid && <p role="alert">Choose up to 16 distinct IDs from the catalog.</p>}
    {!!ids.length && <div className="rule-tags">{ids.map((id,i)=><button key={i} type="button"
      onClick={()=>setText(ids.filter((_,j)=>i!==j).join(", "))}>× {id} {data?.techniques.find(t=>t.id===id)?.name}</button>)}</div>}
    <div className="rule-choices">
      {data && !choices.length && <span>No techniques match these filters.</span>}
      {choices.slice(0,30).map(t=><button key={t.id} type="button" disabled={ids.includes(t.id)||ids.length>=16}
        onClick={()=>setText([...ids,t.id].join(", "))}>{t.id} · {t.name}</button>)}
    </div>
    {choices.length>30 && <small>Showing 30 of {choices.length} techniques. Search to narrow the list.</small>}
  </fieldset>;
}

function RuleFlow({definition:d}:{definition:DetectionDefinition}) {
  const seq=d.sequence;
  const steps=seq?.steps ?? [{...d,count:1}];
  return <div className="rule-flow" aria-label="Detection logic" role="group">
    {steps.map((step,i)=><div key={i}>
      <small>{i ? "Then" : "When"} · {step.count}×</small>
      <strong>{step.class_uid===3002?"Authentication":step.class_uid===6003?"API activity":"Class "+step.class_uid}</strong>
      <span>{step.source || "All sources"} · Activity {step.activity_id ?? "any"} · Status {step.status_id ?? "any"}</span>
    </div>)}
    {seq && <div><small>Correlate by</small><strong>{sequenceKeys[seq.correlation_key ?? "actor"]}</strong><span>Within {seq.window_minutes} min</span></div>}
    <div><small>On publication</small><strong>{d.enabled?d.severity+" alert":"Disabled"}</strong>
      <span>{d.suppression_minutes?d.suppression_minutes+" min suppression":"No suppression"}</span></div>
  </div>;
}

function RuleChanges({current,previous}:{current:DetectionVersion;previous:DetectionVersion}) {
  function fields(d:DetectionDefinition) {
    const values:Record<string,string>={Title:d.title,Severity:d.severity,Publication:d.enabled?"Enabled":"Disabled",
      Suppression:d.suppression_minutes+" min",Techniques:d.attack_techniques?.join(", ") || "None",
      Correlation:d.sequence ? sequenceKeys[d.sequence.correlation_key ?? "actor"]+" · "+d.sequence.window_minutes+" min":"Single event"};
    (d.sequence?.steps ?? [{...d,count:1}]).forEach((s,i)=>{
      values["Step "+(i+1)]=s.count+" × "+s.class_uid+" · "+(s.source || "All sources")+" · Activity "+(s.activity_id ?? "any")+" · Status "+(s.status_id ?? "any");
    });
    return values;
  }
  const a=fields(previous.definition),b=fields(current.definition);
  const changes=[...new Set([...Object.keys(a),...Object.keys(b)])].filter(k=>a[k]!==b[k]);
  return <section className="rule-diff" aria-label="Version comparison">
    <strong>Changes from v{previous.version} to v{current.version}</strong>
    {!changes.length && <p>No definition changes</p>}
    {changes.map(k=><div key={k}><b>{k}</b><del>{a[k] ?? "Absent"}</del><ins>{b[k] ?? "Removed"}</ins></div>)}
  </section>;
}

function DetectionPanel({ base, membership }: { base: string; membership: Membership }) {
  const origin=useRecordOrigin();
  const [refresh, setRefresh] = useState(0);
  const [selected, setSelected] = useState("");
  const [creating, setCreating] = useState(false);
  const path = base + "/rules";
  const { data, error } = useRecord<{ items: DetectionVersion[];published?:Record<string,{version:number;enabled:boolean}> }>(path, refresh);
  const canAuthor = membership.scopes.includes("rules:author");
  function saved(version: DetectionVersion) {
    setCreating(false);setStage("All rules");setQuery("");
    setSelected(version.id);
    setRefresh((count) => count + 1);
  }
  const [query,setQuery]=useState("");
  const [stage,setStage]=useState("All rules");
  const items=data?.items ?? [];
  function category(v:DetectionVersion){
    if(v.state==="draft") return v.tested_at?"Awaiting review":"Needs testing";
    return v.state==="published"?"Published":"Rejected";
  }
  const visible=items.filter(v=>(stage==="All rules" || category(v)===stage) &&
    [v.definition.title,v.definition.source,v.author,v.definition.severity,...(v.definition.attack_techniques ?? []),
      ...(v.definition.sequence?.steps.map(s=>s.source) ?? [])].join(" ").toLowerCase().includes(query.trim().toLowerCase()));
  return <div className="record-layout studio-layout"><section className="panel rule-studio">
    <header><div><h2>Detection engineering</h2><span>Workspace rules · {Object.values(data?.published ?? {}).filter(v=>v.enabled).length} active</span></div>
      <button onClick={()=>setRefresh(n=>n+1)}>Refresh rules</button>
      {canAuthor && <button className="primary" onClick={e=>{origin.remember(e.currentTarget);setCreating(!creating);setSelected("");}}>{creating?"Cancel new rule":"New rule"}</button>}
    </header>

    <div className="rule-library">
      <input type="search" aria-label="Search rules" placeholder="Search rules, sources, authors or technique IDs" value={query} onChange={e=>setQuery(e.target.value)}/>
      {["All rules","Needs testing","Awaiting review","Published","Rejected"].map(label=>{
        const count=items.filter(v=>label==="All rules"||category(v)===label).length;
        return <button key={label} aria-pressed={stage===label} onClick={()=>setStage(label)}>{label} · {count}
          {!!items.length && label!=="All rules" && <i aria-hidden="true" style={{width:100*count/items.length+"%"}}/>}
        </button>;
      })}
    </div>
    {error && <p role="alert">{error}</p>}
    {!data && !error && <p role="status">Loading rules…</p>}
    {data && !items.length && <div className="rule-empty"><strong>No tenant rules yet.</strong>
      <p>{canAuthor?"Create a rule, test it against historical events and have another reviewer publish it.":"Workspace rules will appear here when an author saves a draft."}</p></div>}
    {!!items.length && !visible.length && <p>No rules match these filters.</p>}
    <ul className="rule-list" aria-label="Tenant rules">
      {visible.map(item=>{
        const d=item.definition,live=data?.published?.[item.id];
        return <li key={item.id}>
          <button className="rule-row" aria-expanded={item.id===selected} aria-label={d.title+" · v"+item.version+" "+item.state}
            onClick={e=>{origin.remember(e.currentTarget);setCreating(false);setSelected(item.id===selected?"":item.id);}}>
            <span><strong>{d.title}</strong><small>{d.sequence?d.sequence.steps.length+" ordered steps":d.source || "All sources"} · {d.attack_techniques?.join(", ") || "Unmapped"}</small></span>
            <Severity level={d.severity}/><span>v{item.version} · {category(item)}<small>{live?"v"+live.version+(live.enabled?" active":" disabled"):"Never published"}</small></span>
            <span>{item.id===selected?"●":"›"}</span>
          </button>

        </li>;
      })}
    </ul>
  </section>
  {(creating||selected)&&<RecordPane key={selected||"new"} title={creating?"Rule editor":"Rule details"} back="← Rule library"
    close={()=>{setCreating(false);setSelected("");origin.restore();}}>
    <div className="rule-studio studio-content">
      <h2>{creating?"Create detection rule":items.find(item=>item.id===selected)?.definition.title}</h2>
      {creating?<DetectionForm path={path} saved={saved}/>:<DetectionHistory path={path+"/"+selected+"/versions"} membership={membership} refresh={refresh} saved={saved}/>}
    </div>
  </RecordPane>}
  </div>;
}

function DetectionForm({ path, original, saved }: {
  path: string; original?: DetectionDefinition; saved: (version: DetectionVersion) => void;
}) {
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [sequence, setSequence] = useState(!!original?.sequence);
  const [stepCount, setStepCount] = useState(original?.sequence?.steps.length ?? 2);
  const editor=useRef<HTMLFormElement>(null);
  const [preview,setPreview]=useState<DetectionDefinition>();
  useEffect(()=>{
    if(editor.current) setPreview(readDefinition(new FormData(editor.current)));
  },[stepCount,sequence]);
  function readDefinition(form:FormData) {
    const activity = form.get("activity");
    const status = form.get("status");
    const input: DetectionDefinition = {
      title: String(form.get("title")), severity: String(form.get("severity")), class_uid: Number(form.get("class")),
      source: String(form.get("source")), suppression_minutes: Number(form.get("suppression")),
      enabled: form.has("enabled"),
      attack_techniques: String(form.get("attack")).split(/[\s,]+/).filter(Boolean).map((id) => id.toUpperCase()),
      activity_id: activity === "" ? undefined : Number(activity),
      status_id: status === "" ? undefined : Number(status),
    };
    if (sequence) {
      input.class_uid = 0;
      input.source = undefined;
      input.activity_id = undefined;
      input.status_id = undefined;
      const optionalNumber = (name: string) => form.get(name) === "" ? undefined : Number(form.get(name));
      input.sequence = {
        correlation_key: form.get("correlation_key") as keyof typeof sequenceKeys,
        window_minutes: Number(form.get("window_minutes")),
        steps: Array.from({ length: stepCount }, (_, index) => ({
          class_uid: Number(form.get("step_class_" + index)),
          activity_id: optionalNumber("step_activity_" + index),
          status_id: optionalNumber("step_status_" + index),
          source: String(form.get("step_source_" + index)),
          count: index === stepCount - 1 ? 1 : Number(form.get("step_count_" + index)),
        })),
      };
    }
    return input;
  }
  async function submit(event:FormEvent<HTMLFormElement>){
    event.preventDefault();
    const input=readDefinition(new FormData(event.currentTarget));
    setBusy(true);
    setError("");
    try {
      saved(await api<DetectionVersion>(path, { method: "POST", body: JSON.stringify(input) }));
    } catch (err) {
      setError(message(err));
    } finally {
      setBusy(false);
    }
  }
  return <form className="rule-builder" ref={editor} onSubmit={submit} onChange={e=>setPreview(readDefinition(new FormData(e.currentTarget)))}>
    <div className="logic-layout"><div className="logic-fields">
    <h3>Visual rule builder</h3>
    <fieldset><legend>Rule identity</legend>
    <label>Rule title<input name="title" maxLength={200} defaultValue={original?.title} required /></label>
    <label>Severity<select name="severity" defaultValue={original?.severity ?? "medium"}>
      {["low", "medium", "high", "critical"].map((level) => <option key={level}>{level}</option>)}
    </select></label>
    <label>Rule type<select value={sequence ? "sequence" : "event"} onChange={(e) => setSequence(e.target.value === "sequence")}>
      <option value="event">Single event</option><option value="sequence">Event sequence</option>
    </select></label>
    </fieldset>
    {sequence ? <fieldset className="sequence-fields">
      <legend>Ordered steps</legend>
      <label>Correlation key<select name="correlation_key" defaultValue={original?.sequence?.correlation_key ?? "actor"}>
        {Object.entries(sequenceKeys).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
      </select></label>
      <label>Window minutes<input name="window_minutes" type="number" min={1} max={1440}
        defaultValue={original?.sequence?.window_minutes ?? 10} required /></label>
      {Array.from({ length: stepCount }, (_, index) => {
        const step = original?.sequence?.steps[index];
        return <fieldset className="sequence-step" key={index}>
          <legend>Step {index + 1}</legend>
          <label>OCSF class ID<input name={"step_class_" + index} type="number" min={1} max={2147483647}
            defaultValue={step?.class_uid ?? 3002} required /></label>
          <label>Activity ID<input name={"step_activity_" + index} type="number" min={0} max={2147483647} defaultValue={step?.activity_id} /></label>
          <label>Status ID<input name={"step_status_" + index} type="number" min={0} max={2147483647} defaultValue={step?.status_id} /></label>
          <label>Exact source (optional)<input name={"step_source_" + index} defaultValue={step?.source} maxLength={128} /></label>
          {index < stepCount - 1 && <label>Required events<input name={"step_count_" + index} type="number" min={1} max={20}
            defaultValue={step?.count ?? 1} required /></label>}
        </fieldset>;
      })}
      <div className="step-controls"><button type="button" disabled={stepCount >= 5} onClick={() => setStepCount(stepCount + 1)}>Add step</button>
      <button type="button" disabled={stepCount <= 2} onClick={() => setStepCount(stepCount - 1)}>Remove last step</button></div>
    </fieldset> : <fieldset><legend>Match all conditions</legend>
    <label>Event class<select name="class" defaultValue={original?.class_uid ?? 3002}>
      <option value={3002}>Authentication</option><option value={6003}>API activity</option>
    </select></label>
    <label>Activity ID<input name="activity" type="number" min={0} max={2147483647} defaultValue={original?.activity_id} /></label>
    <label>Status ID<input name="status" type="number" min={0} max={2147483647} defaultValue={original?.status_id} /></label>
    <label>Exact source (optional)<input name="source" maxLength={128} defaultValue={original?.source} /></label>
    </fieldset>}
    <AttackPicker path={path} initial={original?.attack_techniques}/>
    <fieldset><legend>Alert policy</legend>
    <label>Suppression minutes (0 disables)<input name="suppression" type="number" min={0} max={1440}
      defaultValue={original?.suppression_minutes ?? 0} required /></label>
    <label><input type="checkbox" name="enabled" defaultChecked={original?.enabled ?? true} /> Enable after publishing</label>
    </fieldset>
    <div className="rule-save"><button className="primary" disabled={busy}>Save draft</button>
      <small>Publishing requires a historical test and a different reviewer.</small></div>
    {error && <p role="alert">{error}</p>}
    </div><div className="logic-preview"><h3>Detection preview</h3>
      {preview && <RuleFlow definition={preview}/>}
    </div></div>
  </form>;
}

function DetectionHistory({ path, membership, refresh, saved }: {
  path: string; membership: Membership; refresh: number; saved: (version: DetectionVersion) => void;
}) {
  const [before, setBefore] = useState(0);
  const [editing, setEditing] = useState(false);
  const { data, error } = useRecord<{ items: DetectionVersion[]; next?: number }>(
    path + (before ? "?before=" + before : ""), refresh);
  const latest = data?.items[0];
  return <div className="rule-history"><h3>Version history</h3>
    {error && <p role="alert">{error}</p>}
    {!data && !error && <p role="status">Loading versions…</p>}
    {!before && latest && latest.state !== "draft" && membership.scopes.includes("rules:author") &&
      <button onClick={() => setEditing(!editing)}>{editing ? "Cancel draft" : "Draft next version"}</button>}
    {editing && latest && <DetectionForm key={latest.version} path={path} original={latest.definition}
      saved={(item) => { setEditing(false); saved(item); }} />}
    {!editing && data?.items.map((item,i) => <DetectionVersionPanel previous={data.items.slice(i+1).find(v=>v.state==="published") ?? data.items[i+1]} key={item.version} path={path + "/" + item.version}
      item={item} membership={membership} saved={saved} />)}
    {before > 0 && <button onClick={() => { setBefore(0); setEditing(false); }}>Latest versions</button>}
    {data?.next && <button onClick={() => { setBefore(data.next!); setEditing(false); }}>Older versions</button>}
  </div>;
}

function RuleEvidence({ examples, tenant }: { examples: DetectionExample[]; tenant: string }) {
  const [page, setPage] = useState(0);
  const size = 5;
  const first = page * size;
  const rows = examples.slice(first, first + size);
  function record(event: DetectionExample) {
    return <div className="match-record">
      <a href={evidenceURL(tenant, "event", event.id)}>{event.source_event_id}</a>
      <span>{event.source}</span>
      <time dateTime={new Date(event.time).toISOString()}>{formatDate(event.time)}</time>
    </div>;
  }
  return <section className="match-samples" aria-label="Matching event samples">
    <header><h4>Event samples</h4>
      <span aria-live="polite">{first + 1}–{first + rows.length} of {examples.length}</span>
    </header>
    <ul aria-label="Dry-run evidence">
      {rows.map(event => <li key={event.id}>
        {record(event)}
        {!!event.evidence?.length && <ul aria-label="Matching earlier events">
          {event.evidence.map(match => <li key={match.id}>{record(match)}</li>)}
        </ul>}
      </li>)}
    </ul>
    {examples.length > size && <div className="sample-controls">
      <button disabled={!page} onClick={() => setPage(page - 1)}>Previous samples</button>
      <button disabled={first + size >= examples.length} onClick={() => setPage(page + 1)}>Next samples</button>
    </div>}
  </section>;
}

function DetectionVersionPanel({ path, item, membership, saved, previous }: {
  previous?:DetectionVersion;
  path: string; item: DetectionVersion; membership: Membership; saved: (version: DetectionVersion) => void;
}) {
  const [hours, setHours] = useState(24);
  const [run, setRun] = useState<DetectionRun>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const d = item.definition;
  const reviewedByAnotherUser = membership.scopes.includes("rules:review") && item.author !== "user:" + membership.subject;
  async function act(action: "dry-run" | "publish" | "reject") {
    setBusy(true);
    setError("");
    try {
      if (action === "dry-run") {
        setRun(await api<DetectionRun>(path + "/dry-run", { method: "POST", body: JSON.stringify({ hours }) }));
        saved(item);
      } else {
        saved(await api<DetectionVersion>(path + "/decision", { method: "POST", body: JSON.stringify({ decision: action }) }));
      }
    } catch (err) {
      setError(message(err));
    } finally {
      setBusy(false);
    }
  }
  const result = run ?? item.last_dry_run;
  return <details open={item.state === "draft"}>
    <summary>Version {item.version} · {item.state}</summary>
    <div className="version-workspace">
    <section className="version-logic" aria-label="Rule configuration">
    <h4>Rule configuration</h4>
    <RuleFlow definition={d}/>
    {previous && <RuleChanges current={item} previous={previous}/>}
    {d.attack_techniques?.length ? <p>MITRE ATT&CK {d.attack_techniques.map((id) =>
      <span key={id}> <AttackTechniqueLink id={id} /></span>)}</p> : null}
    <p>{d.suppression_minutes ? "One alert per " +
      (d.sequence?.correlation_key === "identity" ? "mapped identity" :
        d.sequence?.correlation_key === "device" ? "mapped device" : "source and actor") +
      " in each " + d.suppression_minutes + "-minute interval" : "Suppression off"}</p>
    <p className="muted">Author {item.author}{item.reviewer ? " · Reviewer " + item.reviewer : ""}</p>
    <p className="muted">Created {formatDate(item.created_at)}{item.decided_at && " · Decision "+formatDate(item.decided_at)}</p>
    </section>
    <section className="version-test" aria-label="Historical test">
    <h4>Historical test</h4>
    {membership.scopes.includes("events:read") && <div className="rule-test">
    <label>Historical lookback <select disabled={busy} value={hours} onChange={(event) => setHours(Number(event.target.value))}>
      <option value={1}>1 hour</option><option value={24}>24 hours</option><option value={168}>7 days</option>
    </select></label>
    <button disabled={busy} onClick={() => void act("dry-run")}>{busy ? "Working…" : "Run historical dry run"}</button></div>}
    {result && <div className="rule-results">
      <strong>{result.scanned ? (100*result.matched/result.scanned).toFixed(2)+"% match rate":"No events in this window"}</strong>
      <p role="status">{result.matched} {result.matched === 1 ? "match" : "matches"} in {result.scanned} {result.scanned === 1 ? "event" : "events"} before suppression. {result.truncated ? "Sample limited to the 10,000 newest events." : ""}</p>
      <p className="muted">{formatDate(result.from)} to {formatDate(result.to)}</p>
      {result.scanned > 0 && <meter aria-label="Matched events" min={0} max={result.scanned} value={result.matched}/>}
    </div>}
    {result && result.examples.length > 0 && <RuleEvidence key={result.to} examples={result.examples} tenant={membership.tenant}/>}
    {!result && <p className="muted">No historical test recorded for this version.</p>}
    </section>
    </div>
    <div className="review-decision">
    {item.state==="draft" && <p className="rule-gate">{item.tested_at || run ? "Historical test complete · Awaiting independent review" : "Run a historical test before publication."}
      {item.author==="user:"+membership.subject && " Another reviewer must approve your draft."}</p>}
    {item.state === "draft" && reviewedByAnotherUser && <>
      <button disabled={busy || (!item.tested_at && !run)} onClick={() => void act("publish")}>Approve and publish</button>
      <button disabled={busy} onClick={() => void act("reject")}>Reject draft</button>
    </>}
    {error && <p role="alert">{error}</p>}
    </div>
  </details>;
}

type MISPFeedHealth = {
  source: string; active: boolean; stale: boolean; state?: ConnectorPollState; error_code?: string;
  attempt?: number; reported_at?: string; last_synced_at?: string; last_sync_count?: number;
};

function MISPFeedList({ base, refresh, selectFeed,standalone }: { standalone?:boolean; base: string; refresh: number; selectFeed: (feed: string) => void }) {
  const [history, setHistory] = useState("");
  const { data, error } = useRecord<{ items: MISPFeedHealth[] }>(base + "/threat-intel/feeds", refresh);
  if (error) return <p role="alert">{error}</p>;
  if (!data?.items.length) return standalone?<p role="status">{data?"No MISP feeds are configured in this workspace.":"Checking MISP feeds…"}</p>:null;
  return <section aria-labelledby="misp-feeds-heading">
    <h2 id="misp-feeds-heading">MISP feeds</h2>
    <ul className="entity-events" aria-label="MISP feed status">
      {data.items.map((item) => <li key={item.source}>
        <strong>{item.source}</strong>
        <span>{item.active ? (item.state ? connectorStates[item.state] : "Waiting for first sync") : "Credential revoked"}
          {item.active && item.stale && " · Stale"}</span>
        {item.active && item.error_code && <span>{connectorErrors[item.error_code] ?? "Connector error"}</span>}
        {item.reported_at && <span>Last attempt {formatDate(item.reported_at)} · Attempt {item.attempt}</span>}
        {item.last_synced_at && <span>Last successful sync {formatDate(item.last_synced_at)} · {item.last_sync_count} indicators</span>}
        <div className="form-actions">
          <button onClick={() => selectFeed("misp/" + item.source)}>View indicators for {item.source}</button>
          <button aria-expanded={history === item.source} onClick={() => setHistory(history === item.source ? "" : item.source)}>
            Health history for {item.source}
          </button>
        </div>
        {history === item.source && <ConnectorHistory key={item.source}
          path={base + "/operations/health-history?source=" + encodeURIComponent(item.source)} refresh={refresh} />}
      </li>)}
    </ul>
  </section>;
}

type CatalogIndicator = Omit<IOCMatch, "fields" | "matched_at"> & { active: boolean; expires_at: string };

function ThreatIntelligence({ base, refresh, canImport,initialFeed }: { initialFeed:string; base: string; refresh: number; canImport: boolean }) {
  const origin=useRecordOrigin();
  const [importing,begin]=useState(false);
  const [selected,select]=useState<CatalogIndicator>();
  function close(){begin(false);select(undefined);setError("");origin.restore();}
  const [localRefresh, setLocalRefresh] = useState(0);
  const [filter, setFilter] = useState(initialFeed);
  const [content, setContent] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [status, setStatus] = useState("");
  const path = base + "/threat-intel";
  const { data, error: listError } = useRecord<{ items: CatalogIndicator[]; limited: boolean }>(
    path + (filter ? "?feed=" + encodeURIComponent(filter) : ""), refresh + localRefresh);

  async function importFeed(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const file = form.get("file");
    const feed = String(form.get("feed")).trim();
    setError("");
    setStatus("");
    setBusy(true);
    try {
      if (file instanceof File && file.size > 500 * 1024) throw new Error("Choose a JSON file under 500 KB.");
      const entries: unknown = JSON.parse(file instanceof File && file.size > 0 ? await file.text() : content);
      const result = await api<{ imported: number; withdrawn: number }>(path, {
        method: "POST", body: JSON.stringify({ feed, indicators: entries }),
      });
      close();setContent("");
      setStatus("Imported " + result.imported + " indicators from " + feed + ".");
      setFilter(feed);
      setLocalRefresh((value) => value + 1);
    } catch (failure) {
      setError(failure instanceof SyntaxError ? "Enter a valid JSON array of indicators." : message(failure));
    } finally {
      setBusy(false);
    }
  }

  const item=data?.items.find(i=>i.value===selected?.value&&i.feed===selected.feed&&i.kind===selected.kind);
  return <div className="record-layout studio-layout intel-studio"><section className="panel notice">
    <div className="resource-head"><h2>Indicator library</h2>{data && <span>{data.items.length} shown</span>}
      {canImport&&<button className="primary" disabled={importing} onClick={e=>{origin.remember(e.currentTarget);select(undefined);begin(true);setStatus("");}}>Import indicator feed</button>}</div>
    <MISPFeedList base={base} refresh={refresh} selectFeed={setFilter} />

    {status && <p role="status">{status}</p>}
    <form className="search-form feed-filter" onSubmit={(event) => {
      event.preventDefault();
      setFilter(String(new FormData(event.currentTarget).get("catalogFeed")).trim());
    }}>
      <label>Filter by feed<input key={filter} defaultValue={filter} name="catalogFeed" maxLength={128} /></label>
      <button className="primary">Filter indicators</button>
      {filter && <button type="button" onClick={() => setFilter("")}>Show all feeds</button>}
    </form>
    {listError && <p role="alert">{listError}</p>}
    {!data && !listError && <p role="status">Loading indicators…</p>}
    {data?.limited && <p>Showing the 100 most recently updated indicators.</p>}
    {data?.items.length === 0 && <EmptyPanel icon="intel" title="No indicators found.">{filter?"Choose Show all feeds to clear this filter.":canImport?"Import a feed to match indicators against incoming events.":"Indicators will appear when a workspace administrator imports a feed."}</EmptyPanel>}
    {!!data?.items.length && <div className="dashboard-scroll" tabIndex={0} role="region" aria-label="Indicator catalog"><table>
      <thead><tr><th scope="col">Indicator</th><th scope="col">Type</th><th scope="col">Feed</th><th scope="col">Confidence</th>
        <th scope="col">Status</th><th scope="col">Expires</th></tr></thead>
      <tbody>{data.items.map((item) => <tr key={item.feed + ":" + item.kind + ":" + item.value}>
        <th scope="row"><button className="indicator-value" aria-pressed={selected?.value===item.value&&selected.feed===item.feed&&selected.kind===item.kind} onClick={e=>{origin.remember(e.currentTarget);begin(false);select(item);}}>{item.value}</button></th><td>{item.kind}</td><td>{item.feed}</td><td><span className="confidence-score">{item.confidence}
          <i aria-hidden="true" style={{left:item.confidence+"%"}}/></span></td>
        <td>{!item.active ? "Withdrawn" : new Date(item.expires_at).getTime() <= Date.now() ? "Expired" : "Active"}</td>
        <td>{formatDate(item.expires_at)}</td>
      </tr>)}</tbody>
    </table></div>}
  </section>
  {importing&&canImport&&<RecordPane title="Indicator import" back="← Indicator library" close={()=>{if(!busy)close();}}>
    <div className="studio-content"><h3>Import indicators</h3>
    {error&&<p role="alert">{error}</p>}
      <form className="notice search-form record-editor feed-import" onSubmit={importFeed}>
        <label>Feed name<input name="feed" required maxLength={128} /></label>
        <label>Indicator JSON file<input name="file" type="file" accept=".json,application/json" /></label>
        <label>Indicator JSON<textarea name="content" rows={5} maxLength={500 * 1024}
          placeholder={'[{"kind":"domain","value":"example.org","confidence":80}]'}
          value={content} onChange={(event) => setContent(event.target.value)} /></label>
        <p>Import up to 500 IPv4, IPv6, domain, or SHA-256 indicators. Use <code>active: false</code> to withdraw an indicator.</p>
        <button type="submit" className="primary" disabled={busy}>Import indicators</button>
      </form>
    </div></RecordPane>}
  {item&&!importing&&<RecordPane key={item.value+item.feed} title="Indicator details" back="← Indicator library" close={close}>
    <div className="studio-content indicator-summary">
      <h3>{item.value}</h3>
      <dl><dt>Type</dt><dd>{item.kind}</dd><dt>Feed</dt><dd>{item.feed}</dd>
        <dt>Confidence</dt><dd>{item.confidence} / 100</dd>
        <dt>Status</dt><dd>{!item.active?"Withdrawn":Date.parse(item.expires_at)<=Date.now()?"Expired":"Active"}</dd>
        <dt>Expires</dt><dd>{formatDate(item.expires_at)}</dd></dl>
      <button onClick={()=>{setFilter(item.feed);close();}}>Show this feed</button>
    </div></RecordPane>}
  </div>;
}

type Asset = { id: string; hostname: string; ip: string; owner: string; criticality: string; revision: number };
type AssetEvidence = { id: string; source: string; source_event_id: string; alerts: { id: string; title: string; case_id?: string }[] };

function isVisiblePaneTop(node: HTMLElement) {
  const {top} = node.getBoundingClientRect();
  return top >= 72 && top <= window.innerHeight / 2;
}

function RecordPane({title,back,close,children,focusOnOpen=true}:{
  title:string;back:string;close:()=>void;children:ReactNode;focusOnOpen?:boolean;
}){
  const pane=useRef<HTMLElement>(null);
  const [expanded,expand]=useState(false);
  useLayoutEffect(()=>{
    const node=pane.current;
    if(!node||!focusOnOpen)return;
    node.focus({preventScroll:true});
    if(!isVisiblePaneTop(node))
      node.scrollIntoView({block:"start"});
  },[]);
  return <section ref={pane} tabIndex={-1} className="record-pane" aria-label={title}
    data-full={expanded} onKeyDown={e=>{
      if(e.key==="Escape"&&!e.defaultPrevented&&!(e.target as Element).closest("form,input,textarea,select,[contenteditable]")){
        e.preventDefault();close();
      }
    }}>
    <div className="record-tools">
      <button onClick={close}>{back}</button>
      <button className="record-expand" aria-pressed={expanded} onClick={()=>{
        expand(!expanded);pane.current?.scrollTo(0,0);
      }}>{expanded?"Show list":"Expand details"}</button>
    </div>
    {children}
  </section>;
}

function useRecordOrigin(){
  const origin=useRef<HTMLElement|null>(null);
  return {
    remember:(trigger?:HTMLElement)=>{origin.current=trigger??(document.activeElement instanceof HTMLElement?document.activeElement:null);},
    restore:()=>requestAnimationFrame(()=>{
      if(origin.current?.isConnected)origin.current.focus();
    })
  };
}

function AssetInventory({ base, membership,initial }: { base: string; membership: Membership; initial:string }) {
  const [term,search]=useState("");
  const origin=useRecordOrigin();
  const [selected, setSelected] = useState(initial);
  const [after, setAfter] = useState("");
  const [creating, setCreating] = useState(false);
  const [refresh, setRefresh] = useState(0);
  const [discovering, setDiscovering] = useState(false);
  const path = base + "/assets";
  const { data, error } = useRecord<Page<Asset>>(path + (after ? "?after=" + after : ""), refresh);
  const hosts=data?.items.filter(a=>[a.hostname,a.owner,a.ip,a.criticality].join(" ").toLowerCase().includes(term.trim().toLowerCase()));
  const writable = membership.scopes.includes("tenant:setup");
  function changed() {
    setRefresh((value) => value + 1);
  }

  return <div className="asset-inventory record-layout">
    <section className="panel notice" aria-label="Workspace assets">
      <div className="resource-head"><h2>{discovering ? "Device discovery" : "Managed hosts"}</h2>{!discovering && data && <span>{data.items.length} on this page</span>}
      {membership.scopes.includes("events:read") && <button aria-expanded={discovering}
        onClick={() => { setDiscovering(!discovering); setCreating(false); setSelected(""); }}>
        {discovering ? "Back to inventory" : "Discover devices"}</button>}
      {writable && !discovering && <button className="primary" onClick={e => {if(creating){setCreating(false);return;}origin.remember(e.currentTarget);setSelected("");setCreating(true);}}>{creating ? "Cancel new asset" : "New asset"}</button>}</div>
      {discovering ? <DeviceDiscovery writable={writable} key={base} tenant={membership.tenant} path={base + "/asset-discoveries"}
        saved={asset => { setDiscovering(false); setAfter(""); setSelected(asset.id); changed(); }} /> : <>
      {data && <Comparison label="Asset criticality on this page" items={severityLevels.map(level=>({
        name:level,count:data.items.filter(asset=>asset.criticality===level).length,color:"var(--sev-"+level+")"
      }))}/>}
      {!data && !error && <p role="status">Loading assets…</p>}
      {error && <p role="alert">{error}</p>}
      {!creating && data?.items.length === 0 && <EmptyPanel icon="assets" title="No assets on this page.">{after?"Return to the first page to view registered assets.":writable?"Choose New asset to register a host, owner and criticality.":"A workspace administrator can register hosts and assign owners."}</EmptyPanel>}
      {!!data?.items.length&&<label className="inventory-search">Filter this page<input type="search" placeholder="Host, IP, owner or criticality" value={term} onChange={e=>search(e.target.value)}/></label>}
      {!!data?.items.length&&!hosts?.length&&<p role="status">No matching hosts on this page.</p>}
      <ul className="entity-events host-rows">
        {hosts?.map((asset) => <li key={asset.id}>
          <button aria-label={asset.hostname} aria-pressed={asset.id === selected} onClick={e => {origin.remember(e.currentTarget);setCreating(false);setSelected(asset.id);}}><span><strong>{asset.hostname}</strong><small>{asset.ip||"No IP recorded"}</small></span>
            <span>{asset.owner||"Unassigned"} · {asset.criticality}</span></button>
        </li>)}
      </ul>
      {after && <button onClick={() => setAfter("")}>First asset page</button>}
      {data?.next && <button onClick={() => setAfter(data.next!)}>More assets</button>}
    </>}</section>
    {(creating||selected)&&<RecordPane key={selected||"new"} title="Asset workspace" back="← Inventory"
      close={()=>{setCreating(false);setSelected("");origin.restore();}}>
      {creating && <AssetForm path={path} saved={(asset) => {
        setCreating(false);
        setAfter("");
        setSelected(asset.id);
        changed();
      }} />}
    {selected && <AssetDetails key={selected} path={path + "/" + selected} tenant={membership.tenant}
      writable={writable} refresh={refresh} changed={changed} />}
    </RecordPane>}
  </div>;
}

type ObservedHost = { id: string; device_id?: string; provider?: string; first_seen: string; snapshot: string; hostname: string; platform: string; source: string; event_id?: string; last_seen: string; observations: number };

function DeviceProfile({ device, tenant }: { device: ObservedHost; tenant: string }) {
  return <div className="device-profile">
    <dl>
      <dt>Observed hostname</dt><dd>{device.hostname || "Not reported"}</dd>
      <dt>Device ID</dt><dd>{device.device_id || "Provisional hostname match"}</dd>
      <dt>Inventory ID</dt><dd>{device.id}</dd>
      <dt>Source</dt><dd>{device.source}</dd>
      {device.provider && <><dt>Provider tenant</dt><dd>{device.provider}</dd></>}
      <dt>Platform</dt><dd>{device.platform || "Not reported"}</dd>
      <dt>First seen</dt><dd>{formatDate(device.first_seen)}</dd>
      <dt>Last seen</dt><dd>{formatDate(device.last_seen)}</dd>
      <dt>Observations</dt><dd>{device.observations}</dd>
    </dl>
    {device.event_id ? <a href={evidenceURL(tenant, "event", device.event_id)}>View latest event</a> : <p>Latest event no longer retained.</p>}
  </div>;
}

function DeviceDiscovery({ tenant, path, saved, writable }: { writable: boolean; tenant: string; path: string; saved: (asset: Asset) => void }) {
  const [refresh, setRefresh] = useState(0);
  const [after, setAfter] = useState("");
  const [host, setHost] = useState<ObservedHost>();
  const { data, error } = useRecord<Page<ObservedHost>>(path + (after ? "?after=" + after : ""), refresh);
  if (host) return <>
    <div className="resource-head"><h3>{host.hostname || host.device_id}</h3><button onClick={() => { setHost(undefined); setRefresh(v => v+1); }}>Back to discoveries</button></div>
    <DeviceProfile device={host} tenant={tenant} />
    {writable && <>
      <p>{host.event_id ? "Saving links the reviewed event to this asset." : "Register from the stored inventory without an event link."}</p>
      <AssetForm path={path + "/" + host.snapshot + "?device=" + host.id} observed={host.hostname} saved={saved} />
    </>}
  </>;
  return <>
    <div className="resource-head"><h3>Unmanaged devices</h3><button onClick={() => { setAfter(""); setRefresh(value => value + 1); }}>Refresh devices</button></div>
    <p>Updated as endpoint events arrive. {writable ? "Check the device ID before assigning an owner." : "A workspace administrator can register these devices."}</p>
    {error && <p role="alert">{error}</p>}
    {!data && !error && <p role="status">Loading device inventory…</p>}
    {data?.items.length === 0 && <p role="status">No unmanaged devices on this page.</p>}
    <ul className="entity-events">{data?.items.map(item => <li key={item.id}>
      <button onClick={() => setHost(item)}>{writable ? "Review" : "Inspect"} {item.hostname || item.device_id}</button>
      <span>{item.source} · {item.device_id || "Provisional hostname match"}</span>
      <span>{[item.platform, formatDate(item.last_seen), item.observations + " observations"].filter(Boolean).join(" · ")}</span>
    </li>)}</ul>
    {after && <button onClick={() => setAfter("")}>First device page</button>}
    {data?.next && <button onClick={() => setAfter(data.next!)}>More devices</button>}
  </>;
}

function AssetForm({ path, original, observed, saved }: { path: string; observed?: string; original?: Asset; saved: (asset: Asset) => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    setBusy(true);
    setError("");
    try {
      const asset = await api<Asset>(path, { method: original ? "PATCH" : "POST", body: JSON.stringify({
        hostname: form.get("hostname"), ip: form.get("ip"), owner: form.get("owner"),
        criticality: form.get("criticality"), revision: original?.revision,
      }) });
      saved(asset);
    } catch (err) {
      setError(message(err));
    } finally {
      setBusy(false);
    }
  }
  return <form className="search-form notice record-editor" aria-label="Asset editor" onSubmit={submit}>
    <label>Hostname<input name="hostname" required maxLength={253} readOnly={!!observed} defaultValue={observed ?? original?.hostname} /></label>
    <label>IP address (optional)<input name="ip" maxLength={64} defaultValue={original?.ip} /></label>
    <label>Owner<input name="owner" required maxLength={160} defaultValue={original?.owner} /></label>
    <label>Criticality <select name="criticality" defaultValue={original?.criticality ?? "medium"}>
      {["low", "medium", "high", "critical"].map((value) => <option key={value}>{value}</option>)}
    </select></label>
    <button type="submit" className="primary" disabled={busy}>Save asset</button>
    {error && <p role="alert">{error}</p>}
  </form>;
}

function AssetDetails({ path, tenant, writable, refresh, changed }: {
  path: string; tenant: string; writable: boolean; refresh: number; changed: () => void;
}) {
  const [after, setAfter] = useState("");
  const [editing, setEditing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<{ error: boolean; text: string }>();
  const { data, error } = useRecord<{ asset: Asset; device?: ObservedHost; evidence: Page<AssetEvidence> }>(
    path + (after ? "?after=" + after : ""), refresh);

  async function changeLink(id: string, method: "PUT" | "DELETE") {
    setBusy(true);
    setFeedback(undefined);
    try {
      await api(path + "/events/" + encodeURIComponent(id), { method, body: "{}" });
      setAfter("");
      changed();
      setFeedback({ error: false, text: method === "PUT" ? "Event linked." : "Event unlinked." });
      return true;
    } catch (err) {
      setFeedback({ error: true, text: message(err) });
      return false;
    } finally {
      setBusy(false);
    }
  }

  if (!data) return <p role={error ? "alert" : "status"}>{error || "Loading asset…"}</p>;
  const { asset, evidence } = data;
  return <section className="panel notice" aria-label="Asset details">
    <h2>{asset.hostname}</h2>
    <dl><dt>Owner</dt><dd>{asset.owner}</dd><dt>Criticality</dt><dd>{asset.criticality}</dd>
      {asset.ip && <><dt>IP address</dt><dd>{asset.ip}</dd></>}
    </dl>
    {writable && <button onClick={() => setEditing(!editing)}>{editing ? "Cancel edit" : "Edit asset"}</button>}
    {editing && <AssetForm path={path} original={asset} saved={() => { setEditing(false); changed(); }} />}
    {data.device && <details className="device-profile"><summary>Device profile · {data.device.hostname || data.device.device_id}</summary>
      <DeviceProfile device={data.device} tenant={tenant} />
    </details>}
    <h3>Related evidence</h3>
    {writable && <form className="search-form" onSubmit={async (event) => {
      event.preventDefault();
      const form = event.currentTarget;
      if (await changeLink(String(new FormData(form).get("event")).trim(), "PUT")) form.reset();
    }}>
      <label>Event ID<input name="event" required maxLength={36} /></label>
      <button disabled={busy}>Link event</button>
    </form>}
    {feedback && <p role={feedback.error ? "alert" : "status"}>{feedback.text}</p>}
    {evidence.items.length === 0 && <p>No linked events on this page.</p>}
    <ul className="entity-events">
      {evidence.items.map((item) => <li key={item.id}>
        <a href={evidenceURL(tenant, "event", item.id)}>{item.source_event_id}</a>
        <span>{item.source}</span>
        {item.alerts.map((alert) => <div key={alert.id}>
          <a href={evidenceURL(tenant, "alert", alert.id)}>{alert.title}</a>
          {alert.case_id && <> · <a href={evidenceURL(tenant, "case", alert.case_id)}>Open related case</a></>}
        </div>)}
        {writable && <div><button disabled={busy} onClick={() => void changeLink(item.id, "DELETE")}>Unlink event</button></div>}
      </li>)}
    </ul>
    {after && <button onClick={() => setAfter("")}>First evidence page</button>}
    {evidence.next && <button onClick={() => setAfter(evidence.next!)}>More evidence</button>}
  </section>;
}

type DashboardBucket = {
  starts_at: string;
  ingested: number;
  replayed: number;
  alerts: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  ingestion_lag_seconds?: number;
  detection_delay_seconds?: number;
};
function AttackTechniqueLink({ id }: { id: string }) {
  return <a href={"https://attack.mitre.org/techniques/" + id.split(".").map(encodeURIComponent).join("/") + "/"}>{id}</a>;
}

type AttackMappedRule = {
  id: string; title: string; version: number; severity: string; origin: "repository" | "workspace"; source?: string;
};

const dashboardWidgetLabels = {
  ingestion: "Ingestion", detection: "Detection", "rule-activity": "Rule activity",
  "attack-coverage": "MITRE ATT&CK® coverage", "bucket-details": "Bucket counts and delays",
};
type DashboardRange = "24h" | "7d";
type DashboardWidget = { id: keyof typeof dashboardWidgetLabels; width: "half" | "full"; visible: boolean };
type DashboardLayout = { revision: number; default_range: DashboardRange; widgets: DashboardWidget[] };

type DashboardData = {
  lifecycle: {
    detection_samples: number; resolution_samples: number;
    mean_detection_seconds: number | null; mean_resolution_seconds: number | null;
  };
  layout: DashboardLayout;
  range: DashboardRange;
  attack_matrix: {
    tactics: { id: string; name: string }[];
    techniques: { id: string; name: string; tactics: string[] }[];
  };
  attack_coverage: { id: string; name: string; rules: number; active_rules: AttackMappedRule[] }[];
  attack_catalog_size: number;
  as_of: string;
  bucket_hours: number;
  sample_limit: number;
  ingestion_limited: boolean;
  detection_limited: boolean;
  buckets: DashboardBucket[];
  rule_activity: { rule_id: string; version: number; title: string; source: string; alerts: number; last_alert_at: string }[];
  rule_activity_limited: boolean;
};

type DashboardPreset = { name: string; layout: Omit<DashboardLayout, "revision"> };
type PresetCatalog = { revision: number; default: string; presets: DashboardPreset[] };
type PresetAction = "rename" | "duplicate" | "delete";
const presetActionLabels = { rename: "Rename preset", duplicate: "Duplicate preset", delete: "Delete preset" };
const presetActionResults = { rename: "Preset renamed.", duplicate: "Preset duplicated.", delete: "Preset deleted." };

function dashboardPreference(key: string, value?: string) {
  try {
    if (value === undefined) return localStorage.getItem(key) ?? undefined;
    localStorage.setItem(key, value);
  } catch {
    // The dashboard remains usable when browser storage is unavailable.
  }
}

type CommandActions = {
  summary?: WorkSummary;
  workloadError: string;
  caseAccess: boolean;
  openCase: (id:string) => void;
  openLens: (lens:WorkLens) => void;
  openQueue: () => void;
  operations: () => void;
  hunt?: (interval:Hunt) => void;
};

function CommandCenter({base, refresh, actions, data, widgets}: {
  base:string; refresh:number; actions:CommandActions; data?:DashboardData; widgets:DashboardWidget[];
}) {
  const incidents = useRecord<Page<Case>>(actions.caseAccess ? base+"/cases?status=active&sort=priority" : "",refresh);

  const work = actions.summary;

  const visible = (name:string) => widgets.some(widget=>widget.visible && widget.id===name);
  const owners = work?.analysts ?? [];
  const largest = Math.max(1,work?.unassigned ?? 0,...owners.map(row=>row.active));
  return <div className="cc-grid">
    {data && (visible("detection") || visible("ingestion")) &&
      <SignalActivity key={data.range+":"+visible("detection")+":"+visible("ingestion")} data={data}
        showAlerts={visible("detection")} showEvents={visible("ingestion")} hunt={actions.hunt}/>}
    {actions.caseAccess && <>
      <section className="cc-panel cc-incidents" aria-label="Priority incidents">
        <div className="cc-head"><h2>Priority incidents</h2><button onClick={actions.openQueue}>View active queue →</button></div>
        {!incidents.data ? <p>{incidents.error || "Loading active cases…"}</p> :
          incidents.data.items.length===0 ? <p>No open or investigating cases.</p> :
          <ol>{incidents.data.items.slice(0,5).map(item=><li key={item.id}>
            <button type="button" className="cc-case" onClick={()=>actions.openCase(item.id)}>
              <strong className={"cc-score "+item.severity} aria-label={"Priority "+(item.triage_priority?.score ?? "unknown")}>
                {item.triage_priority && <svg viewBox="0 0 40 40" aria-hidden="true">
                  <circle cx="20" cy="20" r="18" stroke="var(--line-strong)"/>
                  <circle cx="20" cy="20" r="18" stroke="currentColor" pathLength="100"
                    strokeDasharray={item.triage_priority.score+" 100"} transform="rotate(-90 20 20)"/>
                </svg>}
                {item.triage_priority?.score ?? "—"}
              </strong>
              <span><b>{item.title}</b><small>#{item.id.slice(0,8)} · {item.severity} · {item.assigned_to || "Unassigned"}</small></span>
              <span className="cc-deadline" data-state={item.sla_status}>{slaLabels[item.sla_status]}
                {item.sla_deadline && <small>{formatDate(item.sla_deadline)}</small>}</span>
            </button>
          </li>)}</ol>}
        {incidents.data && <small>Top five active cases by priority · Scores out of 100</small>}
      </section>
      <section className="cc-panel" aria-label="Analyst workload">
        <div className="cc-head"><h2>Analyst workload</h2><small>Active cases</small></div>
        {!work ? <p>{actions.workloadError || "Loading assignments…"}</p> : <>
          {work.unassigned>0 && <div className="cc-load"><span>Unassigned</span><strong>{work.unassigned}</strong><meter aria-label="Unassigned cases" max={largest} value={work.unassigned}/></div>}
          {owners.map(row=><div className="cc-load" key={row.owner}>
            <span>{row.owner}</span><strong>{row.active}</strong>
            <meter aria-label={row.owner+" active cases"} max={largest} value={row.active}/>
            {(row.due_soon>0 || row.overdue>0) && <small>{row.due_soon} due within 1h · {row.overdue} overdue</small>}
          </div>)}
          {!owners.length && <p>{work.active ? "No active cases have an owner." : "No active assignments."}</p>}
          {owners.length>0 && <small>Showing {owners.length} of {work.owner_count} owners · Bars relative to largest workload</small>}
        </>}
      </section>
    </>}
  </div>;
}

function SourceDashboard({base,refresh,data,actions,widgets}: {
  base:string; refresh:number; data:DashboardData; actions:CommandActions; widgets:DashboardWidget[];
}) {
  const ops = useRecord<OperationsStatus>(base+"/operations?overview=1",refresh);
  const fleet = ops.data?.fleet;
  const visible = (id:string) => widgets.some(widget => widget.visible && widget.id === id);
  const counts = new Map<string,number>();
  for (const row of data.rule_activity) counts.set(row.source,(counts.get(row.source) ?? 0)+row.alerts);
  const top = [...counts].sort((a,b) => b[1]-a[1]).slice(0,8);
  const start = data.buckets[0]?.starts_at;
  return <div className="cc-grid source-dashboard">
    {visible("rule-activity") && <section className="cc-panel" aria-label="Alerts by source">
      <div className="cc-head"><h2>Alerts by source</h2><small>Top 8 · {data.range}</small></div>
      {top.length === 0 && <p>No alerts recorded in this period.</p>}
      {top.map(([source,total]) => <button className="source-bar" key={source} disabled={!actions.hunt || !start}
        onClick={() => actions.hunt?.({...initialHunt,source,period:"custom",from:start,to:data.as_of})}>
        <span>{source}</span><b>{total.toLocaleString()}</b>
        <i><span style={{width:100*total/Math.max(1,top[0]?.[1] ?? 0)+"%"}}/></i>
      </button>)}
      {top.length > 0 && actions.hunt && <small>Select a source to search its events for this period.</small>}
      {(data.rule_activity_limited || data.detection_limited) && <p role="status">Partial counts from the available rule activity.</p>}
    </section>}
    <section className="cc-panel cc-fleet cc-wide" aria-label="Connector health">
      <div className="cc-head"><h2>Connector health</h2><button onClick={actions.operations}>Open operations →</button></div>
      {fleet && ops.data ? <>
        <div className="fleet-grid">
        <Freshness label="Monitored sources" recent={fleet.recent} stale={fleet.stale} waiting={fleet.waiting}/>
        <div className="cc-health">
          <span><b>{fleet.errors}</b> Poll errors</span><span><b>{fleet.retrying}</b> Retrying</span>
          <span><b>{ops.data.pending>ops.data.capacity ? ops.data.capacity.toLocaleString()+"+" : ops.data.pending.toLocaleString()}</b> Pending events</span>
        </div>
        </div>
        {ops.data.sources.map(s=><div key={s.source} className="cc-source">
          <strong>{s.source}</strong><span className={"source-state "+s.status}>{sourceStatus[s.status]}</span>
          <span>{s.run_state ? connectorStates[s.run_state] : "No poll status"}</span>
          <span>{s.last_received_at ? "Last event "+formatDate(s.last_received_at) : "No receipts"}</span>
          <span>{s.ingestion_lag_seconds==null ? "Lag unavailable" : Math.round(s.ingestion_lag_seconds)+" s lag"}</span>
        </div>)}
        <small>{fleet.total ? "Showing "+ops.data.sources.length+" of "+fleet.total+" sources · Problems first" : "No monitored sources"} · Checked {formatDate(ops.data.checked_at)}</small>
      </> : <p>{ops.error || (ops.data ? "Connector summary unavailable." : "Checking sources…")}</p>}
    </section>
    {visible("rule-activity") && <section className="cc-panel active-rules">
      <h2>Top detections</h2>
      <small>By rule version and source · Selected period</small>
      {!data.rule_activity.length && <p>No detections for this period.</p>}
      {[...data.rule_activity].sort((a,b)=>b.alerts-a.alerts).slice(0,5).map(row=>
        <div key={JSON.stringify([row.rule_id,row.version,row.source])}>
          <span title={row.title+" · "+row.source}>{row.title} · v{row.version} · {row.source}</span>
          <strong>{row.alerts.toLocaleString()}</strong>
          <meter aria-label={row.title+" share of alerts"} value={row.alerts} max={Math.max(1,data.buckets.reduce((n,b)=>n+b.alerts,0))}/>
        </div>)}
    </section>}
  </div>;
}

function SignalActivity({data,showAlerts,showEvents,hunt}:{
  data:DashboardData; showAlerts:boolean; showEvents:boolean; hunt?:CommandActions["hunt"];
}) {
  const [metric,setMetric]=useState<"alerts"|"ingested"|"trend">(showAlerts&&showEvents?"trend":showAlerts?"alerts":"ingested");
  const [chosen,choose]=useState("");
  const {buckets}=data;
  const [inspected,setInspect]=useState<string>();
  const inspect=buckets.find(bucket=>bucket.starts_at===inspected);
  const [expanded,setExpanded]=useState(false);
  const series:("ingested"|"alerts")[]=metric==="trend"?["ingested","alerts"]:[metric];
  const axis=countAxis(Math.max(0,...buckets.flatMap(b=>series.map(key=>b[key]))));
  const peak=axis[0] ?? 1;
  const colors={critical:"var(--sev-critical)",high:"var(--sev-high)",medium:"var(--sev-medium)",low:"var(--sev-low)"};
  const paths=Object.fromEntries(series.map(key=>[key,trendPath(buckets.map(b=>b[key]),peak)]));
  const gradient = useId();
  const seriesColor={ingested:"var(--series-events)",alerts:"var(--series-alerts)"};
  const seriesLabel={ingested:"Live events",alerts:"Alerts"};
  const selected=buckets.find(b=>b.starts_at===chosen);
  const scope=selected?[selected]:buckets;
  const sum=(key:"alerts"|"ingested"|"high"|"critical")=>scope.reduce((acc,b)=>acc+b[key],0);
  const stamp=(b:DashboardBucket)=>new Date(b.starts_at).toISOString().slice(0,16).replace("T"," ");
  const end=selected ? Math.min(Date.parse(data.as_of),Date.parse(selected.starts_at)+data.bucket_hours*3600000) : 0;
  return <>
    <section className={"cc-panel cc-activity"+(showAlerts&&!expanded?"":" cc-wide")} aria-label="Security activity">
      <div className="cc-head"><h2>Security activity</h2>
        <div className="cc-switch">
          {showAlerts&&showEvents && <button aria-pressed={metric==="trend"} onClick={()=>setMetric("trend")}>Trend graph</button>}
          {showAlerts && <button aria-pressed={metric==="alerts"} onClick={()=>setMetric("alerts")}>Alert volume</button>}
          {showEvents && <button aria-pressed={metric==="ingested"} onClick={()=>setMetric("ingested")}>Event volume</button>}
          <button aria-pressed={expanded} onClick={()=>setExpanded(!expanded)}>{expanded?"Compact":"Expand"}</button>
        </div>
      </div>
      <div className="cc-readout" aria-live="polite">
        {showEvents && <span><b>{sum("ingested").toLocaleString()}</b> Live events</span>}
        {showAlerts && <><span><b>{sum("alerts").toLocaleString()}</b> Alerts</span><span><b>{(sum("critical")+sum("high")).toLocaleString()}</b> High or critical</span></>}
      </div>
      {(data.ingestion_limited || data.detection_limited) && <p role="status">Sample limit reached. Earlier counts may be incomplete.</p>}
      <div className="plot" data-expanded={expanded}>
        <div className="plot-scale" aria-hidden="true">{axis.map(tick=><small key={tick}>{tick.toLocaleString()}</small>)}</div>
        <div className="cc-bars" data-series={metric}>
          <div className="plot-grid" aria-hidden="true">{axis.map(tick=><i key={tick}/>)}</div>
          {inspect && <div className="chart-tip" aria-hidden="true" data-right={buckets.indexOf(inspect) >= buckets.length/2}
            style={{left:(buckets.indexOf(inspect)+0.5)*100/buckets.length+"%"}}>
            <small>{stamp(inspect)} UTC</small>
            {series.map(key=><span key={key}>{seriesLabel[key]} <b>{inspect[key].toLocaleString()}</b></span>)}
          </div>}
          {metric!=="alerts" && <svg aria-hidden="true" viewBox="0 0 1000 100" preserveAspectRatio="none">
            {series.map(key=><g key={key}>
              <defs><linearGradient id={gradient+key} x1="0" x2="0" y1="0" y2="1">
                <stop stopColor={seriesColor[key]} stopOpacity=".15"/><stop offset="1" stopColor={seriesColor[key]} stopOpacity=".02"/>
              </linearGradient></defs>
              {buckets.length>0 && <>
                <path fill={"url(#"+gradient+key+")"} d={paths[key]+" L"+(1000-500/buckets.length)+" 100 L"+500/buckets.length+" 100 Z"}/>
                <path data-trend={key} d={paths[key]} fill="none" stroke={seriesColor[key]} strokeWidth="2" strokeLinecap="round" vectorEffect="non-scaling-stroke"/>
              </>}
            </g>)}
          </svg>}
          {buckets.map(b=>{
            const label=stamp(b)+" UTC · "+series.map(key=>b[key]+" "+seriesLabel[key].toLowerCase()).join(" · ");
            return <button key={b.starts_at} aria-label={label} aria-pressed={selected===b}
              onPointerEnter={()=>setInspect(b.starts_at)} onPointerLeave={()=>setInspect(undefined)}
              onFocus={()=>setInspect(b.starts_at)} onBlur={()=>setInspect(undefined)}
              onClick={()=>choose(selected===b?"":b.starts_at)}>
              {metric==="alerts" ? severityLevels.map(level=><i key={level} style={{height:b[level]/peak*100+"%",background:colors[level]}}/>) :
                series.map(key=><i key={key} className="plot-point" data-empty={!b[key]} style={{bottom:b[key]/peak*100+"%",background:seriesColor[key]}}/>)}
            </button>;
          })}
        </div>
        <div className="cc-axis">{buckets.map((b,i)=><small key={b.starts_at}>{data.range==="7d"?stamp(b).slice(5,10):i%4===0?stamp(b).slice(11,16):""}</small>)}</div>
      </div>
      <div className="plot-legend">
        {inspect && <b className="inspect-time">{stamp(inspect)} UTC</b>}
        {metric==="alerts" ? severityLevels.map(level=><span key={level}><i style={{background:colors[level]}}/>{level} <b>{inspect?inspect[level]:scope.reduce((n,b)=>n+b[level],0)}</b></span>) :
          series.map(key=><span key={key}><i style={{background:seriesColor[key]}}/>{seriesLabel[key]} <b>{(inspect?inspect[key]:sum(key)).toLocaleString()}</b></span>)}
      </div>
      <div className="cc-caption"><small>{selected?stamp(selected)+" UTC · "+data.bucket_hours+"h bucket":"Select an interval to inspect · UTC"} · Current bucket partial</small>
        {selected && <button onClick={()=>choose("")}>All intervals</button>}
        {selected && showEvents && hunt && end>Date.parse(selected.starts_at) && <button onClick={()=>hunt({...initialHunt,period:"custom",from:new Date(selected.starts_at).toISOString(),to:new Date(end).toISOString()})}>Explore receipts →</button>}
      </div>
    </section>
    {showAlerts && <section className={"cc-panel cc-mix"+(expanded?" cc-wide expanded-mix":"")}><SeverityMix buckets={scope}/>
      {selected?<div className="cc-times" role="region" aria-label="Selected interval" aria-live="polite">
        <small>{stamp(selected)} UTC · Interval summary</small>
        {showEvents&&<><span>Replayed receipts <b>{selected.replayed.toLocaleString()}</b></span>
          <span>Mean ingestion lag <b>{dashboardDuration(selected.ingestion_lag_seconds??null)}</b></span></>}
        <span>Mean detection delay <b>{dashboardDuration(selected.detection_delay_seconds??null)}</b></span>
      </div>:
      <div className="cc-times"><small>Period averages</small><span>Detection <b>{dashboardDuration(data.lifecycle.mean_detection_seconds)}</b></span>
        <span>Disposition <b>{dashboardDuration(data.lifecycle.mean_resolution_seconds)}</b></span></div>}
    </section>}
  </>;
}

function DashboardWorkspace({ base, refresh, membership, actions }: { actions: CommandActions; base: string; refresh: number; membership: Membership }) {
  const teams = membership.dashboard_teams ?? [];
  const preference = "omnitrix.dashboard:" + JSON.stringify([membership.subject, membership.tenant]);
  const [team, setTeam] = useState(() => {
    const previous = dashboardPreference(preference);
    return previous === "" || (previous && teams.includes(previous)) ? previous : teams[0] ?? "";
  });
  return <>
    {teams.length > 0 && <div className="dashboard-toolbar dashboard-team-picker" role="group" aria-label="Dashboard team">
      {["", ...teams].map((id) => <button key={id} type="button" aria-pressed={team === id}
        onClick={() => { setTeam(id); dashboardPreference(preference, id); }}>
        {id || "Workspace dashboard"}
      </button>)}
    </div>}
    <Dashboards actions={actions} key={team} base={base} refresh={refresh} team={team} preference={preference + ":" + team}
      canCustomize={membership.scopes.includes("tenant:setup")} />
  </>;
}

function Dashboards({ base, refresh, canCustomize, team, preference, actions }: { actions: CommandActions; base: string; refresh: number; canCustomize: boolean; team: string; preference: string }) {
  const [view,setView]=useConsoleView<string>("dashboard","Overview",["Overview","Sources","Coverage","Analytics"]);
  const [range, setRange] = useState<DashboardRange>();
  const [reload, setReload] = useState(0);
  const [draft, setDraft] = useState<DashboardLayout>();
  const [busy, setBusy] = useState(false);
  const [saveError, setSaveError] = useState("");
  const [saved, setSaved] = useState("");
  const path = base + "/dashboard";
  const presetPath = team ? path + "/teams/" + encodeURIComponent(team) + "/presets" : "";
  const { data: catalog, error: catalogError, setData: setCatalog } = useRecord<PresetCatalog>(presetPath, refresh + reload);
  const [selection, setSelection] = useState(() => dashboardPreference(preference));
  const [presetName, setPresetName] = useState("");
  const [presetRevision, setPresetRevision] = useState(0);
  const [showImport, setShowImport] = useState(false);
  const [importFile, setImportFile] = useState<File>();
  const [manage, setManage] = useState<{ action: PresetAction; name: string; newName: string; revision: number }>();
  const selected = selection === "" ? undefined : catalog?.presets.find(({ name }) => name === selection)
    ?? catalog?.presets.find(({ name }) => name === catalog.default);
  const effectiveRange = range ?? selected?.layout.default_range;
  const { data, error, login, setData } = useRecord<DashboardData>(
    path + (effectiveRange ? "?range=" + effectiveRange : ""), refresh + reload);
  function choosePreset(name: string) {
    setSelection(name);
    dashboardPreference(preference, name);
    setRange(undefined);
    setSaved("");
  }

  function managePreset(action: PresetAction) {
    if (!catalog || !selected || busy) return;
    setManage({ action, name: selected.name, newName: action === "rename" ? selected.name : "", revision: catalog.revision });
    setSaved("");
    setSaveError("");
  }

  async function savePresetAction() {
    if (!manage || busy) return;
    setBusy(true);
    setSaveError("");
    try {
      const next = await api<PresetCatalog>(presetPath, {
        method: "PUT", body: JSON.stringify({
          action: manage.action, revision: manage.revision, name: manage.name,
          ...(manage.action === "delete" ? {} : { new_name: manage.newName.trim() }),
        }),
      });
      setCatalog(next);
      choosePreset(manage.action === "delete" ? next.default : manage.newName.trim());
      setManage(undefined);
      setSaved(presetActionResults[manage.action]);
    } catch (failure) {
      setSaveError(message(failure));
      setReload((count) => count + 1);
    } finally {
      setBusy(false);
    }
  }

  async function importPreset() {
    if (!catalog || !importFile || busy) return;
    setBusy(true);
    setSaved("");
    setSaveError("");
    try {
      if (importFile.size > 4096) throw new Error("Choose a preset JSON file of at most 4 KiB.");
      let transfer: unknown;
      try {
        transfer = JSON.parse(await importFile.text());
      } catch {
        throw new Error("Choose a readable dashboard preset JSON file.");
      }
      const next = await api<PresetCatalog>(presetPath, {
        method: "PUT", body: JSON.stringify({ action: "import", revision: catalog.revision, transfer }),
      });
      const imported = next.presets.at(-1);
      setCatalog(next);
      if (imported) choosePreset(imported.name);
      setShowImport(false);
      setImportFile(undefined);
      setSaved("Team preset imported.");
    } catch (failure) {
      setSaveError(message(failure));
      setReload((count) => count + 1);
    } finally {
      setBusy(false);
    }
  }

  async function setTeamDefault() {
    if (!catalog || !selected || busy) return;
    setBusy(true);
    setSaveError("");
    setSaved("");
    try {
      const next = await api<PresetCatalog>(presetPath, {
        method: "PUT", body: JSON.stringify({ revision: catalog.revision, name: selected.name }),
      });
      setCatalog(next);
      setSaved("Team default saved.");
    } catch (failure) {
      setSaveError(message(failure));
      setReload((count) => count + 1);
    } finally {
      setBusy(false);
    }
  }


  const origin=useRecordOrigin();
  function closeEditor() {
    origin.restore();
    setDraft(undefined);
    setSaveError("");
  }
  function changeWidget(index: number, change: Partial<Pick<DashboardWidget, "visible" | "width">>) {
    setDraft((current) => current && ({
      ...current, widgets: current.widgets.map((widget, at) => at === index ? { ...widget, ...change } : widget),
    }));
  }
  function moveWidget(index: number, direction: -1 | 1) {
    setDraft((current) => {
      if (!current) return current;
      const widgets = [...current.widgets];
      const from = widgets[index];
      const destination = widgets[index + direction];
      if (!from || !destination) return current;
      widgets[index] = destination;
      widgets[index + direction] = from;
      return { ...current, widgets };
    });
  }
  async function save(reset: boolean) {
    if (!draft || busy) return;
    setBusy(true);
    setSaveError("");
    setSaved("");
    try {
      const { revision, ...layout } = draft;
      if (team) {
        const name = presetName.trim();
        const next = await api<PresetCatalog>(presetPath, {
          method: "PUT", body: JSON.stringify({ revision: presetRevision, name, layout }),
        });
        setCatalog(next);
        choosePreset(next.presets.find((preset) => preset.name.toLowerCase() === name.toLowerCase())?.name ?? name);
        closeEditor();
        setSaved("Team preset saved.");
      } else {
        const next = await api<DashboardLayout>(path + "/layout", {
          method: "PUT", body: JSON.stringify(reset ? { revision, reset: true } : { revision, layout }),
        });
        setData((current) => current && ({ ...current, layout: next }));
        setRange(undefined);
        setReload((count) => count + 1);
        closeEditor();
        setSaved(reset ? "Default dashboard restored." : "Dashboard layout saved.");
      }
    } catch (failure) {
      setSaveError(message(failure));
    } finally {
      setBusy(false);
    }
  }

  return <section className="panel notice overview">
    <div className="dashboard-toolbar">
      {!draft && <ModuleViews label="Dashboard view" options={["Overview","Sources","Coverage","Analytics"]} active={view} change={setView}/>}
      {view !== "Coverage" && <label><select aria-label="Dashboard period" value={effectiveRange ?? data?.range ?? ""} disabled={!data}
        onChange={(event) => setRange(event.target.value as DashboardRange)}>
        {!data && <option value="">Loading period…</option>}
        <option value="24h">Last 24 hours</option>
        <option value="7d">Last 7 days</option>
      </select></label>}
      {actions.caseAccess && view === "Overview" && <ShiftBrief base={base} actions={actions} refresh={refresh}/>}
      {team && catalog && <details className="dashboard-preset-picker">
        <summary>Dashboard preset · {selected?.name ?? "Workspace layout"}{selected && catalog.default === selected.name ? " (team default)" : ""}</summary>
        <div role="group" aria-label="Dashboard presets">
          {[{ name: "" }, ...catalog.presets].map(({ name }) => <button key={name} type="button"
            aria-pressed={(selected?.name ?? "") === name} disabled={busy || !!draft || !!manage || showImport}
            onClick={(event) => {
              choosePreset(name);
              const picker = event.currentTarget.closest("details");
              if (picker) {
                picker.open = false;
                picker.querySelector("summary")?.focus();
              }
            }}>
            {name ? name + (catalog.default === name ? " (team default)" : "") : "Workspace layout"}
          </button>)}
        </div>
      </details>}
      {team && selected && catalog?.default !== selected.name && !draft && !manage && !showImport && <button type="button" disabled={busy}
        onClick={() => void setTeamDefault()}>Set as team default</button>}
      {data && !draft && !manage && !showImport && (team ? !!catalog : canCustomize) && <button type="button" disabled={busy} onClick={e => {
        origin.remember(e.currentTarget);
        setDraft(selected ? { ...selected.layout, revision: 0 } : data.layout);
        setPresetName(selected?.name ?? "");
        setPresetRevision(catalog?.revision ?? 0);
        setSaveError("");
        setSaved("");
      }}>Customize dashboard</button>}
    </div>
    {team && selected && !draft && !manage && !showImport && <div className="dashboard-toolbar dashboard-preset-actions">
      <button type="button" disabled={busy} onClick={() => managePreset("rename")}>Rename preset</button>
      <button type="button" disabled={busy} onClick={() => managePreset("duplicate")}>Duplicate preset</button>
      <button type="button" disabled={busy || catalog?.default === selected.name}
        onClick={() => managePreset("delete")}>Delete preset</button>
      {catalog?.default === selected.name && <small className="muted">Choose another team default before deleting this preset.</small>}
    </div>}
    {team && catalog && !draft && !manage && !showImport && <div className="dashboard-toolbar dashboard-preset-actions">
      {selected && <a href={"/api/v1/" + presetPath + "?export=" + encodeURIComponent(selected.name)}>Export preset JSON</a>}
      <button type="button" disabled={busy} onClick={() => {
        setSaved("");
        setSaveError("");
        setShowImport(true);
      }}>Import preset JSON</button>
    </div>}
    {showImport && <form aria-label="Import dashboard preset" onSubmit={(event) => {
      event.preventDefault();
      void importPreset();
    }}>
      <label>Preset JSON file <input type="file" accept=".json,application/json" disabled={busy}
        onChange={(event) => { setImportFile(event.target.files?.[0]); setSaveError(""); }} /></label>
      <p className="muted">Imports create a new preset in {team} and leave the team default in place.</p>
      <div className="dashboard-toolbar">
        <button type="submit" disabled={busy || !importFile}>Import team preset</button>
        <button type="button" disabled={busy} onClick={() => {
          setShowImport(false);
          setImportFile(undefined);
          setSaveError("");
        }}>Cancel</button>
      </div>
    </form>}
    {manage && <form aria-label={presetActionLabels[manage.action]} onSubmit={(event) => {
      event.preventDefault();
      void savePresetAction();
    }}>
      <p>{presetActionLabels[manage.action]} <strong>{manage.name}</strong>{manage.action === "delete" ? " for this team?" : ""}</p>
      {manage.action !== "delete" && <label>New preset name <input aria-label="New preset name" required maxLength={60}
        disabled={busy} value={manage.newName} onChange={(event) => setManage({ ...manage, newName: event.target.value })} /></label>}
      <div className="dashboard-toolbar">
        <button type="submit" disabled={busy || (manage.action !== "delete" && !manage.newName.trim())}>
          {manage.action === "delete" ? "Confirm deletion" : presetActionLabels[manage.action]}</button>
        <button type="button" disabled={busy} onClick={() => { setManage(undefined); setSaveError(""); }}>Cancel</button>
      </div>
    </form>}
    {team && catalogError && <p role="alert">{catalogError}</p>}
    {!draft && saveError && <p role="alert">{saveError}</p>}
    {saved && <p role="status">{saved}</p>}
    {draft && data && <div className="record-layout studio-layout layout-designer">
      <div className="widget-preview"><h2>Layout preview</h2>
        <DashboardResults coverage={()=>{closeEditor();setView("Coverage");}} data={data} widgets={draft.widgets}/>
      </div>
      <RecordPane title="Dashboard settings" back="← Dashboard" close={()=>{if(!busy)closeEditor();}}>
      <form className="dashboard-editor" aria-label="Customize dashboard" onSubmit={(event) => {
      event.preventDefault();
      void save(false);
    }}>
      <fieldset disabled={busy}>
        <legend>{team ? "Team preset layout" : "Workspace layout"}</legend>
        {team ? <label>Preset name <input aria-label="Preset name" required maxLength={60} value={presetName}
          onChange={(event) => setPresetName(event.target.value)} /></label>
          : <p className="muted">Changes apply to everyone who can view this workspace dashboard.</p>}
        <label>Default dashboard period <select aria-label="Default dashboard period" value={draft.default_range}
          onChange={(event) => setDraft({ ...draft, default_range: event.target.value as DashboardRange })}>
          <option value="24h">Last 24 hours</option>
          <option value="7d">Last 7 days</option>
        </select></label>
        <ol className="dashboard-widget-editor">
          {draft.widgets.map((widget, index) => <li key={widget.id}>
            <label><input type="checkbox" checked={widget.visible}
              onChange={(event) => changeWidget(index, { visible: event.target.checked })} />
              {dashboardWidgetLabels[widget.id]}</label>
            <label className="dashboard-width">Width
              <select aria-label={dashboardWidgetLabels[widget.id] + " width"} value={widget.width}
                onChange={(event) => changeWidget(index, { width: event.target.value as DashboardWidget["width"] })}>
                <option value="half">Half</option><option value="full">Full</option>
              </select>
            </label>
            <div className="dashboard-move">
              <button type="button" disabled={index === 0} aria-label={"Move " + dashboardWidgetLabels[widget.id] + " up"}
                onClick={() => moveWidget(index, -1)}>↑</button>
              <button type="button" disabled={index === draft.widgets.length - 1} aria-label={"Move " + dashboardWidgetLabels[widget.id] + " down"}
                onClick={() => moveWidget(index, 1)}>↓</button>
            </div>
          </li>)}
        </ol>
        {!draft.widgets.some((widget) => widget.visible) && <p role="status">Keep at least one widget visible.</p>}
        <div className="dashboard-toolbar">
          <button className="primary" disabled={!draft.widgets.some((widget) => widget.visible) || (!!team && !presetName.trim())}>{team ? "Save team preset" : "Save layout"}</button>
          <button type="button" onClick={closeEditor}>Cancel</button>
          {!team && <button type="button" onClick={() => void save(true)}>Restore default layout</button>}
        </div>
      </fieldset>
      {saveError && <div>
        <p role="alert">{saveError}</p>
        <button type="button" disabled={busy} onClick={() => { closeEditor(); setReload((count) => count + 1); }}>Reload saved layout</button>
      </div>}
    </form></RecordPane></div>}
    {!data && <p role={error ? "alert" : "status"}>{error || "Loading dashboards…"}</p>}
    {login && <a href={login}>Sign in again</a>}
    {!draft && view === "Overview" && actions.caseAccess &&
      <Workload data={actions.summary} error={actions.workloadError} open={actions.openLens} active={undefined}/>}
    {!draft && data && view === "Sources" &&
      <SourceDashboard data={data} base={base} refresh={refresh} actions={actions} widgets={selected?.layout.widgets ?? data.layout.widgets}/>}
    {!draft && data && view === "Coverage" && <div className="dashboard-widget"><AttackCoverage data={data}/></div>}
    {!draft && view === "Overview" && <CommandCenter base={base} refresh={refresh} actions={actions} data={data} widgets={selected?.layout.widgets ?? data?.layout.widgets ?? []}/>}
    {data && !draft && view === "Analytics" && <DashboardResults coverage={() => setView("Coverage")} data={data} widgets={selected?.layout.widgets ?? data.layout.widgets} />}
  </section>;
}

function dashboardDuration(seconds: number | null) {
  if (seconds === null) return "No samples";
  if (seconds < 60) return seconds.toFixed(1) + " s";
  if (seconds < 3600) return (seconds / 60).toFixed(1) + " min";
  if (seconds < 86400) return (seconds / 3600).toFixed(1) + " h";
  return (seconds / 86400).toFixed(1) + " d";
}

function DashboardResults({ data, widgets, coverage }: { coverage:()=>void; data: DashboardData; widgets: DashboardWidget[] }) {
  const { buckets } = data;
  const total = (key: "ingested" | "replayed" | "alerts" | "critical" | "high") =>
    buckets.reduce((sum, bucket) => sum + bucket[key], 0);
  const count = new Intl.NumberFormat();

  const panels: Record<DashboardWidget["id"], () => ReactNode> = {
    ingestion: () => <section aria-labelledby="ingestion-dashboard">
      <h2 id="ingestion-dashboard">Ingestion</h2>
      {data.ingestion_limited && <p role="status">Showing the newest {count.format(data.sample_limit)} records. Earlier values may be incomplete.</p>}
      <dl className="dashboard-totals">
        <div><dt>Live events</dt><dd>{count.format(total("ingested"))}</dd></div>
        <div><dt>Replayed events</dt><dd>{count.format(total("replayed"))}</dd></div>
      </dl>
      <DashboardBars buckets={buckets} field="ingested" label="Live event volume" />
    </section>,
    detection: () => <section aria-labelledby="detection-dashboard">
      <h2 id="detection-dashboard">Detection</h2>
      {data.detection_limited && <p role="status">Showing the newest {count.format(data.sample_limit)} alerts. Earlier values may be incomplete.</p>}
      <dl className="dashboard-totals">
        <div><dt>Alerts</dt><dd>{count.format(total("alerts"))}</dd></div>
        <div><dt>Critical and high</dt><dd>{count.format(total("critical") + total("high"))}</dd></div>
      </dl>
      <DashboardBars buckets={buckets} field="alerts" label="Alert volume" />

      <details className="dashboard-detail">
        <summary>Detection and resolution times</summary>
        <dl className="dashboard-totals">
          <div><dt>Mean time to detect</dt><dd>{dashboardDuration(data.lifecycle.mean_detection_seconds)}</dd>
            <span className="muted">{count.format(data.lifecycle.detection_samples)} sampled alerts</span></div>
          <div><dt>Mean time to case disposition</dt><dd>{dashboardDuration(data.lifecycle.mean_resolution_seconds)}</dd>
            <span className="muted">{count.format(data.lifecycle.resolution_samples)} resolved cases</span></div>
        </dl>
        <p>Detection measures event time to alert. Disposition measures the case’s opening alert to its current resolution. Both use alerts in the selected period and exclude replayed events.</p>
      </details>
    </section>,
    "rule-activity": () => <details className="dashboard-detail">
        <summary>Rule activity by source</summary>
        {data.rule_activity_limited && <p>Showing the 100 most active rule and source combinations.</p>}
        {data.rule_activity.length === 0 ? <p>No rules generated alerts in this period.</p> :
          <div className="dashboard-scroll" tabIndex={0} role="region" aria-label="Rule activity by source">
            <table>
              <thead><tr><th scope="col">Rule</th><th scope="col">Version</th><th scope="col">Source</th>
                <th scope="col">Alerts</th><th scope="col">Last alert</th></tr></thead>
              <tbody>{data.rule_activity.map((row) => <tr key={row.rule_id + ":" + row.version + ":" + row.source}>
                <th scope="row">{row.title}</th><td>{row.version}</td><td>{row.source}</td>
                <td>{count.format(row.alerts)}</td><td>{formatDate(row.last_alert_at)}</td>
              </tr>)}</tbody>
            </table>
          </div>}
    </details>,
    "attack-coverage": () => <section>
      <h2>MITRE ATT&CK® coverage</h2>
      <p>{data.attack_coverage.length} of {data.attack_catalog_size} techniques and sub-techniques mapped</p>
      <progress aria-label="Mapped techniques" value={data.attack_coverage.length} max={Math.max(1,data.attack_catalog_size)}/>
      <button type="button" onClick={coverage}>Explore coverage →</button>
    </section>,
    "bucket-details": () => <details className="dashboard-detail">
      <summary>Bucket counts and delays</summary>
      <p>Ingestion lag measures event time to receipt. Detection delay measures receipt to alert creation.</p>
      <DelayPlots buckets={buckets}/>
      <div className="dashboard-scroll" tabIndex={0} role="region" aria-label="Dashboard table">
        <table>
          <thead><tr>
            <th scope="col">Bucket (UTC)</th><th scope="col">Live</th><th scope="col">Replayed</th>
            <th scope="col">Mean lag</th><th scope="col">Alerts</th><th scope="col">Critical</th>
            <th scope="col">High</th><th scope="col">Medium</th><th scope="col">Low</th><th scope="col">Mean detection delay</th>
          </tr></thead>
          <tbody>{buckets.map((bucket) => <tr key={bucket.starts_at}>
            <th scope="row">{bucket.starts_at.slice(0, 16).replace("T", " ")}</th>
            <td>{bucket.ingested}</td><td>{bucket.replayed}</td>
            <td>{bucket.ingestion_lag_seconds === undefined ? "—" : bucket.ingestion_lag_seconds.toFixed(1) + " s"}</td>
            <td>{bucket.alerts}</td><td>{bucket.critical}</td><td>{bucket.high}</td><td>{bucket.medium}</td><td>{bucket.low}</td>
            <td>{bucket.detection_delay_seconds === undefined ? "—" : bucket.detection_delay_seconds.toFixed(1) + " s"}</td>
          </tr>)}</tbody>
        </table>
      </div>
    </details>,
  };
  return <div className="dashboards" aria-label="Dashboard widgets">
    <div className="dashboard-heading">
      <p>As of {formatDate(data.as_of)} · UTC buckets · Current bucket is partial</p>
    </div>
    {widgets.filter((widget) => widget.visible).map((widget) => <div key={widget.id}
      className={"dashboard-widget dashboard-widget-" + widget.width} data-widget={widget.id}>
      {panels[widget.id]()}
    </div>)}
  </div>;
}

function AttackCoverage({ data }: { data: DashboardData }) {
  const [selected, setSelected] = useState("");
  const [filter, setFilter] = useState("all");
  const mapped = new Map(data.attack_coverage.map((item) => [item.id, item.active_rules]));
  const tactics = data.attack_matrix.tactics.map((tactic) => {
    const techniques = data.attack_matrix.techniques.filter((technique) => technique.tactics.includes(tactic.id));
    return { ...tactic, techniques, covered: techniques.filter((technique) => mapped.has(technique.id)).length };
  });
  const tactic = tactics.find((item) => item.id === selected) ?? tactics.find((item) => item.covered > 0) ?? tactics[0];
  const heatmap=useRef<HTMLDivElement>(null);
  useLayoutEffect(()=>{
    const list=heatmap.current;
    const active=list?.querySelector<HTMLElement>("[aria-pressed=true]");
    if(!list || !active)return;
    const bounds=list.getBoundingClientRect(), item=active.getBoundingClientRect();
    if(item.left<bounds.left || item.right>bounds.right)list.scrollLeft+=item.left-bounds.left-4;
    if(item.top<bounds.top || item.bottom>bounds.bottom)list.scrollTop+=item.top-bounds.top-4;
  },[tactic?.id]);
  if (!tactic) return null;

  const visible = tactic.techniques.filter(({ id }) =>
    filter === "all" || mapped.has(id) === (filter === "mapped"));
  return <section className="attack-coverage" aria-labelledby="attack-dashboard">
    <h2 id="attack-dashboard">MITRE ATT&CK® coverage</h2>
    <p>{data.attack_coverage.length} of {data.attack_catalog_size} Enterprise techniques and sub-techniques mapped by active rules.
      Each square represents one technique. Highlighted squares have an active rule.</p>
    <div className="matrix-explorer">
    <div ref={heatmap} className="attack-heatmap" role="group" aria-label="Tactic coverage heatmap">
      {tactics.map((item) => {
        const ratio = item.covered / Math.max(1, item.techniques.length);
        const level = ratio === 0 ? 0 : Math.ceil(ratio * 4);
        return <button type="button" key={item.id} data-coverage={level} aria-pressed={item.id === tactic.id}
          aria-controls="attack-techniques" onClick={() => setSelected(item.id)}>
          <strong>{item.name}</strong>
          <svg aria-hidden="true" viewBox="0 0 144 20" preserveAspectRatio="xMinYMid meet">
            {item.techniques.map((technique,i)=>{
              const cols=Math.max(1,Math.ceil(item.techniques.length/4));
              const step=Math.min(6,144/cols);
              return <rect key={technique.id} x={i%cols*step} y={Math.floor(i/cols)*5} width={step*.8} height="4" rx=".6"
                fill={mapped.has(technique.id)?"var(--series-events)":"var(--line-strong)"}/>;
            })}
          </svg>
          <span>{item.covered} / {item.techniques.length} mapped</span>
        </button>;
      })}
    </div>
    <section id="attack-techniques" aria-labelledby="attack-tactic">
      <div className="attack-tactic-heading">
        <h3 id="attack-tactic">{tactic.name} techniques</h3>
        <div><label htmlFor="attack-coverage-filter">Technique coverage </label><select id="attack-coverage-filter" value={filter} onChange={(event) => setFilter(event.target.value)}>
          <option value="all">All techniques</option>
          <option value="mapped">Mapped</option>
          <option value="uncovered">Uncovered</option>
        </select></div>
      </div>
      {visible.length === 0 ? <p>No techniques match this filter.</p> :
        <div className="dashboard-scroll attack-techniques" tabIndex={0} role="region" aria-label="ATT&CK techniques">
          <table>
            <thead><tr><th scope="col">Technique ID</th><th scope="col">Name</th><th scope="col">Coverage</th></tr></thead>
            <tbody key={tactic.id}>{visible.map((technique) => {
              const rules = mapped.get(technique.id);
              return <tr key={technique.id}>
                <th scope="row"><AttackTechniqueLink id={technique.id} /></th>
                <td>{technique.name}</td>
                <td>{rules?.length ? <details>
                  <summary aria-label={technique.id + " active rules"}>{rules.length} active {rules.length === 1 ? "rule" : "rules"}</summary>
                  <ul>{rules.map((rule) => <li key={rule.origin + ":" + rule.id + ":" + rule.version}>
                    <strong>{rule.title}</strong>
                    <span>v{rule.version} · {rule.severity} · {rule.origin === "repository" ? "Repository" : "Workspace"}
                      {rule.source && " · " + rule.source}</span>
                  </li>)}</ul>
                </details> : <span className="muted">Uncovered</span>}</td>
              </tr>;
            })}</tbody>
          </table>
        </div>}
    </section>
    </div>
  </section>;
}

function DashboardBars({ buckets, field, label }: {
  buckets: DashboardBucket[]; field: "ingested" | "alerts"; label: string;
}) {
  const max = Math.max(1, ...buckets.map((bucket) => bucket[field]));
  const peak = Math.max(0, ...buckets.map((bucket) => bucket[field]));
  const [stamp, setStamp] = useState("");
  const selected = buckets.find(b=>b.starts_at===stamp);
  const first = buckets[0]?.starts_at.slice(5, 16).replace("T", " ") ?? "";
  const last = buckets.at(-1)?.starts_at.slice(5, 16).replace("T", " ") ?? "";
  const shape=field==="ingested" ? trendPath(buckets.map(b=>b.ingested),max) : "";
  return <figure className={"dashboard-figure dashboard-" + field}>
    <figcaption>{label}</figcaption>
    <div className="dashboard-bars">
      {field==="ingested" && buckets.length>0 && <svg viewBox="0 0 1000 100" preserveAspectRatio="none" aria-hidden="true">
        <path d={shape+" L"+(1000-500/buckets.length)+" 100 L"+500/buckets.length+" 100 Z"} fill="var(--series-events)" opacity=".14"/>
        <path d={shape} stroke="var(--series-events)" fill="none" strokeWidth="2" vectorEffect="non-scaling-stroke"/>
      </svg>}
      {buckets.map((bucket) => <button key={bucket.starts_at} className="dashboard-track"
        aria-label={label+" · "+bucket.starts_at+" · "+bucket[field]} aria-pressed={selected===bucket}
        onClick={()=>setStamp(selected===bucket?"":bucket.starts_at)}
        title={bucket.starts_at.slice(0, 16).replace("T", " ") + " UTC · " + bucket[field]}>
        {field==="ingested" ? <i className="volume-dot" style={{bottom:bucket.ingested/max*100+"%"}}/> :
          severityLevels.map(level=><i key={level} className="severity-column" style={{height:bucket[level]/max*100+"%",background:"var(--sev-"+level+")"}}/>)}
      </button>)}
    </div>
    {field==="alerts" && <div className="column-key"><small>{selected?"Selected interval":"Period total"}</small>{severityLevels.map(level=><span key={level}>
      <i style={{background:"var(--sev-"+level+")"}}/>{level} <b>{selected ? selected[level] : buckets.reduce((n,b)=>n+b[level],0)}</b>
    </span>)}</div>}
    {selected && <small aria-live="polite">{selected.starts_at.slice(0,16).replace("T"," ")} UTC · {selected[field].toLocaleString()} {field==="alerts"?"alerts":"live events"}</small>}
    <div className="dashboard-axis" aria-hidden="true">
      <span>{first} UTC</span>
      <span>{peak.toLocaleString()} peak</span>
      <span>{last} UTC</span>
    </div>
  </figure>;
}

type OperationsStatus = {
  fleet?:{total:number; recent:number; waiting:number; stale:number; errors:number; retrying:number};
  checked_at: string;
  pending: number;
  missing_sources: number;
  capacity: number;
  oldest_pending_at?: string;
  sources: {
    source: string;
    status: "waiting" | "recent" | "stale";
    stale_after_minutes: number;
    last_received_at?: string;
    ingestion_lag_seconds?: number;
    missing_since?: string;
    run_state?: "healthy" | "retrying" | "error";
    error_code?: string;
    attempt?: number;
    reported_at?: string;
    last_success_at?: string;
  }[];
  next?: string;
};

const sourceStatus = { waiting: "Waiting for events", recent: "Recent", stale: "Stale" };
const connectorStates = { healthy: "Poll succeeded", retrying: "Retrying", error: "Poll failed" };
const connectorErrors: Record<string, string> = {
  misp_access: "MISP key or permissions need attention",
  misp_throttled: "MISP rate limit reached",
  misp_unavailable: "MISP is temporarily unavailable",
  misp_response: "MISP returned an invalid or inconsistent page",
  misp_limit: "MISP tag exceeds the snapshot limit",
  qradar_access: "IBM QRadar offense read permissions or credentials need attention",
  qradar_response: "IBM QRadar returned an unexpected offense response",
  qradar_unavailable: "IBM QRadar is temporarily unavailable",
  qradar_throttled: "IBM QRadar rate limit reached",
  qradar_scope: "IBM QRadar console or offense domain differs from the configured scope",
  vision_one_access: "Trend Micro Vision One read permissions or credentials need attention",
  vision_one_response: "Trend Micro Vision One returned an unexpected response",
  vision_one_unavailable: "Trend Micro Vision One is temporarily unavailable",
  vision_one_throttled: "Trend Micro Vision One rate limit reached",
  vision_one_scope: "Trend Micro Vision One returned a mismatched business or pagination link",
  servicenow_sir_access: "ServiceNow SIR read permissions or OAuth credentials need attention",
  servicenow_sir_response: "ServiceNow SIR returned an incomplete or unexpected incident response",
  servicenow_sir_unavailable: "ServiceNow SIR is temporarily unavailable",
  servicenow_sir_throttled: "ServiceNow SIR rate limit reached",
  servicenow_sir_scope: "ServiceNow SIR returned an incident outside the configured domain",
  qradar_soar_access: "IBM QRadar SOAR incident read permissions or credentials need attention",
  qradar_soar_response: "IBM QRadar SOAR returned an unexpected incident response",
  qradar_soar_unavailable: "IBM QRadar SOAR is temporarily unavailable",
  qradar_soar_throttled: "IBM QRadar SOAR rate limit reached",
  qradar_soar_scope: "IBM QRadar SOAR returned an incident outside the configured organization",
  splunk_soar_access: "Splunk SOAR case read permissions or credentials need attention",
  splunk_soar_response: "Splunk SOAR returned an unexpected or incomplete container response",
  splunk_soar_unavailable: "Splunk SOAR is temporarily unavailable",
  splunk_soar_throttled: "Splunk SOAR rate limit reached",
  splunk_soar_scope: "Splunk SOAR returned a container outside the configured tenant or case type",
  cortex_xsoar_access: "Cortex XSOAR incident read permissions or credentials need attention",
  cortex_xsoar_response: "Cortex XSOAR returned an unexpected or incomplete incident response",
  cortex_xsoar_unavailable: "Cortex XSOAR is temporarily unavailable",
  cortex_xsoar_throttled: "Cortex XSOAR rate limit reached",
  cortex_xsoar_scope: "Cortex XSOAR returned an incident outside the configured account",
  cortex_xdr_access: "Cortex XDR issue read permissions or credentials need attention",
  cortex_xdr_response: "Cortex XDR returned an unexpected or incomplete issue response",
  cortex_xdr_unavailable: "Cortex XDR is temporarily unavailable",
  cortex_xdr_throttled: "Cortex XDR rate limit reached",
  sentinelone_access: "SentinelOne read permissions or credentials need attention",
  sentinelone_response: "SentinelOne returned an unexpected detection response",
  sentinelone_unavailable: "SentinelOne is temporarily unavailable",
  sentinelone_throttled: "SentinelOne rate limit reached",
  sentinelone_scope: "SentinelOne returned a detection outside the configured account or site",
  falcon_access: "CrowdStrike Falcon Alerts read permissions or credentials need attention",
  falcon_response: "CrowdStrike Falcon returned an unexpected alert response",
  falcon_unavailable: "CrowdStrike Falcon is temporarily unavailable",
  falcon_throttled: "CrowdStrike Falcon rate limit reached",
  falcon_scope: "CrowdStrike Falcon returned an alert outside the configured customer",
  sentinel_alert_response: "Microsoft Sentinel returned an incomplete or unexpected alert query response",
  sentinel_access: "Microsoft Sentinel reader permissions or credentials need attention",
  sentinel_response: "Microsoft Sentinel returned an unexpected incident response",
  sentinel_unavailable: "Microsoft Sentinel is temporarily unavailable",
  sentinel_throttled: "Microsoft Sentinel rate limit reached",
  sentinel_scope: "Microsoft Sentinel returned data outside the configured Azure workspace",
  siem_access: "SIEM credentials or search permissions need attention",
  siem_response: "SIEM returned an unsupported, incomplete, or oversized result",
  siem_unavailable: "SIEM provider temporarily unavailable",
  okta_access: "Okta System Log permissions or API token need attention",
  okta_response: "Okta returned an unexpected System Log response",
  okta_unavailable: "Okta System Log is temporarily unavailable",
  okta_throttled: "Okta System Log rate limit reached",
  gws_access: "Google Workspace delegated permissions need attention",
  gws_response: "Google Workspace returned an unexpected audit response",
  gws_unavailable: "Google Workspace audit API is temporarily unavailable",
  gws_throttled: "Google Workspace audit API rate limit reached",
  gws_scope: "Google Workspace audit record did not match the configured customer or application",
  m365_access: "Microsoft 365 audit app permissions or subscription need attention",
  m365_response: "Microsoft 365 returned an unexpected audit response",
  m365_unavailable: "Microsoft 365 audit feed is unavailable",
  m365_throttled: "Microsoft 365 audit feed rate limit reached",
  m365_tenant: "Microsoft 365 audit record did not match the configured tenant",
  entra_access: "Entra application credentials, permission, or consent need attention",
  entra_throttled: "Microsoft Graph rate limit reached; the next scheduled poll will retry",
  entra_unavailable: "Microsoft Graph is temporarily unavailable",
  entra_response: "Microsoft Graph returned an unexpected sign-in response",
  defender_unavailable: "Microsoft Graph request unavailable",
  defender_throttled: "Microsoft Graph rate limit reached",
  defender_access: "Defender application credentials or permissions need attention",
  defender_response: "Unexpected Defender response",
  defender_tenant: "Unexpected Defender provider or tenant",
  aws_unavailable: "AWS request unavailable",
  aws_throttled: "AWS rate limit reached",
  aws_access: "AWS credentials, account, or permissions need attention",
  aws_response: "Unexpected AWS response or collection limit reached",
  intake_unavailable: "Omnitrix intake unavailable",
  intake_rejected: "Omnitrix rejected an intake request or record",
  checkpoint: "Connector checkpoint needs attention",
};


function ModuleViews({label,options,active,change}: {
  label:string; options:string[]; active:string; change:(view:string)=>void;
}) {
  return <div className="module-views" role="group" aria-label={label}>
    {options.map(option => <button type="button" key={option} aria-pressed={active===option} onClick={() => change(option)}>{option}</button>)}
  </div>;
}

type TimingBucket = {
  start:string; end:string; events:number; limited:boolean; pending:number; ahead:number; replayed:number; alerts:number;
  ingest_seconds:number|null; process_seconds:number|null; alert_seconds:number|null;
};
type TimingReport = { buckets:TimingBucket[]; target_seconds:number; limit:number };
const timingMetrics = {
  ingest_seconds:"Ingestion lag", process_seconds:"Detection processing", alert_seconds:"First high or critical alert"
};
type TimingMetric = keyof typeof timingMetrics;
function durationLabel(value:number|null) {
  if(value===null) return "No sample";
  if(value<1) return value>0 && value<0.001 ? "<1 ms" : Math.round(value*1000)+" ms";
  if(value<60) return value.toFixed(2)+" s";
  return value<3600 ? (value/60).toFixed(1)+" min" : (value/3600).toFixed(1)+" h";
}

function PipelineChart({path,refresh,metric}:{path:string;refresh:number;metric:TimingMetric}) {
  const {data,error}=useRecord<TimingReport>(path,refresh);
  const [chosen,choose]=useState<number>();
  if(error || !data) return <p role={error?"alert":"status"}>{error || "Loading pipeline measurements…"}</p>;
  const {buckets,target_seconds:target}=data;
  const latest=buckets.map(b=>b[metric]!==null).lastIndexOf(true);
  const index=chosen ?? (latest<0 ? buckets.length-1 : latest);
  const current=buckets[index];
  const first=buckets[0], last=buckets[buckets.length-1];
  if(!current || !first || !last) return <p role="status">No performance periods available.</p>;
  const max=Math.max(0.001,...buckets.map(b=>b[metric]??0));
  const breached=buckets.filter(b=>b.alert_seconds!==null && b.alert_seconds>=target).length;
  const measured=buckets.filter(b=>b.alert_seconds!==null).length;
  const label=(b:TimingBucket)=>formatDate(b.start)+" – "+formatDate(b.end);
  const metricLabel=(b:TimingBucket)=>label(b)+" · "+durationLabel(b[metric])+(b.limited?" · Sampled":"");
  return <>
    <div className="pipeline-heading">
      <h3>{timingMetrics[metric]} · p95</h3>
      <span>{measured ? breached+" of "+measured+" measured periods missed the alert target" : "No qualifying alert measurements"} · Target under {target} s</span>
    </div>
    <p className="muted">{metric==="ingest_seconds" ? "Event time to receipt. Replays and ahead-of-clock events are excluded." :
      metric==="process_seconds" ? "Receipt to completion of initial detection processing. Pending events are excluded." :
      "Receipt to the first high or critical alert per event. Only events with qualifying alerts are measured."}</p>
    <div className="pipeline-plot" role="group" aria-label="Select a measurement period">
      {buckets.map((b,i)=>{
        const value=b[metric];
        return <button key={i} aria-label={metricLabel(b)} title={metricLabel(b)} aria-pressed={index===i}
          data-missed={metric==="alert_seconds" && value!==null && value>=target}
          onClick={()=>choose(i)}>
          {value!==null && <span style={{height:Math.max(3,value/max*100)+"%"}}/>}
        </button>;
      })}
    </div>
    <div className="pipeline-axis"><span>{formatDate(first.start)}</span><span>{formatDate(last.end)}</span></div>
    <section aria-label="Period breakdown" aria-live="polite" className="pipeline-period">
      <strong>{label(current)}</strong>
      <p>{current.events} events {current.limited ? "sampled · latest "+data.limit+" only" : "in period"} · {current.pending} pending · {current.alerts} with qualifying alerts</p>
      <dl>{(Object.keys(timingMetrics) as TimingMetric[]).map(k=><div key={k}><dt>{timingMetrics[k]} · p95</dt><dd>{durationLabel(current[k])}</dd></div>)}</dl>
      <small>{current.replayed} replays · {current.ahead} ahead of server clock</small>
    </section>
    <p className="muted">Select a period to inspect it. Each period uses up to its latest {data.limit} retained events. Empty bars have no measurement.
      {buckets.some(b=>b.limited) && " At least one period was sampled."}</p>
  </>;
}

function PipelinePanel({base,refresh,source,clear}:{base:string;refresh:number;source:string;clear:()=>void}) {
  const [range,setRange]=useState("24h");
  const [metric,setMetric]=useState<TimingMetric>("ingest_seconds");
  const path=base+"/operations/performance?"+new URLSearchParams({range,source});
  return <section className="pipeline-panel" aria-label="Pipeline performance">
    <div className="pipeline-heading">
      <h2>{source||"All sources"}</h2>
      {source && <button onClick={clear}>Show all sources</button>}
      <label>Window<select value={range} onChange={e=>setRange(e.target.value)}>
        <option value="24h">24 hours · hourly</option><option value="7d">7 days · daily</option>
      </select></label>
      <label>Measurement<select value={metric} onChange={e=>setMetric(e.target.value as TimingMetric)}>
        {Object.entries(timingMetrics).map(([key,label])=><option value={key} key={key}>{label}</option>)}
      </select></label>
    </div>
    <PipelineChart key={path} {...{path,refresh,metric}}/>
  </section>;
}

type LiveSource=OperationsStatus["sources"][number] & {provider:string};
type LiveInventory={checked_at:string;fleet:NonNullable<OperationsStatus["fleet"]>;sources:LiveSource[];next?:string};

function Connections({base,membership,refresh,hunt,selectFeed}:{selectFeed:(feed:string)=>void;base:string;membership:Membership;refresh:number;hunt:(source:string)=>void}){
  const origin=useRecordOrigin();
  const admin=membership.scopes.includes("tenant:setup");
  const views=["Event sources","MISP feeds",...(membership.scopes.includes("assets:read")?["Tenable"]:[])];
  const [view,setView]=useConsoleView<string>("connectors","Event sources",views);
  const [manage,setManage]=useState(false);
  const inventory=useState("");
  const [version,bump]=useState(0);
  const [search,setSearch]=useState("");
  const [query,apply]=useState("");
  const [state,filter]=useState("");
  const [after,page]=useState("");
  const [live,toggle]=useState(true);
  const path=base+"/connectors?"+new URLSearchParams({q:query,state,after});
  const config=useRecord<SetupState>(manage&&admin?base+"/setup":"",version+refresh);
  useEffect(()=>{
    if(!live||manage||view==="Tenable")return;
    const check=()=>{if(!document.hidden)bump(v=>v+1);};
    const timer=window.setInterval(check,15000);
    document.addEventListener("visibilitychange",check);
    return ()=>{window.clearInterval(timer);document.removeEventListener("visibilitychange",check);};
  },[live,manage,view]);
  const manager=manage&&admin?<RecordPane title="Connector management" back="← Live connections" close={()=>{setManage(false);page("");origin.restore();}}><div className="panel notice settings">
    {config.error?<p role="alert">{config.error}</p>:config.data?
      <SetupConnectors inventory={inventory} path={base+"/setup"} tenant={membership.tenant} connectors={config.data.connectors} changed={()=>bump(v=>v+1)}/>:
      <p role="status">Loading configuration…</p>}
  </div></RecordPane>:null;
  return <div className="record-layout studio-layout connector-studio"><div className="connections">
    <div className="resource-head">
      <h2>Live connections</h2>
      {!manage&&view!=="Tenable"&&<button aria-pressed={live} onClick={()=>{toggle(!live);bump(v=>v+1);}}>{live?"Pause updates":"Resume updates"}</button>}
      {admin&&<button className="primary" aria-expanded={manage} onClick={e=>{origin.remember(e.currentTarget);setManage(!manage);}}>{manage?"Close management":"Manage connectors"}</button>}
    </div>
    <ModuleViews label="Connector type" options={views} active={view} change={next=>{setView(next);setManage(false);}}/>
    {view==="MISP feeds"?<div className="panel notice"><MISPFeedList base={base} refresh={version+refresh} selectFeed={selectFeed} standalone/></div>:
      view==="Tenable"?<div className="finding-space"><TenablePanel base={base} manage={admin} refresh={refresh}/></div>:<>
    <form className="connection-filters" onSubmit={e=>{e.preventDefault();apply(search.trim());page("");}}>
      <label>Source or provider<input type="search" maxLength={120} value={search} onChange={e=>setSearch(e.target.value)} placeholder="Search all event sources"/></label>
      <label>Connection status<select value={state} onChange={e=>{filter(e.target.value);page("");}}>
        <option value="">All statuses</option><option value="attention">Needs attention</option>
        <option value="recent">Recent events</option><option value="waiting">Waiting for events</option>
        <option value="stale">Stale</option><option value="retrying">Retrying</option><option value="error">Poll failed</option>
      </select></label>
      <button>Search</button>
      {(search||state||query)&&<button type="button" onClick={()=>{filter("");setSearch("");apply("");page("");}}>Reset</button>}
    </form>
    <ConnectionList key={path+String(manage)} inspect={manage?inventory[1]:undefined} path={path} base={base} refresh={refresh+version} live={live&&!manage} after={after} page={page}
      hunt={membership.scopes.includes("events:read")?hunt:undefined}/></>}
  </div>{manager}</div>;
}

function ConnectionList({base,path,refresh,live,after,page,hunt,inspect}:{
  inspect?:(value:string)=>void;
  base:string;path:string;refresh:number;live:boolean;after:string;page:(key:string)=>void;hunt?:(source:string)=>void;
}){
  const {data,error}=useRecord<LiveInventory>(path,refresh);
  const [selected,select]=useState("");
  const origin=useRecordOrigin();
  const source=data?.sources.find(item=>item.source===selected);
  if(error)return <p role="alert">{error}</p>;
  if(!data)return <p role="status">Checking connections…</p>;
  const fleet=data.fleet;
  return <>
    <div className="connection-totals">
      {([["Event sources",fleet.total],["Recent events",fleet.recent],["Waiting",fleet.waiting],["Stale",fleet.stale],["Poll failures",fleet.errors],["Retrying",fleet.retrying]] as const).map(([name,n])=>
        <div key={name}><span>{name}</span><strong>{n}</strong></div>)}
    </div>
    <p className="muted">{live?"Updates every 15 seconds":"Updates paused"} · Checked {formatDate(data.checked_at)} · Totals cover all configured event sources.</p>
    <div className="record-layout connection-list">
      <section className="panel" aria-label="Event connections">
        {data.sources.length===0&&<p className="notice">{fleet.total?"No sources match this view.":"No active event collectors configured."}</p>}
        {data.sources.map(item=><button className="connection-row" key={item.source} aria-pressed={selected===item.source}
          onClick={e=>{if(inspect){inspect(item.source);return;}origin.remember(e.currentTarget);select(item.source);}}>
          <span><strong>{item.source}</strong><small>{item.provider}</small></span>
          <span><span className={"source-state "+item.status}>{item.status==="recent"?"Recent events":sourceStatus[item.status]}</span>
            <small>{item.last_received_at?"Last event · "+formatDate(item.last_received_at):"No receipt yet"}</small></span>
          <span data-poll={item.run_state}>{item.run_state?connectorStates[item.run_state]:"No poll report"}
            <small>{item.ingestion_lag_seconds!=null?Math.round(item.ingestion_lag_seconds)+" s lag":"Lag unavailable"}</small></span>
          <span aria-hidden="true">›</span>
        </button>)}
        {after&&<button onClick={()=>page("")}>First page</button>}
        {data.next&&<button onClick={()=>page(data.next!)}>Next page</button>}
      </section>
      {source&&<RecordPane key={source.source} title="Connection details" back="← Connections" close={()=>{select("");origin.restore();}}>
        <div className="notice">
          <h2>{source.source}</h2><p>{source.provider}</p>
          {source.missing_since&&<p role="status">Missing data since {formatDate(source.missing_since)}</p>}
          {source.error_code&&<p role="status">{connectorErrors[source.error_code]??"Provider reported a problem."}</p>}
          <dl>
            <dt>Last event</dt><dd>{source.last_received_at?formatDate(source.last_received_at):"Waiting for first event"}</dd>
            <dt>Stale after</dt><dd>{source.stale_after_minutes} min</dd>
            <dt>Latest poll</dt><dd>{source.run_state?connectorStates[source.run_state]:"No poll report"} {source.reported_at&&formatDate(source.reported_at)}</dd>
            <dt>Last successful poll</dt><dd>{source.last_success_at?formatDate(source.last_success_at):"None reported"}</dd>
            {source.attempt!=null&&<><dt>Attempt</dt><dd>{source.attempt}</dd></>}
          </dl>
          {hunt&&<button onClick={()=>hunt(source.source)}>Search events</button>}
          <h3>Health history</h3>
          <ConnectorHistory path={base+"/operations/health-history?source="+encodeURIComponent(source.source)} refresh={refresh}/>
        </div>
      </RecordPane>}
    </div>
  </>;
}

type LoadSource={source:string;expected:number;stored:number;alerts:number;duplicates:number;missing:number;pending:number;mismatches:number;lag:number|null};
type LoadSnapshot={battery?:number|null;workflow?:Record<string,string>;intakeTime?:number;resourceTime?:number;started:number;protected:boolean;resourceGaps:number;updated:number;status:string;rates:(number|null)[];gaps:number;accepted:number;retries:number;end:number;sources:LoadSource[];cpu:number;memory:number;disk:number;rss:number;pending:number;behavior:number;errors:boolean;reconciled:boolean};

function LivePipeline({base}:{base:string}){
  const [tick,update]=useState(0);
  useEffect(()=>{
    const refresh=()=>{if(!document.hidden)update(v=>v+1);};
    const timer=setInterval(refresh,15000);
    document.addEventListener("visibilitychange",refresh);
    return ()=>{clearInterval(timer);document.removeEventListener("visibilitychange",refresh);};
  },[]);
  const {data:d,error}=useRecord<LoadSnapshot>(base+"/operations/live",tick);
  if(!d)return <p role="status">{error||"Loading pipeline measurements…"}</p>;
  const stale=d.status==="RUNNING"&&Date.now()/1000-d.updated>150;
  const sum=(key:"missing"|"duplicates"|"expected"|"mismatches")=>d.sources.reduce((n,s)=>n+s[key],0);
  const rate=d.rates[d.rates.length-1];
  const peak=Math.max(1,...d.rates.map(v=>v??0));
  const lags=d.sources.flatMap(s=>s.lag===null?[]:[s.lag]);
  const running=!stale&&d.status==="RUNNING";
  const cards=[
    ["Intake",running&&rate!=null?rate+" /s":"—"],
    ["Slowest source p95",lags.length?Math.max(...lags)+" ms":"—"],
    ["Missing events",d.sources.length?sum("missing"):"—"],
    ["Duplicate alerts",d.sources.length?sum("duplicates"):"—"],
    ["Rule mismatches",d.sources.length?sum("mismatches"):"—"]
  ];
  return <section className="load-board" aria-label="Live pipeline">
    <div className="resource-head"><h2>Five-source load test</h2><button onClick={()=>update(v=>v+1)}>Refresh snapshot</button></div>
    <p role="status">{stale?"STALE":d.status} · Last sample {new Date(d.updated*1000).toLocaleString()} · Simulated sources · Sampled every minute</p>
    <div className="load-grid">
      <div>Run started<b>{new Date(d.started*1000).toLocaleTimeString()}</b></div>
      <div>Sleep protection<b>{running?(d.protected?"Active":"Inactive"):"—"}</b></div>
      <div>Intake gaps<b>{d.gaps}</b></div>
      <div>Resource gaps<b>{d.resourceGaps}</b></div>
    </div>
    {(d.gaps>0||d.resourceGaps>0)&&<strong className="load-warning">Sampling gap over 90 seconds · Continuous 24-hour coverage unverified</strong>}
    {running&&d.battery!=null&&<strong className="load-warning">On battery · {d.battery}% remaining. Connect power before sleep protection releases at 20%.</strong>}
    {running&&!d.protected&&<strong className="load-warning">Sleep protection unavailable. Check host power.</strong>}
    {d.errors&&<strong role="alert">A concurrent workflow reported an error. Check the test log.</strong>}
    <div className="load-grid">{cards.map(([label,value])=><div key={label}>{label}<b>{value}</b></div>)}</div>
    <p>{d.sources.length?"Integrity and detection lag cover settled events "+(d.end-sum("expected")+1).toLocaleString()+"–"+d.end.toLocaleString()+".":d.reconciled?"Final database reconciliation passed.":"Integrity measurements unavailable."}</p>
    <h3>Ingestion · {d.accepted.toLocaleString()} / 4,320,000 events</h3>
    <div className="load-bars" aria-label="Recent intake intervals">{d.rates.map((v,i)=><span key={i} title={v===null?"Sampling gap":v+" events/s"} style={{height:v===null?"100%":Math.max(2,v/peak*100)+"%",background:v===null?"var(--sev-medium)":"var(--accent)"}}/>)}</div>
    <p>Last {d.rates.length} intervals · Peak {peak} events/s · {d.retries.toLocaleString()} intentional replay receipts excluded</p>
    <h3>Connector delivery</h3>
    {d.sources.map(s=><div className="load-source" key={s.source}>
      <strong>{s.source}</strong><span>{!running?"Last sample":s.missing+s.duplicates+s.mismatches+s.pending||s.expected!==s.stored?"Check delivery":"Healthy"}</span>
      <span>{s.stored} / {s.expected} events</span><span>{s.alerts} alerts</span><span>p95 {s.lag===null?"—":s.lag+" ms"}</span>
      {!!(s.missing+s.duplicates+s.mismatches+s.pending)&&<small>{s.missing} missing · {s.duplicates} duplicate alerts · {s.mismatches} mismatches · {s.pending} pending</small>}
    </div>)}
    {d.workflow&&Object.keys(d.workflow).length>0&&<>
      <h3>Workflow latency · p95</h3>
      <div className="load-grid">{Object.entries(d.workflow).map(([name,value])=><div key={name}>{name.charAt(0).toUpperCase()+name.slice(1)}<b>{value}</b></div>)}</div>
    </>}
    <h3>Host and workers</h3>
    {d.resourceTime&&d.intakeTime&&<p>Resources sampled at {new Date(d.resourceTime*1000).toLocaleTimeString()} · Intake reported at {new Date(d.intakeTime*1000).toLocaleTimeString()}</p>}
    <div className="load-grid">{[["Host CPU",d.cpu+"%"],["Available memory",(d.memory/1048576).toFixed(1)+" GiB"],["Runner RSS",Math.round(d.rss/1024)+" MiB"],["Free disk",(d.disk/1073741824).toFixed(1)+" GiB"],["Detection queue",d.pending],["Behavior queue",d.behavior]].map(([k,v])=><div key={k}>{k}<b>{v}</b></div>)}</div>
  </section>
}

function OperationsPanel({ base, refresh, tenant, canReplay,localMonitor }: { localMonitor:boolean; base: string; refresh: number; tenant: string; canReplay: boolean }) {
  const [cursor, setCursor] = useState("");
  const [source,setSource] = useState("");
  const options=["Source health","Performance","Failed records",...(localMonitor?["Live pipeline"]:[])];
  const [view,setView] = useConsoleView<string>("operations","Source health",options);
  return <section className="panel notice source-center">
    <ModuleViews label="Operations view" options={options} active={view} change={setView}/>
    {localMonitor&&view==="Live pipeline"&&<LivePipeline base={base}/>}
    <RetainedView visible={view === "Source health"}>
    <OperationsPage trends={name=>{setSource(name);setView("Performance");}} key={cursor} base={base} refresh={refresh} cursor={cursor} navigate={setCursor} />
    </RetainedView>
    {view==="Performance" && <PipelinePanel base={base} refresh={refresh} source={source} clear={()=>setSource("")}/>}
    <RetainedView visible={view === "Failed records"}>
      <FailedRecords path={base + "/operations/failed-records"} refresh={refresh} tenant={tenant} canReplay={canReplay} />
    </RetainedView>
  </section>;
}

function OperationsPage({ base, refresh, cursor, navigate, trends }: {
  trends:(source:string)=>void;
  base: string; refresh: number; cursor: string; navigate: (cursor: string) => void;
}) {
  const path = base + "/operations" + (cursor ? "?after=" + encodeURIComponent(cursor) : "");
  const { data, error, login } = useRecord<OperationsStatus>(path, refresh);
  const [history, setHistory] = useState("");
  const origin=useRecordOrigin();
  const [search,filter]=useState("");
  const sources=data?.sources.filter(item=>item.source.toLowerCase().includes(search.trim().toLowerCase()))??[];
  return <>
    {cursor && <button onClick={() => navigate("")}>First page</button>}
    {login && <p><a href={login}>Sign in again</a></p>}
    {!data ? <p role={error ? "alert" : "status"}>{error || "Loading ingestion operations…"}</p> : <>
      <div className="operations-summary">
      <section><h2>Detection queue</h2>
      <p>{data.pending} pending of {data.capacity} capacity</p>
      {data.oldest_pending_at && <p>Oldest pending event received {formatDate(data.oldest_pending_at)}</p>}
      <progress aria-label="Detection queue usage" value={data.pending} max={Math.max(1,data.capacity)} /></section>
      <section><h2>Missing sources</h2><strong>{data.missing_sources}</strong>
      <p className="muted">Checked {formatDate(data.checked_at)}</p></section>
      {data.sources.length>0 && <Freshness label="Source freshness on this page"
        recent={data.sources.filter(s=>s.status==="recent").length}
        stale={data.sources.filter(s=>s.status==="stale").length}
        waiting={data.sources.filter(s=>s.status==="waiting").length}/>}
      </div>
      <div className="resource-head"><h2>Ingestion sources</h2>
        {data.sources.length>1&&<input type="search" aria-label="Filter sources on this page"
          placeholder="Filter sources on this page" value={search} onChange={e=>filter(e.target.value)}/>}
      </div>
      {data.missing_sources > 0 && <p role="status">{data.missing_sources} active missing-data {data.missing_sources === 1 ? "alert" : "alerts"}</p>}
      {data.sources.length === 0 && <p>{cursor ? "No more sources." : "This tenant has no configured ingestion sources."}</p>}
      <div className="record-layout source-layout"><div>
      {data.sources.length>0&&!sources.length&&<p role="status">No matching sources on this page.</p>}
      <ul className="source-list">
        {sources.map((source) => <li key={source.source}>
          <strong>{source.source}</strong> <span className={"source-state " + source.status}>{sourceStatus[source.status]}</span>
          <p>{source.last_received_at ? "Last event received " + formatDate(source.last_received_at) : "No events received yet."}
            {!source.last_received_at && <> Stale after {source.stale_after_minutes} minutes.</>}</p>
          {source.last_received_at && <ReceiptAge checked={data.checked_at} received={source.last_received_at} limit={source.stale_after_minutes}/>}
          {source.missing_since && <p><strong>Missing data</strong> since {formatDate(source.missing_since)}</p>}
          {source.ingestion_lag_seconds !== undefined && <p>
            Latest ingestion lag {Math.round(source.ingestion_lag_seconds)} s
            {source.ingestion_lag_seconds < 0 ? " · Source clock ahead" : ""}
          </p>}
          <button aria-label={"Health history for "+source.source} aria-expanded={history === source.source} onClick={e => {origin.remember(e.currentTarget);setHistory(history === source.source ? "" : source.source);}}>
            {history===source.source?"Hide history":"Health history"}
          </button>
          <button aria-label={"Performance for "+source.source} onClick={()=>trends(source.source)}>View trends</button>
          {source.run_state && <p>
            <strong>{connectorStates[source.run_state]}</strong>
            {source.attempt && <> · Attempt {source.attempt}</>}
            {source.error_code && <> · {connectorErrors[source.error_code] ?? "Connector error"}</>}
          </p>}
          {source.reported_at && <p className="muted poll-times">
            {source.last_success_at && <span>Last successful poll {formatDate(source.last_success_at)}</span>}
            {source.reported_at!==source.last_success_at && <span>Status reported {formatDate(source.reported_at)}</span>}
          </p>}
        </li>)}
      </ul>
      {data.next && <button onClick={() => navigate(data.next ?? "")}>Next page</button>}
      </div>
      {history&&<RecordPane key={history} title="Source health history" back="← Sources"
        close={()=>{setHistory("");origin.restore();}}>
        <div className="notice">
          <h3>{history}</h3>
          <button onClick={()=>trends(history)}>Open performance</button>
          <ConnectorHistory path={base+"/operations/health-history?source="+encodeURIComponent(history)} refresh={refresh}/>
        </div>
      </RecordPane>}
      </div>
    </>}
  </>;
}

type HistoryEntry = {
  id: string; kind: "poll" | "missing" | "recovered" | "monitoring_stopped";
  state?: keyof typeof connectorStates; error_code?: string; attempt?: number; recorded_at: string;
};
const healthChanges = { poll: "Poll status", missing: "Missing data detected", recovered: "Data resumed", monitoring_stopped: "Monitoring stopped" };

function ConnectorHistory({ path, refresh }: { path: string; refresh: number }) {
  const { current, error, loading, loadMore } = usePage<HistoryEntry>(path, refresh);
  return <div>
    {error && <p role="alert">{error}</p>}
    {!current && !error && <p role="status">Loading health history…</p>}
    {current?.items.length === 0 && <p>No health changes recorded.</p>}
    {current && current.items.length>1 && <figure className="health-strip">
      <figcaption>Latest {Math.min(32,current.items.length)} changes · Oldest to newest</figcaption>
      <div>{current.items.slice(0,32).reverse().map(item=><a key={item.id} href={"#health-"+item.id}
        data-state={item.state ?? item.kind} title={(item.state?connectorStates[item.state]:healthChanges[item.kind])+" · "+formatDate(item.recorded_at)}
        aria-label={(item.state?connectorStates[item.state]:healthChanges[item.kind])+" · "+formatDate(item.recorded_at)}/>)}</div>
    </figure>}
    {current && <ol className="entity-events">
      {current.items.map((item) => <li key={item.id} id={"health-"+item.id} tabIndex={-1}>
        <strong>{item.state ? connectorStates[item.state] : healthChanges[item.kind]}</strong>
        <time>{formatDate(item.recorded_at)}</time>
        {item.error_code && <span>{connectorErrors[item.error_code] ?? "Connector error"}</span>}
      </li>)}
    </ol>}
    {current?.next && <button disabled={loading} onClick={loadMore}>Older health changes</button>}
  </div>;
}

type FailedRecord = {
  id: string; source: string; source_event_id?: string; reason: "invalid" | "conflict";
  created_at: string; replay_event_id?: string; payload?: string;
};

function FailedRecords({ path, refresh, tenant, canReplay }: {
  path: string; refresh: number; tenant: string; canReplay: boolean;
}) {
  const origin=useRecordOrigin();
  const [selected, setSelected] = useState("");
  const [updates, setUpdates] = useState(0);
  const { current, error, loading, loadMore } = usePage<FailedRecord>(path, refresh + updates);
  return <div className="record-layout studio-layout"><div><h2>Failed intake</h2>
    {error && <p role="alert">{error}</p>}
    {!current && !error && <p role="status">Loading failed records…</p>}
    {current?.items.length === 0 && <p>No failed records in the queue.</p>}
    {current && <ul className="entity-events" aria-label="Failed record queue">
      {current.items.map((item) => <li key={item.id}>
        <strong>{item.source_event_id ?? item.id} · {item.source}</strong>
        <span>{item.reason === "conflict" ? "Event ID conflict" : "Invalid event"} · {formatDate(item.created_at)}</span>
        {item.replay_event_id ? <a href={"/?" + new URLSearchParams({ tenant, evidence: "event", id: item.replay_event_id })}>
          Open replayed event
        </a> : canReplay && item.reason === "invalid" ? <>
          <button aria-expanded={selected === item.id} onClick={e=>{origin.remember(e.currentTarget);setSelected(selected===item.id?"":item.id);}}>
            {selected === item.id ? "Close record" : "Review " + (item.source_event_id ?? item.id)}
          </button>

        </> : null}
      </li>)}
    </ul>}
    {current?.next && <button disabled={loading} onClick={loadMore}>Older failed records</button>}
  </div>
    {selected&&<RecordPane key={selected} title="Record repair" back="← Failed records" close={()=>{setSelected("");origin.restore();}}>
      <div className="studio-content"><h3>Review intake record</h3>
        <ReplayEditor path={path+"/"+selected} saved={()=>{setSelected("");setUpdates(n=>n+1);}}/>
      </div>
    </RecordPane>}
  </div>;
}

function ReplayEditor({ path, saved }: { path: string; saved: () => void }) {
  const { data, error } = useRecord<FailedRecord>(path, 0);
  if (!data) return <p role={error ? "alert" : "status"}>{error || "Loading record…"}</p>;
  if (data.replay_event_id) return <p>This record has already been replayed.</p>;
  return <ReplayForm path={path} original={data.payload ?? ""} saved={saved} />;
}

function ReplayForm({ path, original, saved }: { path: string; original: string; saved: () => void }) {
  const [record, setRecord] = useState(original);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    try { JSON.parse(record); }
    catch { setError("Enter a valid JSON intake record."); return; }
    setError(""); setBusy(true);
    try {
      await api(path + "/replay", { method: "POST", body: '{"record":' + record + "}" });
      saved();
    } catch (err) { setError(message(err)); }
    finally { setBusy(false); }
  }
  return <form className="notice" onSubmit={submit}>
    <p>Correct the intake record and keep its original event ID when present.</p>
    <label>Corrected intake record<textarea value={record} onChange={(event) => setRecord(event.target.value)} rows={8} required /></label>
    <button disabled={busy}>Replay record</button>
    {error && <p role="alert">{error}</p>}
  </form>;
}

function AuditLog({ base, tenant }: { base: string; tenant: string }) {
  const [filters, setFilters] = useState("days=7");
  const [cursors, setCursors] = useState<string[]>([]);
  const [refresh, setRefresh] = useState(0);
  const params = new URLSearchParams(filters);
  const after = cursors.at(-1);
  if (after) params.set("after", after);
  const path = base + "/compliance/audit?" + params;
  function apply(fields: URLSearchParams) {
    setCursors([]);
    setFilters(fields.toString());
    setRefresh(value => value + 1);
  }
  return <section aria-label="Workspace audit log" className="audit-browser">
    <h2>Audit log</h2>
    <p className="muted">Review actions in this workspace. Open a record for its timestamp, actor and resource. Private audit details are excluded.</p>
    <form className="audit-filters" onSubmit={event => {
      event.preventDefault();
      const params = new URLSearchParams();
      new FormData(event.currentTarget).forEach((value,key) => {
        if (typeof value === "string" && value.trim()) params.set(key,value.trim());
      });
      apply(params);
    }} onReset={() => apply(new URLSearchParams("days=7"))}>
      <label>Time range<select name="days" defaultValue="7">
        <option value="1">Last 24 hours</option><option value="7">Last 7 days</option><option value="30">Last 30 days</option>
      </select></label>
      <label>Exact actor<input name="actor" maxLength={256} placeholder="All actors"/></label>
      <label>Exact action<input name="action" maxLength={128} placeholder="case.opened"/></label>
      <button className="primary" type="submit">Search audit log</button>
      <button type="reset">Clear filters</button>
    </form>
    <AuditPage key={path+":"+refresh} path={path} tenant={tenant} page={cursors.length+1}
      previous={() => setCursors(cursors.slice(0,-1))} next={cursor => setCursors([...cursors,cursor])}/>
  </section>;
}

function AuditPage({ path, tenant, page, previous, next }: {
  path: string; tenant: string; page: number; previous: () => void; next: (cursor: string) => void;
}) {
  const { data, error } = useRecord<Page<AuditEvidence>>(path,0);
  if (error) return <p role="alert">{error}</p>;
  if (!data) return <p role="status">Loading audit records…</p>;
  const cursor = data.next;
  return <>
    <div className="audit-pages">
      <span role="status">Page {page} · {data.items.length} records</span>
      <button disabled={page===1} onClick={previous}>Previous records</button>
      <button disabled={!cursor} onClick={() => cursor && next(cursor)}>Next records</button>
    </div>
    {!data.items.length && <p>No matching audit records in this window.</p>}
    <ul aria-label="Audit records">{data.items.map(item => <li key={item.id}>
      <a href={evidenceURL(tenant,"audit",item.id)} target="_blank" rel="noopener noreferrer">{item.action}</a>
      <span>{item.actor}</span>
      <time dateTime={item.time}>{formatDate(item.time)}</time>
      {item.resource && <small>Resource · {item.resource}</small>}
    </li>)}</ul>
  </>;
}

function CompliancePanel({ base, tenant }: { base: string; tenant: string }) {
  const [control,setControl] = useState("");
  const [report, setReport] = useState<ComplianceReport>();
  const [view,setView] = useConsoleView<string>("compliance","Generate",["Generate","Schedules","Audit log"]);
  function preview(result:ComplianceReport) {
    setControl("");
    setReport(result);
    setView("Report viewer");
  }
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const reportHeading = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    if (report && view === "Report viewer") reportHeading.current?.focus();
  }, [report,view]);

  async function generate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const fields = new FormData(event.currentTarget);
    setBusy(true);

    setError("");
    try {
      preview(await api<ComplianceReport>(base + "/compliance/reports", {
        method: "POST", body: JSON.stringify({ framework: fields.get("framework"), days: Number(fields.get("days")) }),
      }));
    } catch (failure) {
      setError(message(failure));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="panel notice compliance">
      <ModuleViews label="Compliance view" options={["Generate","Schedules","Audit log",...(report ? ["Report viewer"] : [])]} active={view} change={setView}/>
      {view === "Audit log" && <AuditLog base={base} tenant={tenant}/>}
      <div className="report-create" hidden={view !== "Generate"}><h2>On-demand report</h2>
      <p>Choose a framework and time window to review linked cases, events and audit records.</p>
      <form className="report-builder" onSubmit={generate}>
        <div><label htmlFor="compliance-framework">Framework</label>
        <select id="compliance-framework" name="framework">
          <FrameworkOptions/>
        </select></div>
        <div><label htmlFor="compliance-window">Reporting window</label>
        <select id="compliance-window" name="days" defaultValue="30">
          {[7, 30, 90].map((days) => <option key={days} value={days}>Last {days} days</option>)}
        </select></div>
        <button className="primary" type="submit" disabled={busy}>{busy ? "Generating…" : "Generate report"}</button>
      </form>
      </div>
      <RetainedView visible={view === "Schedules"}>
        <ComplianceSchedules path={base + "/compliance/schedules"} viewReport={preview} />
      </RetainedView>
      {error && view === "Generate" && <p role="alert">{error}</p>}
      {report && view === "Report viewer" && (
        <div className="report-layout">
          <div className="report-summary">
          <h2 ref={reportHeading} tabIndex={-1}>{frameworkLabel[report.framework]} evidence report</h2>
          <p>{report.edition} · Mapping version {report.version}</p>
          <p>Window <time dateTime={report.from}>{formatDate(report.from)}</time> to <time dateTime={report.to}>{formatDate(report.to)}</time></p>
          <p>Generated <time dateTime={report.generated_at}>{formatDate(report.generated_at)}</time></p>
          <p>{report.scope}</p>
          <EvidenceGauge covered={report.sections.filter(s=>s.evidence.length>0).length} total={report.sections.length}/>
          <label className="report-filter">View control
            <select value={control} onChange={e=>setControl(e.target.value)}>
              <option value="">All controls</option>
              {report.sections.map(s=><option key={s.control} value={s.control}>{s.control} · {s.title}</option>)}
            </select>
          </label>
          {control && <p>Downloads include all controls.</p>}
          <button className="primary" onClick={() => downloadReport(report)}>Download HTML report</button>
          </div>
          <div className="report-controls">
          {report.sections.filter(s=>!control || s.control===control).map((section) => (
            <section key={section.control}>
              <h3>{section.control} · {section.title}</h3>
              {!section.evidence.length && <p>No matching evidence in this window.</p>}
              {section.truncated && <p>Showing the latest 50 evidence records.</p>}
              <ul>{section.evidence.map((item, index) => (
                <li key={index}>
                  <a href={item.href} target="_blank" rel="noopener">{item.label}</a>
                  <span className="muted"> · {item.kind} · {formatDate(item.time)}</span>
                </li>
              ))}</ul>
            </section>
          ))}
          </div>
        </div>
      )}
    </section>
  );
}

function AuditDetail({ path }: { path: string }) {
  const { data, error } = useRecord<AuditEvidence>(path, 0);
  if (!data || error) return <p className="notice" role={error ? "alert" : "status"}>{error || "Loading audit record…"}</p>;
  return <div className="detail-body">
    <h2>{data.action}</h2>
    <p>Recorded {formatDate(data.time)}</p>
    <p>Actor {data.actor}</p>
    {data.resource && <p>Resource {data.resource}</p>}
  </div>;
}

type ComplianceSchedule = {
  id: string; name: string; framework: ComplianceReport["framework"]; cadence: "daily" | "weekly";
  days: number; enabled: boolean; next_run: string; revision: number;
};
type ScheduledComplianceRun = {
  id: string; framework: ComplianceReport["framework"]; days: number; scheduled_at: string;
  finished_at: string; succeeded: boolean;
};

function ComplianceSchedules({ path, viewReport }: { path: string; viewReport: (report: ComplianceReport) => void }) {
  const origin=useRecordOrigin();
  const [refresh, setRefresh] = useState(0);
  const catalog = useRecord<ComplianceSchedule[]>(path, refresh);
  const [editor, setEditor] = useState<"new" | ComplianceSchedule>();
  const [history, setHistory] = useState<ComplianceSchedule>();
  const runs = useRecord<ScheduledComplianceRun[]>(history ? path + "/" + history.id + "/runs" : "", refresh);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [status, setStatus] = useState("");
  const existing = editor === "new" ? undefined : editor;
  const reload = () => setRefresh((value) => value + 1);

  async function save(input: object, item?: ComplianceSchedule) {
    setBusy(true);
    setError("");
    setStatus("");
    try {
      const updated = await api<ComplianceSchedule>(item ? path + "/" + item.id : path, {
        method: item ? "PUT" : "POST",
        body: JSON.stringify({ ...input, revision: item?.revision ?? 0 }),
      });
      if (history?.id === updated.id) setHistory(updated);
      setEditor(undefined);
      reload();
      setStatus("Schedule saved.");
    } catch (failure) {
      setError(message(failure));
      reload();
    } finally {
      setBusy(false);
    }
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const next = String(form.get("next_run") || "");
    void save({
      name: form.get("name"), framework: form.get("framework"), cadence: form.get("cadence"),
      days: Number(form.get("days")), enabled: form.has("enabled"),
      ...(next ? { next_run: new Date(next + "Z").toISOString() } : {}),
    }, existing);
  }

  async function openReport(scheduleID: string, runID: string) {
    setBusy(true);
    setError("");
    setStatus("");
    try {
      viewReport(await api<ComplianceReport>(path + "/" + scheduleID + "/runs/" + runID));
      setStatus("Report loaded below.");
    } catch (failure) {
      setError(message(failure));
    } finally {
      setBusy(false);
    }
  }

  function close(){
    if(busy)return;
    setEditor(undefined);setHistory(undefined);setError("");origin.restore();
  }
  return <section aria-label="Scheduled compliance reports">
    <div className="record-layout studio-layout schedule-studio"><div>
    <h2>Report schedules</h2>
    {catalog.data && <div className="facts"><span>{catalog.data.filter(item => item.enabled).length} active</span><span>{catalog.data.filter(item => !item.enabled).length} paused</span></div>}
    <div className="dashboard-toolbar">
      <button className="primary" disabled={busy} onClick={e=>{origin.remember(e.currentTarget);setHistory(undefined);setEditor("new");setError("");}}>New schedule</button>
      <button disabled={busy} onClick={reload}>Refresh schedules and runs</button>
    </div>
    {(catalog.error||(!editor&&!history&&error))&&<p role="alert">{catalog.error||error}</p>}
    {status && <p role="status">{status}</p>}
    {!catalog.data && !catalog.error && <p role="status">Loading report schedules…</p>}
    {!editor && catalog.data?.length === 0 && <p>No report schedules.</p>}
    <ul className="entity-events">
      {catalog.data?.map((item) => <li key={item.id}>
        <strong>{item.name}</strong>
        <p>{frameworkLabel[item.framework]} · {item.cadence} · {item.days} day lookback</p>
        <p>{item.enabled ? <>Next run <time dateTime={item.next_run}>{formatDate(item.next_run)}</time></> : "Paused"}</p>
        <div className="dashboard-toolbar">
          <button disabled={busy} onClick={e=>{origin.remember(e.currentTarget);setHistory(undefined);setEditor(item);setError("");}}>Edit {item.name}</button>
          <button disabled={busy} onClick={() => void save({
            name: item.name, framework: item.framework, cadence: item.cadence, days: item.days, enabled: !item.enabled,
          }, item)}>{item.enabled ? "Pause" : "Resume"} {item.name}</button>
          <button disabled={busy} onClick={e => {origin.remember(e.currentTarget);setEditor(undefined);runs.setData(undefined); setHistory(item); reload(); }}>Run history for {item.name}</button>
        </div>
      </li>)}
    </ul>
    </div>
    {(editor||history)&&<RecordPane key={editor?existing?.id??"new":history?.id} title={editor?"Schedule details":"Report runs"} back="← Schedules" close={close}>
      <div className="studio-content">
      {(error||(history&&runs.error))&&<p role="alert">{error||runs.error}</p>}
      {editor&&<><h3>{existing?"Edit report schedule":"Create report schedule"}</h3>
    <form key={existing?.id ?? "new"} className="search-form notice record-editor schedule-editor" aria-label="Compliance schedule editor" onSubmit={submit}>
      <label>Schedule name<input name="name" defaultValue={existing?.name} required maxLength={100} disabled={busy} /></label>
      <label>Report framework<select name="framework" defaultValue={existing?.framework ?? "soc2"} disabled={busy}>
        <FrameworkOptions/>
      </select></label>
      <label>Frequency<select name="cadence" defaultValue={existing?.cadence ?? "weekly"} disabled={busy}>
        <option value="daily">Daily</option><option value="weekly">Weekly</option>
      </select></label>
      <label>Lookback days<input type="number" name="days" min={1} max={90} defaultValue={existing?.days ?? 7} required disabled={busy} /></label>
      <label>First run (UTC)<input type="datetime-local" name="next_run" disabled={busy}
        aria-describedby="schedule-start-hint" />
      <small id="schedule-start-hint" className="muted">{existing ? "Leave blank to keep the next run time." : "Leave blank to run on the next worker check."}</small></label>
      <label><span>Enabled</span><input type="checkbox" name="enabled" defaultChecked={existing?.enabled ?? true} disabled={busy} /></label>
      <div className="editor-actions"><button disabled={busy} type="submit">Save schedule</button>
      <button disabled={busy} type="button" onClick={close}>Cancel</button></div>
    </form>
      </>}
    {history && <section aria-label="Scheduled report run history">
      <h3>Run history for {history.name}</h3>
      <p>Latest 50 runs</p>
      {!runs.data && !runs.error && <p role="status">Loading run history…</p>}
      {runs.data?.length === 0 && <p>No runs for this schedule.</p>}
      <ul className="entity-events">
        {runs.data?.map((run) => <li key={run.id}>
          <strong>{frameworkLabel[run.framework]} · {run.succeeded ? "Completed" : "Failed"}</strong>
          <p>Scheduled <time dateTime={run.scheduled_at}>{formatDate(run.scheduled_at)}</time> · {run.days} day lookback</p>
          <p>Finished <time dateTime={run.finished_at}>{formatDate(run.finished_at)}</time></p>
          {run.succeeded && <button disabled={busy} onClick={() => void openReport(history.id, run.id)}>View report</button>}
        </li>)}
      </ul>
    </section>}
    </div></RecordPane>}
    </div>
  </section>;
}

function usePage<T>(path: string, refresh: number) {
  const { data, error } = useRecord<Page<T>>(path, refresh);
  const [extra, setExtra] = useState<{ origin: Page<T>; page: Page<T> }>();
  const [moreError, setMoreError] = useState("");
  const [loading, setLoading] = useState(false);
  const current = extra && extra.origin === data ? extra.page : data;
  async function loadMore() {
    if (!data || !current?.next) return;
    setLoading(true);
    setMoreError("");
    try {
      const separator = path.includes("?") ? "&" : "?";
      const cursor = new URLSearchParams({ after: current.next });
      if (current.as_of) cursor.set("at", current.as_of);
      const next = await api<Page<T>>(path + separator + cursor);
      setExtra({ origin: data, page: { items: [...current.items, ...next.items], next: next.next, as_of: next.as_of } });
    } catch (failure) {
      setMoreError(message(failure));
    } finally {
      setLoading(false);
    }
  }
  return { current, error: error || moreError, loading, loadMore };
}

const workLenses = {
  active: ["Active cases", ""],
  mine: ["My active cases", "&assignee=mine"],
  unassigned: ["Needs an owner", "&assignee=unassigned"],
  due_soon: ["Due within 1h", "&sla=due_soon"],
  overdue: ["Past deadline", "&sla=overdue"],
} as const;
type WorkLens = keyof typeof workLenses;
type WorkSummary = Record<WorkLens, number> & { as_of:string; owner_count:number;
  analysts:{owner:string;active:number;due_soon:number;overdue:number}[] };

function Workload({data, error, active, open}: {
  data?:WorkSummary; error:string; active?: WorkLens; open: (key: WorkLens) => void;
}) {

  return <section className="workload" aria-label="Current case workload">
    <div className="work-caption"><strong>Current workload</strong>
      <span>{data ? "As of " + formatDate(data.as_of) : error || "Loading case totals…"}</span>
    </div>
    <div className="work-links">
      {(Object.keys(workLenses) as WorkLens[]).map(key => <button key={key} type="button" disabled={!data}
        data-lens={key} aria-pressed={active === key} onClick={() => open(key)}>
        <span><svg width="17" height="17" viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
          <path d={({active:"M3 6h7l2 3h9v11H3z",mine:"M5 21v-2a7 5 0 0 1 14 0v2M16 7a4 4 0 1 1-8 0 4 4 0 1 1 8 0",unassigned:"M3 20v-2a6 4 0 0 1 12 0v2M13 7a4 4 0 1 1-8 0 4 4 0 1 1 8 0M16 10h6",due_soon:"M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M12 7v5l4 2",overdue:"M12 3 2 21h20L12 3ZM12 10v4m0 3v.1"})[key]}/>
        </svg>{workLenses[key][0]}</span><strong>{data ? data[key].toLocaleString() : "—"}</strong>
        <svg width="15" height="15" viewBox="0 0 16 16" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.5"><path d="M3 8h10M8 3l5 5-5 5"/></svg>
      </button>)}
    </div>
  </section>;
}

type BoardSelection = (id:string, origin:HTMLButtonElement, keyboard:boolean)=>void;

function CaseBoard({base,query,refresh,selected,onSelect}:{
  base:string;query:string;refresh:number;selected?:string;onSelect?:BoardSelection;
}){
  const params=new URLSearchParams(query);
  const status=params.get("status");
  const lanes=(Object.keys(statusLabels) as CaseStatus[]).filter(key=>
    !status || key===status || (status==="active" && (key==="open" || key==="investigating")));
  return <section aria-label="Case board" className="case-board">
    {lanes.map(lane=>{
      const filters=new URLSearchParams(params);
      filters.set("status",lane);
      const path=base+"/cases?"+filters;
      return <CaseLane key={path} {...{path,lane,refresh,selected,onSelect}}/>;
    })}
  </section>;
}

function CaseLane({path,lane,refresh,selected,onSelect}:{
  path:string;lane:CaseStatus;refresh:number;selected?:string;onSelect?:BoardSelection;
}){
  const {current,error,loading,loadMore}=usePage<Case>(path,refresh);
  return <section className="case-lane" data-stage={lane} aria-label={statusLabels[lane]}>
    <h3>{statusLabels[lane]} <span>{current?current.items.length+(current.next?"+":""):"…"}</span></h3>
    {error&&<p role="alert">{error}</p>}
    {!current&&!error&&<p role="status">Loading…</p>}
    {current&&!current.items.length&&<p>No matching cases</p>}
    {current?.items.map(item=><button key={item.id} type="button" className="lane-card"
      aria-pressed={item.id===selected} disabled={!onSelect}
      onClick={e=>onSelect?.(item.id,e.currentTarget,e.detail===0)}>
      <span className="lane-top"><Severity level={item.severity}/><small>Priority {item.triage_priority?.score??"—"}</small></span>
      <strong>{item.title}</strong>
      <span>{item.assigned_to||"Unassigned"}</span>
      <span data-sla={item.sla_status}>{slaLabels[item.sla_status]}
        {item.sla_deadline&&["open","investigating"].includes(lane)&&<time dateTime={item.sla_deadline}> · {formatDate(item.sla_deadline)}</time>}
      </span>
      <span className="lane-next">{item.disposition_held?"Disposition on hold":queueInstruction(item).replace(/^Next: /,"")} ›</span>
    </button>)}
    {current?.next&&<button disabled={loading} onClick={loadMore}>{loading?"Loading…":"Load more "+statusLabels[lane].toLowerCase()}</button>}
  </section>;
}

function Queue({ lens, clearLens, base, section, refresh, selected, onSelect, openGroupedCase, onFilter, canSlaFilter = true }: {
  base: string; section: "alerts" | "cases"; refresh: number; selected?: string;
  onSelect?: (id: string, origin: HTMLButtonElement, keyboard: boolean) => void;
  openGroupedCase?: (id: string) => void;
  onFilter: () => void;
  canSlaFilter?: boolean; lens?: WorkLens; clearLens: () => void;
}) {
  const [board,setBoard]=useState(false);
  const [manual, setManual] = useState("");
  const query = lens ? "status=active&sort=priority" + workLenses[lens][1] : manual;
  const params = new URLSearchParams(query);
  const [compact, setCompact] = useState(true);
  const [filtersOpen,setFiltersOpen]=useState(false);
  const applied=["severity","status","assignee","sort","sla"].filter(name=>params.get(name)).map(name=>{
    const value=params.get(name)!;
    if(name==="sort")return "Highest priority";
    if(name==="status")return value==="active"?"Active only":statusLabels[value as CaseStatus];
    if(name==="assignee")return value==="mine"?"Assigned to me":"Unassigned";
    if(name==="sla")return value==="unlinked"?"Unlinked":value==="due_soon"?"Due within 1h":slaLabels[value as keyof typeof slaLabels] || value;
    return value;
  });
  function filter(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const params = new URLSearchParams();
    new FormData(event.currentTarget).forEach((value, name) => {
      if (typeof value === "string" && value) params.set(name, value);
    });
    clearLens();
    setManual(params.toString());
    setFiltersOpen(false);
    onFilter();
  }
  return <div className="queue-workspace" data-compact={compact}>
    <form key={"filters:" + query} className="panel filter-bar" aria-label="Queue filters" onSubmit={filter}
      onReset={() => { clearLens(); setManual(""); onFilter(); }}>
      <div className="filter-bar-head">
        {section==="alerts"&&<div className="queue-modes alert-modes" role="group" aria-label="Alert views">
          {([["All alerts",""],["Highest priority","sort=priority"],...(canSlaFilter?[["Needs a case","sla=unlinked"] as const]:[])] as const).map(([label,value])=>
            <button type="button" key={label} aria-pressed={query===value} onClick={()=>{setManual(value);setFiltersOpen(false);onFilter();}}>{label}</button>)}
        </div>}
        {section==="cases"&&<div className="queue-modes" role="group" aria-label="Case layout">
          <button type="button" aria-pressed={!board} onClick={()=>setBoard(false)}>List</button>
          <button type="button" aria-pressed={board} onClick={()=>setBoard(true)}>Kanban</button>
        </div>}
        <button type="button" className="filter-toggle" aria-label="Filters" aria-expanded={filtersOpen} onClick={()=>setFiltersOpen(!filtersOpen)}>
          <svg width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.6" aria-hidden="true"><path d="M2 6h5m4 0h7M2 14h9m4 0h3"/><circle cx="9" cy="6" r="2"/><circle cx="13" cy="14" r="2"/></svg>
          Filters{applied.length ? " ("+applied.length+")":""}
        </button>
        {!(section==="alerts"&&["sort=priority","sla=unlinked"].includes(query))&&applied.map((value,i)=><span key={i} className="filter-chip">{value}</span>)}
        {!filtersOpen && !!query && <button type="reset">Clear filters</button>}
        {!board&&<button type="button" className="density-switch" aria-pressed={compact} onClick={() => setCompact(!compact)}>Compact rows</button>}
      </div>
      {filtersOpen && <>
      <div className="filter-fields">
        <label>Severity<select defaultValue={params.get("severity") ?? ""} name="severity">
          <option value="">Any severity</option>
          {["low", "medium", "high", "critical"].map((level) => <option key={level} value={level}>{level.charAt(0).toUpperCase() + level.slice(1)}</option>)}
        </select></label>
        {section === "cases" && <>
          <label>Case status<select defaultValue={params.get("status") ?? ""} name="status">
            <option value="">Any status</option><option value="active">Active only</option>
            {Object.entries(statusLabels).map(([status, label]) => <option key={status} value={status}>{label}</option>)}
          </select></label>
          <label>Assignment<select defaultValue={params.get("assignee") ?? ""} name="assignee">
            <option value="">Any assignment</option><option value="mine">Assigned to me</option><option value="unassigned">Unassigned</option>
          </select></label>
        </>}
        <label>Sort by<select defaultValue={params.get("sort") ?? ""} name="sort">
          <option value="">Newest first</option>
          <option value="priority">Highest priority</option>
        </select></label>
        {canSlaFilter && <label>SLA filter<select defaultValue={params.get("sla") ?? ""} name="sla">
          <option value="">Any SLA state</option>
          {section === "alerts" && <option value="unlinked">Unlinked — no case</option>}
          <option value="pending">Pending</option>
          <option value="within_sla">Within SLA</option>
          <option value="due_soon">Due within one hour</option>
          <option value="overdue">Overdue</option>
          <option value="met">Met</option>
          <option value="missed">Missed</option>
        </select></label>}
      </div>
      <div className="filter-actions">
        <button type="submit" className="primary">Apply filters</button>
        <button type="reset">Clear filters</button>
      </div></>}
    </form>
    {board?<CaseBoard {...{base,query,refresh,selected,onSelect}}/>:<QueueResults key={query} path={base + "/" + section + (query ? "?" + query : "")} base={base} section={section}
      refresh={refresh} selected={selected} onSelect={onSelect} openGroupedCase={openGroupedCase} filtered={!!query} />}
  </div>;
}

function queueInstruction(item: Alert | Case) {
  if ("status" in item) {
    if (item.status === "confirmed" || item.status === "benign") return "Next: Review closure report";
    if (!item.assigned_to) return "Next: Assign an owner";
    if (item.sla_status === "overdue" || item.sla_status === "missed") return "Next: Escalate overdue case";
    return "Next: Review disposition";
  }
  return item.case_id || item.linked_case ? "Next: Review linked case" : "Next: Investigate and open a case";
}

function priorityBand(score: number) {
  if (score >= 70) return "critical";
  if (score >= 50) return "high";
  if (score >= 30) return "medium";
  return "low";
}

function PriorityDetails({ priority }: { priority?: TriagePriority }) {
  if (!priority) return <span className="priority-empty muted">Priority not scored</span>;
  return <details className="priority-details">
    <summary><span className={"priority-pill priority-" + priorityBand(priority.score)}>Priority {priority.score}/100</span></summary>
    <ul className="priority-factors" aria-label="Priority factors">
      {priority.factors.map((factor) => <li key={factor.label}><span>{factor.label}</span><span className="factor-separator"> · </span><strong>+{factor.points}</strong></li>)}
    </ul>
  </details>;
}

function QueueResults({ path, base, section, refresh, selected, onSelect, openGroupedCase, filtered }: {
  path: string; base: string; section: "alerts" | "cases"; refresh: number; selected?: string; filtered: boolean;
  onSelect?: (id: string, origin: HTMLButtonElement, keyboard: boolean) => void;
  openGroupedCase?: (id: string) => void;
}) {
  const { current, error, loading, loadMore } = usePage<Alert | Case>(path, refresh);
  const [grouped, setGrouped] = useState(() => new URLSearchParams(path.split("?")[1]).get("sort") !== "priority");
  const [busy, setBusy] = useState(false);
  const [groupError, setGroupError] = useState("");
  const groups = new Map<string, (Alert | Case)[]>();
  for (const item of current?.items ?? []) {
    const key = grouped && "group_key" in item && item.group_key ? item.group_key : item.id;
    const existing = groups.get(key);
    if (existing) existing.push(item);
    else groups.set(key, [item]);
  }
  async function groupCase(alerts: Alert[]) {
    const [first, ...rest] = alerts;
    if (!first) return;
    setBusy(true);
    setGroupError("");
    try {
      const item = await api<Case>(base + "/alerts/" + first.id + "/case", {
        method: "POST", body: JSON.stringify({ alert_ids: rest.map(({ id }) => id) }),
      });
      openGroupedCase?.(item.id);
    } catch (failure) {
      setGroupError(message(failure));
    } finally {
      setBusy(false);
    }
  }

  function queueRow(item: Alert | Case) {
    const isCase = "status" in item;
    const status = isCase ? statusLabels[item.status] : item.case_id ? "Linked to case" : "Unassigned";
    const rowName = item.title + " " + status + (isCase && item.priority_review ? " · Priority review" : "") +
      " · " + item.severity + " severity";
    const owner = isCase ? item.assigned_to : item.linked_case?.assigned_to;
    const deadline = isCase ? item.sla_deadline : item.linked_case?.sla_deadline;
    const slaStatus = isCase ? item.sla_status : item.linked_case?.sla_status;
    const label = isCase ? item.updated_at : item.created_at;
    const timestamp = label;
    const priority = item.triage_priority;
    return <div className="queue-card" data-severity={item.severity}>
      <button type="button" className="queue-row" aria-label={rowName} aria-pressed={selected === item.id} disabled={!onSelect} onClick={(event) => onSelect?.(item.id, event.currentTarget, event.detail === 0)}>
        <span className="queue-copy">
          <span className="queue-title-row">
            <strong>{item.title}</strong>
            <Severity level={item.severity} />
          </span>
          <span className="queue-next">{queueInstruction(item)}</span>
          <span className="queue-context">
            <span>{status}</span>
            {!isCase && item.group_actor && <span>Actor · {item.group_actor}</span>}
            {!isCase && item.group_source && <span>Source · {item.group_source}</span>}
            {isCase && item.priority_review && <span className="priority-review-flag">Priority review</span>}
            {!isCase && item.linked_case && <span>{statusLabels[item.linked_case.status]}</span>}
          </span>
        </span>
        <span className="queue-meta">
          {(slaStatus === "overdue" || slaStatus === "missed") && <span className="sla-flag">{slaStatus === "overdue" ? "SLA overdue" : "SLA missed"}</span>}
          {!isCase && <span>Rule v{item.rule_version}</span>}
          <time dateTime={timestamp}>{formatDate(label)}</time>
        </span>
      </button>
      <div className="queue-footer">
        <PriorityDetails priority={priority} />
        <span className="queue-owner">Owner: {owner || "Unassigned"}</span>
        {deadline && <time className="queue-deadline" dateTime={deadline}>Deadline {formatDate(deadline)}</time>}
      </div>
    </div>;
  }

  if (!current) return <div className="panel notice"><p role={error ? "alert" : "status"}>{error || "Loading queue…"}</p></div>;

  const items = current.items;
  const stats = section === "alerts"
    ? ["critical", "high", "medium", "low"].map((level) => ({ label: level, count: items.filter((item) => item.severity === level).length }))
    : (["open", "investigating", "confirmed", "benign"] as CaseStatus[]).map((status) => ({ label: statusLabels[status], count: items.filter((item) => "status" in item && item.status === status).length }));

  return (
    <section className="panel queue" aria-label={section === "alerts" ? "Alert queue" : "Case queue"}>
      <div className="queue-head">
        <div className="queue-head-title">
          <h2>{section === "alerts" ? "Active detections" : "Incident workload"}</h2>
          <span className="muted">{items.length} loaded{current.next ? " · more available" : ""}</span>
        </div>
        <Comparison label={section==="alerts"?"Severity of loaded alerts":"Status of loaded cases"}
          items={stats.map(({label,count},i)=>({name:label,count,color:section==="alerts"
            ? "var(--sev-"+label+")" : ["var(--accent)","var(--sev-medium)","var(--sev-high)","var(--healthy)"][i]!}))}/>
      </div>
      {(error || groupError) && <p className="inline-alert" role="alert">{groupError || error}</p>}
      {section === "alerts" && filtered && openGroupedCase && items.length > 0 && <p className="queue-notice">Clear filters to link an alert group to a case.</p>}
      {section === "alerts" && items.length > 0 && <div className="queue-controls">
        <label className="triage-toggle">
          <input type="checkbox" checked={grouped} onChange={(event) => setGrouped(event.target.checked)} />
          <span>Group related alerts</span>
        </label>
        <span className="muted">{grouped ? groups.size + " groups" : items.length + " alerts"}</span>
      </div>}
      {items.length === 0 ? <p className="queue-notice">{filtered ? "No records match these filters." : section === "alerts" ? "No alerts yet." : "No cases yet."}</p> : (
        <ul className="queue-list">
          <li className="column-guide" role="presentation" aria-hidden="true">
            <span>{section === "cases" ? "Case" : "Detection"} · next action</span><span>{section === "cases" ? "Updated" : "Detected"}</span>
            <span>Priority</span><span>Owner · SLA</span>
          </li>
          {[...groups.entries()].map(([key, groupItems]) => {
            const lead = groupItems[0];
            if (!lead) return null;
            if (groupItems.length === 1 || "status" in lead) return <li key={key} className="queue-item">{queueRow(lead)}</li>;
            const alerts = groupItems.filter((item): item is Alert => !("status" in item));
            const cases = new Set(alerts.flatMap(({ case_id }) => case_id ? [case_id] : []));
            const canLink = cases.size < 2 && alerts.some((item) => !item.case_id);
            const existing = alerts.find((item) => item.case_id);
            const unassigned = alerts.filter((item) => !item.case_id);
            const toLink = existing ? [existing, ...unassigned.slice(0, 49)] : unassigned.slice(0, 50);
            return <li key={key} className="queue-item queue-group-item">
              {queueRow(lead)}
              <details className="triage-group">
                <summary>{alerts.length} related alerts · {lead.group_actor || lead.group_source || "Same event"}</summary>
                <ul aria-label="Related alerts" className="queue-list nested">{alerts.slice(1).map((item) => <li key={item.id} className="queue-item">{queueRow(item)}</li>)}</ul>
                {cases.size > 1 && <p className="queue-notice">These alerts are linked to different cases.</p>}
                {openGroupedCase && !filtered && canLink && <button type="button" className="primary" disabled={busy}
                  onClick={() => void groupCase(toLink)}>{cases.size ? "Link alerts to case" : "Open case for group"}{unassigned.length + Number(!!existing) > 50 && " (up to 50)"}</button>}
                {openGroupedCase && !canLink && cases.size === 1 && existing?.case_id &&
                  <button type="button" onClick={() => openGroupedCase(existing.case_id!)}>View group case</button>}
              </details>
            </li>;
          })}
        </ul>
      )}
      {current.next && <div className="queue-more"><button disabled={loading} onClick={loadMore}>{loading ? "Loading…" : "Load more"}</button></div>}
    </section>
  );
}

type EndpointEvidence = {
  alert_id: string;
  provider_tenant_id: string;
  title: string;
  severity: string;
  status?: string;
  incident_id?: string;
  updated_at: string;
  devices?: { id?: string; name?: string; platform?: string; verdict?: string }[];
  files?: { name?: string; sha256?: string; device_id?: string; verdict?: string }[];
};

function DefenderEvidence({ evidence }: { evidence: EndpointEvidence }) {
  return <div>
    <dl>
      <dt>Defender alert</dt><dd>{evidence.title}</dd>
      <dt>Provider alert ID</dt><dd>{evidence.alert_id}</dd>
      {evidence.incident_id && <><dt>Provider incident</dt><dd>{evidence.incident_id}</dd></>}
      <dt>Provider severity</dt><dd>{evidence.severity}</dd>
      {evidence.status && <><dt>Provider status</dt><dd>{evidence.status}</dd></>}
      <dt>Provider updated</dt><dd>{formatDate(evidence.updated_at)}</dd>
    </dl>
    {!!evidence.devices?.length && <>
      <h3>Devices</h3>
      <ul className="entity-events">{evidence.devices.map((device, index) => <li key={index}>
        <strong>{device.name || device.id}</strong>
        {device.name && device.id && <span>{device.id}</span>}
        {device.platform && <span>{device.platform}</span>}
        {device.verdict && <span>{device.verdict}</span>}
      </li>)}</ul>
    </>}
    {!!evidence.files?.length && <>
      <h3>Files</h3>
      <ul className="entity-events">{evidence.files.map((file, index) => <li key={index}>
        <strong>{file.name || "File hash"}</strong>
        {file.sha256 && <code>{file.sha256}</code>}
        {file.device_id && <span>{file.device_id}</span>}
        {file.verdict && <span>{file.verdict}</span>}
      </li>)}</ul>
    </>}
  </div>;
}

function EndpointSnapshots({ path, tenant, refresh }: { path: string; tenant: string; refresh: number }) {
  const [open, setOpen] = useState(false);
  return <details onToggle={(event) => setOpen(event.currentTarget.open)}>
    <summary>Endpoint evidence</summary>
    {open && <EndpointSnapshotEntries path={path + "/endpoint"} tenant={tenant} refresh={refresh} />}
  </details>;
}

function EndpointSnapshotEntries({ path, tenant, refresh }: { path: string; tenant: string; refresh: number }) {
  const { data, error } = useRecord<Page<EventRecord>>(path, refresh);
  if (!data) return <p role={error ? "alert" : "status"}>{error || "Loading endpoint evidence…"}</p>;
  const latest = data.items[0]?.event.endpoint;
  if (!latest) return <p>No endpoint observations recorded.</p>;
  return <section aria-label="Defender observations">
    <DefenderEvidence evidence={latest} />
    <h3>Evidence snapshots</h3>
    <ul className="entity-events">{data.items.map((item) => <li key={item.id}>
      <a href={evidenceURL(tenant, "event", item.id)}>
        {item.event.endpoint?.status || "Endpoint observation"} · {formatDate(item.event.time)}
      </a>
    </li>)}</ul>
  </section>;
}

type FirewallEvidence = {
  vendor: string; action: string; subtype: string;
  src_ip: string; dst_ip: string; src_port?: number; dst_port?: number;
  protocol: number; policy_id?: number;
};

function FirewallTraffic({ evidence }: { evidence: FirewallEvidence }) {
  function endpoint(ip: string, port?: number) {
    if (port === undefined) return ip;
    return (ip.includes(":") ? "[" + ip + "]" : ip) + ":" + port;
  }
  return <section aria-label="Firewall traffic">
    <h3>FortiGate traffic</h3>
    <dl>
      <dt>Action</dt><dd>{evidence.action}</dd>
      <dt>Source address</dt><dd>{endpoint(evidence.src_ip, evidence.src_port)}</dd>
      <dt>Destination address</dt><dd>{endpoint(evidence.dst_ip, evidence.dst_port)}</dd>
      <dt>IP protocol</dt><dd>{evidence.protocol}</dd>
      {evidence.policy_id !== undefined && <><dt>Policy ID</dt><dd>{evidence.policy_id}</dd></>}
    </dl>
  </section>;
}

const investigationTabs = {
  graph: "Attack graph", timeline: "Timeline", evidence: "Evidence", notes: "Notes", response: "Response actions",
};
type InvestigationTab = keyof typeof investigationTabs;

function InvestigationTabs({ active, select, children, graph = true, cases = true }: {
  active: InvestigationTab; select: (tab: InvestigationTab) => void; children: ReactNode;
  graph?: boolean; cases?: boolean;
}) {
  const id = useId();
  const keys = (Object.keys(investigationTabs) as InvestigationTab[]).filter(key =>
    (graph || key !== "graph") && (cases || (key !== "notes" && key !== "response")));
  return <div className="investigation-tabs">
    <div role="tablist" aria-label="Investigation views">
      {keys.map((key, index) => <button type="button" role="tab" key={key} id={id + key}
        aria-selected={active === key} tabIndex={active === key ? 0 : -1} aria-controls={id}
        onClick={() => select(key)} onKeyDown={event => {
          const next = event.key === "Home" ? 0 : event.key === "End" ? keys.length - 1 :
            event.key === "ArrowRight" ? (index + 1) % keys.length :
            event.key === "ArrowLeft" ? (index + keys.length - 1) % keys.length : -1;
          if (next < 0 || !keys[next]) return;
          event.preventDefault();
          select(keys[next]);
          document.getElementById(id + keys[next])?.focus();
        }}>{investigationTabs[key]}</button>)}
    </div>
    <div role="tabpanel" id={id} aria-labelledby={id + active} tabIndex={0}>{children}</div>
  </div>;
}

// Delay requests until the first visit and keep forms and pivots intact between tabs.
const ViewVisible=createContext(true);

function RetainedView({ visible, children }: { visible: boolean; children: ReactNode }) {
  const parentVisible=useContext(ViewVisible);
  const [visited, setVisited] = useState(visible);
  useEffect(() => { if (visible) setVisited(true); }, [visible]);
  return visible || visited ? <div className="investigation-view" hidden={!visible}><ViewVisible.Provider value={visible && parentVisible}>{children}</ViewVisible.Provider></div> : null;
}

type BehaviorRow = {
  id: string; kind: "user" | "device"; entity: string; source: string; provider?: string;
  hour: string; score: number; alert_id?: string; case_id?: string;
  assessment: {
    version: number; learning: boolean; limited: boolean; observed: number; adverse: number;
    history: number; days: number; peak: number; hours: number[];
    reasons: { label: string; points: number; explanation: string }[];
  };
  evidence: { id: string; source_event_id: string; time: number }[];
};

function behaviorHour(row: BehaviorRow) {
  return new Date(row.hour).toISOString().slice(0, 13).replace("T", " ") + ":00 UTC";
}

function RiskExplanation({row, compact=false}: {row: BehaviorRow; compact?: boolean}) {
  const a = row.assessment;
  return <div className="risk-summary">
    <div className="risk-title"><h3>{row.entity}</h3><strong>{a.learning ? "Learning" : row.score + " / 100"}</strong></div>
    <small>{row.kind === "user" ? "User" : "Device"} · {row.source} · {behaviorHour(row)}</small>
    {row.provider && <small>Provider tenant · {row.provider}</small>}
    {!compact && <>{a.learning ? <p>Scoring starts after 5 prior events across at least 3 days.</p> :
      a.reasons.length ? a.reasons.map(reason => <div className="risk-reason" key={reason.label}>
        <strong>+{reason.points}</strong><div><b>{reason.label}</b><div>{reason.explanation}</div></div>
      </div>) : <p>No risk factors triggered for this hour.</p>}
    {a.limited && <p>Sample limited to the latest 4,096 events. Earlier history may be missing.</p>}</>}
  </div>;
}

function BehaviorAlert({base, alert, refresh}: {base: string; alert: string; refresh: number}) {
  const {data, error} = useRecord<Page<BehaviorRow>>(base + "/behavior?alert=" + encodeURIComponent(alert), refresh);
  return <section aria-label="Behavior risk">{error ? <p role="alert">{error}</p> : !data ? <p>Loading risk…</p> :
    data.items.map(row => <RiskExplanation key={row.id} row={row}/>)}</section>;
}

type EntityRisk = {
  score: number; from: string; until: string; events: number; limited: boolean;
  factors: { label: string; points: number; max: number; reason: string; event?: string; alert?: string; case?: string }[];
};

function EntityRiskCard({tenant, id, refresh}: {tenant:string; id:string; refresh:number}) {
  const {data,error} = useRecord<EntityRisk>("tenants/" + encodeURIComponent(tenant) + "/behavior/" + id + "/risk", refresh);
  if (error || !data) return <p role={error ? "alert" : "status"}>{error || "Calculating entity risk…"}</p>;
  return <section className="entity-risk" aria-label="Entity risk">
    <h3>24-hour entity risk · {data.score}/100</h3>
    <p>{formatDate(data.from)} – {formatDate(data.until)} · {data.events.toLocaleString()} events</p>
    {data.limited && <p role="status">Event evidence limited to the latest 4,096 observations.</p>}
    <p>Strongest signal in each category, using current case status and asset criticality. This score guides review and does not trigger a response.</p>
    {data.factors.map(f => <div className="entity-factor" key={f.label}>
      <b>{f.label}</b><strong>{f.points}/{f.max}</strong>
      <meter min={0} max={f.max} value={f.points} aria-label={f.label}/>
      <span>{f.reason}</span>
      <div className="risk-links">
        {f.event && <a href={evidenceURL(tenant,"event",f.event)}>Event</a>}
        {f.alert && <a href={evidenceURL(tenant,"alert",f.alert)}>Alert</a>}
        {f.case && <a href={evidenceURL(tenant,"case",f.case)}>Case</a>}
      </div>
    </div>)}
  </section>;
}

function BehaviorDetail({row, tenant, refresh}: {row: BehaviorRow; tenant: string; refresh:number}) {
  const [view, setView] = useState("Overview");
  const a = row.assessment;
  const hour = new Date(row.hour).getUTCHours();
  const max = Math.max(1, ...a.hours);
  return <article className="panel risk-detail" aria-label="Behavior assessment">
    <RiskExplanation row={row} compact={view !== "Overview"}/>
    <div role="group" aria-label="Assessment views" className="assessment-views">
      {["Overview","Risk factors","Baseline","Evidence"].map(label =>
        <button key={label} type="button" aria-pressed={view===label} onClick={()=>setView(label)}>{label}</button>)}
    </div>
    {view==="Risk factors" &&
    <EntityRiskCard key={row.id} tenant={tenant} id={row.id} refresh={refresh}/>}
    {row.alert_id && <div className="risk-links">
      <a href={evidenceURL(tenant, "alert", row.alert_id)}>Investigate alert →</a>
      {row.case_id && <a href={evidenceURL(tenant, "case", row.case_id)}>View linked case →</a>}
      <small>Snapshot at detection</small>
    </div>}
    {view==="Overview" && <div className="risk-stats">
      <div><small>Events this hour</small><strong>{a.observed}</strong></div>
      <div><small>{row.kind === "user" ? "Failed actions" : "High severity"}</small><strong>{a.adverse}</strong></div>
      <div><small>Prior hourly peak</small><strong>{a.peak}</strong></div>
    </div>}
    {view==="Baseline" && <><h3>28-day baseline</h3>
    <small>{a.history} events across {a.days} active days · Previous complete UTC days</small>
    <div className="risk-chart" role="img" aria-label={"Prior event totals by UTC hour. " + a.hours.map((n,h) => h + ":00 " + n).join(", ")}>
      {a.hours.map((n,h) => <div key={h} title={h + ":00 UTC · " + n + " events"} data-current={h === hour}>
        <i style={{height: (n / max * 100) + "%"}}/>
      </div>)}
    </div>
    <div className="risk-axis"><span>00</span><span>06</span><span>12</span><span>18</span><span>23 UTC</span></div>
    <small>{a.hours[hour]} prior events at {String(hour).padStart(2,"0")}:00 UTC</small>
    </>}
    {view==="Evidence" && <><h3>Supporting events</h3>
    {!row.evidence.length && <p>No retained examples for this hour.</p>}
    {a.observed > row.evidence.length && <small>Showing {row.evidence.length} retained examples of {a.observed} events</small>}
    {row.evidence.map(e => <a className="risk-event" key={e.id} href={evidenceURL(tenant,"event",e.id)}>
      <span>{e.source_event_id}</span><small>{new Date(e.time).toISOString().slice(11,19)} UTC</small>
    </a>)}
    </>}
  </article>;
}

function BehaviorResults({path, tenant, refresh, paginate}: {path:string; tenant:string; refresh:number; paginate:(cursor:string)=>void}) {
  const {data, error} = useRecord<Page<BehaviorRow>>(path, refresh);
  const origin=useRecordOrigin();
  const [selection, select] = useState<string|null>(null);
  if (error || !data) return <p role={error ? "alert" : "status"}>{error || "Loading behavior…"}</p>;
  const selected = selection===null?data.items[0]:data.items.find(row => row.id === selection);
  if (!data.items.length) return <EmptyPanel icon="behavior" title="No matching activity">Check the filters or ingest authentication, API activity or Defender endpoint events for the last 24 hours.</EmptyPanel>;
  return <div className="record-layout studio-layout behavior-inspector">
    <section className="panel risk-list" aria-label="Risk ranking">
      <h3>Highest hourly score first</h3>
      <div>{data.items.map(row => <button key={row.id} type="button" aria-pressed={selected?.id === row.id} onClick={e=>{origin.remember(e.currentTarget);select(row.id);}}>
        <span><b>{row.entity}</b><small>{row.kind} · {row.source}</small><small>{behaviorHour(row)}</small></span>
        <strong data-alert={!!row.alert_id}>{row.assessment.learning ? "Learning" : row.score}</strong>
      </button>)}</div>
      {data.next && <button onClick={()=>paginate(data.next!)}>Next page</button>}
    </section>
    {selected&&<RecordPane key={selected.id} title="Risk investigation" focusOnOpen={selection!==null} back="← Risk ranking" close={()=>{select("");origin.restore();}}>
      <BehaviorDetail row={selected} tenant={tenant} refresh={refresh}/>
    </RecordPane>}
  </div>;
}

function BehaviorPanel({base, tenant, refresh}: {base:string; tenant:string; refresh:number}) {
  const [kind, setKind] = useState("");
  const [state, setState] = useState("");
  const [after, paginate] = useState("");
  const [entity, setEntity] = useState("");
  const [input, setInput] = useState("");
  const params = new URLSearchParams();
  for (const [k,v] of Object.entries({kind,state,entity,after})) if (v) params.set(k,v);
  const path = base + "/behavior" + (params.size ? "?" + params : "");
  return <div className="risk-workspace">
    <form className="panel risk-filters" onSubmit={e=>{e.preventDefault(); setEntity(input.trim()); paginate("");}}>
      <label>Entity type<select value={kind} onChange={e=>{setKind(e.target.value); paginate("");}}>
        <option value="">Users and devices</option><option value="user">Users</option><option value="device">Devices</option>
      </select></label>
      <label>Assessment<select value={state} onChange={e=>{setState(e.target.value); paginate("");}}>
        <option value="">All assessments</option><option value="alerted">Alerted · 60+</option><option value="watch">Watch · 1–59</option><option value="learning">Learning</option>
      </select></label>
      <label>Exact user or device ID<input type="search" value={input} onChange={e=>setInput(e.target.value)}/></label>
      <button type="submit">Search</button>
      {(kind || state || input || entity || after) && <button type="button" onClick={()=>{setKind("");setState("");setInput("");setEntity("");paginate("");}}>Reset</button>}
      {after && <button type="button" onClick={()=>paginate("")}>First page</button>}
    </form>
    <BehaviorResults key={path} {...{path,tenant,refresh,paginate}}/>
  </div>;
}

function AlertDetail({ path, tenant, refresh, writable, base, membership, saved, showCase, showEvent }: {
  path: string; tenant: string; refresh: number; writable: boolean; base: string; membership: Membership; saved: () => void; showCase: (id: string, initialTab?: InvestigationTab) => void; showEvent: (id: string) => void;
}) {
  const { data, error } = useRecord<Evidence>(path, refresh);
  const caseAccess = membership.scopes.includes("cases:read");
  const [tab,setTab]=useConsoleView<InvestigationTab>("alert","evidence",
    caseAccess?["evidence","timeline","graph","notes","response"]:["evidence","timeline","graph"]);
  const casePath = caseAccess && data?.case_id ? base + "/cases/" + data.case_id : "";
  const destination = tab === "notes" || tab === "response" ? tab : undefined;
  const [opening, setOpening] = useState(false);
  const [actionError, setActionError] = useState("");
  async function openCase() {
    setOpening(true);
    setActionError("");
    try {
      const item = await api<Case>(path + "/case", { method: "POST", body: "{}" });
      showCase(item.id, destination);
    } catch (failure) {
      setActionError(message(failure));
      setOpening(false);
    }
  }

  if (error || !data) return <p className="notice" role={error ? "alert" : "status"}>{error || "Loading evidence…"}</p>;
  return (
    <div className="detail-body alert-reader">
      <div className="alert-status"><Severity level={data.severity} />
      {caseAccess&&<span>{data.case_id?"Linked to case":"No case yet"}</span>}</div>
      <h2>{data.title}</h2>
      {data.behavior && <BehaviorAlert key={data.id} base={base} alert={data.id} refresh={refresh}/>}
      <div className="detail-actions">
        <a href={evidenceURL(tenant, "alert", path.slice(path.lastIndexOf("/") + 1))}>Permanent alert link</a>
        <button onClick={() => showEvent(data.event_id)}>{data.event.firewall ? "Open firewall event" : "Open source event"}</button>
        {actionError && <p role="alert">{actionError}</p>}
        {caseAccess && (data.case_id ? <button className="primary" onClick={() => showCase(data.case_id!, destination)}>{destination ? "View case " + investigationTabs[destination].toLowerCase() : "View case"}</button> :
          writable && <button className="primary" disabled={opening} onClick={openCase}>{opening ? "Opening…" : "Open case"}</button>)}
      </div>
      <InvestigationTabs active={tab} select={setTab} cases={caseAccess}>
        <RetainedView visible={tab === "evidence"}>
          <dl>
          <dt>Source</dt><dd>{data.source}</dd>
          <dt>Source event ID</dt><dd>{data.source_event_id}</dd>
          <dt>Event time</dt><dd>{formatDate(data.event.time)}</dd>
          <dt>Received</dt><dd>{formatDate(data.received_at)}</dd>
          <dt>Rule version</dt><dd>{data.rule_version}</dd>
        </dl>
        {data.event.firewall && <FirewallTraffic evidence={data.event.firewall} />}
        {!!data.ioc_matches?.length && <section className="ioc-matches" aria-labelledby="ioc-matches-heading">
          <h3 id="ioc-matches-heading">Matched indicators</h3>
          <ul className="entity-events">{data.ioc_matches.map((match) => <li key={match.kind + ":" + match.value + ":" + match.feed}>
            <strong><code>{match.value}</code></strong>
            <span>{match.kind} · {match.feed} · Confidence {match.confidence}</span>
            <span>{match.fields.join(", ")} · {formatDate(match.matched_at)}</span>
          </li>)}</ul>
        </section>}
        {!!data.sequence_events?.length && <section aria-label={data.behavior ? "Behavior evidence" : data.signin_sequence ? "Matching sign-in sequence" : "Matching event sequence"}>
          <h3>{data.behavior ? "Behavior evidence" : data.signin_sequence ? "Matching sign-in sequence" : "Matching event sequence"}</h3>
          <ol className="entity-events">
            {data.sequence_events.map((item) => <li key={item.id}>
              <a href={evidenceURL(tenant, "event", item.id)}>{item.source_event_id}</a>
              <span>{data.signin_sequence ? "Failed sign-in" : "Matching event"} · {item.source} · {formatDate(item.time)}</span>
            </li>)}
            <li><a href={evidenceURL(tenant, "event", data.event_id)}>{data.source_event_id}</a>
              <span>{data.signin_sequence ? "Successful sign-in" : "Triggering event"} · {data.source} · {formatDate(data.event.time)}</span></li>
          </ol>
        </section>}
        {data.event.endpoint && <EndpointSnapshots path={path} tenant={tenant} refresh={refresh} />}
        <h3>Event payload</h3>
        <details><summary>Normalized event</summary><pre>{JSON.stringify(data.event, null, 2)}</pre></details>
        {data.raw !== undefined && <details><summary>Raw evidence</summary><pre>{data.raw}</pre></details>}
        </RetainedView>
        <RetainedView visible={tab === "graph"}>
          <GraphNeighborhood path={path + "/graph"} tenant={tenant} refresh={refresh} />
        </RetainedView>
        <RetainedView visible={tab === "timeline"}>
          <TimelineEntries path={path + "/investigation"} tenant={tenant} refresh={refresh} showEvent={showEvent} />
        </RetainedView>
        {casePath && <>
          <RetainedView visible={tab === "notes"}>
            <h3>Linked case notes</h3>
            <CaseActivityFeed path={casePath + "/timeline"} casePath={casePath} membership={membership}
              refresh={refresh} writable={writable} changed={saved} />
          </RetainedView>
          <RetainedView visible={tab === "response"}>
            <h3>Linked case playbooks</h3>
            <ResponseActions path={casePath + "/responses"} membership={membership} refresh={refresh} changed={saved} />
          </RetainedView>
        </>}
        {destination && !casePath && <p className="muted">{writable ? "Open a case to record notes and manage response actions." :
          "No case linked. An analyst can open one for this alert."}</p>}
      </InvestigationTabs>
    </div>
  );
}

function EventRows({ items, selected, onSelect }: {
  items: EventRecord[]; selected?: string; onSelect: (id: string) => void;
}) {
  return (
    <ul className="hunt-rows">
      {items.map((item) => (
        <li key={item.id}>
          <button className="queue-row" aria-pressed={item.id === selected} onClick={() => onSelect(item.id)}>
            <span className="queue-copy">
              <strong>{item.event.message || item.source_event_id}</strong>
              <span>{item.source}{item.event.actor && " · "+item.event.actor}</span>
            </span>
            <span className="queue-meta">{item.alert_id && <span className="hunt-hit">Alert linked</span>}<time>{formatDate(item.event.time)}</time></span>
          </button>
        </li>
      ))}
    </ul>
  );
}

type Hunt = { expression?:string; q:string; actor:string; source:string; period:string; from?:string; to?:string };
type SavedHunt = {id:string; name:string; filters:Hunt};
const periods: Record<string,number> = {"1h":1,"6h":6,"24h":24,"7d":168};
const initialHunt: Hunt = {q:"", actor:"", source:"", period:"24h"};

function huntWindow(filters:Hunt) {
  const to = filters.period === "custom" ? Date.parse(filters.to ?? "") : Date.now();
  const from = filters.period === "custom" ? Date.parse(filters.from ?? "") : to - (periods[filters.period] ?? NaN) * 3600000;
  if (!(from < to && to-from <= 7*86400000)) throw new Error("Choose an increasing UTC interval of up to seven days.");
  return {from:new Date(from).toISOString(),to:new Date(to).toISOString()};
}

function EventSearch({ base, selected, onSelect, onSearch, initial=initialHunt }: {
  initial?: Hunt;
  base: string; selected?: string; onSelect: (id: string) => void; onSearch: () => void;
}) {
  const [showQuery,toggleQuery]=useState(true);
  const [draft,setDraft] = useState(initial);
  const [trail,setTrail] = useState<Hunt[]>([]);
  const [run,setRun] = useState(() => ({...initial,...huntWindow(initial)}));
  const [archive,setArchive] = useState(false);
  const [name,setName] = useState("");
  const [choice,setChoice] = useState("");
  const [confirming,setConfirming] = useState(false);
  const [busy,setBusy] = useState(false);
  const [error,setError] = useState("");
  const [notice,setNotice] = useState("");
  const [version,reload] = useState(0);
  const catalog = base + "/hunts";
  const saved = useRecord<SavedHunt[]>(catalog,version);
  const {q,source,actor,from,to,expression=""} = run;
  const path = base + "/events?" + new URLSearchParams({q,source,actor,from,to,expression});
  function execute(filters:Hunt, history:Hunt[] = []) {
    setError(""); setNotice("");
    try {
      setRun({...filters,...huntWindow(filters)});
      setTrail(history);
      setDraft(filters);
      onSearch();
    } catch (failure) {setError(message(failure));}
  }
  function edit(change:Partial<Hunt>) {
    setDraft({...draft,...change}); setChoice(""); setConfirming(false); setNotice(""); setError("");
  }
  async function changeCatalog(remove:boolean) {
    setBusy(true); setError(""); setNotice("");
    try {
      if (remove) {
        await api(catalog + "/" + choice, {method:"DELETE"});
        setChoice(""); setNotice("Saved hunt deleted. Current results are unchanged.");
      } else {
        huntWindow(draft);
        const result = await api<SavedHunt>(catalog,{method:"POST",body:JSON.stringify({name,filters:draft})});
        setName(""); setChoice(result.id); setNotice("Hunt saved for this workspace.");
      }
      reload(n=>n+1);
    } catch (failure) {setError(message(failure));}
    finally {setBusy(false);setConfirming(false);}
  }
  return <section className="panel queue event-results" aria-label="Event search results">
    <div className="section-line"><h2>{archive ? "Cold storage" : "Threat hunting"}</h2>
      {!archive&&<button type="button" aria-expanded={showQuery} onClick={()=>toggleQuery(!showQuery)}>{showQuery?"Hide query":"Show query"}</button>}
      <button type="button" aria-pressed={archive} onClick={() => {setArchive(!archive);onSearch();}}>{archive ? "Return to live events" : "Event archive"}</button>
    </div>
    {archive ? <ArchivedEventList path={base + "/event-archive"} onSelect={onSelect} /> : <>
      <div className="hunt-workbench"><aside aria-label="Hunt editor" hidden={!showQuery} className="hunt-sidebar"><div className="hunt-tools hunt-library">
        <label>My saved hunts<select value={choice} disabled={busy} onChange={e=>{
          const id=e.target.value;
          setChoice(id);setConfirming(false);
          const item=saved.data?.find(h=>h.id===id);
          execute(item?.filters ?? initialHunt);
        }}>
          <option value="">New hunt</option>
          {saved.data?.map(h=><option key={h.id} value={h.id}>{h.name}</option>)}
        </select></label>
        {choice && (confirming ? <>
          <button disabled={busy} onClick={()=>void changeCatalog(true)}>Confirm deletion</button>
          <button disabled={busy} onClick={()=>setConfirming(false)}>Cancel</button>
        </> : <button disabled={busy} onClick={()=>setConfirming(true)}>Delete hunt</button>)}
      </div>
      <form className="hunt-fields" aria-label="Hunt filters" onSubmit={e=>{e.preventDefault();execute(draft);}}>
        <details className="hunt-advanced">
          <summary>Advanced query{draft.expression?.trim()?" · Conditions set":""}</summary>
        <div className="hunt-editor">
          <label htmlFor="hunt-code">Advanced query</label>
          <textarea id="hunt-code" rows={3} spellCheck={false} maxLength={2048} value={draft.expression ?? ""}
            placeholder={"status_id = 2\nmessage ~ sign-in"} aria-describedby="hunt-help"
            onChange={e=>edit({expression:e.target.value})} onKeyDown={e=>{
              if(e.key==="Enter" && (e.ctrlKey || e.metaKey)){e.preventDefault();e.currentTarget.form?.requestSubmit();}
            }}/>
          <div id="hunt-help">All lines must match · = equals · != excludes · ~ contains · Ctrl or ⌘ + Enter to run</div>
          <div className="hunt-insert">{[...Object.keys(huntLabels),"message","source_event_id"].map(key=>
            <button key={key} type="button" aria-label={"Insert "+key} onClick={()=>{
              edit({expression:[draft.expression?.trim(),key+(key==="message"?" ~ ":" = ")].filter(Boolean).join("\n")});
              document.getElementById("hunt-code")?.focus();
            }}>{key}</button>)}</div>
        </div>
        </details>
        <label>Actor or message<input type="search" value={draft.q} onChange={e=>edit({q:e.target.value})} placeholder="Search event terms" maxLength={160}/></label>
        <label>Source<input value={draft.source} onChange={e=>edit({source:e.target.value})} placeholder="All sources" maxLength={128}/></label>
        <label>Exact actor<input value={draft.actor} onChange={e=>edit({actor:e.target.value})} placeholder="Any identity" maxLength={256}/></label>
        <label>Received during<select value={draft.period} onChange={e=>edit({period:e.target.value,from:undefined,to:undefined})}>
          <option value="1h">Last hour</option><option value="6h">Last 6 hours</option><option value="24h">Last 24 hours</option>
          <option value="7d">Last 7 days</option><option value="custom">Fixed UTC interval</option>
        </select></label>
        {draft.period==="custom" && (["from","to"] as const).map(key=><label key={key}>{key==="from"?"From UTC":"Until UTC (exclusive)"}
          <input type="datetime-local" required step="1" value={draft[key]?.slice(0,19) ?? ""}
            onChange={e=>edit({[key]:e.target.value ? new Date(e.target.value+"Z").toISOString() : undefined})}/></label>)}
        <button type="submit" className="primary">{draft.period==="24h"?"Search last 24 hours":"Run hunt"}</button>
        <button type="button" onClick={()=>{setChoice("");setConfirming(false);execute(initialHunt);}}>Reset hunt</button>
      </form>
      <details className="hunt-save"><summary>Save filters as a private hunt</summary>
        <form className="hunt-tools" onSubmit={e=>{e.preventDefault();void changeCatalog(false);}}>
          <label>Hunt name<input value={name} onChange={e=>setName(e.target.value)} maxLength={80} required/></label>
          <button disabled={busy || !name.trim()}>Save hunt</button>
        </form>
        <small>Only you can use this hunt in this workspace. Relative periods move forward each time you run it.</small>
      </details>
      </aside><div className="hunt-output">
      {(error || saved.error) && <p className="notice" role="alert">{error || saved.error}</p>}
      {notice && <p className="notice" role="status">{notice}</p>}
      <div className="hunt-summary">
        {trail.length>0 && <button type="button" onClick={()=>{setChoice("");setConfirming(false);execute(trail[trail.length-1]!,trail.slice(0,-1));}}>Back to previous hunt</button>}
        Received {formatDate(from)} – {formatDate(to)}
        {[expression && expression.split("\n").join(" ∧ "),q && "Terms · "+q,source && "Source · "+source,actor && "Actor · "+actor].filter(Boolean).map(value=><span key={value}>{value}</span>)}
      </div>
      <EventSearchResults expression={expression} key={path} path={path} selected={selected} onSelect={onSelect} from={from} to={to}
        pivot={value=>{setChoice("");setConfirming(false);execute({...run,...value,period:"custom"},[...trail.slice(-9),{...run,period:"custom"}]);}}/>
    </div></div></>}
  </section>;
}

type ArchiveEntry = { id: string; source: string; source_event_id: string; received_at: string; archived_at: string };

function ArchivedEventList({ path, onSelect }: { path: string; onSelect: (id: string) => void }) {
  const { current, error, loading, loadMore } = usePage<ArchiveEntry>(path, 0);
  return <>
    <h2>Archived events</h2>
    {error && <p role="alert">{error}</p>}
    {loading && <p role="status">Loading archived events…</p>}
    {current && !current.items.length && <p>No archived events in this workspace.</p>}
    <ul className="entity-events" aria-label="Archived events">
      {current?.items.map((item) => <li key={item.id}>
        <button onClick={() => onSelect(item.id)}>{item.source_event_id}</button>
        <span>{item.source} · Received {formatDate(item.received_at)}</span>
        <time>Archived {formatDate(item.archived_at)}</time>
      </li>)}
    </ul>
    {current?.next && <button disabled={loading} onClick={loadMore}>Load more archived events</button>}
  </>;
}

type HuntStats = {bins:number[]; fields:Record<string,{value:string;count:number}[]>};
const huntLabels:Record<string,string> = {source:"Source",actor:"Actor",class_uid:"Class UID",activity_id:"Activity ID",status_id:"Status ID"};

function HuntInsights({stats,expression,from,to,pivot}:{stats:HuntStats;expression:string;from:string;to:string;pivot:(value:Partial<Hunt>)=>void}) {
  const [field,setField]=useState("source");
  const [inspect,setInspect]=useState<number>();
  const start=Date.parse(from), duration=Date.parse(to)-start;
  const boundary=(i:number)=>new Date(start+Math.ceil(i*duration/24)).toISOString();
  const peak=Math.max(...stats.bins);
  const total=stats.bins.reduce((a,b)=>a+b,0);
  const values=stats.fields[field] ?? [];
  const interval=(i:number)=>boundary(i)+" – "+boundary(i+1);
  if(!total) return <p className="notice">No matching events in this interval.</p>;
  return <div className="hunt-insights">
    <figure className="hunt-timeline">
      <figcaption><strong>{total.toLocaleString()} matching events</strong><span>Receipt time · Peak {peak}</span></figcaption>
      <div>{stats.bins.map((count,i)=>{
        const label=count+" events · "+interval(i);
        return <button type="button" key={i} disabled={!count || duration<=24} aria-label={label} title={label}
          onFocus={()=>setInspect(i)} onMouseEnter={()=>setInspect(i)} onMouseLeave={()=>setInspect(undefined)} onBlur={()=>setInspect(undefined)}
          onClick={()=>pivot({from:boundary(i),to:boundary(i+1)})}>
          <span style={{height:(count/peak*100)+"%"}}/>
        </button>;
      })}</div>
      <footer><time>{formatDate(from)}</time><time>{formatDate(to)}</time></footer>
      <p>{inspect===undefined ? "Select a bar to investigate that interval." : stats.bins[inspect]+" events · "+interval(inspect)}</p>
    </figure>
    <section className="hunt-explorer" aria-label="Field explorer">
      <div><strong>Field explorer</strong><select aria-label="Explore field" value={field} onChange={e=>setField(e.target.value)}>
        {Object.entries(huntLabels).map(([key,label])=><option key={key} value={key}>{label}</option>)}
      </select></div>
      <small>Top values · All matching events</small>
      <div className="hunt-values">
        {!values.length && <small>No populated values</small>}
        {values.map(({value,count})=><div key={value}>
          <button aria-label={"Filter by "+field+" "+value} title={value} onClick={()=>pivot(
            field==="source" ? {source:value} : field==="actor" ? {actor:value} :
            {expression:[expression,field+" = "+JSON.stringify(value)].filter(Boolean).join("\n")}
          )}><span>{value}</span><b>{count}</b><i style={{width:(100*count/total)+"%"}}/></button>
          <button aria-label={"Exclude "+field+" "+value} title="Exclude value" onClick={()=>pivot({
            expression:[expression,field+" != "+JSON.stringify(value)].filter(Boolean).join("\n")
          })}>−</button>
        </div>)}
      </div>
    </section>
  </div>;
}

function EventSearchResults({ path, selected, onSelect, pivot, from, to, expression }: {
  from:string; to:string; expression:string;
  pivot:(value:Partial<Hunt>)=>void;
  path: string; selected?: string; onSelect: (id: string) => void;
}) {
  const { current, error, loading, loadMore } = usePage<EventRecord>(path, 0);
  const [mode,setMode] = useState("Event records");
  const [size,setSize] = useState(10);
  const [offset,setOffset] = useState(0);
  const rows = current?.items.slice(offset,offset+size) ?? [];
  const end = offset + rows.length;
  const loaded = current?.items.length ?? 0;
  const [pending,setPending] = useState(false);
  useEffect(() => {
    if (!pending || loading) return;
    if (!error && loaded > offset + size) setOffset(offset + size);
    setPending(false);
  }, [pending,loading,loaded,error,offset,size]);

  function nextPage() {
    if (end < loaded) setOffset(end);
    else if (current?.next) {
      setPending(true);
      void loadMore();
    }
  }
  return <>
    <ModuleViews label="Search results view" options={["Event records","Timeline & fields"]} active={mode} change={setMode}/>
    {error && <p className="notice" role="alert">{error}</p>}
    {!error && !current && <p className="notice" role="status">Loading events…</p>}
    {current?.items.length === 0 && <p className="notice">No matching events.</p>}
    {current && loaded > 0 && mode === "Event records" && <>
      <div className="hunt-facets">
        <strong aria-live="polite">{offset+1}–{end} of {loaded}{current.next ? "+" : ""}</strong>
        <span>{rows.filter(item=>item.alert_id).length} with alerts on this page</span>
        <label>Rows per page<select disabled={loading} value={size} onChange={event=>{
          setSize(Number(event.target.value)); setOffset(0);
        }}>{[10,25,50].map(n=><option key={n}>{n}</option>)}</select></label>
        <button disabled={loading || offset===0} onClick={()=>setOffset(Math.max(0,offset-size))}>Previous</button>
        <button disabled={loading || (end===loaded && !current.next)} onClick={nextPage}>Next</button>
      </div>
      <EventRows items={rows} selected={selected} onSelect={onSelect}/>
    </>}
    {loaded>0 && <RetainedView visible={mode==="Timeline & fields"}>
      <HuntSummary path={path} expression={expression} from={from} to={to} pivot={value=>{
        setMode("Event records");
        pivot(value);
      }}/>
    </RetainedView>}
  </>;
}

function HuntSummary({path,expression,from,to,pivot}: {
  path:string; expression:string; from:string; to:string; pivot:(value:Partial<Hunt>)=>void;
}) {
  const stats=useRecord<HuntStats>(path+"&summary=1",0);
  if (!stats.data) return <p className="notice" role="status">{stats.error
    ? "Timeline and fields unavailable. Narrow the search interval or retry." : "Loading timeline and fields…"}</p>;
  return <HuntInsights stats={stats.data} expression={expression} from={from} to={to} pivot={pivot}/>;
}

type GraphKind = "entity" | "identity" | "device" | "event" | "alert" | "case" | "indicator";
type GraphNode = { event_time?: number; key: string; kind: GraphKind; label: string; context?: string; record_id?: string };
type GraphData = {
  root: string;
  nodes: GraphNode[];
  edges: { from: string; to: string; label: string }[];
  window_minutes: number;
  truncated: boolean;
};
const graphKinds: Record<GraphKind, string> = {
  entity: "Entity", identity: "Identity", device: "Device", event: "Event", alert: "Alert", case: "Case", indicator: "Indicator",
};

function InvestigationGraph({ graph, path, tenant }: { graph?: GraphResult; path: string; tenant: string }) {
  const [open, setOpen] = useState(false);
  return <details onToggle={event => setOpen(event.currentTarget.open)}>
    <summary>Investigation graph</summary>
    {open && (graph ? <GraphNeighborhoodView graph={graph} tenant={tenant} /> :
      <GraphNeighborhood path={path} tenant={tenant} refresh={0}/>)}
  </details>;
}

function GraphNeighborhood({ path, tenant, refresh }: { path: string; tenant: string; refresh: number }) {
  const graph=useRecord<GraphData>(path,refresh);
  return <GraphNeighborhoodView graph={graph} tenant={tenant}/>;
}

type GraphResult={data?:GraphData;error:string};
function GraphNeighborhoodView({graph,tenant}:{graph:GraphResult;tenant:string}){
  const {data,error}=graph;
  const [trail, setTrail] = useState<string[]>([]);
  const heading = useRef<HTMLHeadingElement>(null);
  const restoreFocus = useRef(false);
  const nodes = new Map(data?.nodes.map((node) => [node.key, node]));
  const selected = nodes.get(trail.at(-1) ?? "") ?? nodes.get(data?.root ?? "");
  useEffect(() => {
    if (restoreFocus.current) {
      heading.current?.focus();
      restoreFocus.current = false;
    }
  }, [trail]);

  if (!data || !selected) return <p role={error ? "alert" : "status"}>{error || "Loading investigation graph…"}</p>;

  const neighbors = new Map<string, { node: GraphNode; relationships: string[] }>();
  for (const edge of data.edges) {
    const key = edge.from === selected.key ? edge.to : edge.to === selected.key ? edge.from : undefined;
    const node = key ? nodes.get(key) : undefined;
    if (!node) continue;
    const existing = neighbors.get(node.key);
    if (existing) existing.relationships.push(edge.label);
    else neighbors.set(node.key, { node, relationships: [edge.label] });
  }
  function pivot(next: string[]) {
    restoreFocus.current = true;
    setTrail(next);
  }
  const kind = selected.kind;

  return <section className="investigation-graph" aria-label="Investigation graph">
    <p className="muted">Correlated events within ±{data.window_minutes} minutes of the starting event, with linked case evidence.</p>
    {data.truncated && <p role="status">This graph shows a limited set of evidence. Open a record to investigate it in more detail.</p>}
    <div className="graph-controls">
      {trail.length > 0 && <button type="button" onClick={() => pivot(trail.slice(0, -1))}>Back one pivot</button>}
      {trail.length > 1 && <button type="button" onClick={() => pivot([])}>Return to starting record</button>}
    </div>
    <div className="graph-neighborhood">
      <div className="graph-focus" data-kind={kind}>
        <span>{graphKinds[kind]}</span>
        <h3 tabIndex={-1} ref={heading}>{selected.label}</h3>
        {selected.context && <p>{selected.context}</p>}
        {selected.record_id && (kind === "event" || kind === "alert" || kind === "case") &&
          <a href={evidenceURL(tenant, kind, selected.record_id)}>Open {kind} evidence</a>}
      </div>
      {neighbors.size > 0 ? <ul className="graph-branches" aria-label="Connected records">
        {[...neighbors.values()].map(({ node, relationships }) => <li key={node.key}>
          <span className="graph-edge-label">{relationships.join(" · ")}</span>
          <button type="button" data-kind={node.kind} aria-label={graphKinds[node.kind] + " " + node.label}
            onClick={() => pivot([...trail, node.key])}>
            <span>{graphKinds[node.kind]}</span>
            <strong>{node.label}</strong>
            {node.context && <small>{node.context}</small>}
          </button>
        </li>)}
      </ul> : <p>No connected records in this graph.</p>}
    </div>
  </section>;
}

function EntityTimeline({ path, tenant, refresh, showEvent }: {
  path: string; tenant: string; refresh: number; showEvent: (id: string) => void;
}) {
  const [open, setOpen] = useState(false);
  return <details onToggle={(event) => setOpen(event.currentTarget.open)}>
    <summary>Entity timeline</summary>
    {open && <TimelineEntries path={path} tenant={tenant} refresh={refresh} showEvent={showEvent} />}
  </details>;
}

function TimelineEntries({ path, tenant, refresh, showEvent }: {
  path: string; tenant: string; refresh: number; showEvent: (id: string) => void;
}) {
  const { data, error } = useRecord<Investigation>(path, refresh);
  if (error || !data) return <p role={error ? "alert" : "status"}>{error || "Loading entity timeline…"}</p>;
  const events = [data.seed, ...data.related].sort((a, b) => b.event.time - a.event.time);
  const entities = data.entity_ids ?? (data.entity_id ? [data.entity_id] : []);
  const endpoint = data.seed.event.endpoint;
  return <div>
    {entities.length > 0 ? <p><strong>{entities.join(", ")}</strong> · Configured entity aliases</p> :
      endpoint ? <p>{endpoint.devices?.some((device) => device.id) ? "Same-source Defender device matches" : "No Defender device ID was recorded for the alert event."}</p> :
        data.actor ? <p>Actor {data.actor} · Same-source matches</p> : <p>No actor was recorded for the alert event.</p>}
    <p className="muted">±{data.window_minutes} minutes around the alert event</p>
    {data.related.length === 0 && <p>No related events in this window.</p>}
    <ol className="entity-events" aria-label="Entity events, newest first">
      {events.map((item) => (
        <li key={item.id}>
          <a href={"/?" + new URLSearchParams({ evidence: "event", tenant, id: item.id })}
            onClick={(event) => {
              if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
              event.preventDefault();
              showEvent(item.id);
            }}>{item.event.message || item.source_event_id}</a>
          <span>{item.source} · {item.event.endpoint ? "Device observation" : item.event.firewall ? "Firewall traffic" : "Identity activity"}</span>
          {item.event.endpoint ?
            item.event.endpoint.devices?.map((device, index) => <span key={index}>{[device.name, device.id].filter(Boolean).join(" · ")}</span>) :
            <span>{item.event.actor || item.source_event_id}</span>}
          <time>{formatDate(item.event.time)}{item.id === data.seed.id ? " · Alert event" : ""}</time>
        </li>
      ))}
    </ol>
    {data.truncated && <p>Showing the 50 most recent matches and the alert event.</p>}
  </div>;
}

function EventDetail({ path, tenant, showAlert }: { path: string; tenant: string; showAlert?: (id: string) => void }) {
  const { data, error } = useRecord<EventRecord>(path, 0);
  if (error || !data) return <p className="notice" role={error ? "alert" : "status"}>{error || "Loading event…"}</p>;
  const alertID = data.alert_id;
  return (
    <div className="detail-body">
      <h2>{data.source_event_id}</h2>
      {data.event.message && <p className="event-summary">{data.event.message}</p>}
      <p><a href={evidenceURL(tenant, "event", data.id)}>Permanent event link</a></p>
      <dl><dt>Source</dt><dd>{data.source}</dd><dt>Event time</dt><dd>{formatDate(data.event.time)}</dd>
        <dt>Event ID</dt><dd><code>{data.id}</code></dd></dl>
      {alertID && showAlert && <button className="primary" onClick={() => showAlert(alertID)}>View alert</button>}
      {data.archived_at && <p>Retrieved from archive · {formatDate(data.archived_at)}</p>}

      {data.event.endpoint && <DefenderEvidence evidence={data.event.endpoint} />}
      {data.event.firewall && <FirewallTraffic evidence={data.event.firewall} />}
      <details><summary>Normalized event</summary><pre>{JSON.stringify(data.event, null, 2)}</pre></details>
      {data.raw !== undefined && <details><summary>Raw evidence</summary><pre>{data.raw}</pre></details>}
      {!data.archived_at && <InvestigationGraph path={path + "/graph"} tenant={tenant} />}

    </div>
  );
}

type CaseActivityEntry = {
  id: string;
  kind: string;
  created_at: string;
  actor?: string;
  detail: {
    note?: string; label?: string; artifact_id?: string; task_title?: string; task_owner?: string; event_id?: string; alert_id?: string; previous_owner?: string;
    new_owner?: string; playbook?: string; run_id?: string; issue_key?: string; issue_url?: string;
  };
};

const caseActivityLabels: Record<string, string> = {
  "case.opened": "Case opened", "case.updated": "Disposition updated", "case.alert_group_linked": "Alert group linked", "case.sla_escalated": "SLA escalated",
  sequence_evidence: "Matching sequence event", sequence_success: "Triggering sequence event", note: "Analyst note", disposition_note: "Disposition note", alert_linked: "Alert linked", event_linked: "Evidence linked",
  closure_report_saved: "Closure report filed",
  "evidence.artifact_uploaded": "Forensic evidence uploaded",
  "evidence.artifact_released": "Verified evidence released",
  "evidence.artifact_exported": "Verified evidence included in export",
  "case.evidence_export_released": "Case evidence export released",
  "evidence.artifact_integrity_failed": "Evidence integrity verification failed",
  task_added: "Task added", task_updated: "Task updated", task_completed: "Task completed", task_reopened: "Task reopened",
  assignment_added: "Case assigned", assignment_cleared: "Assignment cleared", handoff: "Analyst handoff",
  "response.requested": "Playbook requested", "response.approved": "Playbook approved",
  "response.executed": "Playbook executed", "response.rejected": "Playbook rejected",
  "response.rolled_back": "Playbook rolled back", "response.expired": "Playbook expired",
  "response.failed": "Playbook failed", "response.step_conflict": "Playbook step failed",
  "response.step_rolled_back": "Playbook step rolled back", "response.step_applied": "Playbook step applied",
  "response.step_skipped": "Playbook step skipped",
  "integration.slack_queued": "Slack escalation queued", "integration.slack_retrying": "Slack retry scheduled",
  "integration.slack_delivered": "Slack escalation delivered", "integration.slack_failed": "Slack escalation failed",
  "integration.jira_queued": "Jira ticket queued", "integration.jira_retrying": "Jira retry scheduled",
  "integration.jira_delivered": "Jira ticket created", "integration.jira_failed": "Jira ticket creation failed",
  "integration.jira_status_imported": "Status received from Jira", "integration.jira_status_exported": "Status sent to Jira", "integration.jira_status_reconciled": "Jira status confirmed",
  "integration.jira_sync_delayed": "Jira sync delayed", "integration.jira_sync_recovered": "Jira sync recovered",
  jira_comment_in: "Comment from Jira", jira_comment_out: "Comment shared with Jira",
  "integration.jira_comment_retrying": "Jira comment retry scheduled",
  "integration.jira_comment_delivered": "Jira comment delivered", "integration.jira_comment_failed": "Jira comment delivery failed",
};

function evidenceURL(tenant: string, kind: "alert" | "event" | "case" | "audit", id: string) {
  return "/?" + new URLSearchParams({ evidence: kind, tenant, id });
}

function CaseActivityTimeline({ path, membership, refresh, writable, changed }: {
  path: string; membership: Membership; refresh: number; writable: boolean; changed: () => void;
}) {
  const [open, setOpen] = useState(false);
  return <details data-incident="notes" onToggle={(event) => setOpen(event.currentTarget.open)}>
    <summary>Activity timeline</summary>
    {open && <CaseActivityFeed path={path + "/timeline"} casePath={path} membership={membership} refresh={refresh} writable={writable} changed={changed} />}
  </details>;
}

function CaseActivityFeed({ path, casePath, membership, refresh, writable, changed }: {
  path: string; casePath: string; membership: Membership; refresh: number; writable: boolean; changed: () => void;
}) {
  const { current, error, loading, loadMore } = usePage<CaseActivityEntry>(path, refresh);
  return <section aria-label="Case activity timeline">
    {writable && <ActivityComposer path={path} membership={membership} saved={changed} />}
    {error && <p role="alert">{error}</p>}
    {!current && !error && <p role="status">Loading case activity…</p>}
    {current?.items.length === 0 && <p>No activity recorded.</p>}
    {current && <ol className="entity-events" aria-label="Case activity, newest first">
      {current.items.map((item) => {
        const detail = item.detail;
        return <li key={item.id}>
          <strong>{caseActivityLabels[item.kind] ?? "Case activity"}</strong>
          <time dateTime={item.created_at}>{formatDate(item.created_at)}{item.actor ? " · " + item.actor : ""}</time>
          {(detail.previous_owner || detail.new_owner) && <span>{detail.previous_owner || "Unassigned"} → {detail.new_owner || "Unassigned"}</span>}
          {detail.playbook && <span>{detail.playbook === "hold_disposition" ? "Hold disposition" : detail.playbook === "priority_review" ? "Priority review" : "Case-local sequence"}</span>}
          {detail.run_id && <span>Run {detail.run_id}</span>}
          {detail.task_title && <span>{detail.task_title} · {detail.task_owner || "Unassigned"}</span>}
          {detail.note && <p className="activity-note">{detail.note}</p>}
          {detail.alert_id && <a href={evidenceURL(membership.tenant, "alert", detail.alert_id)}>
            {item.kind === "case.opened" ? "Opening alert" : detail.label || "Linked alert"}
          </a>}
          {detail.event_id && <a href={evidenceURL(membership.tenant, "event", detail.event_id)}>
            {item.kind === "case.opened" ? "Original event" : detail.label || "Linked event"}
          </a>}
          {detail.artifact_id && <a href={artifactDownload(casePath, detail.artifact_id)}>{detail.label || "Download evidence"}</a>}
          {detail.issue_url && <a href={detail.issue_url} target="_blank" rel="noreferrer">{detail.issue_key}</a>}
        </li>;
      })}
    </ol>}
    {current?.next && <button disabled={loading} onClick={loadMore}>Load older activity</button>}
  </section>;
}

function ActivityComposer({ path, membership, saved }: {
  path: string; membership: Membership; saved: () => void;
}) {
  const [kind, setKind] = useState("note");
  const [value, setValue] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState("");
  const canLinkEvents = membership.scopes.includes("events:read");
  const canLinkAlerts = canLinkEvents && membership.scopes.includes("alerts:read");
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true); setError(""); setStatus("");
    try {
      let input: { kind: string; note?: string; id?: string };
      if (kind === "note") {
        input = { kind, note: value };
      } else {
        let id = value.trim();
        if (!/^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(id)) {
          const link = new URL(id, window.location.origin);
          if (link.origin !== window.location.origin || link.pathname !== "/" ||
            link.searchParams.get("tenant") !== membership.tenant || link.searchParams.get("evidence") !== kind) {
            throw new Error("Use an evidence link from this workspace.");
          }
          id = link.searchParams.get("id") ?? "";
        }
        input = { kind, id };
      }
      await api(path, { method: "POST", body: JSON.stringify(input) });
      setValue("");
      setStatus(kind === "note" ? "Note saved." : "Evidence linked.");
      saved();
    } catch (err) { setError(message(err)); }
    finally { setBusy(false); }
  }
  return <form className="notice" onSubmit={submit}>
    {(canLinkEvents || canLinkAlerts) && <label>Activity type <select value={kind} disabled={busy} onChange={(event) => {
      setKind(event.target.value); setValue(""); setError(""); setStatus("");
    }}>
      <option value="note">Analyst note</option>
      {canLinkEvents && <option value="event">Link event</option>}
      {canLinkAlerts && <option value="alert">Link alert</option>}
    </select></label>}
    {kind === "note" ? <label>Activity note<textarea value={value} disabled={busy} onChange={(event) => setValue(event.target.value)}
      required maxLength={4000} rows={3} /></label> :
      <label>Evidence link or UUID<input value={value} disabled={busy} onChange={(event) => setValue(event.target.value)}
        required maxLength={512} /></label>}
    <button disabled={busy}>{kind === "note" ? "Add note" : "Link evidence"}</button>
    {error && <p role="alert">{error}</p>}
    {status && <p role="status">{status}</p>}
  </form>;
}

type CaseTask = { id: string; title: string; owner: string; completed: boolean; revision: number };

function CaseChecklist({ path, base, refresh, writable, canAssign, changed }: {
  path: string; base: string; refresh: number; writable: boolean; canAssign: boolean; changed: () => void;
}) {
  const [open, setOpen] = useState(false);
  return <details onToggle={(event) => setOpen(event.currentTarget.open)}>
    <summary>Investigation tasks</summary>
    {open && <CaseTaskList path={path + "/tasks"} base={base} refresh={refresh} writable={writable}
      canAssign={canAssign} changed={changed} />}
  </details>;
}

function CaseTaskList({ path, base, refresh, writable, canAssign, changed }: {
  path: string; base: string; refresh: number; writable: boolean; canAssign: boolean; changed: () => void;
}) {
  const { data, error } = useRecord<{ items: CaseTask[] }>(path, refresh);
  const [editing, setEditing] = useState<CaseTask | "new">();
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState("");
  async function toggle(task: CaseTask) {
    setActionError("");
    setBusy(true);
    try {
      const { title, owner, revision, completed } = task;
      await api(path + "/" + task.id, { method: "PATCH", body: JSON.stringify({ title, owner, revision, completed: !completed }) });
      changed();
    } catch (err) {
      setActionError(message(err));
      changed();
    } finally {
      setBusy(false);
    }
  }
  return <section aria-label="Case investigation tasks">
    {error && <p role="alert">{error}</p>}
    {actionError && <p role="alert">{actionError}</p>}
    {!data && !error && <p role="status">Loading investigation tasks…</p>}
    {data?.items.length === 0 && <p>No investigation tasks yet.</p>}
    {writable && data && !editing && <button disabled={busy || data.items.length >= 64}
      onClick={() => setEditing("new")}>Add task</button>}
    {editing && <CaseTaskEditor key={editing === "new" ? "new" : editing.id} path={path} base={base}
      task={editing === "new" ? undefined : editing} canAssign={canAssign}
      cancel={() => setEditing(undefined)} saved={() => { setEditing(undefined); changed(); }} />}
    {data && <ul className="entity-events" aria-label="Investigation task checklist">
      {data.items.map((task) => <li key={task.id} aria-label={task.title}>
        <strong>{task.title}</strong><span>{task.completed ? "Completed" : "Open"} · {task.owner || "Unassigned"}</span>
        {writable && <>
          <button disabled={busy || !!editing} onClick={() => void toggle(task)}>{task.completed ? "Reopen task" : "Complete task"}</button>
          <button disabled={busy || !!editing} onClick={() => setEditing(task)}>Edit task</button>
        </>}
      </li>)}
    </ul>}
  </section>;
}

function CaseTaskOwner({ base, owner, change }: { base: string; owner: string; change: (owner: string) => void }) {
  const [filter, setFilter] = useState("");
  const roster = useRecord<{ items: string[]; truncated: boolean }>(base + "/case-assignees?q=" + encodeURIComponent(filter), 0);
  const options = new Set([...(owner ? [owner] : []), ...(roster.data?.items ?? [])]);
  return <>
    <label>Filter task assignees<input type="search" value={filter} maxLength={255} onChange={(event) => setFilter(event.target.value)} /></label>
    {roster.error && <p role="alert">{roster.error}</p>}
    <label>Task assignee<select value={owner} onChange={(event) => change(event.target.value)}>
      <option value="">Unassigned</option>
      {[...options].map((name) => <option key={name}>{name}</option>)}
    </select></label>
  </>;
}

function CaseTaskEditor({ path, base, task, canAssign, cancel, saved }: {
  path: string; base: string; task?: CaseTask; canAssign: boolean; cancel: () => void; saved: () => void;
}) {
  const [title, setTitle] = useState(task?.title ?? "");
  const [owner, setOwner] = useState(task?.owner ?? "");
  const [id] = useState(() => task?.id ?? crypto.randomUUID());
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      await api(task ? path + "/" + task.id : path, {
        method: task ? "PATCH" : "POST",
        body: JSON.stringify(task ? { title, owner, completed: task.completed, revision: task.revision } : { id, title, owner }),
      });
      saved();
    } catch (err) {
      setError(message(err));
    } finally {
      setBusy(false);
    }
  }
  return <form className="notice search-form record-editor" aria-label="Investigation task editor" onSubmit={submit}>
    <label>Task title<input value={title} required maxLength={200} onChange={(event) => setTitle(event.target.value)} /></label>
    {canAssign && <CaseTaskOwner base={base} owner={owner} change={setOwner} />}
    <div className="editor-actions"><button type="submit" className="primary" disabled={busy || !title.trim()}>Save task</button>
    <button type="button" disabled={busy} onClick={cancel}>Cancel task edit</button></div>
    {error && <p role="alert">{error}</p>}
  </form>;
}

type CaseClosureFields = { findings: string; actions_taken: string; impact: string; root_cause: string; follow_up: string };

const closureFieldLabels: Record<keyof CaseClosureFields, string> = {
  findings: "Findings", actions_taken: "Actions taken", impact: "Impact", root_cause: "Root cause", follow_up: "Follow-up",
};

type CaseClosureReport = {
  id: string; case_revision: number; created_at: string; author: string; disposition: CaseStatus;
  report: Partial<CaseClosureFields>; evidence: { id: string; kind: "alert" | "event" | "artifact"; label: string }[]; evidence_limited: boolean;
};

function CaseClosureReports({ path, tenant, refresh, canExport }: { path: string; tenant: string; refresh: number; canExport: boolean }) {
  const [open, setOpen] = useState(false);
  return <details onToggle={(event) => setOpen(event.currentTarget.open)}>
    <summary>Closure reports</summary>
    {open && <ClosureReportHistory path={path} tenant={tenant} refresh={refresh} canExport={canExport} />}
  </details>;
}

function ClosureReportHistory({ path, tenant, refresh, canExport }: { path: string; tenant: string; refresh: number; canExport: boolean }) {
  const [before, setBefore] = useState<number>();
  const { data, error } = useRecord<{ items: CaseClosureReport[]; next?: number }>(
    path + "/closure-reports" + (before ? "?before=" + before : ""), refresh);
  return <section aria-label="Case closure reports">
    {error && <p role="alert">{error}</p>}
    {!data && !error && <p role="status">Loading closure reports…</p>}
    {!!data?.items.length && canExport && <AuditHandoff key={path} casePath={path} tenant={tenant} />}
    {data?.items.length === 0 && <p>No closure reports filed.</p>}
    {data?.items.map((item, index) => <details key={item.id} open={!before && index === 0}>
      <summary>{statusLabels[item.disposition]} · {formatDate(item.created_at)} · Case revision {item.case_revision}</summary>
      <p className="muted">Filed by {item.author}</p>
      <dl>{(Object.keys(closureFieldLabels) as (keyof CaseClosureFields)[]).map((field) => item.report[field] && (
        <div key={field}><dt>{closureFieldLabels[field]}</dt><dd className="activity-note">{item.report[field]}</dd></div>
      ))}</dl>
      {!!item.evidence.length && <ul className="entity-events" aria-label="Closure evidence">
        {item.evidence.map((ref) => <li key={ref.kind + ":" + ref.id}>
          <a href={ref.kind === "artifact" ? artifactDownload(path, ref.id) : evidenceURL(tenant, ref.kind, ref.id)}>{ref.label}</a>
          <span>{ref.kind === "artifact" ? "Forensic file" : ref.kind}</span>
        </li>)}
      </ul>}
      {item.evidence_limited && <p>Showing the first 100 evidence links. Open the case timeline for more.</p>}
    </details>)}
    {before && <button onClick={() => setBefore(undefined)}>Latest closure reports</button>}
    {data?.next && <button onClick={() => setBefore(data.next)}>Older closure reports</button>}
  </section>;
}

type CaseArtifact = {
  id: string; filename: string; acquisition_note: string; sha256: string; bytes: number; uploaded_by: string; created_at: string;
};
type ArtifactCustodyEntry = { id: string; action: string; actor: string; created_at: string };

function artifactDownload(casePath: string, id: string) {
  return "/api/v1/" + casePath + "/artifacts/" + encodeURIComponent(id) + "/download";
}

function CaseArtifactPanel({ path, refresh, writable, changed }: {
  path: string; refresh: number; writable: boolean; changed: () => void;
}) {
  const [open, setOpen] = useState(false);
  return <details data-incident="files" onToggle={(event) => setOpen(event.currentTarget.open)}>
    <summary>Forensic evidence</summary>
    {open && <CaseArtifactList path={path} refresh={refresh} writable={writable} changed={changed} />}
  </details>;
}

function CaseArtifactList({ path, refresh, writable, changed }: {
  path: string; refresh: number; writable: boolean; changed: () => void;
}) {
  const { data, error } = useRecord<{ items: CaseArtifact[] }>(path + "/artifacts", refresh);
  const [custody, setCustody] = useState("");
  const [custodyRefresh, setCustodyRefresh] = useState(0);
  return <section aria-label="Case forensic evidence">
    {error && <p role="alert">{error}</p>}
    {!data && !error && <p role="status">Loading forensic evidence…</p>}
    {writable && data && <CaseArtifactUpload path={path + "/artifacts"} saved={changed} />}
    {data?.items.length === 0 && <p>No forensic evidence uploaded.</p>}
    {data && <ul className="entity-events" aria-label="Forensic files">
      {data.items.map((item) => <li key={item.id}>
        <a href={artifactDownload(path, item.id)}>{item.filename}</a>
        <span>{item.bytes.toLocaleString()} bytes · {item.uploaded_by} · {formatDate(item.created_at)}</span>
        <code style={{ overflowWrap: "anywhere" }}>SHA-256 {item.sha256}</code>
        {item.acquisition_note && <p className="activity-note">{item.acquisition_note}</p>}
        <button aria-expanded={custody === item.id} onClick={() => setCustody(custody === item.id ? "" : item.id)}>
          Custody history for {item.filename}
        </button>
        {custody === item.id && <>
          <button onClick={() => setCustodyRefresh((value) => value + 1)}>Refresh custody</button>
          <CaseArtifactCustody path={path + "/artifacts/" + item.id + "/custody"} refresh={custodyRefresh} />
        </>}
      </li>)}
    </ul>}
  </section>;
}

function CaseArtifactCustody({ path, refresh }: { path: string; refresh: number }) {
  const [before, setBefore] = useState("");
  const { data, error } = useRecord<{ items: ArtifactCustodyEntry[]; next?: string }>(
    path + (before ? "?before=" + encodeURIComponent(before) : ""), refresh);
  return <section aria-label="Forensic chain of custody">
    {error && <p role="alert">{error}</p>}
    {!data && !error && <p role="status">Loading custody history…</p>}
    {data && <ol>{data.items.map((entry) => <li key={entry.id}>
      {caseActivityLabels[entry.action]} · {entry.actor} · {formatDate(entry.created_at)}
    </li>)}</ol>}
    {before && <button onClick={() => setBefore("")}>Latest custody entries</button>}
    {data?.next && <button onClick={() => setBefore(data.next!)}>Older custody entries</button>}
  </section>;
}

function CaseArtifactUpload({ path, saved }: { path: string; saved: () => void }) {
  const [file, setFile] = useState<File>();
  const [note, setNote] = useState("");
  const [uploadID, setUploadID] = useState("");
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");

  async function upload(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!file) return;
    const form = event.currentTarget;
    if (!file.size || file.size > 4 * 1024 * 1024) {
      setError("Choose a file between 1 byte and 4 MiB.");
      return;
    }
    setBusy(true);
    setError("");
    setStatus("");
    try {
      const digest = await crypto.subtle.digest("SHA-256", await file.arrayBuffer());
      const hash = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
      const response = await fetch("/api/v1/" + path + "/" + uploadID, {
        method: "PUT", credentials: "same-origin", body: file,
        headers: {
          "Content-Type": "application/octet-stream",
          "X-Omnitrix-Request": "analyst-console",
          "X-Omnitrix-Evidence-Name": encodeURIComponent(file.name),
          "X-Omnitrix-Evidence-Note": encodeURIComponent(note),
          "X-Omnitrix-Evidence-SHA256": hash,
        },
      });
      if (!response.ok) {
        const issue = await response.json().catch(() => undefined);
        throw new Error(issue?.error ?? "The evidence upload failed.");
      }
      form.reset();
      setFile(undefined);
      setNote("");
      setStatus("Evidence uploaded and verified.");
      saved();
    } catch (err) {
      setError(message(err));
    } finally {
      setBusy(false);
    }
  }
  return <form className="notice search-form record-editor" onSubmit={upload}>
    <label>Evidence file<input type="file" required disabled={busy} onChange={(event) => {
      setFile(event.target.files?.[0]); setUploadID(crypto.randomUUID()); setError(""); setStatus("");
    }} /></label>
    <label>Acquisition note<textarea maxLength={1000} disabled={busy} value={note}
      onChange={(event) => setNote(event.target.value)} /></label>
    <p className="muted">Up to 4 MiB per file. Files download as attachments.</p>
    <button type="submit" className="primary" disabled={busy || !file}>{busy ? "Uploading…" : "Upload evidence"}</button>
    {status && <p role="status">{status}</p>}
    {error && <p role="alert">{error}</p>}
  </form>;
}

function IncidentBoard({graph, tenant, alertID, timeline, openGraph}: {
  graph: { data?: GraphData; error: string }; timeline: boolean; openGraph: () => void; tenant: string; alertID: string;
}) {
  const {data, error} = graph;
  const [trail, setTrail] = useState<string[]>([]);
  const [linkedOnly, setLinkedOnly] = useState(false);
  const focus = useRef<HTMLDivElement>(null);
  if (error || !data) return <p role={error ? "alert" : "status"}>{error || "Loading incident relationships…"}</p>;
  const nodes = new Map(data.nodes.map(n => [n.key, n]));
  const direct = new Set(data.edges.filter(e => e.to === data.root || e.from === data.root)
    .map(e => e.to === data.root ? e.from : e.to));
  const opening = "alert:" + alertID;
  const linked = new Set([...direct].filter(k => nodes.get(k)?.kind === "event"));
  for (const edge of data.edges) {
    if (direct.has(edge.to) && nodes.get(edge.to)?.kind === "alert" && nodes.get(edge.from)?.kind === "event") linked.add(edge.from);
  }
  const seed = data.edges.find(e => e.to === opening && nodes.get(e.from)?.kind === "event")?.from ?? data.root;
  const active = nodes.get(trail.at(-1) ?? seed) ?? nodes.get(data.root);
  if (!active) return <p>No incident relationships available.</p>;
  const branches = new Map<string, string[]>();
  for (const e of data.edges) {
    const peer = e.from === active.key ? e.to : e.to === active.key ? e.from : undefined;
    if (peer && nodes.has(peer)) branches.set(peer, [...(branches.get(peer) ?? []), e.label]);
  }
  const events = data.nodes.filter(n => n.kind === "event" && (!linkedOnly || linked.has(n.key)))
    .sort((a,b) => (a.event_time ?? 0) - (b.event_time ?? 0));
  function pivot(next: string[]) {
    setTrail(next);
    if (timeline) openGraph();
    requestAnimationFrame(() => {
      focus.current?.focus({preventScroll:true});
      focus.current?.closest(".incident-board")?.scrollIntoView({block:"start"});
    });
  }
  const kind = active.kind;
  return <section className="incident-board" aria-label="Incident investigation" tabIndex={-1}>
    {data.truncated && <p role="status">Partial graph and timeline. Open individual records for more evidence.</p>}
    <div hidden={timeline}>
    <header><h3>Attack graph</h3>
      {trail.length > 0 && <button onClick={() => pivot(trail.slice(0,-1))}>Previous node</button>}
      <button onClick={() => pivot([data.root])}>Case links</button>
    </header>
    <div className="incident-map">
      <div className="incident-focus" ref={focus} tabIndex={-1} aria-live="polite">
        <small>{graphKinds[kind]} · {branches.size} connections</small>
        <strong>{active.label}</strong>
        <span>{active.context}</span>
        {active.record_id && active.key !== data.root && (kind === "case" || kind === "alert" || kind === "event") &&
          <a target="_blank" rel="noopener noreferrer" href={evidenceURL(tenant,kind,active.record_id)}>Inspect {kind} ↗</a>}
      </div>
      <div className="incident-branches" key={active.key}>
        {[...branches].map(([key, labels]) => {
          const node = nodes.get(key)!;
          return <div key={key}><button data-kind={node.kind} onClick={() => pivot([...trail,key])}>
            <small>{graphKinds[node.kind]} · {labels.join(" · ")}</small>
            <strong>{node.label}</strong>
          </button></div>;
        })}
        {!branches.size && <span>No connected records</span>}
      </div>
    </div>
    </div>
    <div hidden={!timeline}>
    <header><h3>Event timeline · {events.length}</h3>
      <label><input type="checkbox" checked={linkedOnly} onChange={e => setLinkedOnly(e.target.checked)} /> Linked only</label>
    </header>
    <p>Oldest first · Related activity within ±{data.window_minutes} min of the opening event</p>
    <ActivityBins events={events} linked={linked} select={key=>pivot([key])}/>
    <ol>{events.map(node => <li key={node.key}>
      <button aria-pressed={node.key === active.key} onClick={() => pivot([node.key])}>
        <small>{node.event_time ? formatDate(node.event_time) : "Time unavailable"} · {node.key === seed ? "Opening event" : linked.has(node.key) ? "Linked" : "Related"}</small>
        <strong>{node.label}</strong><span>{node.context}</span>
      </button>
      {node.record_id && <a target="_blank" rel="noopener noreferrer" href={evidenceURL(tenant,"event",node.record_id)}>Evidence ↗</a>}
    </li>)}</ol>
    {!events.length && <p>No events in this view.</p>}
    </div>
  </section>;
}

function LinkedRecords({ graph, tenant, alertID }: {
  graph: {data?: GraphData; error: string}; tenant: string; alertID: string;
}) {
  const { data, error } = graph;
  if (error || !data) return <p role={error ? "alert" : "status"}>{error || "Loading linked evidence…"}</p>;
  const related = new Set([data.root, "alert:" + alertID]);
  for (const edge of data.edges) {
    if (edge.to === data.root && edge.from.startsWith("alert:")) related.add(edge.from);
  }
  const records = new Set(related);
  for (const edge of data.edges) {
    if (related.has(edge.to)) records.add(edge.from);
    if (related.has(edge.from)) records.add(edge.to);
  }
  return <>
    <ul className="entity-events">
      {data.nodes.map(node => records.has(node.key) && node.record_id && (node.kind === "event" || node.kind === "alert") &&
        <li key={node.key}>
          <a href={evidenceURL(tenant, node.kind, node.record_id)}>{node.label}</a>
          <span>{node.record_id === alertID ? "Opening alert" : graphKinds[node.kind]} · {node.context}</span>
        </li>)}
    </ul>
    {data.truncated && <p role="status">Partial list. Check the activity timeline for additional links.</p>}
  </>;
}

function CaseDetail({ initialTab, path, base, refresh, writable, saved, showAlert, membership, showEvent }: {
  initialTab?: InvestigationTab; path: string; base: string; refresh: number; writable: boolean; saved: () => void; membership: Membership; showAlert?: (id: string) => void; showEvent?: (id: string) => void;
}) {

  const [tab, setTab] = useConsoleView<InvestigationTab>("case",initialTab ?? (showEvent ? "graph" : "timeline"),
    showEvent?["evidence","timeline","graph","notes","response"]:["evidence","timeline","notes","response"]);
  const needsGraph=showEvent && (tab==="graph"||tab==="timeline"||tab==="evidence");
  const graph=useRecord<GraphData>(needsGraph?path+"/graph":"",refresh);
  const { data, error, setData } = useRecord<Case>(path, refresh);
  if (error || !data) return <p className="notice" role={error ? "alert" : "status"}>{error || "Loading case…"}</p>;
  return (
    <div className="detail-body">
      <div className="detail-hero">
        <div className="detail-hero-top">
          <Severity level={data.severity} />
          <span className="detail-id">Case {data.id.slice(0, 8)}</span>
        </div>
        <h2>{data.title}</h2>
        <p className="muted">Updated {formatDate(data.updated_at)} · <a href={evidenceURL(membership.tenant, "case", data.id)}>Permanent case link</a></p>
        <div className="detail-actions">
          {showAlert && <button type="button" className="btn-sm" onClick={() => showAlert(data.alert_id)}>View alert evidence</button>}
          {writable && !data.disposition_held && <button type="button" className="btn-sm" onClick={() => {
            // Mount the response fields before moving keyboard focus.
            flushSync(() => setTab("response"));
            const field = document.getElementById("case-status");
            field?.focus({preventScroll:true});
            field?.scrollIntoView({block:"center"});
          }}>Review disposition</button>}
        </div>
      </div>
      <div className="case-triage-strip">
        <PriorityDetails priority={data.triage_priority} />
        <div className="case-triage-facts">
          <span>Status · <strong>{statusLabels[data.status]}</strong></span>
          <span>Owner · <strong>{data.assigned_to || "Unassigned"}</strong></span>
          <span>SLA: <strong>{slaLabels[data.sla_status]}</strong></span>
          {data.sla_deadline && <time dateTime={data.sla_deadline}>Deadline · {formatDate(data.sla_deadline)}</time>}
        </div>
      </div>
      {data.priority_review && <p className="flag-banner">Priority review active</p>}
      {data.disposition_held && <p className="flag-banner">Disposition hold active</p>}
      <InvestigationTabs active={tab} select={setTab} graph={!!showEvent}>
        <RetainedView visible={tab === "graph" || tab === "timeline"}>
          {showEvent && <IncidentBoard timeline={tab === "timeline"} openGraph={() => setTab("graph")} alertID={data.alert_id} graph={graph} tenant={membership.tenant} />}
        </RetainedView>
        <RetainedView visible={tab === "graph"}>
          {showEvent && <InvestigationGraph path={path+"/graph"} graph={graph} tenant={membership.tenant} />}
        </RetainedView>
        <RetainedView visible={tab === "timeline"}>
          {showEvent && <EntityTimeline path={"tenants/" + encodeURIComponent(membership.tenant) + "/alerts/" + data.alert_id + "/investigation"}
            tenant={membership.tenant} refresh={refresh} showEvent={showEvent} />}
          <CaseActivityTimeline path={path} membership={membership} refresh={refresh} writable={false} changed={saved} />
        </RetainedView>
        <RetainedView visible={tab === "evidence"}>
          <h3>Linked evidence</h3>
          {showAlert && <LinkedRecords graph={graph} tenant={membership.tenant} alertID={data.alert_id} />}
          {showEvent && data.has_endpoint_evidence && <EndpointSnapshots path={base + "/alerts/" + data.alert_id}
            tenant={membership.tenant} refresh={refresh} />}
          {membership.scopes.includes("events:read") && <CaseArtifactPanel key={"artifact:" + data.id}
            path={path} refresh={refresh} writable={writable} changed={saved} />}
          <CaseClosureReports key={"closure:" + data.id} path={path} tenant={membership.tenant} refresh={refresh}
            canExport={membership.scopes.includes("alerts:read") && membership.scopes.includes("events:read")} />
          {showEvent && <CopilotPanel path={path + "/copilot"} revision={data.revision} refresh={refresh} writable={writable} showEvent={showEvent} />}
        </RetainedView>
        <RetainedView visible={tab === "notes"}>
          <CaseDiscussion key={data.id} item={data} path={path} membership={membership} writable={writable} saved={saved}/>
          <CaseActivityFeed path={path + "/timeline"} casePath={path} membership={membership} refresh={refresh} writable={writable} changed={saved} />
        </RetainedView>
        <RetainedView visible={tab === "response"}>
          <ResponsePanel path={path + "/responses"} refresh={refresh} membership={membership} changed={saved} />
          <CaseChecklist key={data.id} path={path} base={base} refresh={refresh} writable={writable}
            canAssign={membership.scopes.includes("cases:coordinate")} changed={saved} />
          <CaseAssignments path={path} base={base} item={data} refresh={refresh}
            canAssign={membership.scopes.includes("cases:coordinate")} saved={(updated) => { setData(updated); saved(); }} />
          {membership.scopes.includes("cases:coordinate") && <CaseIntegrations path={path + "/integrations"}
            canCreate={membership.scopes.includes("cases:jira")} />}
          {writable && !data.disposition_held ? <CaseEditor key={data.revision} item={data} path={path} saved={(updated) => { setData(updated); saved(); }} /> : (
            <section className="detail-section"><h3>Disposition</h3><dl><dt>Status</dt><dd>{statusLabels[data.status]}</dd><dt>Notes</dt><dd>{data.note || "No notes yet."}</dd></dl></section>
          )}
        </RetainedView>
      </InvestigationTabs>
    </div>
  );
}

type Citation = { event_id: string; source: string; source_event_id: string; time: number };
type Feedback = { rating: "helpful" | "needs_review"; comment: string };
type SummarySnapshot = {
  id: string;
  created_at: string;
  summary: { version: number; case_revision: number; claims: { text: string; citations: Citation[] }[]; limitations: string[] };
  feedback?: Feedback;
  evidence_changed?: boolean;
};

function CopilotPanel({ path, revision, refresh, writable, showEvent }: {
  path: string; revision: number; refresh: number; writable: boolean; showEvent: (id: string) => void;
}) {
  const [open, setOpen] = useState(false);
  return (
    <details onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary>SOC Copilot</summary>
      {open && <CaseCopilot path={path} revision={revision} refresh={refresh} writable={writable} showEvent={showEvent} />}
    </details>
  );
}

function CaseCopilot({ path, revision, refresh, writable, showEvent }: {
  path: string; revision: number; refresh: number; writable: boolean; showEvent: (id: string) => void;
}) {
  const { data, error, setData } = useRecord<SummarySnapshot | null>(path, refresh);
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState("");
  const [requestID, setRequestID] = useState("");

  async function generate() {
    const id = requestID || crypto.randomUUID();
    setRequestID(id);
    setBusy(true);
    setActionError("");
    try {
      setData(await api<SummarySnapshot>(path, { method: "POST", body: JSON.stringify({ id }) }));
      setRequestID("");
    } catch (failure) {
      setActionError(message(failure));
    } finally {
      setBusy(false);
    }
  }

  async function submitFeedback(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!data) return;
    const fields = new FormData(event.currentTarget);
    setBusy(true);
    setActionError("");
    try {
      const feedback = await api<Feedback>(path + "/" + data.id + "/feedback", {
        method: "POST",
        body: JSON.stringify({ rating: fields.get("rating"), comment: fields.get("comment") }),
      });
      setData({ ...data, feedback });
    } catch (failure) {
      setActionError(message(failure));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="notice copilot">
      {(error || actionError) && <p role="alert">{actionError || error}</p>}
      {!error && data === undefined && <p role="status">Loading Copilot summary…</p>}
      {data === null && <p>No summary yet.</p>}
      <button disabled={busy || data === undefined} onClick={() => void generate()}>{data ? "Refresh summary" : "Generate summary"}</button>
      {data && data.summary.version < 2 && <p>Refresh this summary to use the current evidence and correlation logic.</p>}
      {data && data.summary.version >= 2 && (
        <>
          <p className="muted">Case revision {data.summary.case_revision} · {formatDate(data.created_at)}</p>
          {data.summary.case_revision !== revision && <p>This summary predates the latest case revision.</p>}
          {data.evidence_changed && <p>Case evidence has changed. Refresh this summary before relying on it.</p>}
          <ol>
            {data.summary.claims.map((claim, index) => (
              <li key={index}>
                <p>{claim.text}</p>
                <div className="response-buttons">
                  {claim.citations.map((citation) => (
                    <button key={citation.event_id} onClick={() => showEvent(citation.event_id)}
                      title={citation.source + " · " + formatDate(citation.time)}>{citation.source_event_id}</button>
                  ))}
                </div>
              </li>
            ))}
          </ol>
          {data.summary.limitations.map((limitation) => <p className="muted" key={limitation}>{limitation}</p>)}
          {data.feedback ? <p role="status">Feedback recorded · {data.feedback.rating === "helpful" ? "Helpful" : "Needs review"}</p> :
            writable && <form key={data.id} onSubmit={submitFeedback}>
              <label htmlFor="copilot-rating">Summary rating</label>
              <select id="copilot-rating" name="rating" defaultValue="helpful" disabled={busy}>
                <option value="helpful">Helpful</option>
                <option value="needs_review">Needs review</option>
              </select>
              <label htmlFor="copilot-comment">Feedback note</label>
              <textarea id="copilot-comment" name="comment" rows={2} maxLength={500} disabled={busy} />
              <button type="submit" disabled={busy}>Submit feedback</button>
            </form>}
        </>
      )}
    </div>
  );
}

const playbooks = {
  hold_disposition: "Hold disposition",
  priority_review: "Priority review",
};
type StepAction = keyof typeof playbooks;
type PlaybookStep = { action: StepAction; duration_minutes: number; case_status?: CaseStatus; severity?: string };
type StepPreview = PlaybookStep & { matches: boolean; result?: "applied" | "rolled_back" | "conflict" | "skipped" };
type ResponsePreview = ResponsePlan & { effect: string; steps?: StepPreview[] };
type ResponsePlan = {
  id: string; playbook: StepAction | "sequence"; version: number; case_revision: number; duration_minutes: number; authored_playbook_id?: string;
};
type AuthoredPlaybook = { id: string; title: string; action: StepAction | "sequence"; duration_minutes: number; steps?: PlaybookStep[] };
type ResponseRun = ResponsePlan & {
  authored_title?: string;
  steps?: StepPreview[];
  reason: string; requester: string; reviewer?: string; state: "pending" | "active" | "rejected" | "expired" | "rolled_back" | "failed";
  approval_deadline: string; active_until?: string;
};
const responseLabels = {
  pending: "Pending approval", active: "Active", rejected: "Rejected", expired: "Expired", rolled_back: "Rolled back", failed: "Failed · changes rolled back",
};

function ResponsePanel({ path, refresh, membership, changed }: {
  path: string; refresh: number; membership: Membership; changed: () => void;
}) {
  const [open, setOpen] = useState(false);
  return (
    <details data-incident="response" onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary>Response playbooks</summary>
      {open && <ResponseActions path={path} refresh={refresh} membership={membership} changed={changed} />}
    </details>
  );
}

type AutomationRun=ResponseRun & {case_id:string;case_title:string;created_at:string};
type CaseTrigger={id:string;severity:string;playbook_id:string;title:string;requester:string};

function AutomationWorkspace({base,membership,refresh,changed}:{base:string;membership:Membership;refresh:number;changed:()=>void}) {
  const origin=useRecordOrigin();
  const [query,search]=useState("");
  const author=membership.scopes.includes("response:request");
  const views=[...(author?["Playbooks","Triggers","Manual run"]:[]),"Approvals","Execution history"];
  const [view,setView]=useConsoleView<string>("automation",author?"Playbooks":"Approvals",views);
  const [filter,setFilter]=useState("");
  const [caseID,setCaseID]=useState("");
  const cases=usePage<Case>(view==="Manual run"?base+"/cases":"",refresh);
  const catalog=useRecord<AuthoredPlaybook[]>(author&&["Playbooks","Triggers","Manual run"].includes(view)?base+"/playbooks":"",refresh);
  const triggers=useRecord<CaseTrigger[]>(author&&view==="Triggers"?base+"/automation/triggers":"",refresh);
  const [building,setBuilding]=useState(false);
  const [choice,setChoice]=useState("");
  const [severity,setSeverity]=useState("high");
  const [error,setError]=useState("");
  const [busy,setBusy]=useState(false);
  const selected=catalog.data?.find(b=>b.id===choice);
  async function changeTrigger(body:object){
    setBusy(true);setError("");
    try{
      triggers.setData(await api<CaseTrigger[]>(base+"/automation/triggers",{method:"POST",body:JSON.stringify(body)}));
    }catch(err){setError(message(err));}finally{setBusy(false);}
  }
  return <section className="panel soar" aria-label="Automation workspace">
    <div className="soar-nav" role="group" aria-label="Automation views">{views.map(label=>
      <button key={label} aria-pressed={view===label} onClick={()=>{setView(label);setError("");}}>{label}</button>)}</div>
    {(error||catalog.error||triggers.error) && <p role="alert">{error||catalog.error||triggers.error}</p>}
    {view==="Playbooks" && <div className="record-layout studio-layout"><div className="soar-library">
      <header><h2>Playbook library</h2><button className="primary" onClick={e=>{origin.remember(e.currentTarget);setBuilding(!building);}}>{building?"Cancel builder":"New playbook"}</button></header>
      {!!catalog.data?.length&&<input type="search" aria-label="Search playbooks" placeholder="Search playbooks" value={query} onChange={e=>search(e.target.value)}/>}
      {!catalog.data?.length && !building && <p>Build a conditional workflow or select Manual run to test a built-in response.</p>}
      {query&&!catalog.data?.some(item=>item.title.toLowerCase().includes(query.trim().toLowerCase()))&&<p>No matching playbooks</p>}
      {catalog.data?.filter(item=>item.title.toLowerCase().includes(query.trim().toLowerCase())).map(item=><article key={item.id}>
        <header><h3>{item.title}</h3><button onClick={()=>{setChoice(item.id);setView("Manual run");}}>Test on case</button>
          {!!item.steps?.length && <button onClick={()=>{setChoice(item.id);setView("Triggers");}}>Configure trigger</button>}</header>
        <AutomationFlow steps={item.steps ?? [{action:item.action as StepAction,duration_minutes:item.duration_minutes}]}/>
      </article>)}
    </div>
    {building&&<RecordPane title="Playbook editor" back="← Playbooks" close={()=>{setBuilding(false);origin.restore();}}>
      <PlaybookBuilder path={base+"/playbooks"} saved={item=>{setBuilding(false);setChoice(item.id);search("");changed();origin.restore();}}/>
    </RecordPane>}
    </div>}
    {view==="Triggers" && <>
      <h2>Case opened</h2>
      <p>One playbook per opening alert severity. Matching steps enter the approval queue for 15 minutes. Removing a trigger stops future requests.</p>
      <div className="soar-controls">
        <label>Opening severity<select value={severity} onChange={e=>setSeverity(e.target.value)}>
          {["critical","high","medium","low"].map(s=><option key={s}>{s}</option>)}</select></label>
        <label>Triggered playbook<select value={choice} onChange={e=>setChoice(e.target.value)}>
          <option value="">Choose a workflow</option>{catalog.data?.filter(b=>b.steps?.length).map(b=><option key={b.id} value={b.id}>{b.title}</option>)}</select></label>
        <button className="primary" disabled={busy||!selected?.steps?.length||triggers.data?.some(t=>t.severity===severity)}
          onClick={()=>void changeTrigger({playbook_id:choice,severity})}>Enable trigger</button>
      </div>
      {selected?.steps && <AutomationFlow steps={selected.steps} severity={severity}/>}
      {triggers.data?.map(t=><article key={t.id}><header><h3>{t.severity} · {t.title}</h3>
        <button disabled={busy} onClick={()=>void changeTrigger({remove:t.id,severity:t.severity})}>Remove trigger</button></header>
        <small>Requested on behalf of {t.requester}</small></article>)}
      {triggers.data?.length===0 && <p>No automatic triggers enabled.</p>}
    </>}
    {view==="Manual run" && <>
      <div className="record-layout studio-layout"><div><h2>Test and request a response</h2>
      <label>Target case<select value={caseID} onChange={e=>{origin.remember(e.currentTarget);setCaseID(e.target.value);}}>
        <option value="">Choose a case</option>{cases.current?.items.map(c=><option key={c.id} value={c.id}>{c.title} · {statusLabels[c.status]} · {c.severity} · {c.id.slice(0,8)}</option>)}</select></label>
      {cases.error && <p role="alert">{cases.error}</p>}
      {cases.current?.next && <button disabled={cases.loading} onClick={cases.loadMore}>Load more cases</button>}
      </div>{caseID && <RecordPane key={caseID} title="Response preview" back="← Target cases" close={()=>{setCaseID("");origin.restore();}}><div className="studio-content"><ResponseActions key={caseID+choice} initial={choice} path={base+"/cases/"+caseID+"/responses"} refresh={refresh} membership={membership} changed={changed}/></div></RecordPane>}</div>
    </>}
    {(view==="Approvals"||view==="Execution history") && <>
      <header><h2>{view==="Approvals"?"Pending review":"Response runs"}</h2>
      {view==="Execution history" && <label>Run status<select value={filter} onChange={e=>setFilter(e.target.value)}>
        <option value="">All requests</option>{Object.entries(responseLabels).map(([key,label])=><option key={key} value={key}>{label}</option>)}</select></label>}</header>
    </>}
    <AutomationHistory key={view+filter} hidden={view!=="Approvals"&&view!=="Execution history"} base={base}
      state={view==="Approvals"?"pending":filter} membership={membership} refresh={refresh} changed={changed}/>
  </section>;
}

function AutomationHistory({hidden,base,state,membership,refresh,changed}:{hidden:boolean;base:string;state:string;membership:Membership;refresh:number;changed:()=>void}){
  const {current,error,loadMore,loading}=usePage<AutomationRun>(hidden?"":base+"/automation?state="+state,refresh);
  const [busy,setBusy]=useState(false);
  const [failure,setFailure]=useState("");
  const [notice,setNotice]=useState("");
  async function decide(run:AutomationRun,action:string){
    setBusy(true);setFailure("");setNotice("");
    try{
      const result=await api<ResponseRun>(base+"/cases/"+run.case_id+"/responses/"+run.id+"/"+action,{method:"POST",body:"{}"});
      setNotice(run.case_title+" · "+responseLabels[result.state]);changed();
    }catch(err){setFailure(message(err));}finally{setBusy(false);}
  }
  if(hidden)return null;
  return <>
    {(failure||error) && <p role="alert">{failure||error}</p>}
    {notice && <p role="status">{notice}</p>}
    {!current && !error && <p role="status">Loading responses…</p>}
    {current?.items.length===0 && <p>No matching requests.</p>}
    {!state && current && current.items.length>1 && <Distribution label="Loaded requests by outcome"
      items={Object.entries(responseLabels).map(([key,name])=>({name,count:current.items.filter(run=>run.state===key).length,
        color:({pending:"var(--sev-medium)",active:"var(--healthy)",failed:"var(--sev-critical)",expired:"var(--muted)",rolled_back:"var(--sev-low)",rejected:"var(--sev-high)"} as Record<string,string>)[key]!
      })).filter(item=>item.count>0)}/>}
    {current?.items.map(run=><article key={run.id}>
      <header><h3>{run.authored_title || (run.playbook==="sequence"?"Sequence":playbooks[run.playbook])} · {responseLabels[run.state]}</h3>
        <a href={evidenceURL(membership.tenant,"case",run.case_id)}>{run.case_title} ↗</a></header>
      <small>{formatDate(run.created_at)} · Requested by {run.requester} · Case revision {run.case_revision} · {run.duration_minutes} min
        {run.reviewer && " · Reviewed by "+run.reviewer}</small>
      <p>{run.reason}</p>
      {run.steps && <PlaybookSteps steps={run.steps}/>}
      {run.state==="pending" && <p>Approve by {formatDate(run.approval_deadline)}</p>}
      {run.state==="active" && run.active_until && <p>Active until {formatDate(run.active_until)}</p>}
      {membership.scopes.includes("response:review") && <div className="response-buttons">
        {run.state==="pending" && run.requester!==membership.subject && <>
          <button className="primary" disabled={busy} onClick={()=>void decide(run,"approve")}>Approve and execute</button>
          <button disabled={busy} onClick={()=>void decide(run,"reject")}>Reject</button></>}
        {run.state==="active" && <button disabled={busy} onClick={()=>void decide(run,"rollback")}>Rollback</button>}
      </div>}
    </article>)}
    {current?.next && <button disabled={loading} onClick={loadMore}>Load more runs</button>}
  </>;
}

function AutomationFlow({steps,severity}:{steps:PlaybookStep[];severity?:string}){
  return <div className="rule-flow" aria-label="Playbook flow" role="group">
    <div><small>Trigger</small><strong>{severity?"Case opened":"Case selected"}</strong><span>{severity || "Manual or configured trigger"}</span></div>
    {steps.map((step,i)=><div key={i}><small>Step {i+1} · {step.duration_minutes} min</small><strong>{playbooks[step.action]}</strong>
      <span>{step.case_status || "Any status"} · {step.severity || "Any severity"}</span>
      {severity && <b>{(!step.case_status||step.case_status==="open")&&(!step.severity||step.severity===severity)?"Matches":"Skipped"}</b>}</div>)}
    <div><small>Before execution</small><strong>Independent approval</strong><span>Rollback or automatic expiry</span></div>
  </div>;
}

function PlaybookBuilder({path,saved}:{path:string;saved:(item:AuthoredPlaybook)=>void}){
  const [stepCount,setStepCount]=useState(1);
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState("");
  const [preview,setPreview]=useState<PlaybookStep[]>([]);
  const editor=useRef<HTMLFormElement>(null);
  function readSteps(){
    const fields=new FormData(editor.current!);
    return Array.from({length:stepCount},(_,i)=>({
      action:fields.get("action-"+i) as StepAction,
      duration_minutes:Number(fields.get("duration-"+i)),
      case_status:fields.get("status-"+i) as CaseStatus,
      severity:String(fields.get("severity-"+i))
    }));
  }
  function update(){setPreview(readSteps());}
  useEffect(update,[stepCount]);
  async function create(event:FormEvent<HTMLFormElement>){
    event.preventDefault();
    const title=new FormData(event.currentTarget).get("title");
    setError("");setBusy(true);
    try{saved(await api<AuthoredPlaybook>(path,{method:"POST",body:JSON.stringify({title,steps:readSteps()})}));}
    catch(err){setError(message(err));}finally{setBusy(false);}
  }
  return <form className="soar-builder" ref={editor} onChange={update} aria-label="New playbook" onSubmit={create}>
          <div className="logic-layout"><div className="logic-fields">
          <h3>Playbook settings</h3>
          <label>Playbook name<input name="title" required maxLength={100} disabled={busy} /></label>
          {Array.from({ length: stepCount }, (_, index) => <fieldset className="playbook-step" key={index}>
            <legend>Step {index + 1}</legend>
            <label>Defensive action<select name={"action-" + index} defaultValue={index === 0 ? "hold_disposition" : "priority_review"} disabled={busy}>
              {Object.entries(playbooks).map(([id, title]) => <option key={id} value={id}>{title}</option>)}
            </select></label>
            <label>Action duration (minutes)<input type="number" name={"duration-" + index} min={1} max={60} defaultValue={15} required disabled={busy} /></label>
            <label>Case status<select name={"status-" + index} disabled={busy}>
              <option value="">Any status</option>
              {Object.entries(statusLabels).map(([status, label]) => <option key={status} value={status}>{label}</option>)}
            </select></label>
            <label>Alert severity<select name={"severity-" + index} disabled={busy}>
              <option value="">Any severity</option>
              {["low", "medium", "high", "critical"].map((severity) => <option key={severity} value={severity}>{severity}</option>)}
            </select></label>
          </fieldset>)}
          <div className="editor-actions">
          {stepCount < 2 ? <button disabled={busy} type="button" onClick={() => setStepCount(2)}>Add step</button>
            : <button disabled={busy} type="button" onClick={() => setStepCount(1)}>Remove last step</button>}
          <button className="primary" disabled={busy} type="submit">Save playbook</button></div>
          {error && <p role="alert">{error}</p>}
          </div><div className="logic-preview"><h3>Execution preview</h3>
            <AutomationFlow steps={preview}/>
          </div></div>
        </form>;
}

function ResponseActions({ initial, path, refresh, membership, changed }: {
  initial?:string; path: string; refresh: number; membership: Membership; changed: () => void;
}) {
  const { data, error } = useRecord<ResponseRun[]>(path, refresh);
  const [preview, setPreview] = useState<ResponsePreview>();
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState("");
  const canRequest = membership.scopes.includes("response:request");
  const canReview = membership.scopes.includes("response:review");
  const catalogPath = path.split("/cases/")[0] + "/playbooks";
  const [catalogRevision, refreshCatalog] = useState(0);
  const catalog = useRecord<AuthoredPlaybook[]>(canRequest ? catalogPath : "", catalogRevision);
  const [choice, setChoice] = useState(initial || "hold_disposition");
  const [authoring, setAuthoring] = useState(false);

  const authored = catalog.data?.find((entry) => entry.id === choice);

  async function send<T>(endpoint: string, body: object, onSuccess: (result: T) => void) {
    setBusy(true);
    setActionError("");
    try {
      onSuccess(await api<T>(endpoint, { method: "POST", body: JSON.stringify(body) }));
    } catch (failure) {
      setActionError(message(failure));
    } finally {
      setBusy(false);
    }
  }

  function dryRun(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const fields = new FormData(event.currentTarget);
    void send<ResponsePreview>(path + "/preview", authored ? {
      authored_playbook_id: authored.id,
    } : { playbook: choice, duration_minutes: Number(fields.get("duration")) }, setPreview);
  }

  function request(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!preview) return;
    const { effect, steps, ...plan } = preview;
    const fields = new FormData(event.currentTarget);
    void send<ResponseRun>(path, { ...plan, reason: fields.get("reason") }, () => { setPreview(undefined); changed(); });
  }

  return (
    <div className="notice response-actions">
      {canRequest && <>
        <button type="button" aria-expanded={authoring} disabled={busy} onClick={() => setAuthoring(!authoring)}>New playbook</button>
        {authoring && <PlaybookBuilder path={catalogPath} saved={item=>{
          catalog.setData(items=>[...(items??[]),item]);refreshCatalog(n=>n+1);
          setChoice(item.id);setAuthoring(false);setPreview(undefined);
        }}/>}
        {catalog.error && <p role="alert">{catalog.error}</p>}
        <form onSubmit={dryRun} onChange={() => setPreview(undefined)}>
          <label htmlFor="response-playbook">Playbook</label>
          <select id="response-playbook" name="playbook" value={choice} disabled={busy} onChange={(event) => setChoice(event.target.value)}>
            <optgroup label="Built in">
              {Object.entries(playbooks).map(([id, title]) => <option key={id} value={id}>{title}</option>)}
            </optgroup>
            {!!catalog.data?.length && <optgroup label="Workspace playbooks">
              {catalog.data.map((item) => <option key={item.id} value={item.id}>{item.title}</option>)}
            </optgroup>}
          </select>
          {authored ? <p>{authored.steps?.length ? authored.steps.length + " steps" : playbooks[authored.action as StepAction] + " · " + authored.duration_minutes + " min"}</p> : <>
            <label htmlFor="response-duration">Duration</label>
            <select id="response-duration" name="duration" defaultValue="15" disabled={busy}>
              {[1, 5, 15, 30, 60].map((minutes) => <option key={minutes} value={minutes}>{minutes} min</option>)}
            </select>
          </>}
          <button disabled={busy || (!authored && !(choice in playbooks))} type="submit">Dry run</button>
        </form>
      </>}
      {preview && (
        <form onSubmit={request}>
          <p role="status">{preview.effect} Maximum duration {preview.duration_minutes} min. Case revision {preview.case_revision}.</p>
          {preview.steps && <PlaybookSteps steps={preview.steps} />}
          <label htmlFor="response-reason">Response reason</label>
          <textarea id="response-reason" name="reason" rows={2} required maxLength={500} disabled={busy} />
          <button className="primary" disabled={busy || (preview.steps !== undefined && !preview.steps.some((step) => step.matches))} type="submit">Request approval</button>
        </form>
      )}
      {(actionError || error) && <p role="alert">{actionError || error}</p>}
      {!data && !error && <p role="status">Loading response history…</p>}
      {data?.length === 0 && <p>No response requests.</p>}
      {data?.map((run) => (
        <article className="response-run" key={run.id}>
          <strong>{run.authored_title || (run.playbook === "sequence" ? "Playbook sequence" : playbooks[run.playbook])} · {responseLabels[run.state]}</strong>
          {run.steps ? <PlaybookSteps steps={run.steps} /> : run.authored_title && run.playbook !== "sequence" && <p>Defensive action: {playbooks[run.playbook]}</p>}
          {run.state === "failed" && <p>A step conflicted with an existing response. This run applied no case changes.</p>}
          <p>{run.reason}</p>
          <p className="muted">Requested by {run.requester} · {run.duration_minutes} min</p>
          {run.state === "pending" && <p className="muted">Approve by {formatDate(run.approval_deadline)}</p>}
          {run.state === "active" && run.active_until && <p className="muted">Active until {formatDate(run.active_until)}</p>}
          {canReview && run.state === "pending" && run.requester !== membership.subject && (
            <div className="response-buttons">
              <button disabled={busy} onClick={() => void send(path + "/" + run.id + "/approve", {}, changed)}>Approve and execute</button>
              <button disabled={busy} onClick={() => void send(path + "/" + run.id + "/reject", {}, changed)}>Reject</button>
            </div>
          )}
          {canReview && run.state === "active" &&
            <button disabled={busy} onClick={() => void send(path + "/" + run.id + "/rollback", {}, changed)}>Rollback</button>}
        </article>
      ))}
    </div>
  );
}

function PlaybookSteps({ steps }: { steps: StepPreview[] }) {
  const labels = { applied: "Applied", rolled_back: "Rolled back", conflict: "Conflicted with an existing response", skipped: "Skipped" };
  return <ol aria-label="Playbook step preview">
    {steps.map((step) => <li key={step.action}>
      <strong>{playbooks[step.action]}</strong> · {step.duration_minutes} min · {step.result ? labels[step.result] : step.matches ? "Condition matched" : "Skipped"}
      {(step.case_status || step.severity) && <div className="muted">
        {[step.case_status && statusLabels[step.case_status], step.severity && step.severity + " severity"].filter(Boolean).join(" and ")}
      </div>}
    </li>)}
  </ol>;
}

function CaseEditor({ item, path, saved }: { item: Case; path: string; saved: (item: Case) => void }) {
  const [status, setStatus] = useState(item.status);
  const [note, setNote] = useState(item.note);
  const [includeReport, setIncludeReport] = useState(false);
  const [closure, setClosure] = useState<CaseClosureFields>({ findings: "", actions_taken: "", impact: "", root_cause: "", follow_up: "" });
  const resolved = status === "confirmed" || status === "benign";
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSaving(true);
    setError("");
    try {
      const updated = await api<Case>(path, { method: "PATCH", body: JSON.stringify({ status, note, revision: item.revision,
        closure_report: resolved && includeReport ? closure : undefined }) });
      saved(updated);
    } catch (failure) {
      setError(message(failure));
      setSaving(false);
    }
  }

  return (
    <form className="disposition-editor" onSubmit={submit}>
      <label htmlFor="case-status">Disposition</label>
      <select id="case-status" value={status} disabled={saving} onChange={(event) => setStatus(event.target.value as CaseStatus)}>
        {Object.entries(statusLabels).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
      </select>
      <label htmlFor="case-note">Analyst notes</label>
      <textarea id="case-note" rows={5} maxLength={4000} value={note} disabled={saving}
        required={status === "confirmed" || status === "benign"} onChange={(event) => setNote(event.target.value)} />
      {resolved && <label><input type="checkbox" checked={includeReport} disabled={saving}
        onChange={(event) => setIncludeReport(event.target.checked)} /> File a closure report</label>}
      {resolved && includeReport && <fieldset disabled={saving}>
        <legend>Closure report</legend>
        <p>Includes the opening alert and events already linked to the case.</p>
        {(Object.keys(closureFieldLabels) as (keyof CaseClosureFields)[]).map((field) => <label key={field}>
          {closureFieldLabels[field]}<textarea maxLength={2000} rows={3}
            required={field === "findings" || field === "actions_taken"} value={closure[field]}
            onChange={(event) => setClosure({ ...closure, [field]: event.target.value })} />
        </label>)}
      </fieldset>}
      {error && <p role="alert">{error}</p>}
      <button type="submit" className="primary" disabled={saving}>{saving ? "Saving…" : "Save disposition"}</button>
    </form>
  );
}


type Finding = {
  scanner_state?:string; scanner_time?:string; scanner_asset?:string;
  id:string; asset_id:string; hostname:string; updated_at:string; criticality:string; risk:number; reference:string;
  title:string; component:string; cvss:number; exploited:boolean; owner:string; state:string;
  due:string; overdue:boolean; revision:number;
  history:{revision:number;actor:string;created_at:string;state:string;owner_name:string;due:string;note:string}[];
};
const findingLabels:Record<string,string>={open:"Open",working:"In progress",review:"Awaiting verification",verified:"Verified"};
const findingSteps:Record<string,string[]>={open:["open","working"],working:["working","review"],review:["review","working","verified"],verified:["open"]};
type FindingQueue=Page<Finding>&{unmatched:number;total:number;urgent:number;overdue:number};

type PendingAsset={external_id:string;fqdn:string};
type TenableStatus={items:PendingAsset[];total:number;schedule:null|{
  minutes:number;status:string;started:string;finished:string;success:string;failures:number;
  next_run:string;requested:boolean;late:boolean;reason:string;
}};

function TenablePanel({base,manage,refresh}:{base:string;manage:boolean;refresh:number}){
  const [after,page]=useState("");
  const [version,bump]=useState(0);
  const [choice,choose]=useState<PendingAsset>();
  const [notice,announce]=useState("");
  useEffect(()=>{
    const timer=setInterval(()=>{if(!document.hidden)bump(n=>n+1);},30000);
    return ()=>clearInterval(timer);
  },[]);
  const result=useRecord<TenableStatus>(base+"/tenable?after="+after,version+refresh);
  const data=result.data;
  const job=data?.schedule;
  const when=(v:string)=>v?formatDate(v):"—";
  return <section className="panel notice tenable-panel" aria-label="Tenable synchronization">
    <div className="resource-head"><h2>Tenable synchronization</h2>
      <button onClick={()=>bump(n=>n+1)}>Refresh status</button></div>
    {result.error?<p role="alert">{result.error}</p>:!data?<p>Loading status…</p>:<>
      {job?<><div className="tenable-stats">
        <div>Health<strong>{job.late?"Worker overdue":job.status==="failed"&&job.minutes?"Retry scheduled":job.status}</strong></div>
        <div>Schedule<strong>{job.minutes?"Every "+job.minutes+" min":"Manual"}</strong></div>
        <div>Last success<strong>{when(job.success)}</strong></div>
        <div>{job.status==="running"?"Started":job.failures?"Next retry":"Next sync"}<strong>{job.status==="running"?when(job.started):job.requested?"Queued":when(job.next_run)}</strong></div>
      </div>
      {job.failures>0&&<p>Consecutive failures · {job.failures}</p>}
      {job.reason&&<p>{job.reason}</p>}</>:<p>No sync recorded. Configure the Tenable worker to start importing findings.</p>}
      <h3>Unmatched assets · {data.total}</h3>
      {notice&&<p role="status">{notice}</p>}
      {choice?<TenableMatch base={base} source={choice} close={saved=>{
        choose(undefined);
        if(saved){announce(job?.minutes?"Asset linked. Follow-up sync requested.":"Asset linked. Run Tenable sync to import findings.");page("");bump(n=>n+1);}
      }}/>:<>
      {!data.items.length&&<p>{after?"End of list.":"No assets awaiting review."}</p>}
      {data.items.slice(0,20).map(a=><div className="resource-head" key={a.external_id}>
        <div><strong>{a.fqdn||"No hostname reported"}</strong><br/><code>{a.external_id}</code></div>
        {manage&&<button onClick={()=>{choose(a);announce("");}}>Resolve asset</button>}
      </div>)}
      {after&&<button onClick={()=>page("")}>First page</button>}
      {data.items.length>20&&<button onClick={()=>page(data.items[19]!.external_id)}>Next page</button>}
      </>}
    </>}
  </section>;
}

function TenableMatch({base,source,close}:{base:string;source:PendingAsset;close:(saved:boolean)=>void}){
  const [after,page]=useState("");
  const [asset,select]=useState("");
  const [busy,setBusy]=useState(false);
  const [error,fail]=useState("");
  const assets=useRecord<Page<Asset>>(base+"/assets?after="+after,0);
  const target=assets.data?.items.find(a=>a.id===asset);
  return <form className="finding-editor" onSubmit={async e=>{
    e.preventDefault();
    if(!target||busy)return;
    setBusy(true);
    try{
      await api(base+"/tenable/match",{method:"POST",body:JSON.stringify({...source,asset_id:target.id})});
      close(true);
    }catch(err){fail(message(err));setBusy(false);}
  }}>
    <p className="wide">Link {source.fqdn||"unknown host"} · {source.external_id}. Check both IDs carefully. This link cannot be changed here.</p>
    <label className="wide">Inventory asset<select required disabled={busy} value={asset} onChange={e=>select(e.target.value)}>
      <option value="">Choose a managed asset</option>
      {assets.data?.items.map(a=><option key={a.id} value={a.id}>{a.hostname} · {a.ip} · {a.owner} · {a.id.slice(0,8)}</option>)}
    </select></label>
    {target&&<p className="wide">{target.hostname} · {target.id}</p>}
    {after&&<button type="button" disabled={busy} onClick={()=>{select("");page("");}}>First assets</button>}
    {assets.data?.next&&<button type="button" disabled={busy} onClick={()=>{select("");page(assets.data?.next??"");}}>More assets</button>}
    {assets.data?.items.length===0&&<p>Register a managed asset in Assets first.</p>}
    {(error||assets.error)&&<p role="alert">{error||assets.error}</p>}
    <button type="button" disabled={busy} onClick={()=>close(false)}>Cancel</button>
    <button className="primary" disabled={!target||busy}>Confirm link</button>
  </form>;
}

function FindingWorkspace({base,refresh,writable,openAsset,manage}:{manage:boolean;base:string;refresh:number;writable:boolean;openAsset:(id:string)=>void}) {
  const origin=useRecordOrigin();
  const [selected,setSelected]=useState("");
  function select(id:string,trigger:HTMLElement){origin.remember(trigger);setSelected(id);}
  const [state,filter]=useState("");
  const [query,search]=useState("");
  const [input,setInput]=useState("");
  const [after,page]=useState("");
  const [version,update]=useState(0);
  const path=base+"/findings";
  const params=new URLSearchParams({state,q:query,after});
  const list=useRecord<FindingQueue>(path+"?"+params,refresh+version);
  const done=(id:string)=>{setSelected(id);update(v=>v+1);if(selected==="new")page("");};
  const data=list.data;
  return <div className="finding-space record-layout">
    <section className="panel notice" aria-label="Findings queue">
      <div className="resource-head"><h2>Remediation queue</h2><button onClick={e=>select("tenable",e.currentTarget)}>Tenable sync</button>
        {writable && <button className="primary" onClick={e=>select("new",e.currentTarget)}>Add finding</button>}</div>
      <div className="queue-modes finding-views" role="group" aria-label="Remediation views">
        {([["","Active"],["overdue","Past due"],["verified","Verified"],["all","All findings"]] as const).map(([key,label])=>
          <button key={key} aria-pressed={state===key} onClick={()=>{filter(key);page("");setSelected("");}}>{label}</button>)}
      </div>
      <form className="finding-tools" onSubmit={e=>{e.preventDefault();search(input.trim());page("");}}>
        <label>Search findings<input type="search" placeholder="Asset, owner or reference" maxLength={200} value={input} onChange={e=>setInput(e.target.value)}/></label>
        <label>Queue filter<select value={state} onChange={e=>{filter(e.target.value);page("");}}>
          <option value="">Active findings</option><option value="overdue">Overdue</option>
          {Object.entries(findingLabels).map(([k,v])=><option key={k} value={k}>{v}</option>)}
          <option value="all">All findings</option></select></label>
        <button>Search</button>
        {(query||state||input) && <button type="button" onClick={()=>{filter("");search("");setInput("");page("");}}>Reset</button>}
      </form>
      {list.error ? <p role="alert">{list.error}</p> : !data ? <p role="status">Loading findings…</p> : <>
        {data.unmatched>0 && <p role="status">Tenable · {data.unmatched} unmatched assets. <button onClick={e=>select("tenable",e.currentTarget)}>Review unmatched assets</button></p>}
        <div className="finding-counts"><span><b>{data.total}</b> matching</span><span><b>{data.urgent}</b> active risk ≥ 80</span><span><b>{data.overdue}</b> overdue</span></div>
        {!data.items.length && <p>{query||state?"No findings match these filters.":"No active findings. Verified records are available in the queue filter."}</p>}
        {data.items.map(f=><button key={f.id} className="finding-row" aria-pressed={selected===f.id} onClick={e=>select(f.id,e.currentTarget)}>
          <span className="finding-score" data-urgent={f.risk>=80}><b>{f.risk}</b><meter min="0" low={50} high={80} optimum={0} max="100" value={f.risk} aria-label="Risk"/></span>
          <span><b>{f.title}</b><small>{f.reference} · {f.hostname} · {f.component}</small></span>
          <span>{f.owner}<small>{findingLabels[f.state]}</small></span>
          <span data-urgent={f.overdue}>{f.overdue?"Overdue":f.state==="verified"?"Verified":"Due"}<small>{f.state==="verified"?formatDate(f.updated_at):f.due}</small></span>
        </button>)}
        {after && <button onClick={()=>page("")}>First page</button>}
        {data.next && <button onClick={()=>page(data.next!)}>More findings</button>}
      </>}
    </section>
    {selected&&<RecordPane key={selected} title="Vulnerability workspace" back="← Findings queue"
      close={()=>{setSelected("");origin.restore();}}>
    {selected==="tenable"?<TenablePanel base={base} manage={manage} refresh={refresh}/>:selected==="new" ? <FindingEditor base={base} done={done}/> :
      <FindingReview key={selected} base={base} id={selected} writable={writable} openAsset={openAsset} done={done} refresh={refresh+version}/>}
    </RecordPane>}
  </div>;
}

function FindingReview({base,id,refresh,writable,openAsset,done}:{base:string;id:string;refresh:number;writable:boolean;openAsset:(id:string)=>void;done:(id:string)=>void}){
  const {data:f,error}=useRecord<Finding>(base+"/findings/"+id,refresh);
  const [editing,edit]=useState(false);
  if(error||!f)return <p role={error?"alert":"status"}>{error||"Loading remediation history…"}</p>;
  const impact={critical:20,high:15,medium:10,low:5}[f.criticality];
  return <>
    <section className="panel notice" aria-label="Finding details">
      <small>{f.reference} · {f.component}</small>
      <div className="resource-head"><h2>{f.title}</h2><strong>Risk {f.risk}/100</strong></div>
      <button onClick={()=>openAsset(f.asset_id)}>View asset · {f.hostname}</button>
      <p>{findingLabels[f.state]} · {f.owner} · {f.overdue?"Overdue":"Due"} {f.due}</p>
      {f.scanner_state && <details open={f.state==="review"}>
        <summary>Tenable · {f.scanner_state} · {formatDate(f.scanner_time!)}</summary>
        <p>Provider asset · {f.scanner_asset}</p>
        <p>Verification requires a newer fixed result from Tenable. A missing record never closes a finding.</p>
      </details>}
      <details><summary>How priority is calculated</summary>
        <p>CVSS {f.cvss} × 6 gives {Math.round(f.cvss*6)} points after rounding. The {f.criticality} asset adds {impact} points. Known exploitation adds {f.exploited?20:0} points.</p>
      </details>
      {writable&&<button className="primary" onClick={()=>edit(!editing)}>{editing?"Cancel update":f.state==="verified"?"Reopen finding":"Update remediation"}</button>}
    </section>
    {editing ? <FindingEditor key={f.revision} base={base} original={f} done={id=>{edit(false);done(id);}}/> :
      <section className="panel notice" aria-label="Remediation history"><h2>Remediation history</h2>
        {f.history.map(h=><article className="finding-entry" key={h.revision}>
          <b>{findingLabels[h.state]} · {h.actor}</b><small>{formatDate(h.created_at)} · {h.owner_name} · Due {h.due}</small><p>{h.note}</p>
        </article>)}
      </section>}
  </>;
}

function FindingEditor({base,original:f,done}:{base:string;original?:Finding;done:(id:string)=>void}){
  const [after,page]=useState("");
  const assets=useRecord<Page<Asset>>(f?"":base+"/assets"+(after?"?after="+after:""),0);
  const [asset,setAsset]=useState("");
  const [owner,setOwner]=useState(f?.owner??"");
  const [busy,setBusy]=useState(false);
  const [error,fail]=useState("");
  async function submit(e:FormEvent<HTMLFormElement>){
    e.preventDefault();
    const form=new FormData(e.currentTarget);
    const body={owner,due:form.get("due"),note:form.get("note"),...(f?{state:form.get("state"),revision:f.revision}:
      {asset_id:asset,title:form.get("title"),component:form.get("component"),reference:form.get("reference"),cvss:Number(form.get("cvss")),exploited:form.has("exploited")})};
    setBusy(true);fail("");
    try{
      const result=await api<{id:string}>(base+"/findings"+(f?"/"+f.id:""),{method:f?"PATCH":"POST",body:JSON.stringify(body)});
      done(result.id);
    }catch(err){fail(message(err));}finally{setBusy(false);}
  }
  return <form className="panel notice finding-editor" aria-label="Finding editor" onSubmit={submit}>
    <h2>{f?"Remediation update":"Record a finding"}</h2>
    {!f ? <>
      <label className="wide">Affected asset<select required value={asset} onChange={e=>{
        setAsset(e.target.value);setOwner(assets.data?.items.find(a=>a.id===e.target.value)?.owner??"");
      }}><option value="">Select a managed asset</option>
        {assets.data?.items.map(a=><option key={a.id} value={a.id}>{a.hostname} · {a.criticality} · {a.id.slice(0,8)}</option>)}</select></label>
      {assets.error&&<p role="alert">{assets.error}</p>}
      {assets.data?.items.length===0&&<p className="wide">Register a managed host in Assets first.</p>}
      {after&&<button type="button" onClick={()=>{page("");setAsset("");}}>First assets</button>}
      {assets.data?.next&&<button type="button" onClick={()=>{page(assets.data?.next ?? "");setAsset("");}}>More assets</button>}
      <label className="wide">Finding title<input name="title" required maxLength={200}/></label>
      <label>Reference<input name="reference" placeholder="CVE or scanner ID" required maxLength={100}/></label>
      <label>Affected component<input name="component" required maxLength={160}/></label>
      <label>CVSS score<input type="number" min="0" max="10" step="0.1" name="cvss" required/></label>
      <label className="finding-check"><input type="checkbox" name="exploited"/> Known exploitation</label>
    </> : <label className="wide">Remediation status<select name="state">{(findingSteps[f.state] ?? []).filter(v=>!f.scanner_state || v!=="verified").map(v=><option value={v} key={v}>{findingLabels[v]}</option>)}</select></label>}
    <label>Remediation owner<input required maxLength={160} value={owner} onChange={e=>setOwner(e.target.value)}/></label>
    <label>Due date (UTC)<input name="due" type="date" required defaultValue={f?.due}/></label>
    <label className="wide">{f?"Progress or verification evidence":"Evidence and recommended fix"}<textarea name="note" required maxLength={2000} rows={4}/></label>
    {error&&<p className="wide" role="alert">{error}</p>}
    <button className="primary" disabled={busy}>{busy?"Saving…":f?"Save update":"Save finding"}</button>
  </form>;
}
createRoot(document.getElementById("root")!).render(<App />);
