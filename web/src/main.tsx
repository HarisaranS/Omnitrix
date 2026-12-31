/// <reference types="vite/client" />
import { Fragment, createContext, useContext, useLayoutEffect, useMemo, useId, useEffect, useRef, useState } from "react";
import type { FormEvent, ReactNode, Ref } from "react";
import { createPortal, flushSync } from "react-dom";
import { createRoot } from "react-dom/client";
import "./style.css";
import "./console.css";
import "./interiors.css";
import "./report-layout.css";
import "./automation-workspace.css";
import {AutomationCanvas} from "./automation-canvas";
import type {AutomationBranch, AutomationNode, ErrorBranch} from "./automation-canvas";
import reportStyles from "./report-layout.css?inline";
import { DelayPlots, UsageCard, ActivityBins, ReceiptAge, Freshness, Comparison, EvidenceGauge, trendPath, countAxis, Distribution, SeverityMix, severityLevels, compactDuration, bucketTime, BucketTimeAxis } from "./charts";
import { constrainGraphPoint, layoutEvidenceGraph } from "./evidence-layout";
import type { GraphPoint } from "./evidence-layout";
import { connectorCatalog, connectorFamilies } from "./connector-catalog";
import type { ConnectorFamily } from "./connector-catalog";
import { AuditHandoff, ComplianceVerification } from "./audit-handoff";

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
  handoff_review?: boolean;
  triage_priority?: TriagePriority;
  updated_at: string;
};

type Section = "connectors" | "vulnerabilities" | "behavior" | "automation" | "alerts" | "cases" | "events" | "compliance" | "operations" | "rules" | "notifications" | "setup" | "dashboard" | "assets" | "intel";
type Selection = { section: "alerts" | "cases" | "events" | "audit"; id: string; initialTab?: InvestigationTab; initialDisposition?: CaseStatus };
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

declare global {
  interface Window {
    omnitrixSessionStartup?: Promise<Membership[] | undefined>;
    omnitrixDashboardStartup?: Promise<{path:string;subject:string;data:unknown} | undefined>;
  }
}

function useRecord<T>(path: string, refresh: number, startupSubject?: string, clearOnRequest = false) {
  const visible=useContext(ViewVisible);
  const [data, setData] = useState<T>();
  const [error, setError] = useState("");
  const [login, setLogin] = useState<string>();
  const [samlEnabled, setSamlEnabled] = useState(false);
  useEffect(() => {
    if (!path || !visible) return;
    const request = new AbortController();
    if (clearOnRequest) setData(undefined);
    setError("");
    setLogin(undefined);
    setSamlEnabled(false);
    const load = async () => {
      if (path === "session" && refresh === 0 && window.omnitrixSessionStartup) {
        const startup = window.omnitrixSessionStartup;
        delete window.omnitrixSessionStartup;
        const memberships = await startup;
        if (memberships) return memberships as T;
      }
      if (refresh === 0 && startupSubject && window.omnitrixDashboardStartup) {
        const startup = window.omnitrixDashboardStartup;
        delete window.omnitrixDashboardStartup;
        const result = await startup;
        if (result?.path === path && result.subject === startupSubject) return result.data as T;
      }
      return api<T>(path, {signal:request.signal});
    };
    void load().then(
      (value) => { if (!request.signal.aborted) setData(value); },
      (failure: unknown) => {
        if (request.signal.aborted) return;
        setData(undefined);
        setError(message(failure));
        if (failure instanceof APIError) { setLogin(failure.loginURL); setSamlEnabled(failure.samlEnabled); }
      },
    );
    return () => request.abort();
  }, [path, refresh, visible, startupSubject, clearOnRequest]);
  return { data, error, login, samlEnabled, setData };
}

function Severity({ level }: { level: string }) {
  return <span className={"severity severity-" + level}>{level}</span>;
}

const recordID = /^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;

function evidenceLocation() {
  const params = new URLSearchParams(window.location.search);
  const id = params.get("id") ?? "";
  const kind = params.get("evidence");
  const tenant = params.get("tenant") ?? "";
  if (!tenant || !recordID.test(id)) return undefined;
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
  const remediation = params.get("remediation") ?? undefined;
  const evidence = params.has("evidence") || params.has("id");
  const duplicate = ["tenant","evidence","id","page","remediation"].some(key=>params.getAll(key).length>1);
  const invalid = evidence ? !linked || params.has("page") : params.has("page") && (!page || !tenant);
  const invalidRemediation = remediation !== undefined &&
    (evidence || page !== "vulnerabilities" || (remediation !== "new" && !recordID.test(remediation)));
  return { linked, page, tenant, remediation, invalid:invalid || duplicate || invalidRemediation };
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
  const headerSearch = useRef<HTMLDivElement>(null);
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
        <div className="header-search" ref={headerSearch} />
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
        {membership ? <Workspace searchSlot={headerSearch.current} key={membership.tenant+":"+visit} membership={membership} linked={link} requested={route.page} requestedRemediation={route.remediation} /> : (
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

function QuickNavigation({items,go,searchSlot}:{searchSlot:HTMLDivElement|null;items:readonly (typeof sections)[number][];go:(s:Section)=>void}){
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
  const launcher = <button className="quick-launch" title="Find a tool" type="button" onClick={open} aria-keyshortcuts="Control+k Meta+k">
      <svg width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.6" aria-hidden="true"><circle cx="8" cy="8" r="5.7"/><path d="m12 12 5 5"/></svg>
      Find a tool <kbd>Ctrl K</kbd>
    </button>;
  return <>
    {launcher}
    {searchSlot && createPortal(launcher,searchSlot)}
    <dialog className="ops-dialog tool-search" ref={ref} aria-label="Find a tool" onKeyDown={move}>
      <header><h2>Find a tool</h2><button onClick={()=>ref.current?.close()}>Close</button></header>
      <input aria-label="Search tools" type="text" placeholder="Try MITRE, SOC 2 or failed records" value={query} onChange={e=>setQuery(e.target.value)}
        onKeyDown={e=>{if(e.key==="Escape"){e.preventDefault();ref.current?.close();}if(!e.nativeEvent.isComposing&&e.key==="Enter"&&results[0])choose(results[0].id);}}/>
      <div className="search-hint"><span role="status">{results.length} of {items.length} tools</span><span>↑ ↓ Navigate · Enter Open</span></div>
      <div className="tool-results" key={query}>
      {results.map(i=><button className="ops-result" key={i.id} onClick={()=>choose(i.id)}>
        <span className="tool-result-icon"><SectionGlyph id={i.id}/></span>
        <span className="ops-result-copy"><b>{i.label}</b><small>{sectionSubtitles[i.id]}</small></span>
      </button>)}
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
    <dialog className="ops-dialog shift-brief" ref={dialog} aria-label="Shift handover" onClose={()=>setOpen(false)}>
      <header><h2>Shift handover</h2><button onClick={()=>dialog.current?.close()}>Close</button></header>
      <div className="brief-body">
      {w && <><small>Queue snapshot · {formatDate(w.as_of)}</small>
        <div className="brief-counts">{([["Active",w.active],["Unassigned",w.unassigned],["Due in 1h",w.due_soon],["Overdue",w.overdue]] as const).map(([label,n])=><span key={label}><b>{n}</b>{label}</span>)}</div></>}
      <p>Open a case to review evidence, discuss next steps or transfer ownership.</p>
      {error && <p role="alert">{error}</p>}
      {open&&!error&&!current && <p role="status">Loading active incidents…</p>}
      {current?.items.length===0 && <p>No active incidents.</p>}
      {current?.items.map(c=><button key={c.id} className="ops-result" onClick={()=>{dialog.current?.close();actions.openCase(c.id);}}>
        <strong className={"cc-score "+c.severity}>{c.triage_priority?.score ?? "—"}</strong>
        <span className="ops-result-copy"><b>{c.title} · {c.id.slice(0,8)}</b><small>{c.assigned_to || "Unassigned"} · {slaLabels[c.sla_status]} {c.sla_deadline && formatDate(c.sla_deadline)}</small>
        <small>{c.disposition_held?"Disposition on hold · ":""}{c.priority_review?"Priority review · ":""}{c.note || "No disposition note"}</small></span>
      </button>)}
      {current?.next && <button disabled={loading} onClick={loadMore}>Load more incidents</button>}
      </div>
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

function Workspace({ membership, linked, requested, requestedRemediation, searchSlot }: { searchSlot:HTMLDivElement|null; membership: Membership; linked?: Selection; requested?:Section; requestedRemediation?:string }) {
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
  const [remediation,setRemediation]=useState(requestedRemediation);
  const [lens, setLens] = useState<WorkLens>();
  const heading = useRef<HTMLHeadingElement>(null);
  const detail = useRef<HTMLElement>(null);
  const queueOrigin = useRef<HTMLButtonElement>(null);
  const moveFocus = useRef(false);
  useEffect(() => {
    if (!selection) return;
    detail.current?.scrollTo(0, 0);
    detail.current?.querySelector(".case-reader")?.scrollTo(0, 0);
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
    setRemediation(undefined);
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
  const [inboxRevision, setInboxRevision] = useState(0);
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
    } else {
      params.set("page",current.id);
      if (current.id === "vulnerabilities" && remediation) params.set("remediation",remediation);
    }
    const address = "/?" + params;
    document.title = (selection ? kindsTitle(selection.section) + " · " : "") + current.heading + " | Omnitrix";
    if (lastAddress.current===address) return;
    if (lastAddress.current) {
      if (location.hash==="#main") history.replaceState({consolePage:true},"",lastAddress.current);
      history.pushState({consolePage:true},"",address);
    }
    else if (requested || linked) history.replaceState({consolePage:true},"",address+location.hash);
    lastAddress.current=address;
  },[current,deniedLink,membership.tenant,selection,requested,linked,remediation]);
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
        <QuickNavigation searchSlot={searchSlot} items={permitted} go={id=>{
          queueOrigin.current=null;setLens(undefined);setHuntInterval(undefined);setDeniedLink(false);setAssetPivot("");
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
                  {item.id === "notifications" && <NotificationIndicator base={base} refresh={refresh+inboxRevision} />}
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
            !(section === "vulnerabilities" && remediation) &&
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
          {section === "compliance" ? <CompliancePanel key={base} base={base} tenant={membership.tenant} /> : section === "dashboard" ? (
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
            <FindingWorkspace manage={membership.scopes.includes("tenant:setup")} key={base} base={base} refresh={refresh} writable={membership.scopes.includes("cases:coordinate")} remediation={remediation} navigateRemediation={setRemediation}
              openAsset={id=>{setAssetPivot(id);setActive("assets");}}/>
          ) : section === "assets" ? (
            <AssetInventory base={base} membership={membership} initial={assetPivot} />
          ) : section === "setup" ? (
            <TenantSetup key={base} base={base} tenant={membership.tenant} />
          ) : section === "notifications" ? (
            <NotificationInbox key={base} base={base} refresh={refresh} summaryRevision={inboxRevision} selectedCase={selection?.section==="cases"?selection.id:undefined}
              changed={() => setInboxRevision(count=>count+1)} openCase={(id,origin)=>{
                queueOrigin.current=origin;
                if (selection?.section==="cases" && selection.id===id) closeDetail();
                else pivot({section:"cases",id,initialTab:"timeline"});
              }} />
          ) : section === "automation" ? (
            <AutomationWorkspace key={base} base={base} membership={membership} refresh={refresh} changed={()=>setRefresh(n=>n+1)}/>
          ) : section === "rules" ? (
            <DetectionPanel base={base} membership={membership} />
          ) : section === "intel" ? (
            <ThreatIntelligence initialFeed={feedPivot} base={base} tenant={membership.tenant} refresh={refresh}
              canImport={membership.scopes.includes("tenant:setup")} canInvestigate={membership.scopes.includes("events:read")} />
          ) : section === "connectors" ? (
            <Connections key={base} selectFeed={feed=>{setFeedPivot(feed);setActive("intel");}} base={base} membership={membership} refresh={refresh} hunt={source=>{setHuntInterval({...initialHunt,source});setActive("events");}}/>
          ) : section === "operations" ? (
            <OperationsPanel key={base} localMonitor={membership.tenant==="local"&&membership.role==="analyst"} base={base} refresh={refresh} tenant={membership.tenant} canReplay={membership.scopes.includes("tenant:setup")} />
          ) : section === "events" ? (
            <EventSearch initial={huntInterval} base={base} selected={selection?.section === "events" ? selection.id : undefined}
              onSelect={(id,origin,keyboard) => {
                queueOrigin.current = origin;
                if (selection?.section === "events" && selection.id === id) {
                  closeDetail();
                  return;
                }
                moveFocus.current = keyboard;
                setTrail([]);
                setSelection({section:"events",id});
              }} onSearch={clearDetail} />
          ) : (
            <Queue key={section} base={base} section={section} refresh={refresh}
              lens={section === "cases" ? lens : undefined} clearLens={() => setLens(undefined)}
              selected={selection?.section === section ? selection.id : undefined}
              onSelect={section === "cases" || maySeeAlert ? (id, origin, keyboard) => {
                queueOrigin.current = origin;
                if (section === "cases" && selection?.section === "cases" && selection.id === id) {
                  closeDetail();
                  return;
                }
                moveFocus.current = keyboard;
                setTrail([]);
                setSelection({ section, id });
              } : undefined}
              onFilter={() => { queueOrigin.current = null; clearDetail(); }}
              moveCase={section === "cases" && mayWriteCase ? async (item, status, origin) => {
                const active = (state:CaseStatus) => state === "open" || state === "investigating";
                if (active(item.status) && active(status)) {
                  await api<Case>(base + "/cases/" + item.id, {
                    method:"PATCH", body:JSON.stringify({status, revision:item.revision}),
                  });
                  setRefresh(count=>count+1);
                  return "Moved to " + statusLabels[status] + ".";
                }
                queueOrigin.current = origin;
                moveFocus.current = true;
                setTrail([]);
                setSelection({section:"cases",id:item.id,initialTab:"response",initialDisposition:status});
                return "Review the disposition in case details.";
              } : undefined}
              canSlaFilter={section === "cases" || membership.scopes.includes("cases:read")}
              openGroupedCase={section === "alerts" && mayWriteCase && maySeeAlert && membership.scopes.includes("cases:read") ? showCase : undefined} />
          )}
          {selection && (
            <section className="panel detail" data-record-kind={selection.section} aria-label="Investigation details" ref={detail} tabIndex={-1}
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
                    onClick={()=>{
                      setExpanded(!expanded);
                      requestAnimationFrame(()=>detail.current?.scrollIntoView({block:"start"}));
                    }}>{expanded?"Show list":"Expand details"}</button>
                  {!!trail.length && <button type="button" className="btn-sm" onClick={backToEvidence}>Back to previous evidence</button>}
                  <button type="button" className="btn-sm" onClick={closeDetail}>Close</button>
                </div>
              </div>
              {selection.section === "alerts" ? (
                <AlertDetail key={selection.id} path={base + "/alerts/" + selection.id} tenant={membership.tenant} refresh={refresh}
                  writable={mayWriteCase} base={base} membership={membership} saved={() => setRefresh(count => count + 1)} showCase={showCase} showEvent={showEvent} />
              ) : selection.section === "cases" ? (
                <CaseDetail inboxPreview={section==="notifications"} initialTab={selection.initialTab} initialDisposition={selection.initialDisposition} key={selection.id+":"+(selection.initialDisposition??"")} path={base + "/cases/" + selection.id} refresh={refresh}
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

type ComplianceEvidence = { id: string; kind: "case" | "event" | "audit"; time: string; label: string; href: string };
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

function reportEvidenceLink(tenant:string,item:ComplianceEvidence) {
  return recordID.test(item.id)&&["case","event","audit"].includes(item.kind)?evidenceURL(tenant,item.kind,item.id):undefined;
}

function ReportSummary({report, headingRef, standalone, children}: {
  report: ComplianceReport; headingRef?: Ref<HTMLHeadingElement>; standalone?: boolean; children?: ReactNode;
}) {
  const Heading = standalone ? "h1" : "h2";
  const headingId = useId();
  return <section className="report-summary" aria-labelledby={headingId}>
    <Heading id={headingId} ref={headingRef} tabIndex={standalone ? undefined : -1}>
      {frameworkLabel[report.framework]} evidence report
    </Heading>
    <p>{report.edition} · Mapping version {report.version}</p>
    <dl className="compliance-facts">
      {standalone && <div><dt>Tenant</dt><dd>{report.tenant}</dd></div>}
      <div><dt>From</dt><dd><time dateTime={report.from}>{formatDate(report.from)}</time></dd></div>
      <div><dt>Through</dt><dd><time dateTime={report.to}>{formatDate(report.to)}</time></dd></div>
      <div><dt>Generated</dt><dd><time dateTime={report.generated_at}>{formatDate(report.generated_at)}</time></dd></div>
    </dl>
    <EvidenceGauge covered={report.sections.filter(section=>section.evidence.length>0).length} total={report.sections.length}/>
    {children}
    <details className="compliance-scope" open={standalone || undefined}><summary>Evidence scope</summary><p>{report.scope}</p></details>
  </section>;
}

function ReportEvidenceCards({sections, tenant, origin}: {sections: ComplianceReport["sections"]; tenant: string; origin?: string}) {
  const Heading = origin ? "h2" : "h3";
  return <section className="report-controls" aria-label="Control evidence">
    {sections.map(section=>{
      const scrollable = !origin && section.evidence.length > 6;
      const heading = <header className="report-control-head"><Heading>{section.control} · {section.title}</Heading>
        <small>{section.evidence.length} {section.evidence.length === 1 ? "record" : "records"}</small></header>;
      const notes = <>
        {!section.evidence.length && <p>No matching evidence in this window.</p>}
        {section.truncated && <p>Showing the latest 50 evidence records.</p>}
      </>;
      const rows = section.evidence.map(item=>{
        const path = reportEvidenceLink(tenant,item);
        const href = path && origin ? new URL(path,origin).href : path;
        const key = item.kind + item.id;
        const evidence = <>
          <div className="report-evidence-label">
            {href?<a href={href} target={origin?undefined:"_blank"} rel="noopener noreferrer">{item.label}</a>:<span>{item.label}</span>}
            <small>{item.kind}</small>
          </div>
          <time dateTime={item.time}>{formatDate(item.time)}</time>
        </>;
        // The table header repeats with its record count when Chrome prints a continuation page.
        return origin ? <tr key={key}><td><div className="report-evidence-row">{evidence}</div></td></tr>
          : <li className="report-evidence-row" key={key}>{evidence}</li>;
      });
      return <section className="report-control-card" key={section.control}>
        {origin ? <table className="report-export-table">
          <thead><tr><td>{heading}<div className="report-control-notes">{notes}</div></td></tr></thead>
          <tbody>{rows}</tbody>
        </table> : <>
          {heading}{notes}
          {!!section.evidence.length && <div className="control-evidence" tabIndex={scrollable?0:undefined}
            role={scrollable?"region":undefined} aria-label={scrollable?section.control+" evidence":undefined}>
            <ul>{rows}</ul>
          </div>}
        </>}
      </section>;
    })}
  </section>;
}

function StandaloneReport({report}: {report: ComplianceReport}) {
  return <main className="report-layout">
    <ReportSummary report={report} standalone/>
    <ReportEvidenceCards sections={report.sections} tenant={report.tenant} origin={window.location.origin}/>
  </main>;
}

function downloadReport(report: ComplianceReport) {
  const title = frameworkLabel[report.framework] + " evidence report";
  const doc = document.implementation.createHTMLDocument(title);
  doc.documentElement.lang = "en";
  doc.documentElement.dataset.theme = document.documentElement.dataset.theme === "dark" ? "dark" : "light";
  doc.body.className = "compliance-workspace report-export";
  const charset = doc.createElement("meta");
  charset.setAttribute("charset", "utf-8");
  doc.head.prepend(charset);
  const viewport = doc.createElement("meta");
  viewport.name = "viewport";
  viewport.content = "width=device-width, initial-scale=1";
  const policy = doc.createElement("meta");
  policy.httpEquiv = "Content-Security-Policy";
  policy.content = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'";
  const style = doc.createElement("style");
  style.textContent = reportStyles;
  doc.head.append(viewport, policy, style);
  const root = createRoot(doc.body);
  let html: string;
  try {
    flushSync(() => root.render(<StandaloneReport report={report}/>));
    html = "<!doctype html>\n" + doc.documentElement.outerHTML;
  } finally {
    root.unmount();
  }

  const url = URL.createObjectURL(new Blob([html], { type: "text/html;charset=utf-8" }));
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

const inboxCategories = [
  {kind:"", label:"All types"},
  {kind:"assigned", label:"Assignments"},
  {kind:"handoff", label:"Handoffs"},
  {kind:"sla_breached", label:"SLA breaches"},
] as const;

function NotificationInbox({base, refresh, summaryRevision, changed, openCase, selectedCase}: {
  base:string; refresh:number; summaryRevision:number; changed:()=>void; openCase:(id:string, origin:HTMLButtonElement)=>void; selectedCase?:string;
}) {
  const {data:summary} = useRecord<Record<"total" | CaseNotification["kind"],number>>(
    base+"/notifications/summary", refresh+summaryRevision);
  const [kind,setKind] = useState("");
  const [unreadOnly,setUnreadOnly] = useState(false);
  const filters = new URLSearchParams();
  if (kind) filters.set("kind",kind);
  if (unreadOnly) filters.set("state","unread");
  const filtered = filters.size > 0;
  filters.set("limit",String(consolePageSize));
  return <section className="panel notice inbox" aria-label="Case notifications">
    <NotificationFeed key={base+":"+filters+":"+refresh} path={base+"/notifications?"+filters}
      {...{base,changed,openCase,selectedCase,unreadOnly,filtered}} toolbar={pagination=><>
      <div className="inbox-header">
        <div className="inbox-heading"><h2>Inbox</h2>{summary && <span className="inbox-total">{summary.total.toLocaleString()} unread</span>}
          {pagination}
        </div>
        <div className="inbox-toolbar">
          <div className="queue-modes" role="group" aria-label="Notification read state">
            <button type="button" aria-pressed={!unreadOnly} onClick={()=>setUnreadOnly(false)}>All notifications</button>
            <button type="button" aria-pressed={unreadOnly} onClick={()=>setUnreadOnly(true)}>Unread</button>
          </div>
        </div>
      </div>
      <div className="inbox-types" role="group" aria-label="Notification type">
        {inboxCategories.map(({kind:category,label})=><button key={category} type="button"
          data-kind={category} aria-pressed={kind===category} onClick={()=>setKind(category)}>
          <span>{label}</span>{category&&!!summary?.[category]&&<span className="inbox-tile-count">{summary[category].toLocaleString()}<small> unread</small></span>}
        </button>)}
      </div>
    </>}/>
  </section>;
}

function NotificationFeed({path,base,changed,openCase,selectedCase,unreadOnly,filtered,toolbar}:{
  path:string; base:string; changed:()=>void; openCase:(id:string, origin:HTMLButtonElement)=>void;
  selectedCase?:string; unreadOnly:boolean; filtered:boolean; toolbar:(pagination:ReactNode)=>ReactNode;
}) {
  const page=usePage<CaseNotification>(path,0,true);
  const {current,error}=page;
  const [read,setRead]=useState<Set<string>>(()=>new Set());
  const [marking,setMarking]=useState("");
  const [updateError,setUpdateError]=useState("");
  const items=current?.items.filter(item=>!unreadOnly || (!item.read_at && !read.has(item.id))) ?? [];
  const unread=items.filter(item=>!item.read_at && !read.has(item.id)).length;
  async function markRead(id:string, origin:HTMLButtonElement) {
    const hadFocus = document.activeElement === origin;
    setMarking(id);
    setUpdateError("");
    try {
      await api(base+"/notifications/"+id+"/read",{method:"POST",body:"{}"});
      if (origin===document.activeElement || (hadFocus && document.activeElement===document.body)) {
        origin.closest(".inbox")?.querySelector<HTMLElement>("[aria-label='Notification read state'] button[aria-pressed=true]")?.focus();
      }
      setRead(previous=>new Set(previous).add(id));
      changed();
    } catch (failure) {
      setUpdateError(message(failure));
    } finally {
      setMarking("");
    }
  }
  return <>
    {toolbar(<PageNavigation label="Notification pagination" {...page}/>)}
    {error && <p role="alert">{error}</p>}
    {updateError && <p role="alert">{updateError}</p>}
    {!current && !error && <p role="status">Loading notifications…</p>}
    {current && <p className="inbox-count" role="status">{items.length} shown · {unread} unread</p>}
    {current && items.length===0 && <EmptyPanel icon="notifications"
      title={filtered?"No matching notifications.":"No case notifications."}>
      {current.next?"Select Next to continue through your inbox.":filtered?"Try another notification type or read state.":"Assignments, handoffs and missed deadlines will appear here."}
    </EmptyPanel>}
    {items.length>0 && <ul className="inbox-list" aria-label="Notifications">
      {items.map(item=>{
        const isUnread=!item.read_at && !read.has(item.id);
        return <li key={item.id} data-unread={isUnread} data-kind={item.kind}>
          <div className="inbox-meta"><strong>{notificationLabels[item.kind]}</strong>
            <span>{isUnread?"Unread":"Read"}</span></div>
          <button type="button" className="inbox-case" aria-pressed={selectedCase===item.case_id}
            onClick={event=>openCase(item.case_id,event.currentTarget)}>{item.title}</button>
          <div className="inbox-actions">
            <time dateTime={item.created_at}>{formatDate(item.created_at)}</time>
            {isUnread && <button type="button" disabled={!!marking} onClick={event=>void markRead(item.id,event.currentTarget)}>
              {marking===item.id?"Marking…":"Mark as read"}
            </button>}
          </div>
        </li>;
      })}
    </ul>}
  </>;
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

const setupSteps={team:"Team roles",connectors:"Connector setup",verify:"Verify pipeline",data:"Data policy",sla:"Case deadlines",aliases:"Entity aliases"} as const;
type SetupStep=keyof typeof setupSteps;

function TenantSetup({ base, tenant }: { base: string; tenant: string }) {
  const steps=Object.keys(setupSteps) as SetupStep[];
  const [step, setStep] = useConsoleView<SetupStep>("setup","team",steps);
  const [refresh, setRefresh] = useState(0);
  const [testID, setTestID] = useState("");
  const [deadline,setDeadline] = useState(0);
  const [timedOut, setTimedOut] = useState(false);
  const path = base + "/setup";
  const team=useRecord<Pick<SetupState,"team">>(step==="team"?path+"?view=team":"",refresh);
  const inventory=useRecord<Pick<SetupState,"connectors">>(step==="connectors"?path+"/connectors":"",refresh);
  const check=useRecord<Pick<SetupState,"test">>(step==="verify"?path+"?"+new URLSearchParams({
    view:"test",...(testID?{test:testID}:{}),
  }):"",refresh);
  const test = testID && check.data?.test?.event_id!==testID ? undefined : check.data?.test;
  const changed = () => setRefresh((count) => count + 1);
  useEffect(() => {
    if (step !== "verify" || !deadline) return;
    const timer = window.setInterval(changed,1500);
    const timeout = window.setTimeout(() => { setDeadline(0); setTimedOut(true); },Math.max(0,deadline-Date.now()));
    return () => {window.clearInterval(timer);window.clearTimeout(timeout);};
  },[step,deadline]);
  useEffect(() => {
    if (test && !test.pending) {setDeadline(0);setTimedOut(false);}
  }, [test]);
  return <section className="panel notice settings setup-workspace" aria-label="Workspace setup">
    <nav className="setup-navigation" aria-label="Setup steps">
      {steps.map(key=><button type="button" key={key} aria-current={key===step?"step":undefined} onClick={()=>setStep(key)}>{setupSteps[key]}</button>)}
    </nav>
    {step==="team"&&<>
      {team.data?<SetupTeam path={path} team={team.data.team} changed={changed}/>:
        <p role={team.error?"alert":"status"}>{team.error||"Loading team directory…"}</p>}
      <div className="setup-next"><button onClick={()=>setStep("connectors")}>Continue to connectors</button></div>
    </>}
    {step==="connectors"&&<>
      {inventory.data?<SetupConnectors tenant={tenant} path={path} connectors={inventory.data.connectors} refresh={refresh} changed={changed}/>:
        <p role={inventory.error?"alert":"status"}>{inventory.error||"Loading connectors…"}</p>}
      <div className="setup-next"><button onClick={()=>setStep("verify")}>Continue to verification</button></div>
    </>}
    {step==="aliases"&&<WorkspaceAliases tenant={tenant} path={path}/>}
    {step==="data"&&<WorkspaceDataPolicy path={path+"/data-policy"}/>}
    {step==="sla"&&<WorkspaceCaseSLA path={path+"/case-sla"}/>}
    {step==="verify"&&<SetupVerify path={path} tenant={tenant} test={test} waiting={!!deadline} timedOut={timedOut}
      loadError={check.error} loading={!check.data&&!check.error}
      refresh={changed} queued={id=>{setTestID(id);setTimedOut(false);setDeadline(Date.now()+20000);changed();}}/>}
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

const caseSLASeverities = ["critical", "high", "medium", "low"] as const;
type WorkspaceCaseSLAPolicy = {revision: number; minutes_by_severity: Record<typeof caseSLASeverities[number], number>};

function WorkspaceCaseSLA({path}:{path:string}) {
  const [refresh,setRefresh]=useState(0);
  const [busy,setBusy]=useState(false);
  const [feedback,setFeedback]=useState<{error:boolean;text:string}>();
  const {data,error,setData}=useRecord<WorkspaceCaseSLAPolicy>(path,refresh,undefined,true);
  if(!data)return <p role={error?"alert":"status"}>{error||"Loading case deadlines…"}</p>;
  const policy=data;
  async function save(event:FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if(busy)return;
    const fields=new FormData(event.currentTarget);
    const minutes=Object.fromEntries(caseSLASeverities.map(severity=>[severity,Number(fields.get(severity))]));
    setBusy(true);setFeedback(undefined);
    try {
      const saved=await api<WorkspaceCaseSLAPolicy>(path,{method:"PUT",body:JSON.stringify({revision:policy.revision,minutes_by_severity:minutes})});
      setData(()=>saved);setFeedback({error:false,text:"Case deadlines saved."});
    } catch (failure) {
      setFeedback({error:true,text:message(failure)});
    } finally {setBusy(false);}
  }
  return <section className="setup-card" aria-label="Case deadlines">
    <h2>Case deadlines</h2>
    <p className="muted">Set the time from case opening to disposition. Changes apply to new cases in this workspace.</p>
    <form key={refresh+":"+policy.revision} aria-label="Case deadline settings" className="setup-fields" onSubmit={save}>
      <fieldset disabled={busy}>
        <legend>Minutes by opening alert severity</legend>
        {caseSLASeverities.map(severity=><label key={severity}>
          {severity.charAt(0).toUpperCase()+severity.slice(1)}
          <input name={severity} type="number" min={1} max={43200} step={1} required defaultValue={policy.minutes_by_severity[severity]}/>
        </label>)}
      </fieldset>
      <div className="setup-next">
        <button className="primary" disabled={busy}>{busy?"Saving…":"Save deadlines"}</button>
        <button type="button" disabled={busy} onClick={()=>{setFeedback(undefined);setRefresh(count=>count+1);}}>Reload policy</button>
      </div>
    </form>
    {error&&<p role="alert">{error}</p>}
    {feedback&&<p role={feedback.error?"alert":"status"}>{feedback.text}</p>}
  </section>;
}

function WorkspaceDataPolicy({ path }: { path: string }) {
  const [refresh, setRefresh] = useState(0);
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState("");
  const [saveError, setSaveError] = useState("");
  const { data, error } = useRecord<DataPolicyView>(path, refresh);
  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if(busy)return;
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
  return <div className="setup-data-layout">
    <section className="setup-card" aria-label="Data settings">
    <h2>Ingestion quotas and retention</h2>
    <form key={refresh} aria-label="Data policy settings" className="setup-fields" onSubmit={save}>
      <fieldset disabled={busy}><legend>Daily quotas</legend>
        <label>Daily event quota<input type="number" name="daily_events" min={0} max={10000000000} defaultValue={data.policy.daily_events} required /></label>
        <label>Daily byte quota<input type="number" name="daily_bytes" min={0} max={1000000000000000} defaultValue={data.policy.daily_bytes} required /></label>
        <p className="muted">Daily quotas reset at midnight UTC. Enter 0 for an unlimited quota.</p>
      </fieldset>
      <fieldset disabled={busy}><legend>Retention</legend>
        <label>Retention days<input type="number" name="retention_days" min={0} max={3650} defaultValue={data.policy.retention_days} required /></label>
        <p className="muted">With archive storage configured, expired processed events move to cold storage. Linked alert and case evidence is preserved. Enter 0 to disable automatic expiry.</p>
      </fieldset>
      <button className="primary" disabled={busy}>{busy?"Saving…":"Save data policy"}</button>
    </form>
    {status && <p role="status">{status}</p>}
    {(saveError||error)&&<p role="alert">{saveError||error}</p>}
    </section>
    <section className="setup-card" aria-label="Ingestion usage">
    <h2>Ingestion usage</h2>
    <p className="muted">{data.usage.day} UTC</p>
    <div className="usage-grid">
      <UsageCard name="Daily events" used={data.usage.accepted_events} limit={data.policy.daily_events}/>
      <UsageCard name="Daily bytes" used={data.usage.accepted_bytes} limit={data.policy.daily_bytes}/>
      <div className="usage-card"><span>Automatic expiry</span>
        <b>{data.policy.retention_days ? data.policy.retention_days+" days" : "Off"}</b>
        <small>Processed events</small>
      </div>
    </div>
    </section>
  </div>;
}

function SetupTeam({ path, team, changed }: { path: string; team: SetupMember[]; changed: () => void }) {
  const [query,search]=useState("");
  const [roleFilter,setRoleFilter]=useState("");
  const input=useRef<HTMLInputElement>(null);
  const roleCounts=new Map<string,number>();
  for(const person of team)roleCounts.set(person.role,(roleCounts.get(person.role)??0)+1);
  const roles=[...roleCounts.keys()].sort();
  const term=query.toLowerCase().trim();
  const members=team.filter(person=>(!roleFilter||person.role===roleFilter)&&person.subject.toLowerCase().includes(term));
  const [subject, setSubject] = useState("");
  const [role, setRole] = useState("analyst");
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");
  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if(busy)return;
    setBusy(true); setError(""); setStatus("");
    try {
      await api(path + "/team", { method: "PUT", body: JSON.stringify({ subject, role }) });
      changed(); setStatus("Team role saved.");
    } catch (err) { setError(message(err)); }
    finally { setBusy(false); }
  }
  return <div className="setup-team-layout">
    <section className="setup-card" aria-label="Manage workspace access"><h2>Manage access</h2>
    <p className="muted">Use the immutable subject from your identity provider. Analysts can investigate and update cases. Viewers have read-only access.</p>
    <form className="setup-fields" onSubmit={save}>
      <label>Identity subject<input ref={input} value={subject} onChange={(event) => setSubject(event.target.value)} required maxLength={255} disabled={busy}/></label>
      <label>Workspace role<select value={role} onChange={(event) => setRole(event.target.value)} disabled={busy}>
        <option value="analyst">Analyst</option><option value="viewer">Viewer</option><option value="remove">Remove access</option>
      </select></label>
      <button className="primary" disabled={busy}>Save team role</button>
    </form>
    {status && <p role="status">{status}</p>}
    {error && <p role="alert">{error}</p>}
    </section><section className="setup-card"><header className="setup-card-head"><h2>Member directory</h2><small>{team.length} members · {team.filter(person=>person.source==="scim").length} SCIM managed</small></header>
    <div className="setup-directory-tools">
      <label>Search team<input type="search" placeholder="Identity subject" value={query} onChange={e=>search(e.target.value)}/></label>
      <label>Filter team by role<select value={roleFilter} onChange={e=>setRoleFilter(e.target.value)}>
        <option value="">All roles</option>{roles.map(value=><option key={value} value={value}>{value} ({roleCounts.get(value)})</option>)}
      </select></label>
    </div>
    {!members.length&&<p>No matching members</p>}
    <ul className="setup-directory" aria-label="Workspace team">
      {members.map((person) => <li key={person.subject}>
        <div><strong>{person.subject} · {person.role}</strong>
          <small>{person.source==="scim"?"SCIM managed":person.managed?"Workspace managed":"Deployment managed"}</small></div>
        {person.managed && <button onClick={() => { setSubject(person.subject); setRole(person.role); input.current?.focus(); }}>Edit {person.subject}</button>}
      </li>)}
    </ul></section>
  </div>;
}

const providerSetup: Record<string, { binary: string; permission: string; guide: string }> = {
  misp: { binary: "misp-connector", permission: "Use a read-only MISP API key and a curated tag for published IDS indicators.", guide: "MISP deployment guide (deploy/MISP.md)" },
  entra: { binary: "entra-connector", permission: "Grant the tenant-specific Entra application Microsoft Graph AuditLog.Read.All and administrator consent.", guide: "Entra deployment guide (deploy/PILOT.md)" },
  cloudtrail: { binary: "cloudtrail-connector", permission: "Use an AWS workload role in the configured account with cloudtrail:LookupEvents. Select the Region containing the management events.", guide: "CloudTrail deployment guide (deploy/CLOUDTRAIL.md)" },
  defender: { binary: "defender-connector", permission: "Grant the Microsoft tenant application Microsoft Graph SecurityAlert.Read.All and administrator consent.", guide: "Defender deployment guide (deploy/DEFENDER.md)" },
};

function SetupConnectors({ path, tenant, connectors, changed, initialSource="", refresh=0 }: {
  initialSource?:string;refresh?:number;
  tenant: string; path: string; connectors: SetupConnector[]; changed: () => void;
}) {
  const [inventoryQuery,searchInventory]=useState(initialSource);
  const [selected,inspect]=useState(initialSource);
  const [tab,setTab]=useState(initialSource?"Source inventory":"Register");
  const [confirmation,confirm]=useState<{action:"rotate"|"revoke";source:string}>();
  const verification=useRecord<{connectors:SetupConnector[]}>(tab==="Source inventory"&&selected?
    path+"/connectors?"+new URLSearchParams({source:selected}):"",refresh,undefined,true);
  const [limit,setLimit]=useState(12);
  const formRef=useRef<HTMLFormElement>(null);
  const needle=inventoryQuery.trim().toLowerCase();
  const matches=connectors.filter(c=>!needle||[c.source,c.provider].some(v=>v.toLowerCase().includes(needle)));
  const [credential, setCredential] = useState<{ source: string; token: string }>();
  const [editing, setEditing] = useState<SetupConnector>();
  const [providerChoice, setProviderChoice] = useState("webhook");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice,setNotice] = useState("");
  function changeTab(next:string) {
    if(busy||next===tab)return;
    setTab(next);setEditing(undefined);setCredential(undefined);confirm(undefined);setError("");setNotice("");
  }
  async function save(action: string, source: string, provider = "", reference = "", minutes = 0, defenderTenant = "") {
    if(busy)return;
    setBusy(true); setError(""); setNotice(""); setCredential(undefined);
    try {
      const result = await api<{ token?: string }>(path + "/connectors", { method: "POST",
        body: JSON.stringify({ action, source, provider, secret_ref: reference, stale_after_minutes: minutes, defender_tenant_id: defenderTenant }) });
      if(action==="register"){
        formRef.current?.reset();
        setProviderChoice("webhook");
        searchInventory("");
        setLimit(12);
      }
      if (result.token) setCredential({ source, token: result.token });
      else setNotice(action==="revoke"?"Collector token revoked.":"Connector settings saved.");
      confirm(undefined);
      setEditing(undefined);
      changed();
    } catch (err) { setError(message(err)); }
    finally { setBusy(false); }
  }
  function credentialAction(action:"rotate"|"revoke",source:string) {
    confirm({action,source});setError("");setNotice("");setCredential(undefined);
  }
  function register(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    void save(editing ? "update" : "register", editing?.source ?? String(form.get("source")), String(form.get("provider") ?? ""),
      String(form.get("reference")), Number(form.get("freshness")), String(form.get("defender_tenant") ?? ""));
  }
  return <>
    <div className="connector-admin">
    <ModuleViews label="Connector management views" options={["Register","Source inventory"]} active={tab} change={changeTab}/>
    {(tab==="Register"||editing)&&<section className="connector-setup-form">
    <h2>{editing?"Connector settings":"Register a connector"}</h2>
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
      <label>Secret reference<input name="reference" placeholder="secret://workspace/collector" defaultValue={editing?.secret_ref} required maxLength={209} autoComplete="off" spellCheck={false}/></label>
      <label>Stale after minutes<input name="freshness" type="number" min={1} max={10080} required defaultValue={editing?.stale_after_minutes ?? 60} /></label>
      <button disabled={busy}>{editing ? "Save connector settings" : "Register connector"}</button>
      {editing && <button type="button" onClick={() => setEditing(undefined)}>Cancel settings</button>}
    </form>
    </section>}
    {error && <p role="alert">{error}</p>}
    {notice && <p role="status">{notice}</p>}
    {credential && <section className="notice connector-credential" aria-label="New collector token">
      <p>Save this one-time token for {credential.source} before leaving this step.</p>
      <label>Collector token<input value={credential.token} readOnly autoComplete="off" spellCheck={false} onFocus={e=>e.currentTarget.select()}/></label>
      <button onClick={() => setCredential(undefined)}>Hide token</button>
    </section>}
    {tab==="Source inventory"&&!editing&&<section className="connector-managed-list">
    <div className="section-line"><h3>Source inventory</h3><button onClick={changed}>Refresh connector verification</button></div>
    <label className="inventory-search">Find a registered source
      <input type="search" placeholder="Name or provider" value={inventoryQuery} onChange={e=>{searchInventory(e.target.value);setLimit(12);}}/>
    </label>
    <ul className="entity-events" aria-label="Workspace connectors">
      {matches.slice(0,limit).map(item=>{
        const detail=verification.data?.connectors.find(record=>record.source===item.source&&record.managed===item.managed);
        return <li key={(item.managed ? "managed:" : "deployment:") + item.source}>
        <button className="connector-managed-row" type="button" aria-expanded={selected===item.source}
          disabled={busy} onClick={()=>{inspect(selected===item.source?"":item.source);confirm(undefined);setCredential(undefined);setError("");setNotice("");}}>
          <strong>{item.source}</strong><span>{item.provider} · {item.active?"Active":"Revoked"}</span></button>
        {selected===item.source&&<div className="connector-managed-detail">
        <span>{item.active ? "Credential active" : "Credential revoked"} · Stale after {item.stale_after_minutes} minutes</span>
        {detail?.defender_tenant_id && <span>Microsoft tenant {detail.defender_tenant_id}</span>}
        {detail?.secret_ref && <code>{detail.secret_ref}</code>}
        {detail?<ConnectorVerification item={detail} tenant={tenant}/>:
          verification.error?<p role="alert">{verification.error}</p>:<p role="status">Checking source verification…</p>}
        {item.managed && <div className="form-actions">
          <button disabled={busy||!detail} onClick={() => { setEditing(detail); requestAnimationFrame(()=>formRef.current?.querySelector("input")?.focus()); }}>Edit {item.source}</button>
          <button disabled={busy} onClick={() => credentialAction("rotate", item.source)}>Rotate {item.source} token</button>
          {item.active && <button disabled={busy} onClick={() => credentialAction("revoke", item.source)}>Revoke {item.source} token</button>}
        </div>}
        {confirmation?.source===item.source&&<section className="connector-confirm" aria-label="Confirm credential change">
          <p>{confirmation.action==="rotate"?"A replacement token will be issued. Update the runner before its next delivery.":"This credential will stop accepting new deliveries."}</p>
          <div className="form-actions"><button disabled={busy} onClick={()=>confirm(undefined)}>Cancel</button>
          <button className="primary" disabled={busy} onClick={()=>void save(confirmation.action,item.source)}>{confirmation.action==="rotate"?"Confirm rotation":"Confirm revocation"}</button></div>
        </section>}
        </div>}
      </li>;})}
    </ul>
    {matches.length>limit&&<button onClick={()=>setLimit(n=>n+12)}>Show more sources ({matches.length-limit} remaining)</button>}
    {needle&&!matches.length&&<p role="status">No matching sources</p>}
    {!connectors.length && <p className="muted">No sources registered yet.</p>}
    </section>}</div>
  </>;
}

function ConnectorVerification({item,tenant}:{item:SetupConnector;tenant:string}) {
  const provider=providerSetup[item.provider];
  return <>
    {item.active&&provider&&<p>Configure the <code>{provider.binary}</code> job with the saved collector token and provider credentials. Run it once to check access, then schedule collection. See {provider.guide}.</p>}
    {item.poll_state ? <span>Last provider poll · {connectorStates[item.poll_state]}{item.poll_at&&" · "+formatDate(item.poll_at)}
      {item.poll_error&&" · "+(connectorErrors[item.poll_error]??"Check the collector job")}</span> :
      item.active&&provider&&<span>Waiting for provider poll</span>}
    {item.provider==="misp"?<span>Review indicator counts and sync freshness under MISP feeds.</span>:
      item.first_event_id?<div className="form-actions">
        <a href={evidenceURL(tenant,"event",item.first_event_id)}>First retained event</a>
        {item.first_event_at&&<time>{formatDate(item.first_event_at)}</time>}
        {item.first_event_alert_id&&<a href={evidenceURL(tenant,"alert",item.first_event_alert_id)}>Alert from first event</a>}
        {item.recent_alert_id&&item.recent_alert_id!==item.first_event_alert_id&&<a href={evidenceURL(tenant,"alert",item.recent_alert_id)}>Alert from recent events</a>}
      </div>:item.active&&<span>Waiting for first event</span>}
  </>;
}

function SetupVerify({ path, tenant, test, waiting, timedOut, refresh, queued,loadError,loading }: {
  path: string; tenant: string; test?: SetupState["test"]; waiting: boolean; timedOut: boolean; refresh: () => void; queued: (id: string) => void;
  loadError:string;loading:boolean;
}) {
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  async function send() {
    if(busy)return;
    setBusy(true); setError("");
    try {
      const result = await api<{ event_id: string }>(path + "/test", { method: "POST", body: "{}" });
      queued(result.event_id);
    }
    catch (err) { setError(message(err)); }
    finally { setBusy(false); }
  }
  return <section className="setup-card" aria-label="Pipeline verification">
    <header className="setup-card-head">
      <div><h2>Verify pipeline</h2><p className="muted">Send a synthetic failed sign-in to check intake, event search, and detection.</p></div>
      <button className="primary" disabled={busy||waiting} onClick={()=>void send()}>{busy?"Sending…":"Send pipeline test"}</button>
    </header>
    <ol className="setup-pipeline" aria-label="Pipeline test stages">
      <li data-state={test?"complete":"waiting"}><strong>Intake</strong><span>{test?"Event received":waiting?"Checking receipt":"Awaiting a test"}</span></li>
      <li data-state={test?"complete":"waiting"}><strong>Event search</strong>{test?
        <a href={evidenceURL(tenant,"event",test.event_id)}>Open test event</a>:<span>Awaiting a stored event</span>}</li>
      <li data-state={test?.alert_id?"complete":test&&!test.pending?"attention":"waiting"}><strong>Detection</strong>{test?.alert_id?
        <a href={evidenceURL(tenant,"alert",test.alert_id)}>Open test alert</a>:
        <span>{test&&!test.pending?"Processed without an alert":"Awaiting detection"}</span>}</li>
    </ol>
    {(error||loadError)&&<p role="alert">{error||loadError}</p>}
    {loading&&!waiting&&<p role="status">Loading the latest test result…</p>}
    {!timedOut && (waiting || test?.pending) && <p role="status">Waiting for detection…</p>}
    {timedOut && <p role="status">Detection has not finished. Check again or review the queue in Operations.</p>}
    {(timedOut || test?.pending || loadError) && <button onClick={refresh}>Refresh test result</button>}
    {test && !test.pending && !test.alert_id && <p>The test was processed without an alert. Check that the failed sign-in rule is installed.</p>}
  </section>;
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
  return <section className="case-section-content" aria-label="Assignment history">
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
  const { data, error } = useRecord<{ items: DetectionVersion[];published?:Record<string,{version:number;enabled:boolean}> }>(path+"?view=summary", refresh);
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

    <div className="rule-library" role="search" aria-label="Filter detection rules">
      <input type="search" aria-label="Search rules" placeholder="Rule, source, author or technique" maxLength={200} value={query} onChange={e=>setQuery(e.target.value)}/>
      <div className="rule-stage-filters" role="group" aria-label="Rule status">
      {["All rules","Needs testing","Awaiting review","Published","Rejected"].map(label=>{
        const count=items.filter(v=>label==="All rules"||category(v)===label).length;
        return <button key={label} aria-pressed={stage===label} onClick={()=>setStage(label)}>{label} · {count}
          {!!items.length && label!=="All rules" && <i aria-hidden="true" style={{width:100*count/items.length+"%"}}/>}
        </button>;
      })}
      </div>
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
            <span className="rule-card-stage" data-state={item.state}>{category(item)}</span>
            <Severity level={d.severity}/>
            <strong className="rule-card-title">{d.title}</strong>
            <span className="rule-card-meta">{d.sequence?d.sequence.steps.length+" ordered steps":d.source || "All sources"} · {d.attack_techniques?.join(", ") || "Unmapped"}</span>
            <span className="rule-card-version">v{item.version}</span><small>{live?"v"+live.version+(live.enabled?" active":" disabled"):"Never published"}</small>
          </button>

        </li>;
      })}
    </ul>
  </section>
  {(creating||selected)&&<RecordPane key={selected||"new"} title={creating?"Rule editor":"Rule details"} back="← Rule library" scrollContent
    close={()=>{setCreating(false);setSelected("");origin.restore();}}>
    <div className="rule-studio studio-content">
      <h2>{creating?"Create detection rule":items.find(item=>item.id===selected)?.definition.title}</h2>
      {creating?<DetectionForm path={path} saved={saved}/>:<DetectionHistory path={path+"/"+selected+"/versions"} membership={membership} refresh={refresh}
        saved={saved} changed={()=>setRefresh(count=>count+1)}/>}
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

function DetectionHistory({ path, membership, refresh, saved, changed }: {
  path: string; membership: Membership; refresh: number; saved: (version: DetectionVersion) => void; changed:()=>void;
}) {
  const [before, setBefore] = useState(0);
  const [editing, setEditing] = useState(false);
  const [version, setVersion] = useState(0);
  const { data, error } = useRecord<{ items: DetectionVersion[]; next?: number }>(
    path + (before ? "?before=" + before : ""), refresh);
  const latest = data?.items[0];
  const current = data?.items.find(item=>item.version===version) ?? latest;
  const previous = current && data?.items.find(item=>item.version<current.version && (item.state==="published" || item.state==="superseded"))
    || (current && data?.items.find(item=>item.version<current.version));
  return <div className="rule-history">
    {error && <p role="alert">{error}</p>}
    {!data && !error && <p role="status">Loading versions…</p>}
    <div className="rule-version-toolbar"><h3>Version history</h3>
    {current && !editing && <label>Version<select value={current.version} onChange={event=>setVersion(Number(event.target.value))}>
      {data?.items.map(item=><option key={item.version} value={item.version}>Version {item.version} · {item.state}</option>)}
    </select></label>}
    {!before && latest && latest.state !== "draft" && membership.scopes.includes("rules:author") &&
      <button onClick={() => setEditing(!editing)}>{editing ? "Cancel draft" : "Draft next version"}</button>}
    </div>
    {editing && latest && <DetectionForm key={latest.version} path={path} original={latest.definition}
      saved={(item) => { setEditing(false); setVersion(0); saved(item); }} />}
    {!editing && current && <DetectionVersionPanel previous={previous} key={current.version} path={path + "/" + current.version}
      item={current} membership={membership} changed={changed} />}
    <div className="rule-version-pages">
      {before > 0 && <button onClick={() => { setVersion(0); setBefore(0); }}>Latest versions</button>}
      {data?.next && <button disabled={editing} onClick={() => { setVersion(0); setBefore(data.next!); }}>Older versions</button>}
    </div>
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

function DetectionVersionPanel({ path, item, membership, changed, previous }: {
  previous?:DetectionVersion;
  path: string; item: DetectionVersion; membership: Membership; changed:()=>void;
}) {
  const [hours, setHours] = useState(24);
  const [run, setRun] = useState<DetectionRun>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const d = item.definition;
  const reviewedByAnotherUser = membership.scopes.includes("rules:review") && item.author !== "user:" + membership.subject;
  async function act(action: "dry-run" | "publish" | "reject") {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      if (action === "dry-run") {
        setRun(await api<DetectionRun>(path + "/dry-run", { method: "POST", body: JSON.stringify({ hours }) }));
      } else {
        await api<DetectionVersion>(path + "/decision", { method: "POST", body: JSON.stringify({ decision: action }) });
      }
      changed();
    } catch (err) {
      setError(message(err));
    } finally {
      setBusy(false);
    }
  }
  const result = run ?? item.last_dry_run;
  return <div className="rule-version-card" aria-label={"Version "+item.version+" · "+item.state}>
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
  </div>;
}

type MISPFeedHealth = {
  source: string; active: boolean; stale: boolean; state?: ConnectorPollState; error_code?: string;
  attempt?: number; reported_at?: string; last_synced_at?: string; last_sync_count?: number;
};

function MISPFeedList({ base, refresh, selectFeed,standalone,inspector=false,historyRefresh=refresh }: { standalone?:boolean; inspector?:boolean; base: string; refresh: number; historyRefresh?:number; selectFeed: (feed: string) => void }) {
  const [history, setHistory] = useState("");
  const [historyRevision,updateHistory]=useState(0);
  const origin=useRecordOrigin();
  const { data, error } = useRecord<{ items: MISPFeedHealth[] }>(base + "/threat-intel/feeds", refresh);
  if (error) return <p role="alert">{error}</p>;
  if (!data?.items.length) return standalone?<p role="status">{data?"No MISP feeds are configured in this workspace.":"Checking MISP feeds…"}</p>:null;
  if(inspector){
    const item=data.items.find(feed=>feed.source===history);
    return <div className="record-layout connection-list">
      <section className="connection-catalog" aria-label="MISP feed inventory">
        <header className="resource-head"><h3>MISP feed inventory</h3><small>{data.items.length} configured</small></header>
        <div className="connection-cards">{data.items.map(feed=><button key={feed.source} className="connection-row"
          aria-pressed={history===feed.source} onClick={e=>{
            origin.remember(e.currentTarget);setHistory(history===feed.source?"":feed.source);
          }}><span className="connection-card-name"><strong>{feed.source}</strong><small>MISP</small></span>
          <span className="connection-card-poll" data-poll={feed.state}>{mispConnectionState(feed)}</span>
          <small className="connection-card-receipt">{feed.last_synced_at?formatDate(feed.last_synced_at):"No successful sync yet"}</small>
        </button>)}</div>
      </section>
      {item&&<RecordPane key={item.source} title="MISP feed details" back="← MISP feeds" scrollContent close={()=>{setHistory("");origin.restore();}}>
        <div className="connector-reader"><header className="connector-record-head"><div><h2>{item.source}</h2><p>{mispConnectionState(item)}</p></div>
          <button onClick={()=>selectFeed("misp/"+item.source)}>View indicators for {item.source}</button></header>
          {item.active&&item.error_code&&<p role="status">{connectorErrors[item.error_code]??"Connector error"}</p>}
          <dl className="connector-facts">
            <div><dt>Last attempt</dt><dd>{item.reported_at?formatDate(item.reported_at):"None reported"}</dd></div>
            <div><dt>Last successful sync</dt><dd>{item.last_synced_at?formatDate(item.last_synced_at):"None reported"}</dd></div>
            <div><dt>Indicators in last sync</dt><dd>{item.last_sync_count??"—"}</dd></div>
            {item.attempt!=null&&<div><dt>Attempt</dt><dd>{item.attempt}</dd></div>}
          </dl>
          <div className="resource-head"><h3>Health history</h3><button onClick={()=>updateHistory(n=>n+1)}>Refresh history</button></div>
          <ConnectorHistory path={base+"/operations/health-history?source="+encodeURIComponent(item.source)} refresh={historyRefresh+historyRevision}/>
        </div>
      </RecordPane>}
    </div>;
  }
  return <section aria-labelledby="misp-feeds-heading">
    <h2 id="misp-feeds-heading">MISP feeds</h2>
    <ul className="entity-events" aria-label="MISP feed status">
      {data.items.map((item) => <li key={item.source}>
        <strong>{item.source}</strong>
        <span>{mispConnectionState(item)}</span>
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

function mispConnectionState(item:MISPFeedHealth) {
  return item.active?(item.state?connectorStates[item.state]:"Waiting for first sync")+(item.stale?" · Stale":""):"Credential revoked";
}

type CatalogIndicator = Omit<IOCMatch, "fields" | "matched_at"> & {
  active:boolean; expires_at:string; first_seen:string; last_seen:string;
};
type IndicatorMatch = {
  event_id:string; source_event_id:string; source:string; matched_at:string;
  fields:string[]; alert_id?:string; case_id?:string;
};

const indicatorTypes:Record<string,string>={domain:"Domain",ipv4:"IPv4",ipv6:"IPv6",sha256:"SHA-256"};
function indicatorKey(item:CatalogIndicator) {return JSON.stringify([item.kind,item.value,item.feed]);}
function indicatorStatus(item:CatalogIndicator) {
  return !item.active?"Withdrawn":Date.parse(item.expires_at)<=Date.now()?"Expired":"Active";
}

function ThreatIntelligence({base,tenant,refresh,canImport,canInvestigate,initialFeed}:{
  initialFeed:string;base:string;tenant:string;refresh:number;canImport:boolean;canInvestigate:boolean;
}) {
  const origin=useRecordOrigin();
  const [importing,begin]=useState(false);
  const [selected,select]=useState<CatalogIndicator>();
  const [view,setView]=useState("Indicators");
  const [revision,reload]=useState(0);
  const [filter,setFilter]=useState({feed:initialFeed,q:"",kind:"",state:""});
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState("");
  const [status,setStatus]=useState("");
  const path=base+"/threat-intel";
  const query=path+"?"+new URLSearchParams({...filter,limit:String(consolePageSize)});
  const filtered=Object.values(filter).some(Boolean);

  function close() {begin(false);select(undefined);setError("");origin.restore();}
  function filterFeed(feed:string) {
    setFilter({feed,q:"",kind:"",state:""});select(undefined);setView("Indicators");
  }
  async function importFeed(event:FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if(busy)return;
    const form=new FormData(event.currentTarget);
    const file=form.get("file");
    const feed=String(form.get("feed")).trim();
    setError("");setStatus("");setBusy(true);
    try {
      const hasFile=file instanceof File && file.size>0;
      const pasted=String(form.get("content") ?? "");
      if((hasFile ? file.size:new TextEncoder().encode(pasted).length)>500*1024) {
        throw new Error("Choose or paste a JSON array under 500 KB.");
      }
      const entries:unknown=JSON.parse(hasFile?await file.text():pasted);
      if(!Array.isArray(entries)||entries.length===0||entries.length>500)throw new Error("Enter between 1 and 500 indicators.");
      const result=await api<{ imported:number; withdrawn:number }>(path,{
        method:"POST",body:JSON.stringify({feed,indicators:entries}),
      });
      close();
      setStatus("Imported "+result.imported+" indicators from "+feed+"."+(result.withdrawn?" Withdrawn indicators: "+result.withdrawn+".":""));
      filterFeed(feed);reload(value=>value+1);
    } catch(failure) {
      setError(failure instanceof SyntaxError?"Enter a valid JSON array of indicators.":message(failure));
    } finally {setBusy(false);}
  }

  return <div className="record-layout studio-layout intel-studio">
    <section className="panel notice intel-library" aria-label="Threat intelligence library">
      <div className="resource-head"><h2>Indicator library</h2>
        {canImport&&<button className="primary" disabled={importing} onClick={event=>{
          origin.remember(event.currentTarget);select(undefined);begin(true);setStatus("");
        }}>Import indicator feed</button>}
      </div>
      <ModuleViews label="Threat intelligence views" options={["Indicators","Feed health"]} active={view}
        change={next=>{setView(next);select(undefined);}}/>
      {status && <p role="status">{status}</p>}
      {view==="Feed health" ? <MISPFeedList base={base} refresh={refresh} selectFeed={filterFeed} standalone/> : <>
        <form key={JSON.stringify(filter)} className="search-form feed-filter" role="search" aria-label="Filter indicators"
          onSubmit={event=>{
            event.preventDefault();
            const data=new FormData(event.currentTarget);
            select(undefined);
            setFilter({feed:String(data.get("feed")).trim(),q:String(data.get("q")).trim(),kind:String(data.get("kind")),state:String(data.get("state"))});
          }}>
          <label>Indicator value<input name="q" type="search" maxLength={253} defaultValue={filter.q} placeholder="Domain, IP, or file hash"/></label>
          <label>Filter by feed<input name="feed" maxLength={128} defaultValue={filter.feed} placeholder="Any feed"/></label>
          <label>Type<select name="kind" defaultValue={filter.kind}><option value="">All types</option>
            {Object.entries(indicatorTypes).map(([value,label])=><option key={value} value={value}>{label}</option>)}
          </select></label>
          <label>Status<select name="state" defaultValue={filter.state}><option value="">All statuses</option>
            <option value="active">Active</option><option value="expired">Expired</option><option value="withdrawn">Withdrawn</option>
          </select></label>
          <div className="editor-actions">
            <button className="primary">Filter indicators</button>
            {filtered && <button type="button" onClick={()=>filterFeed("")}>{filter.feed?"Show all feeds":"Clear filters"}</button>}
          </div>
        </form>
        <IndicatorCatalog key={query} path={query} refresh={refresh+revision} selected={selected} filtered={filtered}
          select={(item,button)=>{
            origin.remember(button);begin(false);
            if(selected&&indicatorKey(selected)===indicatorKey(item))close();
            else select(item);
          }}/>
      </>}
    </section>
    {importing&&canImport&&<RecordPane title="Indicator import" back="← Indicator library" close={()=>{if(!busy)close();}}>
      <div className="studio-content"><h3>Import indicators</h3>
        {error&&<p role="alert">{error}</p>}
        <form className="notice search-form record-editor feed-import" onSubmit={importFeed}>
          <label>Feed name<input name="feed" required maxLength={128} disabled={busy}/></label>
          <label>Indicator JSON file<input name="file" type="file" accept=".json,application/json" disabled={busy}/></label>
          <label>Indicator JSON<textarea name="content" rows={5} maxLength={500*1024} disabled={busy}
            placeholder={'[{"kind":"domain","value":"example.org","confidence":80}]'} /></label>
          <p>Import up to 500 IPv4, IPv6, domain, or SHA-256 indicators. Use <code>active: false</code> to withdraw an indicator.</p>
          <button type="submit" className="primary" disabled={busy}>{busy?"Importing…":"Import indicators"}</button>
        </form>
      </div>
    </RecordPane>}
    {selected&&!importing&&<RecordPane key={indicatorKey(selected)} title="Indicator details" back="← Indicator library" close={close}>
      <IndicatorDetails item={selected} path={path} tenant={tenant} refresh={refresh} canInvestigate={canInvestigate}
        selectFeed={()=>{filterFeed(selected.feed);origin.restore();}}/>
    </RecordPane>}
  </div>;
}

function IndicatorCatalog({path,refresh,selected,filtered,select}:{
  path:string;refresh:number;selected?:CatalogIndicator;filtered:boolean;
  select:(item:CatalogIndicator,button:HTMLButtonElement)=>void;
}) {
  const page=usePage<CatalogIndicator>(path,refresh,true);
  const {current,error,pageNumber}=page;
  const items=current?.items??[];
  return <section className="indicator-catalog" aria-label="Indicator catalog">
    <div className="indicator-toolbar">
      <span className="muted">{current ? items.length+" on this page":"Recently updated"}</span>
      <PageNavigation label="Indicator pagination" {...page}/>
    </div>
    {error && <p role="alert">{error}</p>}
    {!current && !error && <p role="status">Loading indicators…</p>}
    {current && !items.length && <EmptyPanel icon="intel" title="No indicators found.">
      {pageNumber>1?"Select Previous to return to the preceding page.":filtered?"Try a different value, feed, type, or status.":"Indicators will appear after a feed is imported or synced."}
    </EmptyPanel>}
    {items.length>0 && <ul className="indicator-cards" aria-label="Indicators on this page">
      {items.map(item=><li key={indicatorKey(item)}>
        <button className="indicator-value" type="button" aria-label={item.value}
          aria-pressed={selected!==undefined&&indicatorKey(item)===indicatorKey(selected)}
          onClick={event=>select(item,event.currentTarget)}>
          <span className="indicator-card-type">{indicatorTypes[item.kind]}</span>
          <span className="indicator-status" data-state={indicatorStatus(item)}>{indicatorStatus(item)}</span>
          <strong>{item.value}</strong>
          <span className="indicator-card-feed">{item.feed}</span>
          <span className="indicator-confidence"><meter min={0} max={100} value={item.confidence} aria-label="Confidence"/><b>{item.confidence}/100</b></span>
        </button>
      </li>)}
    </ul>}
  </section>;
}

function IndicatorDetails({item,path,tenant,refresh,canInvestigate,selectFeed}:{
  item:CatalogIndicator;path:string;tenant:string;refresh:number;canInvestigate:boolean;selectFeed:()=>void;
}) {
  const [view,setView]=useState("Overview");
  const [requested,request]=useState(false);
  const query=new URLSearchParams({kind:item.kind,value:item.value,feed:item.feed});
  const {data,error}=useRecord<{items:IndicatorMatch[];limited:boolean}>(
    requested&&canInvestigate ? path+"/matches?"+query : "",refresh);
  return <article className="studio-content indicator-detail" aria-label="Selected indicator">
    <header className="indicator-detail-head">
      <small>{indicatorTypes[item.kind]} · {item.feed}</small>
      <h3>{item.value}</h3>
      <div className="indicator-detail-actions">
        <span className="indicator-status" data-state={indicatorStatus(item)}>{indicatorStatus(item)}</span>
        <button type="button" onClick={selectFeed}>Show this feed</button>
      </div>
    </header>
    <ModuleViews label="Indicator views" options={canInvestigate?["Overview","Matched activity"]:["Overview"]} active={view}
      change={next=>{setView(next);if(next==="Matched activity")request(true);}}/>
    {view==="Overview" && <dl className="indicator-facts">
      <div><dt>Confidence</dt><dd>{item.confidence} / 100</dd></div>
      <div><dt>Expires</dt><dd>{formatDate(item.expires_at)}</dd></div>
      <div><dt>First seen</dt><dd>{formatDate(item.first_seen)}</dd></div>
      <div><dt>Last updated</dt><dd>{formatDate(item.last_seen)}</dd></div>
    </dl>}
    {view==="Matched activity" && canInvestigate && <section aria-label="Indicator investigation links" className="indicator-activity">
      {error ? <p role="alert">{error}</p> : !data ? <p role="status">Loading matched activity…</p> : <>
        {!data.items.length && <p>No retained events matched this indicator and feed.</p>}
        {data.limited && <p className="muted">Showing the latest 20 retained matches.</p>}
        {data.items.length>0 && <ul className="indicator-matches">
          {data.items.map(match=><li key={match.event_id}>
            <strong>{match.source_event_id}</strong>
            <small>{match.source} · {formatDate(match.matched_at)}</small>
            <span>{match.fields.join(", ")}</span>
            <div className="indicator-detail-actions">
              <a href={evidenceURL(tenant,"event",match.event_id)}>Open event</a>
              {match.alert_id&&<a href={evidenceURL(tenant,"alert",match.alert_id)}>Open alert</a>}
              {match.case_id&&<a href={evidenceURL(tenant,"case",match.case_id)}>View case</a>}
            </div>
          </li>)}
        </ul>}
      </>}
    </section>}
  </article>;
}

type Asset = { id: string; hostname: string; ip: string; owner: string; criticality: string; revision: number };
type AssetEvidence = { id: string; source: string; source_event_id: string; alerts: { id: string; title: string; case_id?: string }[] };

function isVisiblePaneTop(node: HTMLElement) {
  const {top} = node.getBoundingClientRect();
  return top >= 72 && top <= window.innerHeight / 2;
}

function RecordPane({title,back,close,children,focusOnOpen=true,scrollContent=false}:{
  title:string;back:string;close:()=>void;children:ReactNode;focusOnOpen?:boolean;scrollContent?:boolean;
}){
  const pane=useRef<HTMLElement>(null);
  const body=useRef<HTMLDivElement>(null);
  const [expanded,expand]=useState(false);
  useLayoutEffect(()=>{
    const node=pane.current;
    if(!node||!focusOnOpen)return;
    node.focus({preventScroll:true});
    if(!isVisiblePaneTop(node) || (scrollContent && node.getBoundingClientRect().bottom>window.innerHeight))
      node.scrollIntoView({block:"start"});
  },[]);
  return <section ref={pane} tabIndex={-1} className="record-pane" aria-label={title}
    data-full={expanded} data-scroll-content={scrollContent||undefined} onKeyDown={e=>{
      if(e.key==="Escape"&&!e.defaultPrevented&&!(e.target as Element).closest("form,input,textarea,select,[contenteditable]")){
        e.preventDefault();close();
      }
    }}>
    <div className="record-tools">
      <button onClick={close}>{back}</button>
      <button className="record-expand" aria-pressed={expanded} onClick={()=>{
        expand(!expanded);
        requestAnimationFrame(()=>{
          body.current?.scrollTo(0,0);
          pane.current?.scrollTo(0,0);
          pane.current?.scrollIntoView({block:"start"});
        });
      }}>{expanded?"Show list":"Expand details"}</button>
    </div>
    {scrollContent?<div ref={body} className="record-pane-content" tabIndex={0} role="region" aria-label="Scrollable details">{children}</div>:children}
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
  const [term,setTerm]=useState("");
  const [query,setQuery]=useState("");
  const [criticality,setCriticality]=useState("");
  const origin=useRecordOrigin();
  const [selected, setSelected] = useState(initial);
  const [creating, setCreating] = useState(false);
  const [refresh, setRefresh] = useState(0);
  const [discovering, setDiscovering] = useState(false);
  const path = base + "/assets";
  const params = new URLSearchParams({limit:String(consolePageSize)});
  if(query)params.set("q",query);
  if(criticality)params.set("criticality",criticality);
  const request = path+"?"+params;
  const filtered=!!(query || criticality);
  function filter(nextQuery:string,nextCriticality:string) {
    setSelected("");
    setCreating(false);
    setQuery(nextQuery);
    setCriticality(nextCriticality);
  }
  const writable = membership.scopes.includes("tenant:setup");
  function changed() {
    setRefresh((value) => value + 1);
  }

  return <div className="asset-inventory record-layout">
    <section className="panel notice asset-inventory-list" aria-label="Workspace assets">
      <div className="resource-head"><h2>{discovering ? "Device discovery" : "Managed hosts"}</h2>
      {membership.scopes.includes("events:read") && <button aria-expanded={discovering}
        onClick={() => { setDiscovering(!discovering); setCreating(false); setSelected(""); }}>
        {discovering ? "Back to inventory" : "Discover devices"}</button>}
      {writable && !discovering && <button className="primary" onClick={e => {if(creating){setCreating(false);return;}origin.remember(e.currentTarget);setSelected("");setCreating(true);}}>{creating ? "Cancel new asset" : "New asset"}</button>}</div>
      {discovering ? <DeviceDiscovery writable={writable} key={base} tenant={membership.tenant} path={base + "/asset-discoveries"}
        saved={asset => { setDiscovering(false); setSelected(asset.id); changed(); }} /> : <>
      <form className="queue-search-bar asset-search-bar" role="search" aria-label="Search asset inventory"
        onSubmit={event=>{event.preventDefault();filter(term.trim(),criticality);}}>
        <label>Find assets<input type="search" maxLength={120} placeholder="Hostname, owner, or exact IP"
          value={term} onChange={event=>setTerm(event.target.value)}/></label>
        <button className="primary" type="submit">Search assets</button>
        {filtered && <button type="button" onClick={()=>{setTerm("");filter("","");}}>Clear filters</button>}
      </form>
      <ManagedAssetList key={request} path={request} {...{refresh,selected,creating,filtered,writable,criticality}}
        filter={level=>filter(query,level)} select={(asset,trigger)=>{
          origin.remember(trigger);
          setCreating(false);
          if (selected===asset.id) {setSelected("");origin.restore();}
          else setSelected(asset.id);
        }}/>
    </>}</section>
    {(creating||selected)&&<RecordPane key={selected||"new"} title="Asset workspace" back="← Inventory" scrollContent
      close={()=>{setCreating(false);setSelected("");origin.restore();}}>
      {creating && <AssetForm path={path} saved={(asset) => {
        setCreating(false);
        setSelected(asset.id);
        changed();
      }} />}
    {selected && <AssetDetails key={selected} path={path + "/" + selected} tenant={membership.tenant}
      writable={writable} refresh={refresh} changed={changed} />}
    </RecordPane>}
  </div>;
}

function ManagedAssetList({path,refresh,selected,creating,filtered,writable,criticality,filter,select}:{
  path:string;refresh:number;selected:string;creating:boolean;filtered:boolean;writable:boolean;criticality:string;
  filter:(level:string)=>void;select:(asset:Asset,trigger:HTMLButtonElement)=>void;
}) {
  const page=usePage<Asset>(path,refresh,true);
  const {current,error,pageNumber}=page;
  const hosts=current?.items ?? [];
  return <>
    <div className="asset-inventory-toolbar">
      <div className="asset-criticality" role="group" aria-label="Filter assets by criticality">
        {["",...severityLevels].map(level=><button key={level} type="button"
          data-level={level} aria-pressed={level===criticality} onClick={()=>filter(level)}>
          {level || "All levels"}
        </button>)}
      </div>
      <PageNavigation label="Asset pagination" {...page}/>
    </div>
    {!current && !error && <p role="status">Loading assets…</p>}
    {error && <p role="alert">{error}</p>}
    {current && hosts.length>0 && <p className="asset-page-count">{hosts.length} assets on this page</p>}
    {!creating && current && hosts.length===0 && <EmptyPanel icon="assets"
      title={pageNumber>1?"No assets on this page.":filtered?"No matching assets.":"No managed assets."}>
      {pageNumber>1?"Select Previous to return to the preceding page.":filtered?"Try another hostname, owner, IP, or criticality.":
        writable?"Choose New asset to register a host.":"A workspace administrator can register hosts."}
    </EmptyPanel>}
    {hosts.length>0 && <ul className="entity-events host-rows" aria-label="Managed assets">
      {hosts.map(asset=><li key={asset.id}>
        <button aria-label={asset.hostname} aria-pressed={asset.id===selected} onClick={event=>select(asset,event.currentTarget)}>
          <span className="asset-row-identity"><strong>{asset.hostname}</strong><small>{asset.ip || "No IP recorded"}</small></span>
          <span className="asset-row-context"><Severity level={asset.criticality}/><small>{asset.owner || "Unassigned"}</small></span>
        </button>
      </li>)}
    </ul>}
  </>;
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
  const [view,setView] = useState("Overview");
  const [editing, setEditing] = useState(false);
  const {data,error} = useRecord<{asset:Asset}>(path+"?view=overview",refresh);
  if (!data) return <p role={error ? "alert" : "status"}>{error || "Loading asset…"}</p>;
  const {asset} = data;
  return <section className="panel notice asset-reader" aria-label="Asset details">
    <header className="asset-reader-header">
      <span className="asset-reader-label">Managed asset</span>
      <h2>{asset.hostname}</h2>
      <dl className="asset-facts">
        <div><dt>Owner</dt><dd>{asset.owner || "Unassigned"}</dd></div>
        <div><dt>Criticality</dt><dd><Severity level={asset.criticality}/></dd></div>
        <div><dt>IP address</dt><dd>{asset.ip || "No IP recorded"}</dd></div>
      </dl>
    </header>
    <ModuleViews label="Asset view" options={["Overview","Device profile","Evidence"]} active={view} change={setView}/>
    {error && <p role="alert">{error}</p>}
    {view==="Overview" && <div className="asset-view-content">
      {writable ? <button type="button" className="asset-edit-toggle" aria-expanded={editing} onClick={()=>setEditing(!editing)}>
        {editing ? "Cancel edit" : "Edit asset"}
      </button> : <p className="muted">Your workspace role can view this asset.</p>}
      {editing && <AssetForm path={path} original={asset} saved={()=>{setEditing(false);changed();}}/>}
    </div>}
    {view==="Device profile" && <ManagedAssetDevice path={path} tenant={tenant} refresh={refresh}/>}
    {view==="Evidence" && <AssetEvidencePanel {...{path,tenant,writable,refresh}}/>}
  </section>;
}

function ManagedAssetDevice({path,tenant,refresh}:{path:string;tenant:string;refresh:number}) {
  const {data,error}=useRecord<{device?:ObservedHost}>(path+"?view=device",refresh);
  return <div className="asset-view-content">
    {error ? <p role="alert">{error}</p> : !data ? <p role="status">Loading device profile…</p> :
      data.device ? <DeviceProfile device={data.device} tenant={tenant}/> :
        <p>No discovered device is linked to this asset.</p>}
  </div>;
}

function AssetEvidencePanel({path,tenant,writable,refresh}:{
  path:string;tenant:string;writable:boolean;refresh:number;
}) {
  const [after, setAfter] = useState("");
  const [revision,setRevision] = useState(0);
  const [unlink,setUnlink] = useState<string>();
  const mutation = useRef(false);
  const [linking,setLinking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<{ error: boolean; text: string }>();
  const {data,error}=useRecord<{evidence:Page<AssetEvidence>}>(
    path+"?"+new URLSearchParams({view:"evidence",...(after?{after}:{})}),refresh+revision,undefined,true);

  async function changeLink(id: string, method: "PUT" | "DELETE") {
    if (mutation.current) return false;
    if (!/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(id)) {
      setFeedback({error:true,text:"Enter the full event ID."});
      return false;
    }
    mutation.current=true;
    setBusy(true);
    setFeedback(undefined);
    try {
      await api(path + "/events/" + encodeURIComponent(id), { method, body: "{}" });
      setAfter("");
      setRevision(value=>value+1);
      setUnlink(undefined);
      setFeedback({ error: false, text: method === "PUT" ? "Event linked." : "Event unlinked." });
      return true;
    } catch (err) {
      setFeedback({ error: true, text: message(err) });
      return false;
    } finally {
      mutation.current=false;
      setBusy(false);
    }
  }

  if (!data) return <div className="asset-view-content">
    {feedback && <p role={feedback.error ? "alert" : "status"}>{feedback.text}</p>}
    <p role={error ? "alert" : "status"}>{error || "Loading linked evidence…"}</p>
  </div>;
  const {evidence} = data;
  return <section className="asset-view-content asset-evidence" aria-label="Related evidence">
    <div className="resource-head"><h3>Related evidence</h3>
      {writable && <button type="button" disabled={busy} aria-expanded={linking} onClick={()=>setLinking(!linking)}>
        {linking ? "Cancel linking" : "Add event link"}
      </button>}
    </div>
    {writable && linking && <form className="search-form asset-link-form" onSubmit={async (event) => {
      event.preventDefault();
      const form = event.currentTarget;
      if (await changeLink(String(new FormData(form).get("event")).trim(), "PUT")) {
        form.reset();
        setLinking(false);
      }
    }}>
      <label>Event ID<input name="event" required maxLength={36} /></label>
      <button className="primary" disabled={busy}>Link event</button>
    </form>}
    {error && <p role="alert">{error}</p>}
    {feedback && <p role={feedback.error ? "alert" : "status"}>{feedback.text}</p>}
    {evidence.items.length === 0 && <p>No linked events on this page.</p>}
    <ul className="entity-events">
      {evidence.items.map((item) => <li key={item.id}>
        <a className="asset-event-link" href={evidenceURL(tenant, "event", item.id)}>{item.source_event_id}</a>
        <span>{item.source}</span>
        {item.alerts.map((alert) => <div key={alert.id}>
          <a href={evidenceURL(tenant, "alert", alert.id)}>{alert.title}</a>
          {alert.case_id && <> · <a href={evidenceURL(tenant, "case", alert.case_id)}>Open related case</a></>}
        </div>)}
        {writable && (unlink===item.id ? <div className="asset-unlink-confirm">
          <p>Remove this link from the asset? The event remains in the workspace.</p>
          <button type="button" disabled={busy} onClick={()=>void changeLink(item.id,"DELETE")}>Confirm unlink</button>
          <button type="button" disabled={busy} onClick={()=>setUnlink(undefined)}>Cancel</button>
        </div> : <div><button type="button" disabled={busy} onClick={()=>setUnlink(item.id)}>Unlink event</button></div>)}
      </li>)}
    </ul>
    {after && <button disabled={busy} onClick={() => {setUnlink(undefined);setAfter("");}}>First evidence page</button>}
    {evidence.next && <button disabled={busy} onClick={() => {setUnlink(undefined);setAfter(evidence.next!);}}>More evidence</button>}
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

function AssignmentSummary({work,review}:{work:WorkSummary;review:()=>void}) {
  if (!work.active) return <p>No active assignments.</p>;
  const assigned=work.active-work.unassigned;
  const share=Math.round(100*assigned/work.active);
  return <div className="assignment-summary">
    <strong className="assignment-share" aria-label={share+" percent assigned"}>{share}%</strong>
    <div><strong>Case ownership</strong>
      <p>{assigned.toLocaleString()} of {work.active.toLocaleString()} active cases assigned</p>
      {work.unassigned>0 ? <button type="button" onClick={review}>Review unassigned →</button> : <small>All cases assigned</small>}
    </div>
  </div>;
}

function CommandCenter({base, refresh, actions, data, widgets, casesFirst, health}: {
  health:ReactNode;
  casesFirst:boolean;
  base:string; refresh:number; actions:CommandActions; data?:DashboardData; widgets:DashboardWidget[];
}) {
  const incidents = useRecord<Page<Case>>(actions.caseAccess ? base+"/cases?status=active&sort=priority&view=queue&limit=5" : "",refresh);

  const work = actions.summary;

  const visible = (name:string) => widgets.some(widget=>widget.visible && widget.id===name);
  const owners = work?.analysts ?? [];
  const largest = Math.max(1,work?.unassigned ?? 0,...owners.map(row=>row.active));
  const activity=data && (visible("detection") || visible("ingestion")) &&
      <SignalActivity key={data.range+":"+visible("detection")+":"+visible("ingestion")} data={data}
        showAlerts={visible("detection")} showEvents={visible("ingestion")} hunt={actions.hunt}/>;
  const queue=actions.caseAccess && <Fragment key="cases">
      <section className="cc-panel cc-incidents" aria-label="Priority incidents">
        <div className="cc-head"><h2>Priority incidents</h2><button onClick={actions.openQueue}>View active queue →</button></div>
        {!incidents.data ? <p>{incidents.error || "Loading active cases…"}</p> :
          incidents.data.items.length===0 ? <p>No open or investigating cases.</p> :
          <ol>{incidents.data.items.map(item=><li key={item.id}>
            <button type="button" className="cc-case" onClick={()=>actions.openCase(item.id)}>
              <strong className={"cc-score "+item.severity} aria-label={"Priority "+(item.triage_priority?.score ?? "unknown")}>
                {item.triage_priority && <svg viewBox="0 0 40 40" aria-hidden="true">
                  <circle cx="20" cy="20" r="18" stroke="var(--line-strong)"/>
                  <circle cx="20" cy="20" r="18" stroke="currentColor" pathLength="100"
                    strokeDasharray={item.triage_priority.score+" 100"} transform="rotate(-90 20 20)"/>
                </svg>}
                {item.triage_priority?.score ?? "—"}
              </strong>
              <span className="cc-incident-name"><b>{item.title}</b>
                <span className="cc-incident-meta"><Severity level={item.severity}/><small>{item.assigned_to || "Unassigned"} · {statusLabels[item.status]}</small></span>
                {casesFirst && <small className="case-guidance">{queueInstruction(item)}</small>}</span>
              <span className="cc-deadline" data-state={item.sla_status}>{slaLabels[item.sla_status]}
                {item.sla_deadline && <small><time dateTime={item.sla_deadline}>{formatDate(item.sla_deadline)}</time></small>}</span>
            </button>
          </li>)}</ol>}
        {incidents.data && incidents.data.items.length>0 && <small>Ranked by priority · Scores out of 100</small>}
      </section>
      <section className="cc-panel cc-workload" aria-label="Analyst workload">
        <div className="cc-head"><h2>Analyst workload</h2><small>Active cases</small></div>
        {!work ? <p>{actions.workloadError || "Loading assignments…"}</p> : <>
          <AssignmentSummary work={work} review={()=>actions.openLens("unassigned")}/>
          {work.unassigned>0 && owners.length>0 && <div className="cc-load"><span>Unassigned</span><strong>{work.unassigned}</strong><meter aria-label="Unassigned cases" max={largest} value={work.unassigned}/></div>}
          {owners.map(row=><div className="cc-load" key={row.owner}>
            <span>{row.owner}</span><strong>{row.active}</strong>
            <meter aria-label={row.owner+" active cases"} max={largest} value={row.active}/>
            {(row.due_soon>0 || row.overdue>0) && <small>{row.due_soon} due within 1h · {row.overdue} overdue</small>}
          </div>)}

          {owners.length>0 && <small>Showing {owners.length} of {work.owner_count} owners · Bars relative to largest workload</small>}
        </>}
      </section>
    </Fragment>;
  return <div className="cc-grid">{casesFirst ? [queue,activity] : [activity,queue]}{health}</div>;
}

function ConnectorHealth({data,error,operations,details}: {
  data?:OperationsStatus; error:string; operations:()=>void; details?:()=>void;
}) {
  const fleet=data?.fleet;
  const freshness = fleet ? [
    {label:"Recent", count:fleet.recent, state:"recent"},
    {label:"Stale", count:fleet.stale, state:"stale"},
    {label:"Waiting", count:fleet.waiting, state:"waiting"},
  ] : [];
  return <section className="cc-panel cc-fleet cc-wide" aria-label="Connector health">
    <div className="cc-head">
      <div><h2>Connector health</h2>{data && <small>Checked <time dateTime={data.checked_at}>{formatDate(data.checked_at)}</time></small>}</div>
      <div className="cc-switch">{details && <button type="button" onClick={details}>View sources →</button>}
        <button type="button" onClick={operations}>Open operations →</button></div>
    </div>
    {data && fleet ? <>
      <div className="fleet-grid">
        <div className="cc-freshness">
          <strong>{fleet.total.toLocaleString()} monitored {fleet.total===1?"source":"sources"}</strong>
          <div className="cc-freshness-bar" aria-hidden="true">{freshness.filter(item=>item.count>0).map(item=>
            <i key={item.state} data-state={item.state} style={{flexGrow:item.count}}/>)}</div>
          <dl>{freshness.map(item=><div key={item.state} data-state={item.state}>
            <dt>{item.label}</dt><dd>{item.count.toLocaleString()}</dd>
          </div>)}</dl>
        </div>
        <dl className="cc-health">
          <div><dt>Poll errors</dt><dd data-warning={fleet.errors>0}>{fleet.errors.toLocaleString()}</dd></div>
          <div><dt>Retrying</dt><dd data-warning={fleet.retrying>0}>{fleet.retrying.toLocaleString()}</dd></div>
          <div><dt>Pending events</dt><dd>{data.pending>data.capacity ? data.capacity.toLocaleString()+"+" : data.pending.toLocaleString()}</dd></div>
        </dl>
      </div>
      {!details && data.sources.length>0 && <>
        <ul className="cc-source-list">
          {data.sources.map(source=><li className="cc-source" key={source.source}>
            <strong>{source.source}</strong>
            <span className={"source-state "+source.status}>{sourceStatus[source.status]}</span>
            <span>{source.run_state ? connectorStates[source.run_state] : "No poll status"}</span>
            <span>{source.last_received_at ? <>Last event <time dateTime={source.last_received_at}>{formatDate(source.last_received_at)}</time></> : "No receipts"}</span>
            <span>{source.ingestion_lag_seconds==null ? "Lag unavailable" : Math.round(source.ingestion_lag_seconds)+" s lag"}</span>
          </li>)}
        </ul>
        <small>Showing {data.sources.length} of {fleet.total} sources · Problems first</small>
      </>}
    </> : <p role={error ? "alert" : "status"}>{error || (data ? "Connector summary unavailable." : "Checking sources…")}</p>}
  </section>;
}

function SourceDashboard({data,actions,widgets,health}: {
  data?:DashboardData; actions:CommandActions; widgets:DashboardWidget[]; health:ReactNode;
}) {
  const visible = (id:string) => widgets.some(widget => widget.visible && widget.id === id);
  const counts = new Map<string,number>();
  for (const row of data?.rule_activity ?? []) counts.set(row.source,(counts.get(row.source) ?? 0)+row.alerts);
  const top = [...counts].sort((a,b) => b[1]-a[1]).slice(0,8);
  const start = data?.buckets[0]?.starts_at;
  return <div className="cc-grid source-dashboard">
    {health}
    {data && visible("rule-activity") && <section className="cc-panel" aria-label="Alerts by source">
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
    {data && visible("rule-activity") && <section className="cc-panel active-rules">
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

function SeverityTimeline({buckets,selected,inspect,setInspect,choose,expanded}:{
  buckets:DashboardBucket[];selected?:DashboardBucket;inspect?:DashboardBucket;
  setInspect:(time?:string)=>void;choose:(time:string)=>void;expanded:boolean;
}) {
  const peak=Math.max(1,...buckets.flatMap(b=>severityLevels.map(level=>b[level])));
  const current=inspect ?? selected;
  const busiest=buckets.reduce<DashboardBucket|undefined>((best,b)=>b.alerts>(best?.alerts??0)?b:best,undefined);
  const columns=useRef<HTMLDivElement>(null);
  const stamp=(b:DashboardBucket)=>new Date(b.starts_at).toISOString().slice(0,16).replace("T"," ");
  const counts=(b:DashboardBucket)=>severityLevels.map(level=>b[level]+" "+level).join(", ");
  return <div className="severity-time" data-expanded={expanded}>
    <div ref={columns} className="heat-scroll" role="group" aria-label="Alert severity by interval">
      <div className="heat-labels" aria-hidden="true">{severityLevels.map(level=><span key={level}>{level}</span>)}</div>
      {buckets.map((b,index)=><button key={b.starts_at} type="button" aria-pressed={selected===b}
        aria-label={stamp(b)+" UTC, "+counts(b)}
        onPointerEnter={()=>setInspect(b.starts_at)} onPointerLeave={()=>setInspect()}
        onFocus={()=>setInspect(b.starts_at)} onBlur={()=>setInspect()}
        onClick={()=>choose(selected===b?"":b.starts_at)}>
        {severityLevels.map(level=><span key={level} aria-hidden="true">
          {b[level]>0 && <i style={{background:"var(--sev-"+level+")",opacity:0.35+0.65*Math.sqrt(b[level]/peak)}}/>}
        </span>)}
        <small aria-hidden="true">{buckets.length<=7 ? stamp(b).slice(5,10) : index%3===0 ? stamp(b).slice(11,13) : ""}</small>
      </button>)}
    </div>
    <div className="heat-key"><span aria-live="polite">{current ? stamp(current)+" UTC · "+counts(current) :
      "Darker cells mean more alerts. Gray cells mean zero."}</span>
      {busiest && <button type="button" onClick={()=>{
        choose(busiest.starts_at);
        const column=columns.current?.querySelectorAll("button")[buckets.indexOf(busiest)];
        column?.focus({preventScroll:true});
        column?.scrollIntoView({block:"nearest",inline:"center"});
      }}>Peak alerts · {busiest.alerts}</button>}
    </div>
  </div>;
}

function SignalActivity({data,showAlerts,showEvents,hunt}:{
  data:DashboardData; showAlerts:boolean; showEvents:boolean; hunt?:CommandActions["hunt"];
}) {
  const [metric,setMetric]=useState<"alerts"|"ingested"|"trend"|"map">(showAlerts&&showEvents?"trend":showAlerts?"alerts":"ingested");
  const [chosen,choose]=useState("");
  const {buckets}=data;
  const [inspected,setInspect]=useState<string>();
  const inspect=buckets.find(bucket=>bucket.starts_at===inspected);
  const [expanded,setExpanded]=useState(false);
  const series:("ingested"|"alerts")[]=metric==="trend"?["ingested","alerts"]:[metric==="map"?"alerts":metric];
  const axis=countAxis(Math.max(0,...buckets.flatMap(b=>series.map(key=>b[key]))));
  const peak=axis[0] ?? 1;
  const hasActivity=buckets.some(bucket=>series.some(key=>bucket[key]>0));
  const colors={critical:"var(--sev-critical)",high:"var(--sev-high)",medium:"var(--sev-medium)",low:"var(--sev-low)"};
  const paths=useMemo(()=>({
    ingested:trendPath(buckets.map(b=>b.ingested),peak),
    alerts:trendPath(buckets.map(b=>b.alerts),peak)
  }),[buckets,peak]);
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
        <div className="cc-switch" role="group" aria-label="Chart controls">
          {showAlerts&&showEvents && <button aria-pressed={metric==="trend"} onClick={()=>setMetric("trend")}>Trend graph</button>}
          {showAlerts && <button aria-pressed={metric==="alerts"} onClick={()=>setMetric("alerts")}>Alert volume</button>}
          {showEvents && <button aria-pressed={metric==="ingested"} onClick={()=>setMetric("ingested")}>Event volume</button>}
          {showAlerts && <button aria-pressed={metric==="map"} onClick={()=>setMetric("map")}>Heatmap</button>}
          <button aria-pressed={expanded} onClick={()=>setExpanded(!expanded)}>{expanded?"Compact":"Expand"}</button>
        </div>
      </div>
      <div className="cc-readout" aria-live="polite">
        {showEvents && <span><b>{sum("ingested").toLocaleString()}</b> Live events</span>}
        {showAlerts && <><span className="alert-total"><b>{sum("alerts").toLocaleString()}</b> Alerts</span><span className="urgent-total"><b>{(sum("critical")+sum("high")).toLocaleString()}</b> High or critical</span></>}
      </div>
      {(data.ingestion_limited || data.detection_limited) && <p role="status">Sample limit reached. Earlier counts may be incomplete.</p>}
      {metric==="map" ? <SeverityTimeline buckets={buckets} selected={selected} inspect={inspect}
        setInspect={setInspect} choose={choose} expanded={expanded}/> : <>
      <div className="plot" data-expanded={expanded}>
        <div className="plot-scale" aria-hidden="true">{axis.map(tick=><small key={tick}>{tick.toLocaleString()}</small>)}</div>
        <div className="cc-bars" data-series={metric}>
          <div className="plot-grid" aria-hidden="true">{axis.map(tick=><i key={tick}/>)}</div>
          {!hasActivity && <p className="cc-plot-empty">No {metric==="alerts"?"alerts":metric==="ingested"?"live events":"activity"} in this period</p>}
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
      </>}
      <div className="cc-caption"><small>{selected?stamp(selected)+" UTC · "+data.bucket_hours+"h bucket":"Select an interval to inspect · UTC"} · Current bucket partial</small>
        {selected && <button onClick={()=>choose("")}>All intervals</button>}
        {selected && showEvents && hunt && end>Date.parse(selected.starts_at) && <button onClick={()=>hunt({...initialHunt,period:"custom",from:new Date(selected.starts_at).toISOString(),to:new Date(end).toISOString()})}>Explore receipts →</button>}
      </div>
    </section>
    {showAlerts && <section aria-label="Alert severity mix" className={"cc-panel cc-mix"+(expanded?" cc-wide expanded-mix":"")}><SeverityMix buckets={scope}/>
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
    <Dashboards subject={membership.subject} actions={actions} key={team} base={base} refresh={refresh} team={team} preference={preference + ":" + team}
      canCustomize={membership.scopes.includes("tenant:setup")} />
  </>;
}

function Dashboards({ base, refresh, canCustomize, team, preference, actions, subject }: { subject:string; actions: CommandActions; base: string; refresh: number; canCustomize: boolean; team: string; preference: string }) {
  const [view,setView]=useConsoleView<string>("dashboard","Overview",["Overview","Sources","Coverage","Analytics"]);
  const [range, setRange] = useState<DashboardRange>();
  const orderKey=preference+":cases-first";
  const [casesFirst,setCasesFirst]=useState(()=>dashboardPreference(orderKey)==="true");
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
  const overview = view === "Overview" && !draft;
  const dashboardPath = path + "?catalog=omit" + (overview ? "&view=overview" : "") + (effectiveRange ? "&range=" + effectiveRange : "");
  const { data, error, login, setData } = useRecord<DashboardData>(
    !team || catalog || catalogError ? dashboardPath : "", refresh + reload, overview && !team && !effectiveRange ? subject : undefined);
  const health = useRecord<OperationsStatus>(!draft && (view === "Overview" || view === "Sources") ? base+"/operations?overview=1" : "",refresh);
  const connectorHealth = <ConnectorHealth data={health.data} error={health.error} operations={actions.operations}
    details={view==="Overview" ? ()=>setView("Sources") : undefined}/>;
  const { data: attackMatrix, error: attackMatrixError } = useRecord<DashboardData["attack_matrix"]>(
    view === "Coverage" && !draft ? path + "/attack-catalog" : "", 0);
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
    {draft && data?.rule_activity && <div className="record-layout studio-layout layout-designer">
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
    {(!data || (view!=="Overview" && !data.rule_activity) || (draft && !data.rule_activity)) &&
      <p role={error ? "alert" : "status"}>{error || "Loading dashboard metrics…"}</p>}
    {login && <a href={login}>Sign in again</a>}
    {!draft && view === "Overview" && actions.caseAccess &&
      <Workload orderControl={<button className="case-order" type="button" aria-pressed={casesFirst}
        onClick={()=>{setCasesFirst(!casesFirst);dashboardPreference(orderKey,String(!casesFirst));}}>
        <svg width="15" height="15" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.7" aria-hidden="true"><path d="M3 6l4-4 4 4M7 2v16M11 10h7m-7 4h5m-5 4h3"/></svg>
        Cases first</button>} data={actions.summary} error={actions.workloadError} open={actions.openLens} active={undefined}/>}
    {!draft && view === "Sources" &&
      <SourceDashboard data={data?.rule_activity ? data : undefined} health={connectorHealth}
        actions={actions} widgets={selected?.layout.widgets ?? data?.layout.widgets ?? []}/>}
    {!draft && data && view === "Coverage" && <div className="dashboard-widget">{attackMatrix && data.attack_coverage ? <AttackCoverage data={{...data, attack_matrix:attackMatrix}}/> :
      <p role={attackMatrixError ? "alert" : "status"}>{attackMatrixError || "Loading ATT&CK catalog…"}</p>}</div>}
    {!draft && view === "Overview" && <CommandCenter health={connectorHealth} casesFirst={casesFirst} base={base} refresh={refresh} actions={actions} data={data} widgets={selected?.layout.widgets ?? data?.layout.widgets ?? []}/>}
    {data?.rule_activity && !draft && view === "Analytics" && <DashboardResults coverage={() => setView("Coverage")} data={data} widgets={selected?.layout.widgets ?? data.layout.widgets} />}
  </section>;
}

function dashboardDuration(seconds: number | null) {
  return seconds === null ? "No samples" : compactDuration(seconds);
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
        <div className="analytics-detail-body">
        <dl className="dashboard-totals">
          <div><dt>Mean time to detect</dt><dd>{dashboardDuration(data.lifecycle.mean_detection_seconds)}</dd>
            <span className="muted">{count.format(data.lifecycle.detection_samples)} sampled alerts</span></div>
          <div><dt>Mean time to case disposition</dt><dd>{dashboardDuration(data.lifecycle.mean_resolution_seconds)}</dd>
            <span className="muted">{count.format(data.lifecycle.resolution_samples)} resolved cases</span></div>
        </dl>
        <p>Detection measures event time to alert. Disposition measures the case’s opening alert to its current resolution. Both use alerts in the selected period and exclude replayed events.</p>
        </div>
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
    "attack-coverage": () => {
      const mapped=data.attack_coverage.length;
      const catalog=data.attack_catalog_size;
      const percent=catalog ? 100*mapped/catalog : 0;
      return <section className="analytics-coverage">
        <header><h2>MITRE ATT&CK® coverage</h2><button type="button" onClick={coverage}>Explore coverage →</button></header>
        <p><strong>{catalog ? percent.toLocaleString(undefined,{maximumFractionDigits:1})+"%" : "—"}</strong> {count.format(mapped)} of {count.format(catalog)} techniques and sub-techniques mapped</p>
        <progress aria-label="Mapped techniques" value={mapped} max={Math.max(1,catalog)}/>
      </section>;
    },
    "bucket-details": () => <details className="dashboard-detail">
      <summary>Bucket counts and delays</summary>
      <div className="analytics-detail-body">
      <p>Ingestion lag measures event time to receipt. Detection delay measures receipt to alert creation.</p>
      <DelayPlots buckets={buckets}/>
      <div className="dashboard-scroll analytics-buckets" tabIndex={0} role="region" aria-label="Dashboard table">
        <table>
          <thead><tr>
            <th scope="col">Bucket (UTC)</th><th scope="col">Live</th><th scope="col">Replayed</th>
            <th scope="col">Mean lag</th><th scope="col">Alerts</th><th scope="col">Critical</th>
            <th scope="col">High</th><th scope="col">Medium</th><th scope="col">Low</th><th scope="col">Mean detection delay</th>
          </tr></thead>
          <tbody>{buckets.map((bucket) => <tr key={bucket.starts_at}>
            <th scope="row">{bucket.starts_at.slice(0, 16).replace("T", " ")}</th>
            <td>{bucket.ingested}</td><td>{bucket.replayed}</td>
            <td>{bucket.ingestion_lag_seconds === undefined ? "—" : compactDuration(bucket.ingestion_lag_seconds,2)}</td>
            <td>{bucket.alerts}</td><td>{bucket.critical}</td><td>{bucket.high}</td><td>{bucket.medium}</td><td>{bucket.low}</td>
            <td>{bucket.detection_delay_seconds === undefined ? "—" : compactDuration(bucket.detection_delay_seconds,2)}</td>
          </tr>)}</tbody>
        </table>
      </div>
      </div>
    </details>,
  };
  return <div className="dashboards dashboard-analytics" aria-label="Dashboard widgets">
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
  const peak = Math.max(0, ...buckets.map((bucket) => bucket[field]));
  const ticks = countAxis(peak);
  const max = ticks[0] ?? 1;
  const [stamp, setStamp] = useState("");
  const selected = buckets.find(b=>b.starts_at===stamp);
  return <figure className={"dashboard-figure dashboard-" + field}>
    <figcaption>{label}</figcaption>
    <div className="analytics-chart">
      <div className="analytics-ticks" aria-hidden="true">{ticks.map(tick=><span key={tick}>{tick.toLocaleString()}</span>)}</div>
      <div className="dashboard-bars" style={{backgroundSize:"100% "+100/(ticks.length-1)+"%"}}>
      {buckets.map((bucket) => <button key={bucket.starts_at} className="dashboard-track"
        type="button"
        aria-label={label+" · "+bucket.starts_at+" · "+bucket[field]} aria-pressed={selected===bucket}
        onClick={()=>setStamp(selected===bucket?"":bucket.starts_at)}
        title={bucket.starts_at.slice(0, 16).replace("T", " ") + " UTC · " + bucket[field]}>
        <span className="analytics-column" aria-hidden="true">
          {field==="ingested" ? <i style={{height:bucket.ingested/max*100+"%", background:"var(--series-events)"}}/> :
            severityLevels.map(level=><i key={level} style={{height:bucket[level]/max*100+"%",background:"var(--sev-"+level+")"}}/>)}
        </span>
      </button>)}
      </div>
      <BucketTimeAxis buckets={buckets}/>
    </div>
    <p className="analytics-readout" aria-live="polite">{selected ?
      `${bucketTime(selected.starts_at)} UTC · ${selected[field].toLocaleString()} ${field==="alerts"?"alerts":"live events"}` :
      `Peak per bucket · ${peak.toLocaleString()}`}</p>
    {field==="alerts" && <div className="column-key"><small>{selected?"Selected bucket":"Period totals"}</small>{severityLevels.map(level=><span key={level}>
      <i style={{background:"var(--sev-"+level+")"}}/>{level} <b>{selected ? selected[level] : buckets.reduce((n,b)=>n+b[level],0)}</b>
    </span>)}</div>}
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
  return <div className="operations-chart">
    <div className="operations-chart-main">
    <div className="pipeline-heading">
      <h3>{timingMetrics[metric]} · p95</h3>
      {metric==="alert_seconds"&&<span>{measured ? breached+" of "+measured+" measured periods missed the alert target" : "No qualifying alert measurements"} · Target under {target} s</span>}
    </div>
    <p className="muted">{metric==="ingest_seconds" ? "Event time to receipt. Replays and ahead-of-clock events are excluded." :
      metric==="process_seconds" ? "Receipt to completion of initial detection processing. Pending events are excluded." :
      "Receipt to the first high or critical alert per event. Only events with qualifying alerts are measured."}</p>
    <div className="pipeline-plot" role="group" aria-label="Select a measurement period" onKeyDown={event=>{
      const target=event.target as HTMLButtonElement;
      const buttons=Array.from(event.currentTarget.querySelectorAll("button"));
      const active=buttons.indexOf(target);
      if(active<0)return;
      const next=event.key==="ArrowLeft"?active-1:event.key==="ArrowRight"?active+1:event.key==="Home"?0:event.key==="End"?buttons.length-1:undefined;
      if(next===undefined)return;
      event.preventDefault();
      const nextIndex=Math.min(buttons.length-1,Math.max(0,next));
      choose(nextIndex);
      buttons[nextIndex]?.focus();
    }}>
      {buckets.map((b,i)=>{
        const value=b[metric];
        return <button key={i} aria-label={metricLabel(b)} title={metricLabel(b)} aria-pressed={index===i} tabIndex={index===i?0:-1}
          data-missed={metric==="alert_seconds" && value!==null && value>=target}
          data-sampled={value!==null}
          onClick={()=>choose(i)}>
          {value!==null && <span style={{height:Math.max(3,value/max*100)+"%"}}/>}
        </button>;
      })}
    </div>
    <div className="pipeline-axis"><span>{formatDate(first.start)}</span><span>{formatDate(last.end)}</span></div>
    <p className="muted">Each period measures its latest {data.limit} retained events. An empty bar means no usable measurement.</p>
    </div>
    <section aria-label="Period breakdown" aria-live="polite" className="pipeline-period">
      <h3>Period breakdown</h3>
      <strong>{label(current)}</strong>
      <p>{current.events} events {current.limited ? "sampled · latest "+data.limit+" only" : "in period"} · {current.pending} pending · {current.alerts} with qualifying alerts</p>
      <dl>{(Object.keys(timingMetrics) as TimingMetric[]).map(k=><div key={k}><dt>{timingMetrics[k]} · p95</dt><dd>{durationLabel(current[k])}</dd></div>)}</dl>
      <small>{current.replayed} replays · {current.ahead} ahead of server clock</small>
    </section>
  </div>;
}

function PipelinePanel({base,refresh,source,clear,back}:{base:string;refresh:number;source:string;clear:()=>void;back:()=>void}) {
  const [range,setRange]=useState("24h");
  const [metric,setMetric]=useState<TimingMetric>("ingest_seconds");
  const path=base+"/operations/performance?"+new URLSearchParams({range,source});
  return <section className="pipeline-panel" aria-label="Pipeline performance">
    <header className="pipeline-toolbar">
      <div className="pipeline-source-heading">
        <button onClick={back}>← Ingestion sources</button>
      <h2>{source||"All sources"}</h2>
      </div>
      <div className="pipeline-controls">
      <label>Window<select value={range} onChange={e=>setRange(e.target.value)}>
        <option value="24h">24 hours · hourly</option><option value="7d">7 days · daily</option>
      </select></label>
      <label>Measurement<select value={metric} onChange={e=>setMetric(e.target.value as TimingMetric)}>
        {Object.entries(timingMetrics).map(([key,label])=><option value={key} key={key}>{label}</option>)}
      </select></label>
      {source && <button onClick={clear}>Show all sources</button>}
      </div>
    </header>
    <PipelineChart key={path} {...{path,refresh,metric}}/>
  </section>;
}

type LiveSource=OperationsStatus["sources"][number] & {provider:string};
type LiveInventory={checked_at:string;fleet:NonNullable<OperationsStatus["fleet"]>;sources:LiveSource[];next?:string};

function AvailableConnectors(){
  const [search,setSearch]=useState("");
  const [family,setFamily]=useState<ConnectorFamily | "">("");
  const terms=search.toLowerCase().trim().split(/\s+/);
  const groups=connectorFamilies.filter(group=>!family||group===family).map(group=>({
    group,
    entries:connectorCatalog[group].filter(entry=>{
      const searchable=[entry.name,entry.coverage,entry.method,entry.setup,group].join(" ").toLowerCase();
      return terms.every(term=>searchable.includes(term));
    }),
  })).filter(({entries})=>entries.length);
  const total=groups.reduce((count,{entries})=>count+entries.length,0);
  return <section className="supported-connectors" aria-label="Connector catalog">
    <header><h3>Connector catalog</h3><p>Browse supported integrations. Event sources shows collectors configured in this workspace.</p></header>
    <div className="connector-catalog-filters" role="search" aria-label="Filter connector catalog">
      <label>Search connectors<input type="search" maxLength={120} value={search}
        onChange={e=>setSearch(e.target.value)} placeholder="Product, telemetry, or method"/></label>
      <label>Category<select value={family} onChange={e=>setFamily(e.target.value as ConnectorFamily | "")}>
        <option value="">All categories</option>
        {connectorFamilies.map(group=><option key={group}>{group}</option>)}
      </select></label>
      {(search||family)&&<button type="button" onClick={()=>{setSearch("");setFamily("");}}>Clear filters</button>}
    </div>
    <p className="muted" role="status">{total===0?"No matching connector options.":total+" connector "+(total===1?"option":"options")}</p>
    {groups.map(({group,entries})=><section key={group} className="connector-catalog-group" aria-label={group}>
      <h4>{group}</h4>
      <ul>{entries.map(entry=><li key={entry.name+":"+entry.method}>
        <strong>{entry.name}</strong>
        <span>{entry.method}</span>
        <p>{entry.coverage}</p>
        <details><summary>Setup information</summary>
          <p>{entry.setup}{entry.setup==="Workspace Setup"&&
            (["Syslog","CEF forwarding","Host collector"].includes(entry.method) ? " · Register a Generic webhook collector for the runner." : " · Register a connector and configure its runner.")}</p>
          <small>Guide <code>deploy/{entry.guide}.md</code></small>
        </details>
      </li>)}</ul>
    </section>)}
  </section>;
}

function Connections({base,membership,refresh,hunt,selectFeed}:{selectFeed:(feed:string)=>void;base:string;membership:Membership;refresh:number;hunt:(source:string)=>void}){
  const origin=useRecordOrigin();
  const admin=membership.scopes.includes("tenant:setup");
  const views=["Event sources","Connector catalog","MISP feeds",...(membership.scopes.includes("assets:read")?["Tenable"]:[])];
  const [view,setView]=useConsoleView<string>("connectors","Event sources",views);
  const [management,setManagement]=useState<string>();
  const manage=management!==undefined;
  const [version,bump]=useState(0);
  const [configurationRevision,updateConfiguration]=useState(0);
  const [search,setSearch]=useState("");
  const [query,apply]=useState("");
  const [state,filter]=useState("");
  const [cursors,page]=useState<string[]>([]);
  const after=cursors.at(-1)??"";
  const [live,toggle]=useState(true);
  const path=base+"/connectors?"+new URLSearchParams({q:query,state,after,limit:String(consolePageSize)});
  const config=useRecord<{connectors:SetupConnector[]}>(manage&&admin?base+"/setup/connectors":"",configurationRevision+refresh);
  useEffect(()=>{
    if(!live||manage||(view!=="Event sources"&&view!=="MISP feeds"))return;
    const check=()=>{if(!document.hidden)bump(v=>v+1);};
    const timer=window.setInterval(check,15000);
    document.addEventListener("visibilitychange",check);
    return ()=>{window.clearInterval(timer);document.removeEventListener("visibilitychange",check);};
  },[live,manage,view]);
  function closeManagement(){setManagement(undefined);origin.restore();}
  function openManagement(source:string,trigger:HTMLElement){origin.remember(trigger);setManagement(source);}
  const manager=manage&&admin?<RecordPane title="Connector management" back={view==="Connector catalog"?"← Connector catalog":"← Live connections"} scrollContent close={closeManagement}><div className="connector-reader">
    {config.error?<p role="alert">{config.error}</p>:config.data?
      <SetupConnectors key={management} initialSource={management} path={base+"/setup"} tenant={membership.tenant}
        connectors={config.data.connectors} refresh={configurationRevision+refresh} changed={()=>{updateConfiguration(v=>v+1);bump(v=>v+1);}}/>:
      <p role="status">Loading configuration…</p>}
  </div></RecordPane>:null;
  return <div className="record-layout studio-layout connector-studio"><div className="connections">
    <div className="resource-head">
      <h2>{view==="Connector catalog"?"Available integrations":"Live connections"}</h2>
      {!manage&&(view==="Event sources"||view==="MISP feeds")&&<button aria-pressed={live} onClick={()=>{toggle(!live);bump(v=>v+1);}}>{live?"Pause updates":"Resume updates"}</button>}
      {admin&&<button className="primary" aria-expanded={manage} onClick={e=>{if(manage)closeManagement();else openManagement("",e.currentTarget);}}>{manage?"Close management":"Manage connectors"}</button>}
    </div>
    <ModuleViews label="Connector type" options={views} active={view} change={next=>{setView(next);setManagement(undefined);}}/>
    {view==="Connector catalog"?<AvailableConnectors/>:
      view==="MISP feeds"?<MISPFeedList base={base} refresh={version+refresh} historyRefresh={refresh} selectFeed={selectFeed} standalone inspector/>:
      view==="Tenable"?<TenablePanel base={base} manage={admin} refresh={refresh} standalone/>:<>
    <form className="connection-filters" role="search" aria-label="Search event connections" onSubmit={e=>{e.preventDefault();apply(search.trim());page([]);}}>
      <label>Source or provider<input type="search" maxLength={120} value={search} onChange={e=>setSearch(e.target.value)} placeholder="Search all event sources"/></label>
      <label>Connection status<select value={state} onChange={e=>{filter(e.target.value);page([]);}}>
        <option value="">All statuses</option><option value="attention">Needs attention</option>
        <option value="recent">Recent events</option><option value="waiting">Waiting for events</option>
        <option value="stale">Stale</option><option value="retrying">Retrying</option><option value="error">Poll failed</option>
      </select></label>
      <button>Search</button>
      {(search||state||query)&&<button type="button" onClick={()=>{filter("");setSearch("");apply("");page([]);}}>Reset</button>}
    </form>
    <ConnectionList key={path} managing={manage} configure={admin?openManagement:undefined} path={path} base={base} refresh={refresh+version}
      historyRefresh={refresh} live={live&&!manage} pageNumber={cursors.length+1}
      previous={()=>page(cursors.slice(0,-1))} next={cursor=>page([...cursors,cursor])}
      hunt={membership.scopes.includes("events:read")?hunt:undefined}/></>}
  </div>{manager}</div>;
}

function ConnectionList({base,path,refresh,historyRefresh,live,pageNumber,previous,next,hunt,managing,configure}:{
  configure?:(source:string,trigger:HTMLElement)=>void;
  managing:boolean;base:string;path:string;refresh:number;historyRefresh:number;live:boolean;pageNumber:number;
  previous:()=>void;next:(key:string)=>void;hunt?:(source:string)=>void;
}){
  const {data,error}=useRecord<LiveInventory>(path,refresh);
  const [selected,select]=useState("");
  const origin=useRecordOrigin();
  const source=managing?undefined:data?.sources.find(item=>item.source===selected);
  if(error)return <p role="alert">{error}</p>;
  if(!data)return <p role="status">Checking connections…</p>;
  const fleet=data.fleet;
  return <>
    <dl className="connection-totals" aria-label="All configured event sources">
      {([["Event sources",fleet.total],["Recent events",fleet.recent],["Waiting",fleet.waiting],["Stale",fleet.stale],["Poll failures",fleet.errors],["Retrying",fleet.retrying]] as const).map(([name,n])=>
        <div key={name}><dt>{name}</dt><dd><strong>{n}</strong></dd></div>)}
    </dl>
    <div className="record-layout connection-list">
      <section className="connection-catalog" aria-label="Event connections">
        <header className="resource-head"><div><h3>Event connections</h3>
          <small>{live?"Updates every 15 seconds":"Updates paused"} · Checked {formatDate(data.checked_at)}</small></div>
          <PageNavigation label="Event connection pages" current={{items:data.sources,next:data.next}} loading={false}
            pageNumber={pageNumber} previousPage={previous} loadMore={()=>{if(data.next)next(data.next);}}/>
        </header>
        {data.sources.length===0&&<p className="notice">{fleet.total?"No sources match this view.":"No active event collectors configured."}</p>}
        <div className="connection-cards">
        {data.sources.map(item=><button className="connection-row" key={item.source} aria-pressed={selected===item.source}
          onClick={e=>{if(managing&&configure){configure(item.source,e.currentTarget);return;}origin.remember(e.currentTarget);
            if(selected===item.source){select("");origin.restore();}else select(item.source);}}>
          <span className="connection-card-name"><strong>{item.source}</strong><small>{item.provider}</small></span>
          <span className={"source-state "+item.status}>{item.status==="recent"?"Recent events":sourceStatus[item.status]}</span>
          <span className="connection-card-poll" data-poll={item.run_state}>{item.run_state?connectorStates[item.run_state]:"No poll report"}</span>
          <small className="connection-card-receipt">{item.last_received_at?formatDate(item.last_received_at):"No receipt yet"}</small>
        </button>)}
        </div>
      </section>
      {source&&<RecordPane key={source.source} title="Connection details" back="← Connections" scrollContent close={()=>{select("");origin.restore();}}>
        <ConnectionReader base={base} source={source} refresh={historyRefresh} hunt={hunt} configure={configure}/>
      </RecordPane>}
    </div>
  </>;
}

function ConnectionReader({base,source,refresh,hunt,configure}:{
  base:string;source:LiveSource;refresh:number;hunt?:(name:string)=>void;configure?:(name:string,trigger:HTMLElement)=>void;
}) {
  const [tab,show]=useState("Overview");
  const [revision,reload]=useState(0);
  return <div className="connector-reader">
    <header className="connector-record-head"><div><h2>{source.source}</h2><p>{source.provider}</p></div>
      <span className={"source-state "+source.status}>{source.status==="recent"?"Recent events":sourceStatus[source.status]}</span>
      <div className="form-actions">
        {hunt&&<button onClick={()=>hunt(source.source)}>Search events</button>}
        {configure&&<button onClick={e=>configure(source.source,e.currentTarget)}>Manage source</button>}
      </div>
    </header>
    <ModuleViews label="Connection detail views" options={["Overview","Health history"]} active={tab} change={show}/>
    {tab==="Overview"?<section aria-label="Connection overview">
          {source.missing_since&&<p role="status">Missing data since {formatDate(source.missing_since)}</p>}
          {source.error_code&&<p role="status">{connectorErrors[source.error_code]??"Provider reported a problem."}</p>}
          <dl className="connector-facts">
            <div><dt>Last event</dt><dd>{source.last_received_at?formatDate(source.last_received_at):"Waiting for first event"}</dd></div>
            <div><dt>Ingestion lag</dt><dd>{source.ingestion_lag_seconds!=null?Math.round(source.ingestion_lag_seconds)+" s":"Unavailable"}</dd></div>
            <div><dt>Stale after</dt><dd>{source.stale_after_minutes} min</dd></div>
            <div><dt>Latest poll</dt><dd>{source.run_state?connectorStates[source.run_state]:"No poll report"} {source.reported_at&&formatDate(source.reported_at)}</dd></div>
            <div><dt>Last successful poll</dt><dd>{source.last_success_at?formatDate(source.last_success_at):"None reported"}</dd></div>
            {source.attempt!=null&&<div><dt>Attempt</dt><dd>{source.attempt}</dd></div>}
          </dl>
    </section>:<section aria-label="Connection health history">
      <div className="resource-head"><h3>Recorded changes</h3><button onClick={()=>reload(r=>r+1)}>Refresh history</button></div>
      <ConnectorHistory path={base+"/operations/health-history?source="+encodeURIComponent(source.source)} refresh={refresh+revision}/>
    </section>}
  </div>;
}

type LoadSource={source:string;expected:number;stored:number;alerts:number;duplicates:number;missing:number;pending:number;mismatches:number;lag:number|null};
type LoadSnapshot={battery?:number|null;workflow?:Record<string,string>;intakeTime?:number;resourceTime?:number;started:number;protected:boolean;resourceGaps:number;updated:number;status:string;rates:(number|null)[];gaps:number;accepted:number;retries:number;end:number;sources:LoadSource[];cpu:number;memory:number;disk:number;rss:number;pending:number;behavior:number;errors:boolean;reconciled:boolean};

function LivePipeline({base}:{base:string}){
  const [tick,update]=useState(0);
  const [live,toggle]=useState(true);
  const [view,setView]=useState("Overview");
  const [interval,inspectInterval]=useState<number>();
  useEffect(()=>{
    if(!live)return;
    const refresh=()=>{if(!document.hidden)update(v=>v+1);};
    const timer=setInterval(refresh,15000);
    document.addEventListener("visibilitychange",refresh);
    return ()=>{clearInterval(timer);document.removeEventListener("visibilitychange",refresh);};
  },[live]);
  const {data:d,error}=useRecord<LoadSnapshot>(base+"/operations/live",tick);
  if(!d)return <section className="load-board" aria-label="Live pipeline">
    <div className="resource-head"><h2>Local benchmark</h2><button onClick={()=>update(v=>v+1)}>Refresh snapshot</button></div>
    <p role={error?"alert":"status"}>{error||"Loading pipeline measurements…"}</p>
  </section>;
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
    <header className="operations-live-head">
      <div><h2>Local benchmark</h2><p>Simulated sources · Last sample {formatDate(new Date(d.updated*1000).toISOString())}</p></div>
      <span className="operations-state" data-state={stale||d.status.startsWith("FAIL")?"failed":"benchmark"} role="status">
        {stale?"STALE":d.status.startsWith("FAIL")?"Failed · exit "+d.status.slice(5):d.status==="PASS"?"Passed":"Running"}
      </span>
      <div className="form-actions"><button aria-pressed={live} onClick={()=>{toggle(!live);if(!live)update(n=>n+1);}}>{live?"Pause updates":"Resume updates"}</button>
        <button onClick={()=>update(v=>v+1)}>Refresh snapshot</button></div>
    </header>
    <ModuleViews label="Live pipeline views" options={["Overview","Connector delivery","Host and workers"]} active={view} change={setView}/>
    {(d.gaps>0||d.resourceGaps>0)&&<p className="load-warning">Sampling gap over 90 seconds · Continuous 24-hour coverage unverified</p>}
    {running&&d.battery!=null&&<p className="load-warning">On battery · {d.battery}% remaining. Connect power before sleep protection releases at 20%.</p>}
    {!d.protected&&running&&<p className="load-warning">Sleep protection unavailable. Check host power.</p>}
    {d.errors&&<p role="alert">A concurrent workflow reported an error. Check the test log.</p>}
    {view==="Overview"&&<>
      <div className="load-grid">{cards.map(([label,value])=><div key={label}>{label}<b>{value}</b></div>)}</div>
      <section className="operations-chart-main" aria-label="Benchmark ingestion">
        <h3>Ingestion · {d.accepted.toLocaleString()} / 4,320,000 events</h3>
        {d.rates.length>0?<div className="load-bars" role="group" aria-label="Recent intake intervals">{d.rates.map((value,i)=>
          <button key={i} data-gap={value===null} aria-pressed={interval===i} aria-label={`Interval ${i+1} · ${value===null?"Sampling gap":value+" events/s"}`}
            onClick={()=>inspectInterval(i)}><span style={{height:value===null?"100%":Math.max(2,value/peak*100)+"%"}}/></button>)}</div>:<p>No throughput samples yet.</p>}
        {interval!==undefined&&interval<d.rates.length&&<p role="status">Interval {interval+1} · {d.rates[interval]===null?"Sampling gap":d.rates[interval]+" events/s"}</p>}
        <p>Last {d.rates.length} intervals · Peak {d.rates.length?Math.max(0,...d.rates.map(v=>v??0))+" events/s":"unavailable"} · {d.retries.toLocaleString()} intentional replay receipts excluded</p>
      </section>
      {!!d.workflow&&Object.keys(d.workflow).length>0&&<section className="operations-chart-main" aria-label="Benchmark workflow latency">
        <h3>Workflow latency · p95</h3>
        <div className="load-grid">{Object.entries(d.workflow).map(([name,value])=><div key={name}>{name.charAt(0).toUpperCase()+name.slice(1)}<b>{value}</b></div>)}</div>
      </section>}
    </>}
    {view==="Connector delivery"&&<section className="operations-catalog" aria-label="Benchmark connector delivery">
      <p>{d.sources.length?"Integrity and detection lag cover settled events "+(d.end-sum("expected")+1).toLocaleString()+"–"+d.end.toLocaleString()+".":d.reconciled?"Final database reconciliation passed.":"Integrity measurements unavailable."}</p>
      <div className="operations-cards">{d.sources.map(s=><article className="load-source" key={s.source}>
        <header><strong>{s.source}</strong><span>{!running?"Last sample":s.missing+s.duplicates+s.mismatches+s.pending||s.expected!==s.stored?"Check delivery":"Healthy"}</span></header>
        <p>{s.stored} / {s.expected} events · {s.alerts} alerts · p95 {s.lag===null?"—":s.lag+" ms"}</p>
        {!!(s.missing+s.duplicates+s.mismatches+s.pending)&&<small>{s.missing} missing · {s.duplicates} duplicate alerts · {s.mismatches} mismatches · {s.pending} pending</small>}
      </article>)}</div>
    </section>}
    {view==="Host and workers"&&<section className="operations-catalog" aria-label="Benchmark host and workers">
      {d.resourceTime&&d.intakeTime&&<p>Resources sampled at {formatDate(new Date(d.resourceTime*1000).toISOString())} · Intake reported at {formatDate(new Date(d.intakeTime*1000).toISOString())}</p>}
      <div className="load-grid">
        <div>Run started<b>{formatDate(new Date(d.started*1000).toISOString())}</b></div>
        <div>Sleep protection<b>{running?(d.protected?"Active":"Inactive"):"—"}</b></div>
        <div>Intake gaps<b>{d.gaps}</b></div>
        <div>Resource gaps<b>{d.resourceGaps}</b></div>
        {[["Host CPU",d.cpu+"%"],["Available memory",(d.memory/1048576).toFixed(1)+" GiB"],["Runner RSS",Math.round(d.rss/1024)+" MiB"],["Free disk",(d.disk/1073741824).toFixed(1)+" GiB"],["Detection queue",d.pending],["Behavior queue",d.behavior]].map(([k,v])=><div key={k}>{k}<b>{v}</b></div>)}
      </div>
    </section>}
  </section>
}

function OperationsPanel({ base, refresh, tenant, canReplay,localMonitor }: { localMonitor:boolean; base: string; refresh: number; tenant: string; canReplay: boolean }) {
  const [source,setSource] = useState("");
  const options=["Source health","Performance","Failed records",...(localMonitor?["Live pipeline"]:[])];
  const [view,setView] = useConsoleView<string>("operations","Source health",options);
  return <section className="panel notice source-center">
    <ModuleViews label="Operations view" options={options} active={view} change={setView}/>
    {localMonitor&&view==="Live pipeline"&&<LivePipeline base={base}/>}
    <RetainedView visible={view === "Source health"}>
      <OperationsPage trends={name=>{setSource(name);setView("Performance");}} base={base} refresh={refresh}/>
    </RetainedView>
    {view==="Performance" && <PipelinePanel base={base} refresh={refresh} source={source} clear={()=>setSource("")}
      back={()=>setView("Source health")}/>}
    <RetainedView visible={view === "Failed records"}>
      <FailedRecords path={base + "/operations/failed-records"} refresh={refresh} tenant={tenant} canReplay={canReplay} />
    </RetainedView>
  </section>;
}

function OperationsPage({base,refresh,trends}: {
  trends:(source:string)=>void;
  base:string;refresh:number;
}) {
  const [search,setSearch]=useState("");
  const [query,apply]=useState("");
  const [state,filter]=useState("");
  const [cursors,page]=useState<string[]>([]);
  const params=new URLSearchParams({q:query,state,after:cursors.at(-1)??"",limit:String(consolePageSize)});
  function resetPage(){page([]);}
  return <div className="operations-health">
    <form className="operations-filters" role="search" aria-label="Search source health" onSubmit={e=>{e.preventDefault();apply(search.trim());resetPage();}}>
      <label>Source or provider<input type="search" maxLength={128} value={search} onChange={e=>setSearch(e.target.value)} placeholder="Search configured sources"/></label>
      <label>Health status<select value={state} onChange={e=>{filter(e.target.value);resetPage();}}>
        <option value="">All statuses</option><option value="attention">Needs attention</option><option value="recent">Receiving events</option>
        <option value="waiting">Waiting for first event</option><option value="stale">Stale</option>
        <option value="retrying">Retrying</option><option value="error">Poll failed</option>
      </select></label>
      <button>Search</button>
      {(query||state||search)&&<button type="button" onClick={()=>{apply("");setSearch("");filter("");resetPage();}}>Reset</button>}
    </form>
    <SourceHealthPage key={params.toString()} path={base+"/operations?"+params} base={base} refresh={refresh}
      pageNumber={cursors.length+1} previous={()=>page(cursors.slice(0,-1))} next={cursor=>page([...cursors,cursor])} trends={trends}/>
  </div>;
}

function SourceHealthPage({path,base,refresh,pageNumber,previous,next,trends}:{
  path:string;base:string;refresh:number;pageNumber:number;previous:()=>void;next:(cursor:string)=>void;trends:(source:string)=>void;
}) {
  const { data, error, login } = useRecord<OperationsStatus>(path, refresh);
  const [history, setHistory] = useState("");
  const origin=useRecordOrigin();
  const selected=data?.sources.find(source=>source.source===history);
  return <>
    {login && <p><a href={login}>Sign in again</a></p>}
    {!data ? <p role={error ? "alert" : "status"}>{error || "Loading ingestion operations…"}</p> : <>
      <div className="operations-summary">
      <section><h2>Detection queue</h2>
      <p>{data.pending} pending of {data.capacity} capacity</p>
      {data.oldest_pending_at && <p>Oldest pending event received {formatDate(data.oldest_pending_at)}</p>}
      <progress aria-label="Detection queue usage" value={data.pending} max={Math.max(1,data.capacity)} /></section>
      <section><h2>Missing sources</h2><strong>{data.missing_sources}</strong>
      <p className="muted">Checked {formatDate(data.checked_at)}</p></section>
      {!!data.fleet?.total && <Freshness label="Source freshness across the workspace"
        recent={data.fleet.recent} stale={data.fleet.stale} waiting={data.fleet.waiting}/>}
      </div>
      {data.missing_sources > 0 && <p role="status">{data.missing_sources} active missing-data {data.missing_sources === 1 ? "alert" : "alerts"}</p>}
      <div className="record-layout source-layout"><section className="operations-catalog" aria-label="Ingestion sources">
      <header className="resource-head source-list-toolbar"><h2>Ingestion sources</h2>
        <PageNavigation label="Source health pages" current={{items:data.sources,next:data.next}} loading={false} pageNumber={pageNumber}
          previousPage={previous} loadMore={()=>{if(data.next)next(data.next);}}/>
      </header>
      {data.sources.length===0&&<p>{data.fleet?.total?"No sources match these filters.":"This workspace has no configured ingestion sources."}</p>}
      <ul className="source-list">
        {data.sources.map(source=><li key={source.source}>
          <header><strong>{source.source}</strong><span className={"source-state "+source.status}>{sourceStatus[source.status]}</span></header>
          <div className="source-list-facts">
          <div><p>{source.last_received_at ? "Last event received " + formatDate(source.last_received_at) : "No events received yet."}
            {!source.last_received_at && <> Stale after {source.stale_after_minutes} minutes.</>}</p>
          {source.missing_since && <p><strong>Missing data</strong> since {formatDate(source.missing_since)}</p>}
          {source.ingestion_lag_seconds !== undefined && <p>
            Latest ingestion lag {Math.round(source.ingestion_lag_seconds)} s
            {source.ingestion_lag_seconds < 0 ? " · Source clock ahead" : ""}
          </p>}
          {source.run_state && <p>
            <strong>{connectorStates[source.run_state]}</strong>
            {source.attempt && <> · Attempt {source.attempt}</>}
            {source.error_code && <> · {connectorErrors[source.error_code] ?? "Connector error"}</>}
          </p>}
          </div>
          {source.last_received_at && <ReceiptAge checked={data.checked_at} received={source.last_received_at} limit={source.stale_after_minutes}/>}
          </div>
          <div className="form-actions">
            <button aria-label={"Health history for "+source.source} aria-expanded={history===source.source}
              onClick={e=>{origin.remember(e.currentTarget);setHistory(history===source.source?"":source.source);}}>
              {history===source.source?"Hide history":"Health history"}
            </button>
            <button aria-label={"Performance for "+source.source} onClick={()=>trends(source.source)}>View trends</button>
          </div>
        </li>)}
      </ul>
      </section>
      {selected&&<RecordPane key={history} title="Source health history" back="← Sources" scrollContent
        close={()=>{setHistory("");origin.restore();}}>
        <div className="operations-reader">
          <header className="resource-head"><h3>{history}</h3><button onClick={()=>trends(history)}>Open performance</button></header>
          <dl className="connector-facts">
            <div><dt>Stale after</dt><dd>{selected.stale_after_minutes} min</dd></div>
            <div><dt>Last successful poll</dt><dd>{selected.last_success_at?formatDate(selected.last_success_at):"None reported"}</dd></div>
            <div><dt>Status reported</dt><dd>{selected.reported_at?formatDate(selected.reported_at):"None reported"}</dd></div>
          </dl>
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
        onClick={e=>{
          e.preventDefault();
          const entry=document.getElementById("health-"+item.id);
          entry?.focus({preventScroll:true});entry?.scrollIntoView({block:"nearest"});
        }}
        data-state={item.state ?? item.kind} title={(item.state?connectorStates[item.state]:healthChanges[item.kind])+" · "+formatDate(item.recorded_at)}
        aria-label={(item.state?connectorStates[item.state]:healthChanges[item.kind])+" · "+formatDate(item.recorded_at)}/>)}</div>
    </figure>}
    {current && <ol className="entity-events">
      {current.items.map((item) => <li key={item.id} id={"health-"+item.id} tabIndex={-1}>
        <strong>{item.state ? connectorStates[item.state] : healthChanges[item.kind]}</strong>
        <time>{formatDate(item.recorded_at)}</time>
        {item.attempt!=null&&<span>Attempt {item.attempt}</span>}
        {item.error_code && <span>{connectorErrors[item.error_code] ?? "Connector error"}</span>}
      </li>)}
    </ol>}
    {current?.next && <button disabled={loading} onClick={loadMore}>Older health changes</button>}
  </div>;
}

type FailedRecord = {
  id: string; source: string; source_event_id?: string; reason: "invalid" | "conflict";
  created_at: string; replay_event_id?: string; payload?: string; replayable: boolean;
};

function FailedRecords({ path, refresh, tenant, canReplay }: {
  path: string; refresh: number; tenant: string; canReplay: boolean;
}) {
  const [search,setSearch]=useState("");
  const [query,apply]=useState("");
  const [state,filter]=useState("");
  const params=new URLSearchParams({q:query,state,limit:String(consolePageSize)});
  return <div className="operations-quarantine">
    <form className="operations-filters" role="search" aria-label="Search failed records" onSubmit={e=>{e.preventDefault();apply(search.trim());}}>
      <label>Source or event ID<input type="search" value={search} maxLength={120} onChange={e=>setSearch(e.target.value)} placeholder="Search failed records"/></label>
      <label>Record status<select value={state} onChange={e=>filter(e.target.value)}>
        <option value="">All records</option><option value="invalid">Invalid events</option>
        <option value="conflict">Event ID conflicts</option><option value="replayed">Replayed</option>
      </select></label>
      <button>Search</button>
      {(search||query||state)&&<button type="button" onClick={()=>{setSearch("");apply("");filter("");}}>Reset</button>}
    </form>
    <FailedRecordQueue key={params.toString()} path={path} listPath={path+"?"+params} refresh={refresh} tenant={tenant} canReplay={canReplay}/>
  </div>;
}

function FailedRecordQueue({path,listPath,refresh,tenant,canReplay}:{
  path:string;listPath:string;refresh:number;tenant:string;canReplay:boolean;
}) {
  const origin=useRecordOrigin();
  const [selected, setSelected] = useState("");
  const [updates, setUpdates] = useState(0);
  const [replayed,setReplayed]=useState("");
  const page=usePage<FailedRecord>(listPath,refresh+updates,true);
  const {current,error}=page;
  return <div className="record-layout studio-layout operations-failures"><section className="operations-catalog" aria-label="Failed intake">
    <header className="resource-head"><h2>Failed intake</h2><PageNavigation label="Failed record pages" {...page}/></header>
    {error && <p role="alert">{error}</p>}
    {!current && !error && <p role="status">Loading failed records…</p>}
    {replayed&&<p role="status">Record replayed. <a href={evidenceURL(tenant,"event",replayed)}>View accepted event</a></p>}
    {current?.items.length===0&&<p>No failed records match this view.</p>}
    {current && <ul className="operations-cards" aria-label="Failed record queue">
      {current.items.map((item) => <li key={item.id}>
        <header><strong>{item.source_event_id??item.id}</strong>
          <span className="operations-state" data-state={item.replay_event_id?"replayed":item.reason}>{item.replay_event_id?"Replayed":item.reason==="conflict"?"Event ID conflict":"Invalid event"}</span></header>
        <small>{item.source} · {formatDate(item.created_at)}</small>
        {item.replay_event_id ? <a href={evidenceURL(tenant,"event",item.replay_event_id)}>
          Open replayed event
        </a> : canReplay && item.replayable ?
          <button aria-expanded={selected===item.id} onClick={e=>{origin.remember(e.currentTarget);setSelected(selected===item.id?"":item.id);}}>
            {selected === item.id ? "Close record" : "Review " + (item.source_event_id ?? item.id)}
          </button>
          : item.reason==="invalid"&&!item.replayable?<small>Replay unavailable</small>:null}
      </li>)}
    </ul>}
  </section>
    {selected&&<RecordPane key={selected} title="Record repair" back="← Failed records" scrollContent close={()=>{setSelected("");origin.restore();}}>
      <div className="operations-reader"><h3>Review intake record</h3>
        <ReplayEditor path={path+"/"+selected} saved={id=>{setSelected("");setReplayed(id);setUpdates(n=>n+1);}}/>
      </div>
    </RecordPane>}
  </div>;
}

function ReplayEditor({ path, saved }: { path: string; saved: (id:string) => void }) {
  const { data, error } = useRecord<FailedRecord>(path, 0);
  if (!data) return <p role={error ? "alert" : "status"}>{error || "Loading record…"}</p>;
  if (data.replay_event_id) return <p>This record has already been replayed.</p>;
  if (!data.replayable) return <p>This record has no usable replay reference.</p>;
  return <><dl className="connector-facts">
    <div><dt>Source</dt><dd>{data.source}</dd></div><div><dt>Original event ID</dt><dd>{data.source_event_id??"None recorded"}</dd></div>
  </dl><ReplayForm path={path} original={data.payload??""} originalID={data.source_event_id} saved={saved}/></>;
}

function ReplayForm({ path, original, originalID,saved }: { path: string; original: string; originalID?:string;saved: (id:string) => void }) {
  const [record, setRecord] = useState(original);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if(busy)return;
    if(new TextEncoder().encode(record).length>32*1024){setError("Use an intake record of 32 KB or less.");return;}
    let parsed:unknown;
    try { parsed=JSON.parse(record); }
    catch { setError("Enter a valid JSON intake record."); return; }
    if(!parsed||typeof parsed!=="object"||Array.isArray(parsed)){
      setError("Enter a JSON object for the corrected intake record.");return;
    }
    if(originalID&&(!("id" in parsed)||parsed.id!==originalID)){
      setError("Keep the original event ID when correcting the record.");return;
    }
    setError(""); setBusy(true);
    try {
      const result=await api<{event_id:string}>(path+"/replay",{method:"POST",body:'{"record":'+record+"}"});
      saved(result.event_id);
    } catch (err) { setError(message(err)); }
    finally { setBusy(false); }
  }
  return <form className="notice" onSubmit={submit}>
    <p>Correct the intake record and keep its original event ID when present.</p>
    <label>Corrected intake record<textarea value={record} onChange={(event) => setRecord(event.target.value)} rows={10} required disabled={busy} spellCheck={false} autoComplete="off"/></label>
    <button disabled={busy}>Replay record</button>
    {error && <p role="alert">{error}</p>}
  </form>;
}

function AuditLog({ base, tenant }: { base: string; tenant: string }) {
  const [filters, setFilters] = useState("days=7");
  const [refresh, setRefresh] = useState(0);
  const params = new URLSearchParams(filters);
  params.set("limit",String(consolePageSize));
  const path = base + "/compliance/audit?" + params;
  function apply(fields: URLSearchParams) {
    setFilters(fields.toString());
    setRefresh(value => value + 1);
  }
  return <section aria-label="Workspace audit log" className="audit-browser">
    <h2>Audit log</h2>
    <form className="audit-filters compliance-card" role="search" aria-label="Filter audit records" onSubmit={event => {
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
      <div className="form-actions">
        <button className="primary" type="submit">Search audit log</button>
        <button type="reset">Clear filters</button>
      </div>
    </form>
    <AuditPage key={path+":"+refresh} path={path} base={base} tenant={tenant}/>
  </section>;
}

function AuditPage({ path,base,tenant }: {
  path:string;base:string;tenant:string;
}) {
  const page=usePage<AuditEvidence>(path,0,true);
  const {current:data,error}=page;
  const [selection,select]=useState("");
  const origin=useRecordOrigin();
  const active=data?.items.find(item=>item.id===selection);
  if (error) return <p role="alert">{error}</p>;
  if (!data) return <p role="status">Loading audit records…</p>;
  function close(){select("");origin.restore();}
  return <div className="record-layout studio-layout compliance-audit">
    <section className="compliance-card" aria-label="Audit results">
    <header className="compliance-card-head"><h3>Audit records</h3>
      <PageNavigation label="Audit record pages" {...page} previousPage={()=>{select("");page.previousPage();}}
        loadMore={()=>{select("");page.loadMore();}}/>
    </header>
    {!data.items.length && <p>No matching audit records in this window.</p>}
    <ul className="compliance-cards" aria-label="Audit records">{data.items.map(item => <li key={item.id}>
      <a href={evidenceURL(tenant,"audit",item.id)} target="_blank" rel="noopener noreferrer">{item.action}</a>
      <span>{item.actor}</span>
      <time dateTime={item.time}>{formatDate(item.time)}</time>
      <button type="button" aria-label={"Inspect "+item.action} aria-pressed={selection===item.id} onClick={event=>{
        origin.remember(event.currentTarget);
        if(selection===item.id)close();else select(item.id);
      }}>Inspect record</button>
    </li>)}</ul>
    </section>
    {active&&<RecordPane key={active.id} title="Audit record details" back="← Audit records" scrollContent close={close}>
      <div className="compliance-reader"><AuditDetail path={base+"/compliance/audit/"+active.id}/>
        <a className="compliance-action" href={evidenceURL(tenant,"audit",active.id)} target="_blank" rel="noopener noreferrer">Permanent audit link</a>
      </div>
    </RecordPane>}
  </div>;
}

function CompliancePanel({ base, tenant }: { base: string; tenant: string }) {
  const [control,setControl] = useState("");
  const [report, setReport] = useState<ComplianceReport>();
  const [printReport, setPrintReport] = useState<ComplianceReport>();
  const views=["Generate","Schedules","Audit log","Verification"];
  const [view,setView] = useConsoleView<string>("compliance","Generate",views);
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

  useEffect(() => {
    const clearPrint = () => setPrintReport(undefined);
    window.addEventListener("afterprint", clearPrint);
    return () => window.removeEventListener("afterprint", clearPrint);
  }, []);

  function print(report: ComplianceReport) {
    flushSync(() => setPrintReport(report));
    window.print();
  }

  async function generate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if(busy)return;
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
    <section className="panel notice compliance compliance-workspace" aria-label="Compliance workspace">
      <ModuleViews label="Compliance view" options={[...views,...(report?["Report viewer"]:[])]} active={view} change={setView}/>
      <RetainedView visible={view==="Audit log"}><AuditLog base={base} tenant={tenant}/></RetainedView>
      {view==="Verification"&&<ComplianceVerification tenant={tenant}/>}
      <div className="report-create" hidden={view!=="Generate"}><h2>On-demand report</h2>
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
          <ReportSummary report={report} headingRef={reportHeading}>
          <label className="report-filter">View control
            <select value={control} onChange={e=>setControl(e.target.value)}>
              <option value="">All controls</option>
              {report.sections.map(s=><option key={s.control} value={s.control}>{s.control} · {s.title}</option>)}
            </select>
          </label>
          {control && <p>Exports include all controls.</p>}
          <div className="report-actions">
            <button className="primary" onClick={() => downloadReport(report)}>Download HTML report</button>
            <button onClick={() => print(report)}>Print / Save as PDF</button>
          </div>
          </ReportSummary>
          <ReportEvidenceCards tenant={tenant} sections={report.sections.filter(section=>!control || section.control===control)}/>
        </div>
      )}
      {printReport && createPortal(
        <div className="compliance-workspace report-export report-print"><StandaloneReport report={printReport}/></div>,
        document.body,
      )}
    </section>
  );
}

function AuditDetail({ path }: { path: string }) {
  const { data, error } = useRecord<AuditEvidence>(path, 0);
  if (!data || error) return <p className="notice" role={error ? "alert" : "status"}>{error || "Loading audit record…"}</p>;
  return <div className="detail-body audit-record-body">
    <h2>{data.action}</h2>
    <dl className="audit-record-facts">
      <div><dt>Recorded</dt><dd><time dateTime={data.time}>{formatDate(data.time)}</time></dd></div>
      <div><dt>Actor</dt><dd>{data.actor}</dd></div>
      {data.resource && <div><dt>Resource</dt><dd>{data.resource}</dd></div>}
    </dl>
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
  const [query,search]=useState("");
  const [state,filter]=useState("");
  const existing = editor === "new" ? undefined : editor;
  const reload = () => setRefresh((value) => value + 1);
  const term=query.trim().toLowerCase();
  const schedules=catalog.data?.filter(item=>(!state||item.enabled===(state==="active"))&&
    [item.name,frameworkLabel[item.framework]].some(text=>text.toLowerCase().includes(term)));

  async function save(input: object, item?: ComplianceSchedule) {
    if(busy)return;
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
    if(busy)return;
    setBusy(true);
    setError("");
    setStatus("");
    try {
      viewReport(await api<ComplianceReport>(path + "/" + scheduleID + "/runs/" + runID));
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
    <div className="record-layout studio-layout schedule-studio"><div className="compliance-card">
    <header className="compliance-card-head"><div><h2>Report schedules</h2>
    {catalog.data&&<small>{catalog.data.filter(item=>item.enabled).length} active · {catalog.data.filter(item=>!item.enabled).length} paused</small>}</div>
    <div className="form-actions">
      <button className="primary" disabled={busy} onClick={e=>{origin.remember(e.currentTarget);setHistory(undefined);setEditor("new");setError("");}}>New schedule</button>
      <button disabled={busy} onClick={reload}>Refresh schedules and runs</button>
    </div></header>
    {!!catalog.data?.length&&<div className="compliance-schedule-filters">
      <label>Find schedule<input type="search" placeholder="Name or framework" value={query} onChange={e=>search(e.target.value)}/></label>
      <label>Schedule status<select value={state} onChange={e=>filter(e.target.value)}>
        <option value="">All schedules</option><option value="active">Active</option><option value="paused">Paused</option>
      </select></label>
    </div>}
    {(catalog.error||(!editor&&!history&&error))&&<p role="alert">{catalog.error||error}</p>}
    {status && <p role="status">{status}</p>}
    {!catalog.data && !catalog.error && <p role="status">Loading report schedules…</p>}
    {!editor && schedules?.length===0&&<p>{catalog.data?.length?"No schedules match these filters.":"No report schedules."}</p>}
    <ul className="compliance-cards" aria-label="Report schedules">
      {schedules?.map((item) => <li key={item.id} className="compliance-card">
        <header className="compliance-card-head"><strong>{item.name}</strong>
          <span className="compliance-status" data-enabled={item.enabled}>{item.enabled?"Active":"Paused"}</span></header>
        <p>{frameworkLabel[item.framework]} · {item.cadence} · {item.days} day lookback</p>
        {item.enabled&&<p>Next run <time dateTime={item.next_run}>{formatDate(item.next_run)}</time></p>}
        <div className="form-actions">
          <button aria-label={"Edit " + item.name} disabled={busy} onClick={e=>{origin.remember(e.currentTarget);setHistory(undefined);setEditor(item);setError("");}}>Edit</button>
          <button aria-label={(item.enabled ? "Pause " : "Resume ")+item.name} disabled={busy} onClick={() => void save({
            name: item.name, framework: item.framework, cadence: item.cadence, days: item.days, enabled: !item.enabled,
          }, item)}>{item.enabled ? "Pause" : "Resume"}</button>
          <button aria-label={"Run history for " + item.name} disabled={busy} onClick={e => {origin.remember(e.currentTarget);setEditor(undefined);runs.setData(undefined); setHistory(item); reload(); }}>Run history</button>
        </div>
      </li>)}
    </ul>
    </div>
    {(editor||history)&&<RecordPane key={(editor?"edit:":"runs:")+(editor?existing?.id??"new":history?.id)} title={editor?"Schedule details":"Report runs"} back="← Schedules" scrollContent close={close}>
      <div className="compliance-reader">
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
      <label className="schedule-enabled"><input type="checkbox" name="enabled" defaultChecked={existing?.enabled ?? true} disabled={busy} /><span>Enabled</span></label>
      <div className="editor-actions"><button className="primary" disabled={busy} type="submit">Save schedule</button>
      <button disabled={busy} type="button" onClick={close}>Cancel</button></div>
    </form>
      </>}
    {history && <section aria-label="Scheduled report run history">
      <h3>Run history for {history.name}</h3>
      <p>Latest 50 runs</p>
      {!runs.data && !runs.error && <p role="status">Loading run history…</p>}
      {runs.data?.length === 0 && <p>No runs for this schedule.</p>}
      <ul className="compliance-runs">
        {runs.data?.map((run) => <li key={run.id}>
          <header className="compliance-card-head"><strong>{frameworkLabel[run.framework]}</strong>
            <span className="compliance-status" data-enabled={run.succeeded}>{run.succeeded?"Completed":"Failed"}</span></header>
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

function usePage<T, P extends Page<T> = Page<T>>(path: string, refresh: number, paginate = false) {
  const { data, error } = useRecord<P>(path, refresh);
  const [extra, setExtra] = useState<{ origin: P; page: P; cursors: string[] }>();
  const [moreError, setMoreError] = useState("");
  const [loading, setLoading] = useState(false);
  const active = extra?.origin === data ? extra : undefined;
  const current = active?.page ?? data;
  const cursors = active?.cursors ?? [];
  async function movePage(previous: boolean) {
    if (!data || !current || loading) return;
    if (previous && cursors.length === 0) return;
    const after = previous ? cursors.at(-2) : current.next;
    setMoreError("");
    if (previous && !after) {
      setExtra(undefined);
      return;
    }
    if (!after) return;
    setLoading(true);
    try {
      const separator = path.includes("?") ? "&" : "?";
      const cursor = new URLSearchParams({ after });
      if (current.as_of) cursor.set("at", current.as_of);
      const next = await api<P>(path + separator + cursor);
      setExtra(paginate ? { origin: data, page: next, cursors: previous ? cursors.slice(0,-1) : [...cursors, after] }
        : { origin: data, page: { ...next, items: [...current.items, ...next.items] }, cursors: [] });
    } catch (failure) {
      setMoreError(message(failure));
    } finally {
      setLoading(false);
    }
  }
  return { current, error: error || moreError, loading, loadMore: () => movePage(false),
    previousPage: () => movePage(true), pageNumber: cursors.length + 1 };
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

function Workload({data, error, active, open, orderControl}: {
  orderControl?:ReactNode;
  data?:WorkSummary; error:string; active?: WorkLens; open: (key: WorkLens) => void;
}) {

  return <section className="workload" aria-label="Current case workload">
    <div className="work-caption"><strong>Current workload</strong>
      <span>{data ? "As of " + formatDate(data.as_of) : error || "Loading case totals…"}</span>{orderControl}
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

type QueueRecordSelection = (id:string, origin:HTMLButtonElement, keyboard:boolean)=>void;

type BoardMove = (item:Case,status:CaseStatus,origin:HTMLButtonElement) => Promise<string>;

function CaseBoard({items,status,pageNumber,queueError,selected,onSelect,moveCase}:{
  items:Case[];status:string|null;pageNumber:number;
  queueError:string;selected?:string;onSelect?:QueueRecordSelection;moveCase?:BoardMove;
}){
  const [stage,setStage]=useState<{page:number;lane:CaseStatus}>();
  const dragged = useRef<{item:Case; origin:HTMLButtonElement} | null>(null);
  const moving = useRef(false);
  const [dropLane,setDropLane] = useState<CaseStatus>();
  const [moveMessage,setMoveMessage] = useState("");
  const [moveError,setMoveError] = useState("");
  const [busy,setBusy] = useState(false);

  function clearDrag() {
    dragged.current = null;
    setDropLane(undefined);
  }

  async function moveTo(lane:CaseStatus) {
    const source = dragged.current;
    clearDrag();
    if (!source || !moveCase || source.item.status===lane || moving.current) return;
    moving.current=true;
    setMoveError("");
    setMoveMessage("");
    setBusy(true);
    try {
      setMoveMessage(await moveCase(source.item,lane,source.origin));
    } catch (failure) {
      setMoveError(message(failure));
    } finally {
      moving.current=false;
      setBusy(false);
    }
  }
  const lanes=(Object.keys(statusLabels) as CaseStatus[]).filter(key=>
    !status || key===status || (status==="active" && (key==="open" || key==="investigating")));
  const activeStage = stage?.page === pageNumber && lanes.includes(stage.lane) ? stage.lane :
    lanes.find(lane=>items.some(item=>item.status===lane)) ?? lanes[0];
  return <div className="case-board-view">
    <div className="case-board-header">
      <h2>Kanban board</h2>
      <span className="muted">{items.length} cases on this page</span>
      {lanes.length>1 && <label className="case-board-stage">Board lane<select value={activeStage}
        onChange={event=>setStage({page:pageNumber,lane:event.target.value as CaseStatus})}>
        {lanes.map(lane=><option key={lane} value={lane}>{statusLabels[lane]}</option>)}
      </select></label>}
      {queueError && <p role="alert" className="case-board-message">{queueError}</p>}
      {moveError && <p role="alert" className="case-board-message">{moveError}</p>}
      {moveMessage && <p role="status" className="case-board-message">{moveMessage}</p>}
    </div>
    <section aria-label="Case board" className="case-board" data-active-stage={activeStage}>
    {lanes.map(lane=>
      <CaseLane key={lane} items={items.filter(item=>item.status===lane)}
        {...{lane,selected,onSelect}} dropTarget={dropLane===lane}
        dragHandlers={moveCase && !busy ? {
          onDragOver:event=>{
            if (!dragged.current || dragged.current.item.status===lane) return;
            event.preventDefault();
            event.dataTransfer.dropEffect="move";
            setDropLane(lane);
          },
          onDragLeave:event=>{
            if (!(event.relatedTarget instanceof Node) || !event.currentTarget.contains(event.relatedTarget)) setDropLane(undefined);
          },
          onDrop:event=>{
            if (!dragged.current) return;
            event.preventDefault();
            void moveTo(lane);
          },
          start:(event,item)=>{
            dragged.current={item,origin:event.currentTarget};
            event.dataTransfer.effectAllowed="move";
            event.dataTransfer.setData("application/x-omnitrix-case","move");
          },
          end:clearDrag,
        } : undefined}/>
    )}
    </section>
  </div>;
}

function CaseLane({items,lane,selected,onSelect,dropTarget,dragHandlers}:{
  items:Case[];lane:CaseStatus;selected?:string;onSelect?:QueueRecordSelection;dropTarget:boolean;
  dragHandlers?: {
    onDragOver:(event:React.DragEvent<HTMLElement>)=>void;
    onDragLeave:(event:React.DragEvent<HTMLElement>)=>void;
    onDrop:(event:React.DragEvent<HTMLElement>)=>void;
    start:(event:React.DragEvent<HTMLButtonElement>,item:Case)=>void;
    end:()=>void;
  };
}){
  return <section className="case-lane" data-stage={lane} aria-label={statusLabels[lane]} data-drop-target={dropTarget}
    onDragOver={dragHandlers?.onDragOver} onDragLeave={dragHandlers?.onDragLeave} onDrop={dragHandlers?.onDrop}>
    <h3>{statusLabels[lane]} <span>{items.length}</span></h3>
    {!items.length&&<p>No cases on this page</p>}
    {items.map(item=><button key={item.id} type="button" className="lane-card"
      aria-pressed={item.id===selected} disabled={!onSelect}
      draggable={!!dragHandlers && !item.disposition_held}
      onDragStart={event=>{
        if (!dragHandlers || item.disposition_held) {event.preventDefault();return;}
        dragHandlers.start(event,item);
      }}
      onDragEnd={dragHandlers?.end}
      onClick={e=>onSelect?.(item.id,e.currentTarget,e.detail===0)}>
      <span className="lane-top"><Severity level={item.severity}/><small>Priority {item.triage_priority?.score??"—"}</small></span>
      <strong>{item.title}</strong>
      <span>{item.assigned_to||"Unassigned"}</span>
      <span data-sla={item.sla_status}>{slaLabels[item.sla_status]}
        {item.sla_deadline&&["open","investigating"].includes(lane)&&<time dateTime={item.sla_deadline}> · {formatDate(item.sla_deadline)}</time>}
      </span>
      <span className="lane-next">{item.disposition_held?"Disposition on hold":queueInstruction(item).replace(/^Next: /,"")} ›</span>
    </button>)}
  </section>;
}

const consolePageSize = 20;

function PageNavigation({label, current, loading, pageNumber, previousPage, loadMore}:{
  label:string; current?:Page<unknown>; loading:boolean; pageNumber:number;
  previousPage:()=>void; loadMore:()=>void;
}) {
  if (!current || (!current.items.length && pageNumber === 1)) return null;
  return <nav className="triage-pagination" aria-label={label}>
    <button type="button" disabled={loading || pageNumber===1} onClick={previousPage}>Previous</button>
    <span role="status" title={consolePageSize + " per page"}>
      {loading ? "Loading page…" : <>Page {pageNumber}<span className="pagination-size"> · {consolePageSize} per page</span></>}
    </span>
    <button type="button" disabled={loading || !current.next} onClick={loadMore}>Next</button>
  </nav>;
}

function Queue({ lens, clearLens, base, section, refresh, selected, onSelect, openGroupedCase, onFilter, moveCase, canSlaFilter = true }: {
  base: string; section: "alerts" | "cases"; refresh: number; selected?: string;
  onSelect?: (id: string, origin: HTMLButtonElement, keyboard: boolean) => void;
  openGroupedCase?: (id: string) => void;
  onFilter: () => void;
  moveCase?: BoardMove;
  canSlaFilter?: boolean; lens?: WorkLens; clearLens: () => void;
}) {
  const [board,setBoard]=useState(section==="cases");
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
    const search = new URLSearchParams(query).get("q");
    if (search) params.set("q", search);
    clearLens();
    setManual(params.toString());
    setFiltersOpen(false);
    onFilter();
  }
  const activeSearch = params.get("q") ?? "";
  const [searchDraft,setSearchDraft] = useState(activeSearch);
  useEffect(() => setSearchDraft(activeSearch), [activeSearch]);
  const searchLabel = section === "cases" ? "Find cases" : "Find alerts";
  const queueParams = new URLSearchParams(query);
  if (section === "cases") queueParams.set("view", "queue");
  queueParams.set("limit", String(consolePageSize));
  const queuePath = base + "/" + section + "?" + queueParams;
  function applySearch(value: string) {
    const next = new URLSearchParams(query);
    if (value.trim()) next.set("q", value.trim());
    else next.delete("q");
    clearLens();
    setManual(next.toString());
    onFilter();
  }
  return <div className="queue-workspace" data-compact={compact} data-section={section}>
    <form className="queue-search-bar" role="search" aria-label={section==="cases"?"Search case queue":"Search alert queue"}
      onSubmit={event=>{
        event.preventDefault();
        applySearch(searchDraft);
      }}>
      <label>{searchLabel}<input name="q" type="search" value={searchDraft} onChange={event=>setSearchDraft(event.target.value)} maxLength={120}
        placeholder={section==="cases" ? "Case title or exact ID" : "Alert title or exact ID"}/></label>
      <button className="primary" type="submit">{section==="cases" ? "Search cases" : "Search alerts"}</button>
      {activeSearch && <button type="button" onClick={()=>applySearch("")}>Clear search</button>}
    </form>
    <QueueResults key={queuePath} path={queuePath} base={base} section={section} board={board} status={params.get("status")}
      refresh={refresh} selected={selected} onSelect={onSelect} openGroupedCase={openGroupedCase} moveCase={moveCase} filtered={!!query}
      controls={pagination=><form className="panel filter-bar" aria-label="Queue filters" onSubmit={filter}
      onReset={() => { clearLens(); setManual(""); onFilter(); }}>
      <div className="filter-bar-head">
        {section==="alerts"&&<div className="queue-modes alert-modes" role="group" aria-label="Alert views">
          {([["All alerts",""],["Highest priority","sort=priority"],...(canSlaFilter?[["Needs a case","sla=unlinked"] as const]:[])] as const).map(([label,value])=>
            <button type="button" key={label} aria-pressed={(() => {
              const view = new URLSearchParams(query);
              view.delete("q");
              return view.toString() === value;
            })()} onClick={()=>{
              const next = new URLSearchParams(value);
              if (activeSearch) next.set("q", activeSearch);
              setManual(next.toString());
              setFiltersOpen(false);
              onFilter();
            }}>{label}</button>)}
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
        <div className="queue-view-tools">
          {pagination}
          {!board&&<button type="button" className="density-switch" aria-pressed={compact} onClick={() => setCompact(!compact)}>Compact rows</button>}
        </div>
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
    </form>} />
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

function QueueResults({ path, base, section, refresh, selected, onSelect, openGroupedCase, filtered, board, status, moveCase, controls }: {
  path: string; base: string; section: "alerts" | "cases"; refresh: number; selected?: string; filtered: boolean; board: boolean;
  status: string | null; moveCase?: BoardMove; controls:(pagination?:ReactNode)=>ReactNode;
  onSelect?: (id: string, origin: HTMLButtonElement, keyboard: boolean) => void;
  openGroupedCase?: (id: string) => void;
}) {
  const alertQueue = section === "alerts";
  const { current, error, loading, loadMore, previousPage, pageNumber } = usePage<Alert | Case>(path, refresh, true);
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
    const status = isCase ? statusLabels[item.status] : item.case_id ? "Linked to case" : "No case";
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

  if (!current) return <>{controls()}<div className="panel notice"><p role={error ? "alert" : "status"}>{error || "Loading queue…"}</p></div></>;

  const items = current.items;
  const pagination = <PageNavigation label={alertQueue ? "Alert pagination" : "Case pagination"}
    {...{current,loading,pageNumber,previousPage,loadMore}}/>;
  if (board) return <>{controls(pagination)}<CaseBoard items={items.filter((item):item is Case=>"status" in item)} queueError={error}
    {...{status,pageNumber,selected,onSelect,moveCase}}/></>;
  const stats = section === "alerts"
    ? ["critical", "high", "medium", "low"].map((level) => ({ label: level, count: items.filter((item) => item.severity === level).length }))
    : (["open", "investigating", "confirmed", "benign"] as CaseStatus[]).map((status) => ({ label: statusLabels[status], count: items.filter((item) => "status" in item && item.status === status).length }));

  return (
    <>{controls(pagination)}<section className="panel queue" aria-label={section === "alerts" ? "Alert queue" : "Case queue"}>
      <div className="queue-head">
        <div className="queue-head-title">
          <h2>{alertQueue ? "Triage queue" : "Incident workload"}</h2>
          <span className="muted">{items.length} {alertQueue ? "alerts" : "cases"} on this page</span>
        </div>
        {alertQueue ? <ul className="alert-severity-tiles" aria-label="Severity of alerts on this page">
          {stats.map(({label,count})=><li key={label} data-severity={label}>
            <span>{label}</span><strong>{count.toLocaleString()}</strong>
          </li>)}
        </ul> : <Comparison label="Status of cases on this page"
          items={stats.map(({label,count},i)=>({name:label,count,color:["var(--accent)","var(--sev-medium)","var(--sev-high)","var(--healthy)"][i]!}))}/>}
      </div>
      {(error || groupError) && <p className="inline-alert" role="alert">{groupError || error}</p>}
      {section === "alerts" && grouped && filtered && openGroupedCase && items.length > 0 && <p className="queue-notice">Clear filters to link an alert group to a case.</p>}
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
    </section></>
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
  return <section className="endpoint-observation" aria-label="Defender endpoint evidence">
    <h3>Defender endpoint evidence</h3>
    <dl className="endpoint-observation-facts">
      <div><dt>Defender alert</dt><dd>{evidence.title}</dd></div>
      <div><dt>Provider alert ID</dt><dd>{evidence.alert_id}</dd></div>
      {evidence.incident_id && <div><dt>Provider incident</dt><dd>{evidence.incident_id}</dd></div>}
      <div><dt>Provider severity</dt><dd>{evidence.severity}</dd></div>
      {evidence.status && <div><dt>Provider status</dt><dd>{evidence.status}</dd></div>}
      <div><dt>Provider updated</dt><dd>{formatDate(evidence.updated_at)}</dd></div>
    </dl>
    {!!evidence.devices?.length && <div className="endpoint-observation-group">
      <h4>Devices</h4>
      <ul className="entity-events" aria-label="Observed devices">{evidence.devices.map((device, index) => <li key={index}>
        <div className="endpoint-device-identity">
          <strong>{device.name || device.id || "Unnamed device"}</strong>
          {device.name && device.id && <span>{device.id}</span>}
        </div>
        <div className="endpoint-device-status">
          {device.platform && <span>{device.platform}</span>}
          {device.verdict && <span>{device.verdict}</span>}
        </div>
      </li>)}</ul>
    </div>}
    {!!evidence.files?.length && <div className="endpoint-observation-group">
      <h4>Files</h4>
      <ul className="entity-events" aria-label="Observed files">{evidence.files.map((file, index) => <li key={index}>
        <strong>{file.name || "File hash"}</strong>
        {file.sha256 && <code>{file.sha256}</code>}
        {file.device_id && <span>{file.device_id}</span>}
        {file.verdict && <span>{file.verdict}</span>}
      </li>)}</ul>
    </div>}
  </section>;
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

function InvestigationTabs({ active, select, children, graph = true, cases = true, sticky = false }: {
  active: InvestigationTab; select: (tab: InvestigationTab) => void; children: ReactNode;
  graph?: boolean; cases?: boolean; sticky?: boolean;
}) {
  const id = useId();
  const views = useRef<HTMLDivElement>(null);
  const tablist = useRef<HTMLDivElement>(null);
  const keys = (Object.keys(investigationTabs) as InvestigationTab[]).filter(key =>
    (graph || key !== "graph") && (cases || (key !== "notes" && key !== "response")));
  const changeView = (key: InvestigationTab) => {
    if (key === active) return;
    const top = views.current?.getBoundingClientRect().top;
    const tabs = tablist.current?.getBoundingClientRect().top;
    if (sticky && top !== undefined && tabs !== undefined && tabs - top > 1) {
      views.current?.scrollIntoView({block:"start", inline:"nearest"});
    }
    select(key);
  };
  return <div className="investigation-tabs" ref={views}>
    <div role="tablist" aria-label="Investigation views" ref={tablist}>
      {keys.map((key, index) => <button type="button" role="tab" key={key} id={id + key}
        aria-selected={active === key} tabIndex={active === key ? 0 : -1} aria-controls={id}
        onClick={() => changeView(key)} onKeyDown={event => {
          const next = event.key === "Home" ? 0 : event.key === "End" ? keys.length - 1 :
            event.key === "ArrowRight" ? (index + 1) % keys.length :
            event.key === "ArrowLeft" ? (index + keys.length - 1) % keys.length : -1;
          if (next < 0 || !keys[next]) return;
          event.preventDefault();
          changeView(keys[next]);
          document.getElementById(id + keys[next])?.focus({preventScroll:sticky});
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

type BehaviorQueueRow = Pick<BehaviorRow,"id"|"kind"|"source"|"provider"|"hour"|"entity"|"score"|"alert_id"> &
  {learning:boolean};

function behaviorHour(row: Pick<BehaviorRow,"hour">) {
  return new Date(row.hour).toISOString().slice(0, 13).replace("T", " ") + ":00 UTC";
}

function BehaviorReasons({row}: {row:BehaviorRow}) {
  const a = row.assessment;
  return <>{a.learning ? <p>Scoring starts after 5 prior events across at least 3 days.</p> :
      a.reasons.length ? a.reasons.map(reason => <div className="risk-reason" key={reason.label}>
        <strong>+{reason.points}</strong><div><b>{reason.label}</b><div>{reason.explanation}</div></div>
      </div>) : <p>No risk factors triggered for this hour.</p>}
    {a.limited && <p>Sample limited to the latest 4,096 events. Earlier history may be missing.</p>}</>;
}

function BehaviorIdentity({row}: {row:BehaviorRow}) {
  return <>
    <div className="risk-title"><h3>{row.entity}</h3><strong>{row.assessment.learning ? "Learning" : row.score + " / 100"}</strong></div>
    <small>{row.kind === "user" ? "User" : "Device"} · {row.source} · {behaviorHour(row)}</small>
    {row.provider && <small>Provider tenant · {row.provider}</small>}
  </>;
}

function BehaviorAlert({base, alert, refresh}: {base: string; alert: string; refresh: number}) {
  const {data, error} = useRecord<Page<BehaviorRow>>(base + "/behavior?alert=" + encodeURIComponent(alert), refresh);
  return <section aria-label="Behavior risk">{error ? <p role="alert">{error}</p> : !data ? <p>Loading risk…</p> :
    data.items.map(row => <div className="risk-summary" key={row.id}>
      <BehaviorIdentity row={row}/><BehaviorReasons row={row}/>
    </div>)}</section>;
}

type EntityRisk = {
  score: number; from: string; until: string; events: number; limited: boolean;
  factors: { label: string; points: number; max: number; reason: string; event?: string; alert?: string; case?: string }[];
};

function EntityRiskCard({tenant,data,error}: {tenant:string; data?:EntityRisk; error:string}) {
  if (error || !data) return <p role={error ? "alert" : "status"}>{error || "Calculating entity risk…"}</p>;
  return <section className="entity-risk" aria-label="Entity risk">
    <h3>24-hour entity risk · {data.score}/100</h3>
    <p>{formatDate(data.from)} – {formatDate(data.until)} · {data.events.toLocaleString()} events</p>
    {data.limited && <p role="status">Event evidence limited to the latest 4,096 observations.</p>}
    <p>Strongest signal in each category, using current case status and asset criticality.</p>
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

function BehaviorDetail({path, tenant, refresh}: {path:string; tenant: string; refresh:number}) {
  const {data:row,error} = useRecord<BehaviorRow>(path,refresh);
  const [view, setView] = useState("Overview");
  const [riskRequested, requestRisk] = useState(false);
  const risk = useRecord<EntityRisk>(riskRequested ? path + "/risk" : "",refresh);
  if (error || !row) return <p className="notice" role={error ? "alert" : "status"}>{error || "Loading assessment…"}</p>;
  const a = row.assessment;
  const hour = new Date(row.hour).getUTCHours();
  const max = Math.max(1, ...a.hours);
  return <article className="panel risk-detail" aria-label="Behavior assessment">
    <header className="risk-summary">
      <BehaviorIdentity row={row}/>
      {row.alert_id && <div className="risk-links">
        <a href={evidenceURL(tenant, "alert", row.alert_id)}>Investigate alert →</a>
        {row.case_id && <a href={evidenceURL(tenant, "case", row.case_id)}>View linked case →</a>}
      </div>}
    </header>
    <ModuleViews label="Assessment views" options={["Overview","Risk factors","Baseline","Evidence"]} active={view}
      change={label=>{setView(label);if(label==="Risk factors")requestRisk(true);}}/>
    {view==="Risk factors" && <EntityRiskCard tenant={tenant} data={risk.data} error={risk.error}/>}
    {view==="Overview" && <>
      <dl className="risk-stats">
        <div><dt>Events this hour</dt><dd>{a.observed}</dd></div>
        <div><dt>{row.kind === "user" ? "Failed actions" : "High severity"}</dt><dd>{a.adverse}</dd></div>
        <div><dt>Prior hourly peak</dt><dd>{a.peak}</dd></div>
      </dl>
      <section className="risk-evidence-block" aria-label="Hourly score explanation">
        <h3>Hourly score explanation</h3>
        <BehaviorReasons row={row}/>
      </section>
    </>}
    {view==="Baseline" && <section className="risk-evidence-block" aria-label="Behavior baseline"><h3>28-day baseline</h3>
    <small>{a.history} events across {a.days} active days · Previous complete UTC days</small>
    <div className="risk-chart" role="img" aria-label={"Prior event totals by UTC hour. " + a.hours.map((n,h) => h + ":00 " + n).join(", ")}>
      {a.hours.map((n,h) => <div key={h} title={h + ":00 UTC · " + n + " events"} data-current={h === hour}>
        <i style={{height: (n / max * 100) + "%"}}/>
      </div>)}
    </div>
    <div className="risk-axis"><span>00</span><span>06</span><span>12</span><span>18</span><span>23 UTC</span></div>
    <small>{a.hours[hour]} prior events at {String(hour).padStart(2,"0")}:00 UTC</small>
    </section>}
    {view==="Evidence" && <section className="risk-evidence-block" aria-label="Supporting events"><h3>Supporting events</h3>
    {!row.evidence.length && <p>No retained examples for this hour.</p>}
    {a.observed > row.evidence.length && <small>Showing {row.evidence.length} retained examples of {a.observed} events</small>}
    {row.evidence.length > 0 && <ul className="risk-event-list">{row.evidence.map(e => <li key={e.id}>
      <a className="risk-event" href={evidenceURL(tenant,"event",e.id)}>
        <span>{e.source_event_id}</span><small>{new Date(e.time).toISOString().slice(11,19)} UTC</small>
      </a>
    </li>)}</ul>}
    </section>}
  </article>;
}

function BehaviorResults({path, base, tenant, refresh}: {path:string; base:string; tenant:string; refresh:number}) {
  const page=usePage<BehaviorQueueRow>(path,refresh,true);
  const {current,error,pageNumber}=page;
  const origin=useRecordOrigin();
  const [selected,select]=useState("");
  function close() {select("");origin.restore();}
  return <div className="record-layout studio-layout behavior-inspector">
    <section className="panel risk-list" aria-label="Risk ranking">
      <div className="risk-toolbar">
        <h2>Risk ranking</h2>
        <PageNavigation label="Behavior pagination" {...page}
          previousPage={()=>{select("");page.previousPage();}} loadMore={()=>{select("");page.loadMore();}}/>
        <small>Last 24 hours · Highest hourly score first</small>
      </div>
      {error && <p role="alert">{error}</p>}
      {!current && !error && <p role="status">Loading behavior…</p>}
      {current?.items.length === 0 && <EmptyPanel icon="behavior" title="No matching activity">
        {pageNumber>1?"Select Previous to return to the preceding page.":"Try a different entity or assessment filter."}
      </EmptyPanel>}
      {current && current.items.length>0 && <ul className="risk-cards" aria-label="Behavior assessments">
        {current.items.map(row=><li key={row.id}><button className="risk-card" type="button" aria-pressed={selected===row.id}
          onClick={event=>{origin.remember(event.currentTarget);if(selected===row.id)close();else select(row.id);}}>
          <span className="risk-card-type">{row.kind==="user"?"User":"Device"} · {row.source}</span>
          <strong className="risk-card-score" data-alert={!!row.alert_id}>{row.learning?"Learning":row.score+" / 100"}</strong>
          <b className="risk-card-entity">{row.entity}</b>
          <small>{behaviorHour(row)}</small>
          <span className="risk-card-status" data-alert={!!row.alert_id}>
            {row.alert_id?"Alerted":row.learning?"Building baseline":row.score?"Watch":"Within baseline"}
          </span>
        </button></li>)}
      </ul>}
    </section>
    {selected&&<RecordPane key={selected} title="Risk investigation" back="← Risk ranking" close={close}>
      <div className="behavior-detail-scroll" role="region" aria-label="Assessment content" tabIndex={0}>
        <BehaviorDetail path={base+"/behavior/"+selected} tenant={tenant} refresh={refresh}/>
      </div>
    </RecordPane>}
  </div>;
}

function BehaviorPanel({base, tenant, refresh}: {base:string; tenant:string; refresh:number}) {
  const [kind, setKind] = useState("");
  const [state, setState] = useState("");
  const [entity, setEntity] = useState("");
  const [input, setInput] = useState("");
  const params = new URLSearchParams({view:"queue",limit:String(consolePageSize)});
  for (const [k,v] of Object.entries({kind,state,entity})) if (v) params.set(k,v);
  const path = base + "/behavior?" + params;
  return <div className="risk-workspace">
    <form className="panel risk-filters" role="search" aria-label="Filter behavior assessments" onSubmit={e=>{e.preventDefault(); setEntity(input.trim());}}>
      <label>Entity type<select value={kind} onChange={e=>setKind(e.target.value)}>
        <option value="">Users and devices</option><option value="user">Users</option><option value="device">Devices</option>
      </select></label>
      <label>Assessment<select value={state} onChange={e=>setState(e.target.value)}>
        <option value="">All assessments</option><option value="alerted">Alerted · 60+</option><option value="watch">Watch · 1–59</option><option value="learning">Learning</option>
      </select></label>
      <label>Exact user or device ID<input type="search" maxLength={256} placeholder="User or device identifier" value={input} onChange={e=>setInput(e.target.value)}/></label>
      <button className="primary" type="submit">Search</button>
      {(kind || state || input || entity) && <button type="button" onClick={()=>{setKind("");setState("");setInput("");setEntity("");}}>Reset</button>}
    </form>
    <BehaviorResults key={path} {...{path,base,tenant,refresh}}/>
  </div>;
}

function RawEvidence({path,refresh}:{path:string;refresh:number}) {
  const [open,setOpen] = useState(false);
  const {data,error} = useRecord<{raw:string}>(open ? path : "", refresh);
  return <details onToggle={event=>setOpen(event.currentTarget.open)}>
    <summary>Raw evidence</summary>
    {open && (error ? <p role="alert">{error}</p> : !data ? <p role="status">Loading raw evidence…</p> :
      data.raw ? <pre>{data.raw}</pre> : <p>No raw evidence was retained for this event.</p>)}
  </details>;
}

function AlertDetail({ path, tenant, refresh, writable, base, membership, saved, showCase, showEvent }: {
  path: string; tenant: string; refresh: number; writable: boolean; base: string; membership: Membership; saved: () => void; showCase: (id: string, initialTab?: InvestigationTab) => void; showEvent: (id: string) => void;
}) {
  const { data, error } = useRecord<Evidence>(path + "?view=summary", refresh);
  const caseAccess = membership.scopes.includes("cases:read");
  const [tab,setTab]=useConsoleView<InvestigationTab>("alert","evidence",
    caseAccess?["evidence","timeline","graph","notes","response"]:["evidence","timeline","graph"]);
  const casePath = caseAccess && data?.case_id ? base + "/cases/" + data.case_id : "";
  const destination = tab === "notes" || tab === "response" ? tab : undefined;
  const [payloadOpen, setPayloadOpen] = useState(false);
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
      <header className="alert-reader-header"><div className="alert-status"><Severity level={data.severity} />
      {caseAccess&&<span>{data.case_id?"Linked to case":"No case yet"}</span>}</div>
      <h2>{data.title}</h2>
      <div className="detail-actions">
        <a href={evidenceURL(tenant, "alert", path.slice(path.lastIndexOf("/") + 1))}>Permanent alert link</a>
        <button onClick={() => showEvent(data.event_id)}>{data.event.firewall ? "Open firewall event" : "Open source event"}</button>
        {actionError && <p role="alert">{actionError}</p>}
        {caseAccess && (data.case_id ? <button className="primary" onClick={() => showCase(data.case_id!, destination)}>{destination ? "View case " + investigationTabs[destination].toLowerCase() : "View case"}</button> :
          writable && <button className="primary" disabled={opening} onClick={openCase}>{opening ? "Opening…" : "Open case"}</button>)}
      </div>
      </header>
      <InvestigationTabs active={tab} select={setTab} cases={caseAccess}>
        <RetainedView visible={tab === "evidence"}>
          <dl className="alert-evidence-facts">
            <div><dt>Source</dt><dd>{data.source}</dd></div>
            <div><dt>Event time</dt><dd>{formatDate(data.event.time)}</dd></div>
            <div><dt>Received</dt><dd>{formatDate(data.received_at)}</dd></div>
            <div><dt>Rule version</dt><dd>{data.rule_version}</dd></div>
            <div><dt>Source event ID</dt><dd>{data.source_event_id}</dd></div>
          </dl>
        {data.behavior && <BehaviorAlert key={data.id} base={base} alert={data.id} refresh={refresh}/>}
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
        <details onToggle={event=>setPayloadOpen(event.currentTarget.open)}><summary>Normalized event</summary>{payloadOpen && <pre>{JSON.stringify(data.event, null, 2)}</pre>}</details>
        <RawEvidence path={path + "/raw"} refresh={refresh}/>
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
            <ResponseActions title="Linked case playbooks" path={casePath + "/responses"}
              membership={membership} refresh={refresh} changed={saved} />
          </RetainedView>
        </>}
        {destination && !casePath && <p className="muted">{writable ? "Open a case to record notes and manage response actions." :
          "No case linked. An analyst can open one for this alert."}</p>}
      </InvestigationTabs>
    </div>
  );
}

function EventRows({ items, selected, onSelect }: {
  items: EventRecord[]; selected?: string; onSelect: QueueRecordSelection;
}) {
  return (
    <ul className="hunt-rows">
      {items.map((item) => (
        <li key={item.id}>
          <button className="queue-row" aria-pressed={item.id === selected} onClick={event=>onSelect(item.id,event.currentTarget,event.detail===0)}>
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
  base: string; selected?: string; onSelect: QueueRecordSelection; onSearch: () => void;
}) {
  const [showQuery,toggleQuery]=useState(false);
  const [advanced,setAdvanced]=useState(false);
  const [saveHunt,setSaveHunt]=useState(false);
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
  const path = base + "/events?" + new URLSearchParams({q,source,actor,from,to,expression,view:"records",limit:String(consolePageSize)});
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
  const toolbar = (pagination?:ReactNode) => <div className="section-line event-search-header"><h2>{archive ? "Cold storage" : "Threat hunting"}</h2>
    <div className="event-search-tools">
      {!archive&&<button type="button" aria-expanded={showQuery} onClick={()=>toggleQuery(!showQuery)}>{showQuery?"Hide query":"Show query"}</button>}
      <button type="button" aria-pressed={archive} onClick={() => {setArchive(!archive);onSearch();}}>{archive ? "Return to live events" : "Event archive"}</button>
      {pagination}
    </div>
  </div>;
  return <section className="panel queue event-results" aria-label="Event search results">
    {archive ? <ArchivedEventList key={base} path={base + "/event-archive?limit=" + consolePageSize} selected={selected} onSelect={onSelect} toolbar={toolbar}/> :
      <EventSearchResults expression={expression} key={path} path={path} selected={selected} onSelect={onSelect} from={from} to={to}
        toolbar={toolbar}
        pivot={value=>{setChoice("");setConfirming(false);execute({...run,...value,period:"custom"},[...trail.slice(-9),{...run,period:"custom"}]);}}
        editor={<aside aria-label="Hunt editor" hidden={!showQuery} className="hunt-sidebar"><div className="hunt-tools hunt-library">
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
        <details className="hunt-advanced" open={advanced} onToggle={event=>setAdvanced(event.currentTarget.open)}>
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
      <details className="hunt-save" open={saveHunt} onToggle={event=>setSaveHunt(event.currentTarget.open)}><summary>Save filters as a private hunt</summary>
        <form className="hunt-tools" onSubmit={e=>{e.preventDefault();void changeCatalog(false);}}>
          <label>Hunt name<input value={name} onChange={e=>setName(e.target.value)} maxLength={80} required/></label>
          <button disabled={busy || !name.trim()}>Save hunt</button>
        </form>
        <small>Only you can use this hunt in this workspace. Relative periods move forward each time you run it.</small>
      </details>
      </aside>}>
      {(error || saved.error) && <p className="notice" role="alert">{error || saved.error}</p>}
      {notice && <p className="notice" role="status">{notice}</p>}
      <div className="hunt-summary">
        {trail.length>0 && <button type="button" onClick={()=>{setChoice("");setConfirming(false);execute(trail[trail.length-1]!,trail.slice(0,-1));}}>Back to previous hunt</button>}
        Received {formatDate(from)} – {formatDate(to)}
        {[expression && expression.split("\n").join(" ∧ "),q && "Terms · "+q,source && "Source · "+source,actor && "Actor · "+actor].filter(Boolean).map(value=><span key={value}>{value}</span>)}
      </div>
      </EventSearchResults>}
  </section>;
}

type ArchiveEntry = { id: string; source: string; source_event_id: string; received_at: string; archived_at: string };

function ArchivedEventList({ path, selected, onSelect, toolbar }: {
  path: string; selected?:string; onSelect: QueueRecordSelection; toolbar:(pagination?:ReactNode)=>ReactNode;
}) {
  const page = usePage<ArchiveEntry>(path, 0, true);
  const {current,error} = page;
  return <>
    {toolbar(<PageNavigation label="Archived event pagination" {...page}/>)}
    {error && <p className="notice" role="alert">{error}</p>}
    {!current && !error && <p className="notice" role="status">Loading archived events…</p>}
    {current && !current.items.length && <p className="notice">No archived events in this workspace.</p>}
    <ul className="hunt-rows" aria-label="Archived events">
      {current?.items.map((item) => <li key={item.id}>
        <button className="queue-row" type="button" aria-label={item.source_event_id} aria-pressed={item.id===selected}
          onClick={event=>onSelect(item.id,event.currentTarget,event.detail===0)}>
          <span className="queue-copy"><strong>{item.source_event_id}</strong><span>{item.source} · Received {formatDate(item.received_at)}</span></span>
          <span className="queue-meta"><time dateTime={item.archived_at}>Archived {formatDate(item.archived_at)}</time></span>
        </button>
      </li>)}
    </ul>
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

function EventSearchResults({ path, selected, onSelect, pivot, from, to, expression, toolbar, editor, children }: {
  from:string; to:string; expression:string;
  pivot:(value:Partial<Hunt>)=>void;
  path: string; selected?: string; onSelect: QueueRecordSelection;
  toolbar:(pagination?:ReactNode)=>ReactNode; editor:ReactNode; children:ReactNode;
}) {
  const page = usePage<EventRecord>(path, 0, true);
  const {current,error} = page;
  const [mode,setMode] = useState("Event records");
  const rows = current?.items ?? [];
  const records = mode === "Event records";
  return <>
    {toolbar(records ? <PageNavigation label="Event pagination" {...page}/> : undefined)}
    <div className="hunt-workbench">{editor}<div className="hunt-output">
    {children}
    <ModuleViews label="Search results view" options={["Event records","Timeline & fields"]} active={mode} change={setMode}/>
    {error && <p className="notice" role="alert">{error}</p>}
    {!error && !current && <p className="notice" role="status">Loading events…</p>}
    {current?.items.length === 0 && <p className="notice">No matching events.</p>}
    {rows.length > 0 && records && <>
      <dl className="event-page-tiles" aria-label="Current results page">
        <div><dt>Rows shown</dt><dd>{rows.length}</dd></div>
        <div><dt>Sources</dt><dd>{new Set(rows.map(item=>item.source)).size}</dd></div>
        <div><dt>With alerts</dt><dd>{rows.filter(item=>item.alert_id).length}</dd></div>
      </dl>
      <EventRows items={rows} selected={selected} onSelect={onSelect}/>
    </>}
    {rows.length>0 && <RetainedView visible={!records}>
      <HuntSummary path={path} expression={expression} from={from} to={to} pivot={value=>{
        setMode("Event records");
        pivot(value);
      }}/>
    </RetainedView>}
    </div></div>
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
function EvidenceMap({center, records, graph, tenant, onPivot}:{
  center:GraphNode; records:GraphNode[]; graph:GraphData; tenant:string; onPivot:(key:string)=>void;
}) {
  const [filter, setFilter] = useState<GraphKind | "">("");
  const [view, setView] = useState({x:0,y:0,zoom:100});
  const graphHelp=useId();
  const [highlight, setHighlight] = useState<string>();
  const [expanding, setExpanding] = useState(false);
  const [expanded, setExpanded] = useState<Set<string>>(() => new Set());
  const [query, setQuery] = useState("");
  const [selection, setSelection] = useState(center.key);
  const [pins, setPins] = useState(() => new Map<string, GraphPoint>());
  const [moving, setMoving] = useState<{key:string;point:GraphPoint}>();
  const nodeDrag = useRef<{key:string;id:number;x:number;y:number;origin:GraphPoint;point?:GraphPoint} | null>(null);
  const suppressClick = useRef<string | undefined>(undefined);
  const viewport = useRef<HTMLDivElement>(null);
  const drag = useRef<{id:number; x:number; y:number} | null>(null);
  const byKey = useMemo(() => new Map(graph.nodes.map(node => [node.key,node])),[graph]);
  const selected = byKey.get(selection) ?? center;
  const searchText = query.trim().toLowerCase();
  const results = searchText ? graph.nodes.filter(node =>
    [node.label, graphKinds[node.kind], node.context, node.record_id].some(
      value => value?.toLowerCase().includes(searchText))) : [];
  const connections = graph.edges.flatMap(edge => {
    const key = edge.from === selected.key ? edge.to : edge.to === selected.key ? edge.from : undefined;
    const node = key ? byKey.get(key) : undefined;
    return node ? [{node, relationship:edge.label}] : [];
  });
  const kinds = Array.from(new Set(graph.nodes.map(node => node.kind)));
  const matching = records.filter(node => !filter || node.kind === filter);
  const inner = matching.slice(0,12);
  const known = new Set([center.key,...inner.map(node=>node.key)]);
  const outer:GraphNode[] = [];
  const frontier = [...inner];
  for (let index=0; index<frontier.length && outer.length<20; index++) {
    const parent=frontier[index]!;
    if(!expanded.has(parent.key))continue;
    for (const edge of graph.edges) {
      const next=edge.from===parent.key ? edge.to : edge.to===parent.key ? edge.from : undefined;
      const node=next ? byKey.get(next) : undefined;
      if (!node || known.has(node.key) || (filter && node.kind!==filter))continue;
      known.add(node.key);
      outer.push(node);
      frontier.push(node);
      if(outer.length===20)break;
    }
  }
  const visibleNodes = [...inner,...outer];
  const topology = JSON.stringify([center.key,...visibleNodes.map(node => node.key)]);
  const layout = useMemo(() => layoutEvidenceGraph(JSON.parse(topology) as string[], graph.edges, pins),
    [topology, graph.edges, pins]);
  const positions = new Map(layout);
  if (moving) positions.set(moving.key,moving.point);
  const visiblePosition = positions.get(selected.key);

  function pin(key:string, point:GraphPoint) {
    setPins(previous => new Map(previous).set(key,point));
  }

  function unpin(key:string) {
    setPins(previous => {
      const next = new Map(previous);
      next.delete(key);
      return next;
    });
  }

  function nodeHandlers(key:string) {
    return {
      onPointerDown(event:React.PointerEvent<HTMLButtonElement>) {
        if (event.button !== 0 || !event.isPrimary) return;
        const origin = positions.get(key);
        if (!origin) return;
        suppressClick.current = undefined;
        nodeDrag.current = {key,id:event.pointerId,x:event.clientX,y:event.clientY,origin};
        event.currentTarget.setPointerCapture(event.pointerId);
      },
      onPointerMove(event:React.PointerEvent<HTMLButtonElement>) {
        const gesture = nodeDrag.current;
        const canvas = viewport.current;
        if (!gesture || gesture.id !== event.pointerId || !canvas) return;
        const dx = event.clientX-gesture.x;
        const dy = event.clientY-gesture.y;
        if (!gesture.point && Math.hypot(dx,dy)<4) return;
        const scale = view.zoom/100;
        gesture.point = constrainGraphPoint({
          x:gesture.origin.x+100*dx/(canvas.clientWidth*scale),
          y:gesture.origin.y+100*dy/(canvas.clientHeight*scale),
        });
        setMoving({key,point:gesture.point});
      },
      onPointerUp(event:React.PointerEvent<HTMLButtonElement>) {
        const gesture = nodeDrag.current;
        if (gesture?.id !== event.pointerId) return;
        if (gesture.point) {
          suppressClick.current = key;
          pin(key,gesture.point);
          setSelection(key);
        }
        nodeDrag.current = null;
        setMoving(undefined);
      },
      onLostPointerCapture() {
        nodeDrag.current = null;
        setMoving(undefined);
      },
      onClick(event:React.MouseEvent<HTMLButtonElement>) {
        if (event.detail>0 && suppressClick.current===key) {
          suppressClick.current=undefined;
          return;
        }
        activate(key);
      },
    };
  }

  useEffect(()=>{
    const element=viewport.current;
    if(!element)return;
    const wheel=(event:WheelEvent)=>{
      if ((!event.ctrlKey && !event.metaKey) || !event.deltaY) return;
      event.preventDefault();
      const bounds=element.getBoundingClientRect();
      const x=event.clientX-bounds.left-bounds.width/2;
      const y=event.clientY-bounds.top-bounds.height/2;
      const direction=event.deltaY<0 ? 1 : -1;
      setView(current=>{
        const zoom=Math.min(250,Math.max(25,current.zoom+direction*10));
        const scale=zoom/current.zoom;
        return {zoom,x:x-(x-current.x)*scale,y:y-(y-current.y)*scale};
      });
    };
    element.addEventListener("wheel",wheel,{passive:false});
    return ()=>element.removeEventListener("wheel",wheel);
  },[]);

  function fitToView() {
    const canvas = viewport.current;
    if (!canvas || !canvas.clientWidth || !canvas.clientHeight) return;
    // Allow for the node hit area and the larger center marker.
    const points = Array.from(positions, ([key,point]) => ({...point,pad:key===center.key ? 30 : 18}));
    const fitAxis = (size:number, axis:"x"|"y") => {
      const low = Math.min(...points.map(point => (point[axis]/100-.5)*size-point.pad));
      const high = Math.max(...points.map(point => (point[axis]/100-.5)*size+point.pad));
      return { midpoint:(low+high)/2, scale:(size-16)/(high-low) };
    };
    const horizontal = fitAxis(canvas.clientWidth,"x");
    const vertical = fitAxis(canvas.clientHeight,"y");
    const zoom = Math.max(25, Math.min(150, 5*Math.floor(20*Math.min(horizontal.scale,vertical.scale))));
    setView({x:-horizontal.midpoint*zoom/100,y:-vertical.midpoint*zoom/100,zoom});
  }

  function activate(key:string) {
    setSelection(key);
    if(!expanding || key===center.key)return;
    setExpanded(current=>{
      const next=new Set(current);
      if(next.has(key))next.delete(key);
      else next.add(key);
      return next;
    });
  }
  return <div className="evidence-map">
    <div className="graph-search">
      <label>Find a record<input type="search" value={query} placeholder="Search names, types, or IDs"
        onChange={event => setQuery(event.target.value)}
        onKeyDown={event => {
          if (event.nativeEvent.isComposing) return;
          if (event.key === "Escape") { event.stopPropagation(); setQuery(""); }
          if (event.key === "Enter" && results[0]) {
            event.preventDefault();
            setSelection(results[0].key);
            setQuery("");
          }
        }}/></label>
      {searchText && <div className="graph-search-results" role="region" aria-label="Graph search results">
        <small role="status">{results.length} matching records{results.length > 8 ? " · Showing the first 8" : ""}</small>
        {results.slice(0,8).map(node => <button key={node.key} type="button"
          onClick={() => { setSelection(node.key); setQuery(""); viewport.current?.focus({preventScroll:true}); }}>
          {node.label}<small>{graphKinds[node.kind]}</small>
        </button>)}
      </div>}
    </div>
    <div className="evidence-map-toolbar">
      <label>Record type<select value={filter} onChange={event=>{setFilter(event.target.value as GraphKind | "");setExpanded(new Set());}}>
        <option value="">All records</option>
        {kinds.map(kind => <option key={kind} value={kind}>{graphKinds[kind]}</option>)}
      </select></label>
      <label title="Ctrl or Command + scroll to zoom">Zoom <input type="range" min="25" max="250" step="5" value={view.zoom}
        onChange={event=>setView({...view,zoom:Number(event.target.value)})}/></label>
      <button type="button" aria-pressed={expanding} onClick={()=>setExpanding(!expanding)}>Expand connections</button>
      <button type="button" onClick={fitToView}>Fit to view</button>
      <button type="button" onClick={()=>{setSelection(center.key);setQuery("");setView({x:0,y:0,zoom:100});setFilter("");setExpanded(new Set());setExpanding(false);setPins(new Map());}}>Reset graph view</button>
    </div>
    <small id={graphHelp} className="muted">Ctrl or Command + scroll to zoom</small>
    <div className="evidence-map-layout">
    <div className="evidence-map-scroll" ref={viewport} tabIndex={0} role="region" aria-label="Graph canvas" aria-describedby={graphHelp}
      onKeyDown={event=>{
        if(event.target!==event.currentTarget)return;
        const delta:Record<string,[number,number]>={ArrowUp:[0,30],ArrowDown:[0,-30],ArrowLeft:[30,0],ArrowRight:[-30,0]};
        const direction=delta[event.key];
        if(!direction)return;
        event.preventDefault();
        setView(current=>({...current,x:current.x+direction[0],y:current.y+direction[1]}));
      }}
      onPointerDown={event=>{
        if (event.button!==0 || (event.target as HTMLElement).closest("button")) return;
        drag.current={id:event.pointerId,x:event.clientX,y:event.clientY};
        event.currentTarget.setPointerCapture(event.pointerId);
      }}
      onPointerMove={event=>{
        const start=drag.current;
        if(start?.id!==event.pointerId)return;
        const dx=event.clientX-start.x, dy=event.clientY-start.y;
        drag.current={id:start.id,x:event.clientX,y:event.clientY};
        setView(current=>({...current,x:current.x+dx,y:current.y+dy}));
      }}
      onLostPointerCapture={()=>{drag.current=null;}}>
      <div className="evidence-map-plot" style={{transform:`translate(${view.x}px,${view.y}px) scale(${view.zoom/100})`}}>
        <svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">
          {graph.edges.map((edge,index)=>{
            const from=positions.get(edge.from), to=positions.get(edge.to);
            return from && to && <line key={index} x1={from.x} y1={from.y} x2={to.x} y2={to.y}
              data-highlight={edge.from===highlight || edge.to===highlight} vectorEffect="non-scaling-stroke"/>;
          })}
        </svg>
        {[center,...visibleNodes].map(node => {
          const point = positions.get(node.key)!;
          const isCenter = node.key === center.key;
          const expandNode = expanding && !isCenter;
          return <button type="button" className={isCenter ? "evidence-map-center" : "evidence-map-node"}
            key={node.key} data-kind={node.kind} data-pinned={pins.has(node.key)} data-dragging={moving?.key===node.key}
            style={{left:point.x+"%",top:point.y+"%"}} aria-label={(expandNode ? "Expand or collapse " : "Inspect ")+graphKinds[node.kind]+" "+node.label}
            aria-pressed={expandNode ? expanded.has(node.key) : node.key===selected.key}
            onPointerEnter={()=>setHighlight(node.key)} onPointerLeave={()=>setHighlight(undefined)}
            onFocus={()=>setHighlight(node.key)} onBlur={()=>setHighlight(undefined)}
            {...nodeHandlers(node.key)}>
            {isCenter ? graphKinds[node.kind] : <><span aria-hidden="true"/><small>{node.label}</small></>}
          </button>;
        })}
      </div>
    </div>
    <aside className="graph-record-panel" aria-label="Selected graph record">
      <p className="muted">{graphKinds[selected.kind]}</p>
      <h4>{selected.label}</h4>
      {selected.context && <p>{selected.context}</p>}
      {selected.record_id && (selected.kind === "case" || selected.kind === "alert" || selected.kind === "event") &&
        <a href={evidenceURL(tenant, selected.kind, selected.record_id)}>View {selected.kind} evidence</a>}
      {selected.key !== center.key && <button type="button" onClick={()=>onPivot(selected.key)}>Center graph on record</button>}
      {(pins.has(selected.key) || visiblePosition) && <button type="button" onClick={()=>{
        if (pins.has(selected.key)) unpin(selected.key);
        else if (visiblePosition) pin(selected.key,visiblePosition);
      }}>{pins.has(selected.key) ? "Unpin record" : "Pin record"}</button>}
      <h5>Connected records</h5>
      {connections.length ? <ul>{connections.map(({node,relationship},index) => (
        <li key={index}>
          <button type="button" onClick={()=>setSelection(node.key)}>{node.label}</button>
          <small>{graphKinds[node.kind]} · {relationship}</small>
        </li>
      ))}</ul> : <p>No connected records.</p>}
    </aside>
    </div>
    <p className="evidence-map-count" role="status">{expanding ? "Select a node to show or hide its connections. " : ""}
      {inner.length+" of "+matching.length+" direct connections shown"}{outer.length ? " · "+outer.length+" additional records" : ""}.
      {matching.length>inner.length && " See the full list below."}{" "}
      Drag a node to pin it. {pins.size>0 && pins.size+" pinned in this view."}</p>
  </div>;
}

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
    <EvidenceMap key={selected.key} center={selected} graph={data} tenant={tenant}
      records={Array.from(neighbors.values(), item=>item.node)} onPivot={key=>pivot([...trail,key])}/>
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
  const { data, error } = useRecord<EventRecord>(path+"?view=summary", 0);
  const [payloadOpen,setPayloadOpen] = useState(false);
  if (error || !data) return <p className="notice" role={error ? "alert" : "status"}>{error || "Loading event…"}</p>;
  const alertID = data.alert_id;
  return <div className="detail-body event-reader">
    <header className="event-reader-header">
      <p className="muted">{data.source}</p>
      <h2>{data.source_event_id}</h2>
      {data.event.message && <p className="event-summary">{data.event.message}</p>}
      <div className="detail-actions">
        {alertID && showAlert && <button className="primary" onClick={() => showAlert(alertID)}>View alert</button>}
        <a href={evidenceURL(tenant, "event", data.id)}>Permanent event link</a>
      </div>
    </header>
    <dl className="event-detail-facts">
      <div><dt>Event time</dt><dd>{formatDate(data.event.time)}</dd></div>
      <div><dt>Received</dt><dd>{formatDate(data.received_at)}</dd></div>
      <div><dt>Event ID</dt><dd><code>{data.id}</code></dd></div>
    </dl>
    {data.archived_at && <p>Retrieved from archive · {formatDate(data.archived_at)}</p>}
    {data.event.endpoint && <DefenderEvidence evidence={data.event.endpoint} />}
    {data.event.firewall && <FirewallTraffic evidence={data.event.firewall} />}
    <section aria-label="Event payload">
      <h3>Event payload</h3>
      <details onToggle={event=>setPayloadOpen(event.currentTarget.open)}>
        <summary>Normalized event</summary>{payloadOpen && <pre>{JSON.stringify(data.event, null, 2)}</pre>}
      </details>
      <RawEvidence path={path+"?view=raw"} refresh={0}/>
    </section>
    {!data.archived_at && <InvestigationGraph path={path + "/graph"} tenant={tenant} />}
  </div>;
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
  "response.queued": "Playbook queued",
  "response.waiting": "Playbook waiting",
  "response.resumed": "Playbook resumed",
  "response.retry_scheduled": "Playbook retry scheduled",
  "response.step_retrying": "Action retry scheduled",
  "response.error_path_executed": "Playbook error path executed",
  "response.cancelled": "Playbook cancelled before execution",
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
  return <section className="case-section-content" aria-label="Case activity timeline">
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
          {detail.playbook && <span>{playbooks[detail.playbook as StepAction] ?? "Case-local sequence"}</span>}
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
        const raw = value.trim();
        let id = raw.toLowerCase();
        if (!recordID.test(id)) {
          const link = URL.canParse(raw, location.origin) ? new URL(raw, location.origin) : undefined;
          const params = link?.searchParams;
          id = params?.get("id")?.toLowerCase() ?? "";
          if (link?.origin !== location.origin || link.pathname !== "/" || link.username || link.password ||
            params?.get("tenant") !== membership.tenant || params.get("evidence") !== kind ||
            ["tenant","evidence","id"].some(key=>params.getAll(key).length!==1) || !recordID.test(id)) {
            throw new Error("Enter a valid UUID or a permanent " + kind + " link from this workspace.");
          }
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
  return <form className="notice record-editor" aria-label="Add case activity" onSubmit={submit}>
    {(canLinkEvents || canLinkAlerts) && <label>Activity type <select value={kind} disabled={busy} onChange={(event) => {
      setKind(event.target.value); setValue(""); setError(""); setStatus("");
    }}>
      <option value="note">Analyst note</option>
      {canLinkEvents && <option value="event">Link event</option>}
      {canLinkAlerts && <option value="alert">Link alert</option>}
    </select></label>}
    {kind === "note" ? <label>Activity note<textarea value={value} disabled={busy} onChange={(event) => setValue(event.target.value)}
      required maxLength={4000} rows={3} /></label> :
      <label>Evidence link or UUID<input value={value} disabled={busy} aria-invalid={!!error} onChange={(event) => {setValue(event.target.value);setError("");}}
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
  return <section className="case-section-content" aria-label="Case investigation tasks">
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
        <div className="case-task-info"><strong>{task.title}</strong><span>{task.completed ? "Completed" : "Open"} · {task.owner || "Unassigned"}</span></div>
        {writable && <div className="case-task-actions">
          <button disabled={busy || !!editing} onClick={() => void toggle(task)}>{task.completed ? "Reopen task" : "Complete task"}</button>
          <button disabled={busy || !!editing} onClick={() => setEditing(task)}>Edit task</button>
        </div>}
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
  return <section className="case-forensic" aria-label="Case forensic evidence">
    {error && <p role="alert">{error}</p>}
    {!data && !error && <p role="status">Loading forensic evidence…</p>}
    {writable && data && <CaseArtifactUpload path={path + "/artifacts"} saved={changed} />}
    {data?.items.length === 0 && <p>No forensic evidence uploaded.</p>}
    {!!data?.items.length && <ul className="forensic-files" aria-label="Forensic files">
      {data.items.map((item) => <li key={item.id}>
        <header className="forensic-file-head">
          <strong>{item.filename}</strong>
          <div className="forensic-actions">
            <a className="audit-action" aria-label={"Download " + item.filename} href={artifactDownload(path, item.id)}>Download file</a>
            <button type="button" aria-expanded={custody === item.id} aria-label={"Custody history for " + item.filename}
              onClick={() => setCustody(custody === item.id ? "" : item.id)}>{custody === item.id ? "Hide custody history" : "Custody history"}</button>
          </div>
        </header>
        <small>{item.bytes.toLocaleString()} bytes · {item.uploaded_by} · <time dateTime={item.created_at}>{formatDate(item.created_at)}</time></small>
        <code className="forensic-fingerprint">SHA-256 {item.sha256}</code>
        {item.acquisition_note && <p className="activity-note">{item.acquisition_note}</p>}
        {custody === item.id && <CaseArtifactCustody key={item.id} path={path + "/artifacts/" + item.id + "/custody"}
          refresh={custodyRefresh} reload={() => setCustodyRefresh((value) => value + 1)} />}
      </li>)}
    </ul>}
  </section>;
}

function CaseArtifactCustody({ path, refresh, reload }: { path: string; refresh: number; reload: () => void }) {
  const [before, setBefore] = useState("");
  const { data, error } = useRecord<{ items: ArtifactCustodyEntry[]; next?: string }>(
    path + (before ? "?before=" + encodeURIComponent(before) : ""), refresh);
  return <section className="forensic-custody" aria-label="Forensic chain of custody">
    <header className="forensic-file-head"><h4>Chain of custody</h4><button type="button" onClick={reload}>Refresh custody</button></header>
    {error && <p role="alert">{error}</p>}
    {!data && !error && <p role="status">Loading custody history…</p>}
    {data?.items.length === 0 && <p>No custody entries recorded.</p>}
    {!!data?.items.length && <ol>{data.items.map((entry) => <li key={entry.id}>
      <div><strong>{caseActivityLabels[entry.action]}</strong> <small>{entry.actor}</small></div>
      <time dateTime={entry.created_at}>{formatDate(entry.created_at)}</time>
    </li>)}</ol>}
    {(before || data?.next) && <div className="forensic-actions">
      {before && <button type="button" onClick={() => setBefore("")}>Latest custody entries</button>}
      {data?.next && <button type="button" onClick={() => setBefore(data.next!)}>Older custody entries</button>}
    </div>}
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
  return <form className="record-editor forensic-upload" aria-label="Upload forensic evidence" onSubmit={upload}>
    <label className="audit-file">Evidence file<input className="verification-file-input" type="file" required disabled={busy} onChange={(event) => {
      setFile(event.target.files?.[0]); setUploadID(crypto.randomUUID()); setError(""); setStatus("");
    }} /></label>
    <label>Acquisition note<textarea rows={3} maxLength={1000} disabled={busy} value={note}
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
    <ol className="incident-timeline-list" aria-label="Timeline events">{events.map(node => <li key={node.key}>
      <button aria-pressed={node.key === active.key} onClick={() => pivot([node.key])}>
        <small>{node.event_time ? formatDate(node.event_time) : "Time unavailable"} · {node.key === seed ? "Opening event" : linked.has(node.key) ? "Linked" : "Related"}</small>
        <strong>{node.label}</strong><span>{node.context}</span>
      </button>
      {node.record_id && <a className="timeline-evidence-link" target="_blank" rel="noopener noreferrer"
        href={evidenceURL(tenant,"event",node.record_id)}>Evidence ↗</a>}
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
    <ul className="entity-events case-evidence-list" aria-label="Linked evidence records">
      {data.nodes.map(node => records.has(node.key) && node.record_id && (node.kind === "event" || node.kind === "alert") &&
        <li key={node.key}>
          <a href={evidenceURL(tenant, node.kind, node.record_id)}
            aria-label={node.context ? node.label + " · " + node.context : undefined}>{node.label}</a>
          <span>{node.record_id === alertID ? "Opening alert" : graphKinds[node.kind]} · {node.context}</span>
        </li>)}
    </ul>
    {data.truncated && <p role="status">Partial list. Check the activity timeline for additional links.</p>}
  </>;
}

function CaseDetail({ initialTab, initialDisposition, path, base, refresh, writable, saved, showAlert, membership, showEvent,inboxPreview=false }: {
  initialTab?: InvestigationTab; initialDisposition?:CaseStatus; path:string;base:string;refresh:number;writable:boolean;saved:()=>void;
  membership:Membership;showAlert?:(id:string)=>void;showEvent?:(id:string)=>void;inboxPreview?:boolean;
}) {

  const [pendingDisposition, setPendingDisposition] = useState(initialDisposition);
  const [tab, setTab] = useConsoleView<InvestigationTab>("case",initialTab ?? (showEvent ? "graph" : "timeline"),
    showEvent?["evidence","timeline","graph","notes","response"]:["evidence","timeline","notes","response"]);
  useLayoutEffect(()=>{
    if (initialDisposition) setTab("response");
  },[initialDisposition]);
  const needsGraph=showEvent && (tab==="graph"||tab==="timeline"||tab==="evidence");
  const graph=useRecord<GraphData>(needsGraph?path+"/graph":"",refresh);
  const { data, error, setData } = useRecord<Case>(path, refresh);
  if (error || !data) return <p className="notice" role={error ? "alert" : "status"}>{error || "Loading case…"}</p>;
  return (
    <div className="detail-body case-reader" data-inbox-preview={inboxPreview||undefined}
      tabIndex={0} role="region" aria-label={inboxPreview?"Case preview":"Case content"}>
      <header className="detail-hero case-reader-header">
        <div className="detail-hero-top">
          <Severity level={data.severity} />
          <span className="case-stage-pill" data-stage={data.status}>{statusLabels[data.status]}</span>
          <span className="detail-id">Case {data.id.slice(0, 8)}</span>
        </div>
        <h2>{data.title}</h2>
        <p className="muted">Updated {formatDate(data.updated_at)}</p>
        <div className="detail-actions">
          {showAlert && <button type="button" className="btn-sm" onClick={() => showAlert(data.alert_id)}>View alert evidence</button>}
          {writable && !data.disposition_held && <button type="button" className="btn-sm" onClick={() => {
            // Mount the response fields before moving keyboard focus.
            flushSync(() => setTab("response"));
            const field = document.getElementById("case-status");
            field?.focus({preventScroll:true});
            field?.scrollIntoView({block:"center"});
          }}>Review disposition</button>}
          <a className="btn-sm case-permalink" href={evidenceURL(membership.tenant, "case", data.id)}>Permanent case link</a>
        </div>
      </header>
      <div className="case-triage-strip">
        <PriorityDetails priority={data.triage_priority} />
        <dl className="case-detail-tiles">
          <div><dt>Owner</dt><dd>{data.assigned_to || "Unassigned"}</dd></div>
          <div data-sla={data.sla_status}><dt>SLA</dt><dd>{slaLabels[data.sla_status]}</dd></div>
          {data.sla_deadline && <div><dt>Deadline</dt><dd><time dateTime={data.sla_deadline}>{formatDate(data.sla_deadline)}</time></dd></div>}
        </dl>
      </div>
      {data.priority_review && <p className="flag-banner">Priority review active</p>}
      {data.handoff_review && <p className="flag-banner">Handoff review active</p>}
      {data.disposition_held && <p className="flag-banner">Disposition hold active</p>}
      <InvestigationTabs active={tab} select={setTab} graph={!!showEvent} sticky>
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
          {writable && !data.disposition_held ? <CaseEditor key={data.revision} item={data} path={path} initialDisposition={pendingDisposition} saved={(updated) => { setPendingDisposition(undefined); setData(updated); saved(); }} /> : (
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
  handoff_review: "Handoff review",
};
type StepAction = keyof typeof playbooks;
type PlaybookStep = { action: StepAction | "wait" | "sub_workflow"; sub_workflow_id?:string; sub_workflow?:{title:string;steps?:PlaybookStep[]}; duration_minutes: number; delay_seconds?:number; retries?:number;
  backoff_seconds?:number; case_status?: CaseStatus; severity?: string; branch?: AutomationBranch; error_branch?: ErrorBranch };
type PlaybookCondition = Pick<PlaybookStep,"case_status"|"severity">;
type StepPreview = PlaybookStep & { matches: boolean; attempts?:number; on_error?:boolean; skip_recovery?:boolean; call_path?:number[]; error_calls?:number[]; error_branch_path?:ErrorBranch[]; child_playbook_id?:string; child_playbook_title?:string; child_playbook_path?:{id:string;title:string}[]; result?: "applied" | "rolled_back" | "conflict" | "skipped" | "not_run" | "waiting" | "waited" | "cancelled" | "retrying" };
type ResponsePreview = ResponsePlan & { effect: string; steps?: StepPreview[] };
type ResponsePlan = {
  id: string; playbook: StepAction | "sequence"; version: number; case_revision: number; duration_minutes: number; authored_playbook_id?: string;
  wait_seconds?: number;
};
type AuthoredPlaybook = { id: string; title: string; action: StepAction | "sequence"; duration_minutes: number; steps?: PlaybookStep[]; wait_seconds?:number };
type ResponseRun = ResponsePlan & {
  authored_title?: string;
  steps?: StepPreview[];
  reason: string; requester: string; reviewer?: string; state: "pending" | "queued" | "waiting" | "active" | "rejected" | "expired" | "rolled_back" | "failed" | "cancelled";
  approval_deadline: string; active_until?: string; queued_at?: string; resume_at?: string;
  failure_code?: "case_changed" | "access_changed" | "queue_timeout";
};
const responseLabels = {
  pending: "Pending approval", queued: "Queued for execution", waiting: "Waiting to resume", active: "Active",
  rejected: "Rejected", expired: "Expired", rolled_back: "Rolled back", failed: "Failed", cancelled: "Cancelled",
};

function awaitingExecution(run?:ResponseRun) {
  return run?.state==="queued" || run?.state==="waiting";
}
const responseFailures = {
  case_changed: "The case or playbook version changed before execution. Run a new preview.",
  access_changed: "The requester or reviewer lost response access before execution.",
  queue_timeout: "The execution window expired before a worker could start the playbook.",
};

function responseRunLabel(run: ResponseRun) {
  if(run.state==="waiting"&&run.steps?.some(step=>step.result==="retrying"))return "Waiting to retry";
  if(run.state==="active"&&run.steps?.some(step=>(step.on_error||step.error_calls?.length||step.branch==="error")&&step.result==="applied"))return "Active · error path applied";
  return run.state === "failed" && !run.failure_code ? "Failed · changes rolled back" : responseLabels[run.state];
}

function ResponseFailure({run}:{run:ResponseRun}) {
  if (run.state !== "failed") return null;
  return <p>{run.failure_code ? responseFailures[run.failure_code] :
    "A step conflicted with an existing response. Changes made by this run were rolled back."}</p>;
}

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
  const catalog=useRecord<AuthoredPlaybook[]>(author&&["Playbooks","Triggers"].includes(view)?base+"/playbooks":"",refresh);
  const triggers=useRecord<CaseTrigger[]>(author&&view==="Triggers"?base+"/automation/triggers":"",refresh);
  const [building,setBuilding]=useState(false);
  const [playbookID,setPlaybookID]=useState("");
  const [triggerChoice,setTriggerChoice]=useState("");
  const [manualChoice,setManualChoice]=useState("");
  const [severity,setSeverity]=useState("high");
  const [error,setError]=useState("");
  const [busy,setBusy]=useState(false);
  const selected=catalog.data?.find(b=>b.id===triggerChoice);
  const matchesOpening=selected?.steps && hasOpeningAction(selected.steps,severity);
  const occupied=triggers.data?.some(t=>t.severity===severity);
  const searchTerm=query.trim().toLowerCase();
  const playbookMatches=catalog.data?.filter(item=>item.title.toLowerCase().includes(searchTerm));
  const inspected=playbookMatches?.find(item=>item.id===playbookID);
  function closePlaybook(){setBuilding(false);setPlaybookID("");origin.restore();}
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
      <header className="soar-heading"><div><h2>Playbook library</h2><small>{playbookMatches && playbookMatches.length+" workspace playbooks"}</small></div>
        <button className="primary" aria-expanded={building} onClick={e=>{origin.remember(e.currentTarget);setPlaybookID("");setBuilding(!building);}}>{building?"Cancel builder":"New playbook"}</button></header>
      {!!catalog.data?.length&&<input type="search" aria-label="Search playbooks" placeholder="Search playbooks" value={query} onChange={e=>search(e.target.value)}/>}
      {!catalog.data && !catalog.error && <p role="status">Loading playbooks…</p>}
      {catalog.data?.length===0 && !building && <p>Build a conditional workflow or select Manual run to test a built-in response.</p>}
      {!!catalog.data?.length&&playbookMatches?.length===0&&<p>No matching playbooks.</p>}
      <div className="soar-cards">{playbookMatches?.map(item=><article key={item.id} className="soar-card">
        <header><h3>{item.title}</h3><small>{item.duration_minutes} min max</small></header>
        <ol className="soar-step-list">{(item.steps?.length?item.steps:[{action:item.action as StepAction,duration_minutes:item.duration_minutes}]).map((step,index)=>
          <li key={index}>{step.branch ? branchLabel(step.branch)+" · " : ""}{playbookStepLabel(step)}</li>)}</ol>
        <div className="soar-actions">
          <button aria-expanded={inspected?.id===item.id} onClick={e=>{
            if(inspected?.id===item.id){closePlaybook();return;}
            origin.remember(e.currentTarget);setBuilding(false);setPlaybookID(item.id);
          }}>View workflow</button>
          <button onClick={()=>{setManualChoice(item.id);setView("Manual run");}}>Test on case</button>
          {!!item.steps?.length && <button onClick={()=>{setTriggerChoice(item.id);setView("Triggers");}}>Configure trigger</button>}
        </div>
      </article>)}</div>
    </div>
    {building&&<RecordPane key="builder" title="Playbook editor" back="← Playbooks" close={closePlaybook} scrollContent>
      <PlaybookBuilder path={base+"/playbooks"} catalog={catalog.data} saved={item=>{setBuilding(false);setPlaybookID(item.id);search("");changed();}}/>
    </RecordPane>}
    {inspected&&<RecordPane key={inspected.id} title="Playbook details" back="← Playbooks" close={closePlaybook} scrollContent>
      <div className="studio-content"><h2>{inspected.title}</h2>
      <AutomationFlow waitSeconds={inspected.wait_seconds} steps={inspected.steps?.length?inspected.steps:[{action:inspected.action as StepAction,duration_minutes:inspected.duration_minutes}]}/></div>
    </RecordPane>}
    </div>}
    {view==="Triggers" && <div className="record-layout studio-layout">
      <div className="soar-trigger-layout">
      <section className="soar-card">
      <h2>Case opened</h2><p>One playbook per opening alert severity. Matching requests enter the approval queue for 15 minutes.</p>
      <div className="soar-controls">
        <label>Opening severity<select value={severity} onChange={e=>setSeverity(e.target.value)}>
          {["critical","high","medium","low"].map(s=><option key={s}>{s}</option>)}</select></label>
        <label>Triggered playbook<select value={triggerChoice} onChange={e=>{origin.remember(e.currentTarget);setTriggerChoice(e.target.value);}}>
          <option value="">Choose a workflow</option>{catalog.data?.filter(b=>b.steps?.length).map(b=><option key={b.id} value={b.id}>{b.title}</option>)}</select></label>
        <button className="primary" disabled={busy||!matchesOpening||occupied||!triggers.data}
          onClick={()=>void changeTrigger({playbook_id:triggerChoice,severity})}>Enable trigger</button>
      </div>
      {occupied ? <p>Remove the existing {severity} trigger to replace it.</p> :
        selected&&!matchesOpening && <p>No steps match an open case with {severity} severity.</p>}
      </section><section className="soar-card"><h2>Enabled triggers</h2>
      {triggers.data?.map(t=><article className="soar-trigger" key={t.id}><header><Severity level={t.severity}/><h3>{t.title}</h3>
        <button disabled={busy} onClick={()=>void changeTrigger({remove:t.id,severity:t.severity})}>Remove trigger</button></header>
        <small>Requested on behalf of {t.requester}</small></article>)}
      {triggers.data?.length===0 && <p>No automatic triggers enabled.</p>}
      </section>
      </div>
      {selected?.steps && <RecordPane key={selected.id} title="Trigger preview" back="← Trigger setup" scrollContent
        close={()=>{setTriggerChoice("");origin.restore();}}>
        <div className="studio-content"><h2>{selected.title}</h2><AutomationFlow steps={selected.steps} severity={severity} waitSeconds={selected.wait_seconds}/></div>
      </RecordPane>}
    </div>}
    {view==="Manual run" && <>
      <div className="record-layout studio-layout"><div className="soar-card"><h2>Test and request a response</h2>
      <label>Target case<select value={caseID} onChange={e=>{origin.remember(e.currentTarget);setCaseID(e.target.value);}}>
        <option value="">Choose a case</option>{cases.current?.items.map(c=><option key={c.id} value={c.id}>{c.title} · {statusLabels[c.status]} · {c.severity} · {c.id.slice(0,8)}</option>)}</select></label>
      {cases.error && <p role="alert">{cases.error}</p>}
      {cases.current?.next && <button disabled={cases.loading} onClick={cases.loadMore}>Load more cases</button>}
      </div>{caseID && <RecordPane key={caseID} title="Response preview" back="← Target cases" scrollContent close={()=>{setCaseID("");origin.restore();}}><div className="studio-content"><ResponseActions key={caseID+manualChoice} initial={manualChoice} path={base+"/cases/"+caseID+"/responses"} refresh={refresh} membership={membership} changed={changed}/></div></RecordPane>}</div>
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
  const origin=useRecordOrigin();
  const [selection,setSelection]=useState<AutomationRun>();
  const [poll, setPoll] = useState(0);
  const runs=usePage<AutomationRun>(hidden?"":base+"/automation?state="+state,refresh+poll,true);
  const {current,error}=runs;
  const listed=selection && (current?.items.find(run=>run.id===selection.id) ?? selection);
  const tracking=useRecord<ResponseRun[]>(!hidden&&listed&&awaitingExecution(listed) ? base+"/cases/"+listed.case_id+"/responses" : "",refresh+poll);
  const update=tracking.data?.find(run=>run.id===listed?.id);
  const selected=listed && update && awaitingExecution(listed) ? {...listed,...update} : listed;
  const waiting = !hidden && (awaitingExecution(selected) || (runs.pageNumber===1 && current?.items.some(awaitingExecution)));
  useEffect(() => {
    if (!waiting) return;
    const timer = window.setTimeout(() => setPoll(n=>n+1), 2000);
    return () => window.clearTimeout(timer);
  }, [waiting,poll]);
  const [busy,setBusy]=useState(false);
  const [failure,setFailure]=useState("");
  const [notice,setNotice]=useState("");
  async function decide(run:AutomationRun,action:string){
    setBusy(true);setFailure("");setNotice("");
    try{
      const result=await api<ResponseRun>(base+"/cases/"+run.case_id+"/responses/"+run.id+"/"+action,{method:"POST",body:"{}"});
      setSelection(current=>current?.id===run.id?{...run,...result}:current);
      setNotice(run.case_title+" · "+responseRunLabel(result));changed();
    }catch(err){setFailure(message(err));}finally{setBusy(false);}
  }
  if(hidden)return null;
  function close(){setSelection(undefined);origin.restore();}
  const canReview=membership.scopes.includes("response:review");
  return <>
    <PageNavigation label="Response run pages" {...runs}/>
    {(failure||error) && <p role="alert">{failure||error}</p>}
    {notice && <p role="status">{notice}</p>}
    {!current && !error && <p role="status">Loading responses…</p>}
    {current?.items.length===0 && <p>No matching requests.</p>}
    <div className="record-layout studio-layout">
    <div className="soar-cards soar-run-list">{current?.items.map(run=><article key={run.id} className="soar-card">
      <button type="button" className="soar-run-row" aria-expanded={selected?.id===run.id} onClick={event=>{
        if(selected?.id===run.id){close();return;}
        origin.remember(event.currentTarget);setSelection(run);
      }}><strong>{responseTitle(run)}</strong>
        <span className="soar-state" data-state={run.state}>{responseRunLabel(run)}</span>
        <span>{run.case_title} · {formatDate(run.created_at)}</span>
      </button>
    </article>)}</div>
    {selected&&<RecordPane key={selected.id} title="Run details" back="← Response runs" close={close} scrollContent>
      <div className="studio-content soar-run-detail">
      <h2>{responseTitle(selected)} · {responseRunLabel(selected)}</h2>
      <a className="soar-case" href={evidenceURL(membership.tenant,"case",selected.case_id)}>{selected.case_title} ↗</a>
      <dl className="soar-run-facts">
        <div><dt>Requested</dt><dd>{formatDate(selected.created_at)}</dd></div>
        <div><dt>Requester</dt><dd>{selected.requester}</dd></div>
        {selected.reviewer&&<div><dt>Reviewer</dt><dd>{selected.reviewer}</dd></div>}
        {selected.queued_at&&<div><dt>Queued</dt><dd>{formatDate(selected.queued_at)}</dd></div>}
        {selected.state==="waiting"&&selected.resume_at&&<div><dt>Resume after</dt><dd>{formatDate(selected.resume_at)}</dd></div>}
        {selected.state==="pending"&&<div><dt>Approve by</dt><dd>{formatDate(selected.approval_deadline)}</dd></div>}
        {selected.state==="active"&&selected.active_until&&<div><dt>Active until</dt><dd>{formatDate(selected.active_until)}</dd></div>}
      </dl>
      <div className="soar-reason"><strong>Request reason</strong><p>{selected.reason}</p></div>
      <ResponseFailure run={selected}/>
      <AutomationFlow steps={selected.steps ?? (selected.playbook==="sequence"?[]:[
        {action:selected.playbook,duration_minutes:selected.duration_minutes},
      ])} run={selected}/>
      {canReview && <div className="soar-actions">
        {selected.state==="pending" && selected.requester!==membership.subject && <>
          <button className="primary" disabled={busy} onClick={()=>void decide(selected,"approve")}>Approve and execute</button>
          <button disabled={busy} onClick={()=>void decide(selected,"reject")}>Reject</button></>}
        {selected.state==="active" && <button disabled={busy} onClick={()=>void decide(selected,"rollback")}>Rollback</button>}
        {selected.state==="waiting" && <button disabled={busy} onClick={()=>void decide(selected,"rollback")}>{selected.active_until?"Roll back waiting run":"Cancel waiting run"}</button>}
      </div>}
      </div>
    </RecordPane>}
    </div>
  </>;
}

function responseTitle(run: ResponseRun) {
  return run.authored_title || (run.playbook==="sequence"?"Playbook sequence":playbooks[run.playbook]);
}

const stepOutcomes = {applied:"Applied",rolled_back:"Rolled back",conflict:"Response conflict",skipped:"Skipped",not_run:"Not run",
  waiting:"Paused",waited:"Wait completed",cancelled:"Cancelled",retrying:"Retry scheduled"};

function playbookStepLabel(step:PlaybookStep) {
  if(step.action==="sub_workflow") return step.sub_workflow?.title || "Sub-workflow";
  return step.action==="wait"?"Wait":playbooks[step.action];
}

function subWorkflowPath(step: StepPreview) {
  return step.child_playbook_path?.map(entry=>entry.title).join(" → ") || step.child_playbook_title;
}

function canReusePlaybook(steps:PlaybookStep[], ancestry:string[], remaining=3):boolean {
  return steps.every(step=>{
    if(step.action!=="sub_workflow")return true;
    const id=step.sub_workflow_id;
    return remaining>0 && !!id && !ancestry.includes(id) && !!step.sub_workflow?.steps &&
      canReusePlaybook(step.sub_workflow.steps,[...ancestry,id],remaining-1);
  });
}

function matchesPlaybookCondition(step:PlaybookStep,status:CaseStatus,severity:string) {
  return (!step.case_status||step.case_status===status)&&(!step.severity||step.severity===severity);
}

function hasOpeningAction(steps:PlaybookStep[],severity:string):boolean {
  const branch=steps.find((step,index)=>step.branch && step.branch!=="merge" && step.branch!=="error" &&
    step.branch!==steps[index-1]?.branch && matchesPlaybookCondition(step,"open",severity))?.branch;
  return steps.some(step=>{
    if(step.action==="wait" || step.branch==="error") return false;
    const matches=step.branch ? step.branch===branch || (step.branch==="merge" && !!branch) :
      matchesPlaybookCondition(step,"open",severity);
    return matches && (step.action!=="sub_workflow" || hasOpeningAction(step.sub_workflow?.steps??[],severity));
  });
}

const branchLabels:Record<AutomationBranch,string> = {
  if:"If match",else:"Else",case1:"Condition 1",case2:"Condition 2",case3:"Condition 3",default:"Default",merge:"Follow-up",error:"On failure",
};
function branchLabel(branch:AutomationBranch) {
  return branchLabels[branch];
}

function conditionDescription(condition:PlaybookCondition) {
  return [condition.case_status && statusLabels[condition.case_status],condition.severity && condition.severity+" severity"].filter(Boolean).join(" and ") ||
    "Choose a case status or alert severity.";
}

function playbookRetrySchedule(step:PlaybookStep) {
  const {retries,backoff_seconds:initial}=step;
  if(!retries||retries>3||!initial||initial<1||initial>300)return undefined;
  return "Retry delays: "+Array.from({length:retries},(_,index)=>initial*2**index+" s").join(" → ");
}

function AutomationFlow({steps,severity,run,editor,waitSeconds}:{
  steps:(PlaybookStep|StepPreview)[]; severity?:string; run?:ResponseRun;
  waitSeconds?:number;
  editor?:{active:number;select:(index:number)=>void;reorder?:(from:number,to:number)=>void;inspector:ReactNode};
}){
  const [active,setActive]=useState(0);
  const switching=steps[0]?.branch==="case1";
  const condition=switching||steps[0]?.branch==="if" ? steps[0] : undefined;
  const heads=steps.filter((step,index)=>step.branch&&step.branch!=="merge"&&step.branch!=="error"&&step.branch!==steps[index-1]?.branch);
  const openingPath=condition&&severity ? heads.find(step=>matchesPlaybookCondition(step,"open",severity))?.branch : undefined;
  const recoveryHead=steps.findIndex(step=>!("matches" in step) && (step.error_branch==="if"||step.error_branch==="case1"));
  const recoverySwitch=steps[recoveryHead]?.error_branch==="case1";
  const recoveryConditions=steps.filter((step,index)=>step.error_branch&&step.error_branch!=="merge"&&
    step.error_branch!==steps[index-1]?.error_branch);
  const wait=waitSeconds??run?.wait_seconds;
  const nodes:AutomationNode[]=[
    {kind:"trigger",icon:"↳",label:"Trigger",name:severity?"Case opened":run?"Case context":"Case selected",
      detail:severity?severity+" opening alert":run?"The request is bound to case revision "+run.case_revision+".":"Start from a case or a configured opening-severity trigger."},
    {kind:"approval",icon:"✓",label:"Approval",name:"Independent review",
      detail:run?.reviewer?"Reviewed by "+run.reviewer:run?.state==="pending"?"Review due "+formatDate(run.approval_deadline):"A different analyst must approve before any changes are applied."},
    ...(wait!==undefined ? [{kind:"wait",icon:"◷",label:"Delay",name:"Wait",
      outcome:run?.state==="cancelled"?"Cancelled":run?.state==="waiting"?"Paused":undefined,
      detail:run?.state==="waiting"&&run.resume_at?"Resume after "+formatDate(run.resume_at):
        "Pause for "+wait+" seconds after approval, before applying any actions."}] : []),
    ...(condition ? [{kind:"condition",icon:"?",label:"Condition",name:switching?"Switch":"If / Else",
      detail:switching?heads.map(step=>step.branch==="default"?"Default when no condition matches":branchLabel(step.branch!)+": "+conditionDescription(step)).join(" · "):conditionDescription(condition)}] : []),
    ...steps.flatMap<AutomationNode>((step,index)=>{
      const result="result" in step ? step.result :
        run && run.playbook!=="sequence" && (run.state==="active"||run.state==="rolled_back") ? "applied" : undefined;
      const matches="matches" in step ? step.matches : step.branch==="error"?undefined:openingPath!==undefined ?
        (step.branch==="merge" || step.branch===openingPath) :
        severity ? matchesPlaybookCondition(step,"open",severity) : undefined;
      const onError=step.branch==="error" || (step as StepPreview).on_error || !!(step as StepPreview).error_calls?.length;
      const callPosition=(step as StepPreview).call_path?.join(".")??"";
      const failureOrder=onError ? steps.slice(0,index+1).filter(item=>(item.branch==="error" || (item as StepPreview).on_error || (item as StepPreview).error_calls?.length) &&
        ((item as StepPreview).call_path?.join(".")??"")===callPosition).length : 0;
      const outcome=result==="applied" && run?.state==="rolled_back" ? stepOutcomes.rolled_back :
        result ? stepOutcomes[result] : run && ["rejected","expired","failed","cancelled"].includes(run.state) ?
        "Not run" : onError ? ((step as StepPreview).skip_recovery?"Condition excluded":"Runs on failure") : matches===undefined ? undefined : matches ? (step.branch==="merge"?"After selected path":step.branch?"Selected path":"Condition matched") : "Skipped";
      const order=step.branch ? steps.slice(0,index+1).filter(item=>item.branch===step.branch).length : index+1;
      const duration=step.action==="wait"?step.delay_seconds+" s":step.duration_minutes+" min";
      const retrySchedule=playbookRetrySchedule(step);
      const retryDetails=retrySchedule ? " · "+retrySchedule : "";
      const attempts="attempts" in step && step.attempts && step.retries ?
        " · Attempt "+step.attempts+" of "+(step.retries+1) : "";
      const sub=step.action==="sub_workflow";
      const childTitle=subWorkflowPath(step as StepPreview);
      const node:AutomationNode={kind:sub?"sub-workflow":step.action==="wait"?"wait":"action",errorAction:onError,errorBranch:step.error_branch,reorderable:!onError || !!editor&&step.branch==="error",
        icon:sub?"⇥":onError?"!":step.action==="wait"?"◷":"→",label:sub&&onError?"On failure · Sub-workflow":sub?"Sub-workflow":onError?"On failure · "+failureOrder:step.branch?branchLabel(step.branch)+" · "+order:"Step "+order,
        name:playbookStepLabel(step),outcome,branch:step.branch,retrySchedule,
        detail:step.branch ? (step.branch==="error"?"Runs after an action exhausts its retries and earlier effects are rolled back":step.branch==="merge"?"Runs after the selected path succeeds":step.branch==="default"?"Runs when no condition matches":step.branch==="else"?"Runs when the condition does not match":"Runs when this condition is the first match")+" · "+duration+retryDetails+attempts :
          [step.case_status ? statusLabels[step.case_status] : "Any case status",
          step.severity ? step.severity+" severity" : "Any severity",duration].join(" · ")+retryDetails+attempts};
      if(sub) node.detail=onError?"Runs this workspace playbook on the Error path under the parent approval.":"Runs this workspace playbook under the parent approval.";
      if(childTitle) {
        node.label=(onError?"On failure · "+failureOrder+" · ":"Sub-workflow · ")+(step as StepPreview).child_playbook_title;
        node.detail=(step as StepPreview).error_calls?.length ? "Recovery call · "+childTitle+" · "+duration+retryDetails+attempts : onError ? "If "+childTitle+" fails, roll back that call before starting its Error path. If an Error action exhausts its retries, undo earlier Error actions and pass the failure to the caller. · "+duration+retryDetails+attempts :
          "From "+childTitle+" · "+duration+retryDetails+attempts;
      }
      if(onError && step.action==="wait") {
        node.detail="Pause the Error path for "+duration+(childTitle?" in "+childTitle:"")+". Resume with the following action.";
      }
      if(result==="retrying" && run?.state==="waiting" && run.resume_at) node.detail+=" · Retry after "+formatDate(run.resume_at);
      if(step.error_branch) node.label="Error "+branchLabel(step.error_branch)+
        (childTitle?" · "+childTitle:sub?" · Sub-workflow":"");
      const errorPath=(step as StepPreview).error_branch_path;
      if(errorPath && errorPath.length>1) {
        const path=errorPath.map(branch=>branch==="merge"?"Merge":branchLabel(branch)).join(" → ");
        node.label="Error "+path;
        node.detail="Error path: "+path+". "+node.detail;
      }
      if(index===recoveryHead) return [{kind:"error-condition",icon:"?",label:"Error path",name:recoverySwitch?"Error Switch":"Error If / Else",
        errorAction:true,branch:"error",detail:recoverySwitch?recoveryConditions.map(item=>item.error_branch==="default"?
          "Default when no condition matches":branchLabel(item.error_branch!)+": "+conditionDescription(item)).join(" · "):conditionDescription(step)},node];
      if(recoveryHead>=0 && step.error_branch==="merge" && steps[index-1]?.error_branch!=="merge") {
        return [{kind:"error-merge",icon:"⇣",label:"Error path",name:"Error Merge",errorAction:true,branch:"error",
          detail:"Both Error branches rejoin here. Shared actions run once after the selected branch succeeds."},node];
      }
      return step.branch==="merge" && order===1 ? [{kind:"merge",icon:"⇣",label:"Join",name:"Merge",
        detail:"Continue into shared follow-ups after the selected path succeeds."},node] : [node];
    }),
  ];
  const selectedIndex=Math.min(editor?.active ?? active,nodes.length-1);
  const selected=nodes[selectedIndex]!;
  return <section className="soar-flow" aria-label="Playbook flow">
    <div className={editor ? "soar-edit-grid" : undefined}>
      <AutomationCanvas nodes={nodes} branching={!!condition} active={selectedIndex} select={editor?.select ?? setActive} reorder={editor?.reorder}/>
      <div className="soar-node-inspector" role="region" aria-label="Node settings">
        {editor && (selected.kind==="action" || selected.kind==="sub-workflow" || selected.kind==="condition" || selected.kind==="error-condition" || selected.kind==="merge" || selected.kind==="error-merge" || selected.kind==="wait") ? editor.inspector :
          <div aria-live="polite"><strong>{selected.name}</strong><p>{selected.detail}</p></div>}
      </div>
    </div>
  </section>;
}

function PlaybookBuilder({path,catalog,saved}:{path:string;catalog?:AuthoredPlaybook[];saved:(item:AuthoredPlaybook)=>void}){
  const reusable=(catalog??[]).filter(item=>canReusePlaybook(item.steps??[],[item.id]));
  const [mode,setMode]=useState("sequence");
  const branching=mode!=="sequence";
  const switching=mode==="switch";
  const [sequence,setSequence]=useState<PlaybookStep[]>([{action:"hold_disposition",duration_minutes:15}]);
  const [binary,setBinary]=useState<PlaybookStep[]>([
    {action:"hold_disposition",duration_minutes:15,branch:"if"},
    {action:"priority_review",duration_minutes:15,branch:"else"},
  ]);
  const [switchSteps,setSwitchSteps]=useState<PlaybookStep[]>([
    {action:"hold_disposition",duration_minutes:15,branch:"case1"},
    {action:"hold_disposition",duration_minutes:15,branch:"case2"},
    {action:"hold_disposition",duration_minutes:15,branch:"default"},
  ]);
  const [conditions,setConditions]=useState<Partial<Record<AutomationBranch,PlaybookCondition>>>({
    if:{case_status:"open"},case1:{case_status:"open"},case2:{case_status:"investigating"},case3:{case_status:"confirmed"},
  });
  const branches=switching?switchSteps:binary;
  const setBranches=switching?setSwitchSteps:setBinary;
  const hasThird=switchSteps.some(step=>step.branch==="case3");
  const conditionPaths:AutomationBranch[]=switching?(hasThird?["case1","case2","case3"]:["case1","case2"]):["if"];
  const paths:AutomationBranch[]=[...conditionPaths,switching?"default":"else"];
  const steps=branching?branches:sequence;
  const [errorSteps,setErrorSteps]=useState<PlaybookStep[]>([]);
  const [errorConditions,setErrorConditions]=useState<Partial<Record<ErrorBranch,PlaybookCondition>>>({
    if:{case_status:"open"},case1:{case_status:"open"},case2:{case_status:"investigating"},case3:{case_status:"confirmed"},
  });
  const mainSteps=branching?branches.map((step,i)=>step.branch&&step.branch!==branches[i-1]?.branch?
    {...step,...conditions[step.branch]}:step):steps;
  const firstErrorCondition=errorSteps.findIndex(step=>step.error_branch==="if"||step.error_branch==="case1");
  const errorHead=firstErrorCondition<0?-1:steps.length+firstErrorCondition;
  const errorSwitch=errorSteps[firstErrorCondition]?.error_branch==="case1";
  const hasThirdErrorCondition=errorSteps.some(step=>step.error_branch==="case3");
  const errorConditionPaths:ErrorBranch[]=errorSwitch?(hasThirdErrorCondition?["case1","case2","case3"]:["case1","case2"]):["if"];
  const firstErrorMerge=errorSteps.findIndex(step=>step.error_branch==="merge");
  const errorMergeHead=firstErrorMerge<0?-1:steps.length+firstErrorMerge;
  const workflowSteps=[...mainSteps,...errorSteps.map((step,index)=>step.error_branch&&errorConditionPaths.includes(step.error_branch)&&
    step.error_branch!==errorSteps[index-1]?.error_branch?{...step,...errorConditions[step.error_branch]}:step)];
  const hasStepRoom=workflowSteps.length<16;
  const setSteps=branching?setBranches:setSequence;
  const [active,setActive]=useState(2);
  const [waitDelay,setWaitDelay]=useState<string|null>(null);
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState("");
  const [announcement,setAnnouncement]=useState("");
  const conditionNode=waitDelay===null?2:3;
  const firstAction=conditionNode+Number(branching);
  const firstShared=steps.findIndex(step=>step.branch==="merge");
  const mergeNode=firstShared<0?-1:firstShared+firstAction;
  const recoveryNode=errorHead<0?-1:errorHead+firstAction+Number(firstShared>=0);
  const errorMergeNode=errorMergeHead<0?-1:errorMergeHead+firstAction+Number(firstShared>=0)+1;
  const nodeIndex=(stepIndex:number)=>stepIndex+firstAction+Number(firstShared>=0&&stepIndex>=firstShared)+
    Number(errorHead>=0&&stepIndex>=errorHead)+Number(errorMergeHead>=0&&stepIndex>=errorMergeHead);
  const markers=[mergeNode,recoveryNode,errorMergeNode];
  const stepIndex=(node:number)=>node-firstAction-markers.filter(marker=>marker>=0&&node>marker).length;
  const index=markers.includes(active)?-1:stepIndex(active);
  const step=workflowSteps[index];
  const errorStep=step?.branch==="error"?step:undefined;
  const errorIndex=index-steps.length;
  const errorLane=active===errorMergeNode?"merge":errorStep?.error_branch;
  const errorLanesOverlap=(lane:PlaybookStep["error_branch"])=>!errorLane||!lane||errorLane==="merge"||lane==="merge"||lane===errorLane;
  const nextErrorAction=(["handoff_review","hold_disposition","priority_review"] as const)
    .find(action=>!errorSteps.some(step=>step.action===action && errorLanesOverlap(step.error_branch)));
  const mergeAction=(Object.keys(playbooks) as StepAction[]).find(action=>!errorSteps.some(step=>step.action===action));
  const thirdErrorAction=(Object.keys(playbooks) as StepAction[]).find(action=>!errorSteps.some(step=>
    step.action===action&&(!step.error_branch||step.error_branch==="merge")));
  const pathSteps=errorStep?errorSteps.filter(item=>item.error_branch===errorLane):step?.branch ? mainSteps.filter(item=>item.branch===step.branch) : mainSteps;
  const pathIndex=step ? pathSteps.indexOf(errorStep?errorSteps[errorIndex]!:step) : -1;
  const laterErrorAction=errorSteps.slice(errorIndex+1).some(item=>item.error_branch===errorLane&&item.action!=="wait");

  function reorder(from:number,to:number){
    const source=workflowSteps[from],target=workflowSteps[to];
    if (busy || !source || !target || from===to || source.branch!==target.branch || source.error_branch!==target.error_branch) return;
    const isError=source.branch==="error";
    const offset=isError?steps.length:0;
    const next=(isError?errorSteps:steps).slice();
    const [moved]=next.splice(from-offset,1);
    next.splice(to-offset,0,moved!);
    if(isError && invalidErrorWait(next)>=0){
      setAnnouncement("Place Error Wait nodes before a later action on the same path.");
      return;
    }
    (isError?setErrorSteps:setSteps)(next);
    setActive(nodeIndex(to));
    const position=next.slice(0,to-offset+1).filter(item=>item.branch===source.branch).length;
    setAnnouncement(playbookStepLabel(source)+" moved to "+(source.branch?branchLabel(source.branch)+" step ":"step ")+position+".");
  }

  const inlineWaitCount=workflowSteps.filter(item=>item.action==="wait").length;
  const actionCount=(items:PlaybookStep[])=>items.filter(item=>item.action!=="wait").length;
  const canAddInlineWait=inlineWaitCount<6&&steps.length<15&&hasStepRoom;
  const canAddErrorWait=inlineWaitCount<6&&hasStepRoom;
  function invalidErrorWait(lane:PlaybookStep[]) {
    return lane.findIndex((step,index)=>step.action==="wait" &&
      ((!step.error_branch&&index===0) || !lane[index+1] || lane[index+1]?.error_branch!==step.error_branch));
  }

  function addErrorWait(at:number,lane?:ErrorBranch) {
    if(!canAddErrorWait||busy)return;
    const next=errorSteps.slice();
    next.splice(at,0,{action:"wait",branch:"error",error_branch:lane,duration_minutes:0,delay_seconds:30});
    setErrorSteps(next);
    setActive(nodeIndex(steps.length+at));setError("");
  }

  function removeErrorStep() {
    const next=errorSteps.filter((_,i)=>i!==errorIndex);
    if(invalidErrorWait(next)>=0){setError("Remove the adjacent Error wait first.");return;}
    setErrorSteps(next);
    setActive(next.length?nodeIndex(steps.length+Math.min(errorIndex,next.length-1)):conditionNode);
    setError("");
  }

  function addErrorStep(action: PlaybookStep["action"], lane=errorLane) {
    const laneOrder=[undefined,"if","else","case1","case2","case3","default","merge"];
    const insert=errorSteps.findIndex(item=>laneOrder.indexOf(item.error_branch)>laneOrder.indexOf(lane));
    const at=insert<0?errorSteps.length:insert;
    const next=errorSteps.slice();
    next.splice(at,0,{action,branch:"error",error_branch:lane,duration_minutes:action==="sub_workflow"?0:15});
    setErrorSteps(next);
    const beforeMarker=Number(lane===undefined&&at===firstErrorCondition)+Number(lane!=="merge"&&at===firstErrorMerge);
    setActive(nodeIndex(steps.length+at)-beforeMarker);
    setError("");
  }

  function addErrorSplit(lanes: ErrorBranch[]) {
    if(!nextErrorAction)return;
    const alternate=(Object.keys(playbooks) as StepAction[]).find(action=>action!==nextErrorAction&&
      !errorSteps.some(step=>step.action===action))??nextErrorAction;
    setErrorSteps([...errorSteps,...lanes.map((lane,index):PlaybookStep=>({
      branch:"error",error_branch:lane,action:index%2?alternate:nextErrorAction,duration_minutes:15,
    }))]);
    setActive(nodeIndex(workflowSteps.length));setError("");
  }

  function addInlineWait(at:number,branch?:AutomationBranch) {
    if (!canAddInlineWait || busy) return;
    const next=steps.slice();
    next.splice(at,0,{action:"wait",duration_minutes:0,delay_seconds:30,branch});
    setSteps(next);
    setActive(at+firstAction+Number(branch==="merge"));
  }

  function addBranchAction(branch:AutomationBranch) {
    const existing=branches.filter(item=>item.branch===branch);
    if (actionCount(existing)>=2) return;
    const last=branches.map(item=>item.branch).lastIndexOf(branch);
    if(last<0)return;
    const insert=last+1;
    const available=Object.keys(playbooks).find(action=>!existing.some(step=>step.action===action)&&
      !branches.some(step=>step.branch==="merge"&&step.action===action)) as StepAction|undefined;
    if(!available){setError("All remaining actions are assigned to shared follow-ups.");return;}
    const next=branches.slice();
    next.splice(insert,0,{action:available,
      duration_minutes:15,branch});
    setBranches(next);
    setActive(insert+firstAction);
  }

  function addFollowUp() {
    const action=(Object.keys(playbooks) as StepAction[]).find(action=>!branches.some(step=>step.action===action));
    if(!action){setError("To add a shared follow-up, free an action on every path.");return;}
    setBranches([...branches,{action,duration_minutes:15,branch:"merge"}]);
    setActive(branches.length+firstAction+1);
    setError("");
  }

  function updateStep(patch:Partial<PlaybookStep>,stepIndex=index){
    setSteps(previous=>previous.map((item,i)=>i===stepIndex?{...item,...patch}:item));
    setError("");
  }

  async function create(event:FormEvent<HTMLFormElement>){
    event.preventDefault();
    if (busy) return;
    const title=new FormData(event.currentTarget).get("title");
    const waitSeconds=Number(waitDelay);
    if(waitDelay!==null&&(!Number.isInteger(waitSeconds)||waitSeconds<1||waitSeconds>3600)){
      setActive(2);setError("Set the wait from 1 to 3600 seconds.");return;
    }
    const misplaced=invalidErrorWait(errorSteps);
    if(misplaced>=0){
      setActive(nodeIndex(steps.length+misplaced));setError("Place Error Wait nodes before a later action on the same path.");return;
    }
    if(errorHead>=0&&errorConditionPaths.some(path=>!errorConditions[path]?.case_status&&!errorConditions[path]?.severity)){
      setActive(recoveryNode);setError("Choose a case status or alert severity for each Error condition.");return;
    }
    const missingChild=workflowSteps.findIndex(item=>item.action==="sub_workflow"&&!item.sub_workflow_id);
    if(missingChild>=0){setActive(nodeIndex(missingChild));setError("Choose a playbook for the Sub-workflow node.");return;}
    const invalid=workflowSteps.findIndex(item=>item.action==="sub_workflow"?false:item.action==="wait"?
      !Number.isInteger(item.delay_seconds)||!item.delay_seconds||item.delay_seconds>3600||item.delay_seconds<1:
      !Number.isInteger(item.duration_minutes)||item.duration_minutes<1||item.duration_minutes>60);
    if(invalid>=0){setActive(nodeIndex(invalid));setError("Set actions to 1–60 minutes and waits to 1–3600 seconds.");return;}
    const retryInvalid=workflowSteps.findIndex(item=>item.retries&&(!Number.isInteger(item.retries)||item.retries>3||item.retries<1||
      !Number.isInteger(item.backoff_seconds)||!item.backoff_seconds||item.backoff_seconds<1||item.backoff_seconds>300));
    if(retryInvalid>=0){setActive(nodeIndex(retryInvalid));setError("Set 1–3 retries and a first retry delay of 1–300 seconds.");return;}
    if(branching && conditionPaths.some(path=>!conditions[path]?.case_status&&!conditions[path]?.severity)){
      setActive(conditionNode);setError("Choose a case status or alert severity for each condition.");return;
    }
    setError("");setBusy(true);
    try{saved(await api<AuthoredPlaybook>(path,{method:"POST",body:JSON.stringify({title,steps:workflowSteps,wait_seconds:waitSeconds})}));}
    catch(err){setError(message(err));}finally{setBusy(false);}
  }
  const conditionSettings=(target:PlaybookCondition,update:(patch:PlaybookCondition)=>void)=><>
    <label>Case status<select value={target.case_status??""} onChange={event=>update({case_status:(event.target.value||undefined) as CaseStatus|undefined})}>
      <option value="">Any status</option>
      {Object.entries(statusLabels).map(([status,label])=><option key={status} value={status}>{label}</option>)}
    </select></label>
    <label>Alert severity<select value={target.severity??""} onChange={event=>update({severity:event.target.value||undefined})}>
      <option value="">Any severity</option>
      {["low","medium","high","critical"].map(severity=><option key={severity} value={severity}>{severity}</option>)}
    </select></label>
  </>;
  function updateErrorStep(patch:Partial<PlaybookStep>) {
    setErrorSteps(previous=>previous.map((item,i)=>i===errorIndex?{...item,...patch}:item));
    setError("");
  }
  const retrySettings=(target:PlaybookStep,update:(patch:Partial<PlaybookStep>)=>void)=><>
    <label>Retries<select value={target.retries??0} onChange={event=>{
      const count=Number(event.target.value);
      update({retries:count||undefined,backoff_seconds:count?target.backoff_seconds||5:undefined});
    }}>{[0,1,2,3].map(count=><option key={count} value={count}>{count===0?"None":count}</option>)}</select></label>
    {!!target.retries&&<>
      <label>First retry delay (seconds)<input type="number" min={1} max={300} required value={target.backoff_seconds||""}
        onChange={event=>update({backoff_seconds:Number(event.target.value)})}/></label>
      <small aria-live="polite">{playbookRetrySchedule(target)??"Enter a delay from 1 to 300 seconds."}</small>
      {target.branch==="error"&&<small>Only this action retries. If its retries run out, this recovery path rolls back before the caller handles the failure.</small>}
    </>}
  </>;

  const moveControls=pathSteps.length>1 && <div className="soar-actions" aria-label="Step order" role="group">
    <button type="button" disabled={pathIndex===0} onClick={()=>reorder(index,index-1)}>Move earlier</button>
    <button type="button" disabled={pathIndex===pathSteps.length-1} onClick={()=>reorder(index,index+1)}>Move later</button>
  </div>;
  const inspector=waitDelay!==null&&active===2 ? <fieldset className="soar-node-fields" disabled={busy}>
    <legend>Wait settings</legend>
    <label>Delay (seconds)<input name="wait-seconds" type="number" min={1} max={3600} value={waitDelay} required
      onChange={event=>{setWaitDelay(event.target.value);setError("");}}/></label>
    <small>The delay starts after approval. Case actions begin when the worker resumes the run.</small>
    <button type="button" onClick={()=>{setWaitDelay(null);setActive(2);setError("");}}>Remove wait</button>
  </fieldset> : branching&&active===conditionNode ? <div className="soar-switch-fields">
    {switching&&<small>First match wins. Default runs if no condition matches.</small>}
    {conditionPaths.map(path=><fieldset key={path} className="soar-node-fields" disabled={busy}>
      <legend>{switching?branchLabel(path):"Match condition"}</legend>
      {conditionSettings(conditions[path]??{},patch=>{
        setConditions(previous=>({...previous,[path]:{...previous[path],...patch}}));setError("");
      })}
    </fieldset>)}
    {switching&&<button type="button" disabled={busy||(!hasThird&&!hasStepRoom)} onClick={()=>{
      if(hasThird){setSwitchSteps(switchSteps.filter(step=>step.branch!=="case3"));return;}
      const action=(Object.keys(playbooks) as StepAction[]).find(action=>!switchSteps.some(step=>step.branch==="merge"&&step.action===action));
      if(!action)return;
      const insert=switchSteps.findIndex(step=>step.branch==="default");
      setSwitchSteps([...switchSteps.slice(0,insert),{action,duration_minutes:15,branch:"case3"},...switchSteps.slice(insert)]);
    }}>{hasThird?"Remove condition 3":"Add condition 3"}</button>}
  </div> : active===recoveryNode ? <fieldset className="soar-node-fields" disabled={busy}>
    <legend>{errorSwitch?"Error Switch settings":"Error match condition"}</legend>
    <small>{errorSwitch?"The first matching condition wins. Default runs when no condition matches. ":""}Conditions use the case status and severity from the approved dry run.</small>
    {errorConditionPaths.map(path=>{
      const fields=conditionSettings(errorConditions[path]??{},patch=>{
        setErrorConditions(previous=>({...previous,[path]:{...previous[path],...patch}}));setError("");
      });
      return errorSwitch?<fieldset key={path} className="soar-node-fields"><legend>{branchLabel(path)}</legend>{fields}</fieldset>:fields;
    })}
    {errorSwitch&&<button type="button" disabled={!hasThirdErrorCondition&&(!hasStepRoom||!thirdErrorAction)} onClick={()=>{
      if(hasThirdErrorCondition){setErrorSteps(errorSteps.filter(item=>item.error_branch!=="case3"));setError("");return;}
      if(thirdErrorAction){addErrorStep(thirdErrorAction,"case3");setActive(recoveryNode);}
    }}>{hasThirdErrorCondition?"Remove Error condition 3":"Add Error condition 3"}</button>}
    <button type="button" onClick={()=>{
      setErrorSteps(errorSteps.filter(item=>!item.error_branch));setActive(conditionNode);setError("");
    }}>{errorSwitch?"Remove Error Switch":"Remove Error If / Else"}</button>
  </fieldset> : active===errorMergeNode ? <fieldset className="soar-node-fields" disabled={busy}>
    <legend>Error Merge</legend>
    <small>Shared follow-ups run once after the selected Error branch succeeds, under the same approval.</small>
    <button type="button" disabled={!canAddErrorWait} onClick={()=>addErrorWait(firstErrorMerge,"merge")}>Add wait after Error Merge</button>
    <button type="button" onClick={()=>{
      setErrorSteps(errorSteps.filter(item=>item.error_branch!=="merge"));setActive(recoveryNode);setError("");
    }}>Remove Error Merge</button>
  </fieldset> : active===mergeNode ? <div>
    <strong>Merge</strong><p>Shared follow-ups run once after the selected branch succeeds.</p>
    <button type="button" disabled={busy||!canAddInlineWait} onClick={()=>addInlineWait(firstShared,"merge")}>Add wait after Merge</button>
    <button type="button" disabled={busy} onClick={()=>{setBranches(branches.filter(item=>item.branch!=="merge"));setActive(conditionNode);}}>Remove merge</button>
  </div> : step?.action==="wait" ? <fieldset className="soar-node-fields" disabled={busy}>
    <legend>{errorStep?"Error Wait settings":"Inline wait settings"}</legend>
    <label>Delay (seconds)<input type="number" min={1} max={3600} required value={step.delay_seconds||""}
      onChange={event=>(errorStep?updateErrorStep:updateStep)({delay_seconds:Number(event.target.value)})}/></label>
    {moveControls}
    <button type="button" onClick={()=>{
      if(errorStep){removeErrorStep();return;}
      setSteps(steps.filter((_,i)=>i!==index));setActive(conditionNode);
    }}>Remove wait</button>
  </fieldset> : errorStep ? <fieldset className="soar-node-fields" disabled={busy}>
    <legend>{errorLane?"Error "+branchLabel(errorLane):"Error action"} · {actionCount(pathSteps.slice(0,pathIndex+1))} of {actionCount(pathSteps)}</legend>
    <small>Error actions run in order after this playbook rolls back. When retries are exhausted, earlier Error actions roll back before the caller handles the failure.</small>
    <label>Error path action<select value={errorStep.action} onChange={event=>{
      const action=event.target.value as StepAction|"sub_workflow";
      updateErrorStep(action==="sub_workflow"?
        {action,duration_minutes:0,retries:undefined,backoff_seconds:undefined}:
        {action,duration_minutes:errorStep.duration_minutes||15,sub_workflow_id:undefined});
    }}>
      {Object.entries(playbooks).map(([id,title])=><option key={id} value={id}
        disabled={id!==errorStep.action&&errorSteps.some(item=>item.action===id&&
          errorLanesOverlap(item.error_branch))}>{title}</option>)}
      <option value="sub_workflow" disabled={!reusable.length}>Sub-workflow</option>
    </select></label>
    {errorStep.action==="sub_workflow"?<>
      <label>Reusable playbook<select required value={errorStep.sub_workflow_id??""}
        onChange={event=>updateErrorStep({sub_workflow_id:event.target.value||undefined})}>
        <option value="">Choose a playbook</option>
        {reusable.map(item=><option key={item.id} value={item.id}
          disabled={item.id!==errorStep.sub_workflow_id&&errorSteps.some(other=>other.sub_workflow_id===item.id&&
            errorLanesOverlap(other.error_branch))}>{item.title}</option>)}
      </select></label>
      <small>The called playbook uses the parent approval. If its own recovery fails, this Error path rolls back and passes the failure to its caller.</small>
    </>:<>
      <label>Error action duration (minutes)<input type="number" min={1} max={60} required value={errorStep.duration_minutes||""}
        onChange={event=>updateErrorStep({duration_minutes:Number(event.target.value)})}/></label>
      {retrySettings(errorStep,updateErrorStep)}
    </>}
    {moveControls}
    <div className="soar-actions">
      {errorLane&&errorLane!=="merge"&&<button type="button" disabled={!canAddErrorWait}
        onClick={()=>addErrorWait(errorIndex,errorLane)}>Add wait before this Error action</button>}
      <button type="button" disabled={!canAddErrorWait||!laterErrorAction}
        onClick={()=>addErrorWait(errorIndex+1,errorLane)}>Add Error wait</button>
      <button type="button" disabled={!!errorLane&&actionCount(pathSteps)===1} onClick={removeErrorStep}>{errorSteps.length>1?"Remove error action":"Remove error path"}</button>
    </div>
  </fieldset> : step && <fieldset className="soar-node-fields" disabled={busy}>
    <legend>{step.branch?branchLabel(step.branch)+" · Action "+(pathIndex+1):"Step "+(index+1)}</legend>
    <label>Defensive action<select value={step.action} onChange={event=>{
      const action=event.target.value as StepAction|"sub_workflow";
      if(action==="sub_workflow") {
        updateStep({action,duration_minutes:0,retries:undefined,backoff_seconds:undefined});
      } else {
        updateStep({action,duration_minutes:step.duration_minutes||15,sub_workflow_id:undefined});
      }
    }}>
      {Object.entries(playbooks).map(([id,title])=><option key={id} value={id}
        disabled={id!==step.action&&branches.some(item=>branching&&item.action===id&&
          (item.branch===step.branch||item.branch==="merge"||step.branch==="merge"))}>{title}</option>)}
      <option value="sub_workflow" disabled={!reusable.length}>Sub-workflow</option>
    </select></label>
    {step.action==="sub_workflow"?<>
      <label>Reusable playbook<select required value={step.sub_workflow_id??""}
        onChange={event=>updateStep({sub_workflow_id:event.target.value||undefined})}>
        <option value="">Choose a playbook</option>
        {reusable.map(item=><option key={item.id} value={item.id}>{item.title}</option>)}
      </select></label>
      <small>The parent’s independent approval covers the full chain. Actions from each playbook appear in the dry run.</small>
    </>:<>
    <label>Action duration (minutes)<input type="number" min={1} max={60} required value={step.duration_minutes||""}
      onChange={event=>updateStep({duration_minutes:Number(event.target.value)})}/></label>
    {retrySettings(step,updateStep)}
    </>}
    {!branching&&conditionSettings(step,updateStep)}
    {moveControls}
    <div className="soar-actions">
      <button type="button" disabled={!canAddInlineWait} onClick={()=>addInlineWait(index+1,step.branch)}>Add wait after this action</button>
      {step.branch&&actionCount(pathSteps)>1&&<button type="button" onClick={()=>{
        setBranches(branches.filter((_,i)=>i!==index));setActive(conditionNode);
      }}>Remove action</button>}
    </div>
  </fieldset>;
  return <form className="soar-builder" aria-label="New playbook" onSubmit={create}>
    <div className="soar-editor-layout">
      <label>Playbook name<input name="title" required maxLength={100} disabled={busy}/></label>
      <label>Workflow type<select value={mode} disabled={busy} onChange={event=>{
        setMode(event.target.value);setActive(conditionNode);setError("");setAnnouncement("");
      }}><option value="sequence">Sequence</option><option value="branch">If / Else</option><option value="switch">Switch</option></select></label>
      <AutomationFlow steps={workflowSteps.map(step=>{
        const child=reusable.find(item=>item.id===step.sub_workflow_id);
        return child?{...step,sub_workflow:{title:child.title}}:step;
      })} waitSeconds={waitDelay===null?undefined:Number(waitDelay)} editor={{active,select:setActive,
        reorder:workflowSteps.length>1&&!busy?(from,to)=>reorder(stepIndex(from),stepIndex(to)):undefined,inspector}}/>
      <span role="status" className="soar-order-status">{announcement}</span>
      <div className="editor-actions">
        {waitDelay===null&&<button type="button" disabled={busy} onClick={()=>{setWaitDelay("30");setActive(2);}}>Add wait</button>}
        {!!reusable.length&&<button type="button" disabled={busy||!hasStepRoom||!step||!!errorStep||actionCount(pathSteps)>=2} onClick={()=>{
          if(!step)return;
          const last=steps.map(item=>item.branch).lastIndexOf(step.branch);
          const next=steps.slice();
          next.splice(last+1,0,{action:"sub_workflow",duration_minutes:0,branch:step.branch});
          setSteps(next);
          setActive(last+1+firstAction+Number(step.branch==="merge"));
        }}>Add sub-workflow</button>}
        <button type="button" disabled={busy||!hasStepRoom||!nextErrorAction}
          onClick={()=>{if(nextErrorAction)addErrorStep(nextErrorAction);}}>{errorLane==="merge"?"Add Error follow-up action":errorLane?"Add Error "+branchLabel(errorLane)+" action":errorSteps.length?"Add error action":"Add error path"}</button>
        {!!reusable.length&&<button type="button" disabled={busy||!hasStepRoom}
          onClick={()=>addErrorStep("sub_workflow")}>Add Error sub-workflow</button>}
        {errorHead<0&&<>
          <button type="button" disabled={busy||workflowSteps.length>14||!nextErrorAction}
            onClick={()=>addErrorSplit(["if","else"])}>Add Error If / Else</button>
          <button type="button" disabled={busy||workflowSteps.length>13||!nextErrorAction}
            onClick={()=>addErrorSplit(["case1","case2","default"])}>Add Error Switch</button>
        </>}
        {errorHead>=0&&errorMergeHead<0&&<button type="button" disabled={busy||!hasStepRoom||(!mergeAction&&!reusable.length)} onClick={()=>{
          addErrorStep(mergeAction??"sub_workflow","merge");
          setActive(nodeIndex(workflowSteps.length));
        }}>Add Error Merge</button>}
        {branching && paths.map(branch=><button key={branch} type="button"
          disabled={busy||!hasStepRoom||actionCount(branches.filter(step=>step.branch===branch))>=2}
          onClick={()=>addBranchAction(branch)}>Add {branch==="if"?"If":branchLabel(branch)} action</button>)}
        {branching && <button type="button" disabled={busy||!hasStepRoom||actionCount(branches.filter(step=>step.branch==="merge"))>=2}
          onClick={addFollowUp}>{mergeNode<0?"Add merge":"Add follow-up action"}</button>}
        {!branching && (actionCount(steps)<2 ? <button type="button" disabled={busy||!hasStepRoom} onClick={()=>{
          setSteps([...steps,{action:steps.some(item=>item.action==="hold_disposition")?"priority_review":"hold_disposition",duration_minutes:15}]);
          setActive(firstAction+steps.length);
        }}>Add step</button> : <button type="button" disabled={busy} onClick={()=>{
          const last=steps.map(item=>item.action!=="wait").lastIndexOf(true);
          setSteps(steps.filter((_,i)=>i!==last));setActive(firstAction);
        }}>Remove last step</button>)}
        <button className="primary" disabled={busy} type="submit">Save playbook</button>
      </div>
      {error && <p role="alert">{error}</p>}
    </div>
  </form>;
}

function ResponseActions({ initial, title, path, refresh, membership, changed }: {
  initial?:string; title?:string; path: string; refresh: number; membership: Membership; changed: () => void;
}) {
  const { data, error } = useRecord<ResponseRun[]>(path, refresh);
  useEffect(() => {
    if (!data?.some(awaitingExecution)) return;
    const timer = window.setTimeout(changed, 2000);
    return () => window.clearTimeout(timer);
  }, [data, changed]);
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
  const ready = Boolean(authored || Object.hasOwn(playbooks, choice));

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
    <div className="response-actions">
      {(title || canRequest) && <header className="response-heading">
        {title && <h3>{title}</h3>}
        {canRequest && <button type="button" aria-expanded={authoring} disabled={busy} onClick={() => setAuthoring(!authoring)}>New playbook</button>}
      </header>}
      {canRequest && <>
        {authoring && <PlaybookBuilder path={catalogPath} catalog={catalog.data} saved={item=>{
          catalog.setData(items=>[...(items??[]),item]);refreshCatalog(n=>n+1);
          setChoice(item.id);setAuthoring(false);setPreview(undefined);
        }}/>}
        {catalog.error && <p role="alert">{catalog.error}</p>}
        <form className="response-config" onSubmit={dryRun} onChange={() => setPreview(undefined)}>
          <label>Playbook
          <select id="response-playbook" name="playbook" value={choice} disabled={busy} onChange={(event) => setChoice(event.target.value)}>
            <optgroup label="Built in">
              {Object.entries(playbooks).map(([id, title]) => <option key={id} value={id}>{title}</option>)}
            </optgroup>
            {!!catalog.data?.length && <optgroup label="Workspace playbooks">
              {catalog.data.map((item) => <option key={item.id} value={item.id}>{item.title}</option>)}
            </optgroup>}
          </select></label>
          {authored ? <p>{authored.steps?.length ? authored.steps.length + " steps" : playbooks[authored.action as StepAction] + " · " + authored.duration_minutes + " min"}</p> : <>
            <label>Duration
            <select id="response-duration" name="duration" defaultValue="15" disabled={busy}>
              {[1, 5, 15, 30, 60].map((minutes) => <option key={minutes} value={minutes}>{minutes} min</option>)}
            </select></label>
          </>}
          <button disabled={busy || !ready} type="submit">Dry run</button>
        </form>
      </>}
      {preview && (
        <form className="response-preview" onSubmit={request}>
          <div className="response-preview-summary" role="status">
            <p>{preview.effect}</p>
            <p className="muted">Maximum duration {preview.duration_minutes} min · Case revision {preview.case_revision}</p>
          </div>
          <AutomationFlow waitSeconds={preview.wait_seconds} steps={preview.steps ?? (preview.playbook==="sequence"?[]:[
            {action:preview.playbook,duration_minutes:preview.duration_minutes},
          ])}/>
          <label>Response reason
            <textarea name="reason" rows={2} required maxLength={500} disabled={busy} />
          </label>
          <button className="primary" disabled={busy || (preview.steps !== undefined && !preview.steps.some((step) => step.matches&&step.action!=="wait"&&!step.on_error&&!step.error_calls?.length&&step.branch!=="error"))} type="submit">Request approval</button>
        </form>
      )}
      {(actionError || error) && <p role="alert">{actionError || error}</p>}
      {!data && !error && <p role="status">Loading response history…</p>}
      {data?.length === 0 && <p>No response requests.</p>}
      {data?.map((run) => (
        <article className="response-run" key={run.id}>
          <strong>{run.authored_title || (run.playbook === "sequence" ? "Playbook sequence" : playbooks[run.playbook])} · {responseRunLabel(run)}</strong>
          {run.steps ? <PlaybookSteps steps={run.steps} /> : run.authored_title && run.playbook !== "sequence" && <p>Defensive action: {playbooks[run.playbook]}</p>}
          <ResponseFailure run={run}/>
          <p>{run.reason}</p>
          <p className="muted">Requested by {run.requester} · {run.duration_minutes} min</p>
          {run.state === "pending" && <p className="muted">Approve by {formatDate(run.approval_deadline)}</p>}
          {run.state === "waiting" && run.resume_at && <p className="muted">Resume after {formatDate(run.resume_at)}</p>}
          {run.state === "active" && run.active_until && <p className="muted">Active until {formatDate(run.active_until)}</p>}
          {canReview && run.state === "pending" && run.requester !== membership.subject && (
            <div className="response-buttons">
              <button disabled={busy} onClick={() => void send(path + "/" + run.id + "/approve", {}, changed)}>Approve and execute</button>
              <button disabled={busy} onClick={() => void send(path + "/" + run.id + "/reject", {}, changed)}>Reject</button>
            </div>
          )}
          {canReview && run.state === "active" &&
            <button disabled={busy} onClick={() => void send(path + "/" + run.id + "/rollback", {}, changed)}>Rollback</button>}
          {canReview && run.state === "waiting" &&
            <button disabled={busy} onClick={() => void send(path + "/" + run.id + "/rollback", {}, changed)}>{run.active_until?"Roll back waiting run":"Cancel waiting run"}</button>}
        </article>
      ))}
    </div>
  );
}

function PlaybookSteps({ steps }: { steps: StepPreview[] }) {
  return <ol aria-label="Playbook step preview">
    {steps.map((step,index) => <li key={index}>
      <strong>{playbookStepLabel(step)}</strong> · {step.action==="wait"?step.delay_seconds+" s":step.duration_minutes+" min"} · {step.result ? stepOutcomes[step.result] : step.on_error || step.error_calls?.length || step.branch==="error" ? "Runs on failure" : step.matches ? "Condition matched" : "Skipped"}
      {step.child_playbook_title && <div className="muted">{step.on_error||step.error_calls?.length?"On failure":"Sub-workflow"} · {subWorkflowPath(step)}</div>}
      {(step.case_status || step.severity) && <div className="muted">
        {[step.case_status && statusLabels[step.case_status], step.severity && step.severity + " severity"].filter(Boolean).join(" and ")}
      </div>}
    </li>)}
  </ol>;
}

function CaseEditor({ item, path, saved, initialDisposition }: { item: Case; path: string; saved: (item: Case) => void; initialDisposition?:CaseStatus }) {
  const [status, setStatus] = useState(initialDisposition ?? item.status);
  const [note, setNote] = useState(item.note);
  const [includeReport, setIncludeReport] = useState(false);
  const [closure, setClosure] = useState<CaseClosureFields>({ findings: "", actions_taken: "", impact: "", root_cause: "", follow_up: "" });
  const resolved = status === "confirmed" || status === "benign";
  const unchanged = status === item.status && note === item.note && !(resolved && includeReport);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (saving || unchanged) return;
    setSaving(true);
    setError("");
    try {
      const updated = await api<Case>(path, { method: "PATCH", body: JSON.stringify({ status, note, revision: item.revision,
        closure_report: resolved && includeReport ? closure : undefined }) });
      saved(updated);
    } catch (failure) {
      setError(message(failure));
    } finally {
      setSaving(false);
    }
  }

  return (
    <form className="disposition-editor" aria-label="Case disposition" onSubmit={submit}>
      <h3>Case disposition</h3>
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
      <button type="submit" className="primary" disabled={saving || unchanged}>{saving ? "Saving…" : "Save disposition"}</button>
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

function TenablePanel({base,manage,refresh,standalone=false}:{base:string;manage:boolean;refresh:number;standalone?:boolean}){
  const [after,page]=useState("");
  const [version,bump]=useState(0);
  const [choice,choose]=useState<PendingAsset>();
  const [notice,announce]=useState("");
  const origin=useRecordOrigin();
  useEffect(()=>{
    const timer=setInterval(()=>{if(!document.hidden)bump(n=>n+1);},30000);
    return ()=>clearInterval(timer);
  },[]);
  const result=useRecord<TenableStatus>(base+"/tenable?after="+after,version+refresh);
  const data=result.data;
  const job=data?.schedule;
  const when=(v:string)=>v?formatDate(v):"—";
  function finishMatch(saved:boolean){
    choose(undefined);origin.restore();
    if(saved){announce(job?.minutes?"Asset linked. Follow-up sync requested.":"Asset linked. Run Tenable sync to import findings.");page("");bump(n=>n+1);}
  }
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
      {choice&&!standalone?<TenableMatch base={base} source={choice} close={finishMatch}/>:<div className={standalone?"record-layout connection-list":undefined}>
      <div className={standalone?"connector-unmatched":undefined}>
      {!data.items.length&&<p>{after?"End of list.":"No assets awaiting review."}</p>}
      {data.items.slice(0,20).map(a=><div className="resource-head" key={a.external_id}>
        <div><strong>{a.fqdn||"No hostname reported"}</strong><br/><code>{a.external_id}</code></div>
        {manage&&<button aria-pressed={choice?.external_id===a.external_id} onClick={e=>{
          origin.remember(e.currentTarget);choose(choice?.external_id===a.external_id?undefined:a);announce("");
        }}>Resolve asset</button>}
      </div>)}
      {after&&<button onClick={()=>page("")}>First page</button>}
      {data.items.length>20&&<button onClick={()=>page(data.items[19]!.external_id)}>Next page</button>}
      </div>
      {standalone&&choice&&<RecordPane key={choice.external_id} title="Resolve Tenable asset" back="← Unmatched assets" scrollContent close={()=>finishMatch(false)}>
        <div className="connector-reader"><TenableMatch base={base} source={choice} close={finishMatch}/></div>
      </RecordPane>}
      </div>}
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

function FindingWorkspace({base,refresh,writable,openAsset,manage,remediation,navigateRemediation}:{
  manage:boolean;base:string;refresh:number;writable:boolean;openAsset:(id:string)=>void;
  remediation?:string;navigateRemediation:(destination?:string)=>void;
}) {
  const origin=useRecordOrigin();
  const [selected,setSelected]=useState(remediation && remediation!=="new" ? remediation : "");
  const [historyID,showHistory]=useState("");
  function select(id:string,trigger:HTMLElement){
    origin.remember(trigger);
    if(selected===id){setSelected("");origin.restore();}else setSelected(id);
  }
  const [state,filter]=useState("");
  const [query,search]=useState("");
  const [input,setInput]=useState("");
  const [version,update]=useState(0);
  const path=base+"/findings";
  const request=path+"?"+new URLSearchParams({state,q:query,limit:String(consolePageSize)});
  if (remediation) return <FindingRemediation key={remediation} base={base} target={remediation}
    refresh={refresh} writable={writable} cancel={()=>navigateRemediation()} done={id=>{
      setSelected(id);
      showHistory(remediation==="new" ? "" : id);
      update(v=>v+1);
      navigateRemediation();
    }}/>;
  return <div className="finding-space record-layout">
    <section className="panel notice finding-queue" aria-label="Findings queue">
      <div className="resource-head"><h2>Remediation queue</h2><button onClick={e=>select("tenable",e.currentTarget)}>Tenable sync</button>
        {writable && <button className="primary" onClick={e=>{origin.remember(e.currentTarget);navigateRemediation("new");}}>Add finding</button>}</div>
      <form className="finding-tools" role="search" aria-label="Search remediation queue" onSubmit={e=>{e.preventDefault();search(input.trim());}}>
        <label>Search findings<input type="search" placeholder="Asset, owner or reference" maxLength={200} value={input} onChange={e=>setInput(e.target.value)}/></label>
        <label>Queue filter<select value={state} onChange={e=>filter(e.target.value)}>
          <option value="">Active findings</option><option value="overdue">Overdue</option>
          {Object.entries(findingLabels).map(([k,v])=><option key={k} value={k}>{v}</option>)}
          <option value="all">All findings</option></select></label>
        <button>Search</button>
        {(query||state||input) && <button type="button" onClick={()=>{filter("");search("");setInput("");}}>Reset</button>}
      </form>
      <FindingQueuePage key={request} path={request} refresh={refresh+version} state={state} filtered={!!(state||query)}
        selected={selected} select={select} filter={value=>{filter(value);setSelected("");}}/>
    </section>
    {selected&&<RecordPane key={selected} title="Vulnerability workspace" back="← Findings queue"
      close={()=>{setSelected("");origin.restore();}}>
    {selected==="tenable"?<TenablePanel base={base} manage={manage} refresh={refresh}/> :
      <FindingReview base={base} id={selected} writable={writable} openAsset={openAsset} edit={()=>navigateRemediation(selected)}
        startInHistory={historyID===selected} refresh={refresh+version}/>}
    </RecordPane>}
  </div>;
}

function FindingQueuePage({path,refresh,state,filtered,selected,select,filter}:{
  path:string;refresh:number;state:string;filtered:boolean;selected:string;
  select:(id:string,trigger:HTMLElement)=>void;filter:(state:string)=>void;
}) {
  const page=usePage<Finding,FindingQueue>(path,refresh,true);
  const {current:data,error,pageNumber}=page;
  return <>
    <div className="finding-queue-toolbar">
      <div className="queue-modes finding-views" role="group" aria-label="Remediation views">
        {([["","Active"],["overdue","Past due"],["verified","Verified"],["all","All findings"]] as const).map(([key,label])=>
          <button key={key} type="button" aria-pressed={state===key} onClick={()=>filter(key)}>{label}</button>)}
      </div>
      <PageNavigation label="Finding pagination" {...page}/>
    </div>
    {error && <p role="alert">{error}</p>}
    {!data && !error && <p role="status">Loading findings…</p>}
    {data && <>
        {data.unmatched>0 && <p role="status">Tenable · {data.unmatched} unmatched assets. <button onClick={e=>select("tenable",e.currentTarget)}>Review unmatched assets</button></p>}
        <dl className="finding-metrics" aria-label="Findings matching current filters">
          <div><dt>Matching</dt><dd>{data.total.toLocaleString()}</dd></div>
          <div data-risk="high"><dt>Active risk ≥ 80</dt><dd>{data.urgent.toLocaleString()}</dd></div>
          <div data-risk="overdue"><dt>Overdue</dt><dd>{data.overdue.toLocaleString()}</dd></div>
        </dl>
        {!data.items.length && <p>{pageNumber>1?"No findings on this page. Select Previous to go back.":
          filtered?"No findings match these filters.":"No active findings. Verified records are available in the queue filter."}</p>}
        {data.items.length>0 && <div className="finding-rows" role="group" aria-label="Findings on this page">
        {data.items.map(f=><button key={f.id} className="finding-row" aria-pressed={selected===f.id} onClick={e=>select(f.id,e.currentTarget)}>
          <span className="finding-score" data-urgent={f.risk>=80}><b>{f.risk}</b><meter min="0" low={50} high={80} optimum={0} max="100" value={f.risk} aria-label="Risk"/></span>
          <span><b>{f.title}</b><small>{f.reference} · {f.hostname} · {f.component}</small></span>
          <span>{f.owner}<small>{findingLabels[f.state]}</small></span>
          <span data-urgent={f.overdue}>{f.overdue?"Overdue":f.state==="verified"?"Verified":"Due"}<small>{f.state==="verified"?formatDate(f.updated_at):f.due}</small></span>
        </button>)}
        </div>}
      </>}
  </>;
}

function FindingRemediation({base,target,refresh,writable,cancel,done}:{
  base:string;target:string;refresh:number;writable:boolean;cancel:()=>void;done:(id:string)=>void;
}) {
  const creating=target==="new";
  const {data:f,error}=useRecord<Omit<Finding,"history">>(writable && !creating ? base+"/findings/"+target+"?view=summary" : "",refresh);
  const heading=useRef<HTMLHeadingElement>(null);
  useLayoutEffect(()=>{heading.current?.focus();},[]);
  return <section className="finding-space finding-remediation" aria-labelledby="remediation-heading">
    <div className="panel notice remediation-heading">
      {(!writable || error) && <button type="button" onClick={cancel}>{creating?"← Findings queue":"← Finding details"}</button>}
      <h2 id="remediation-heading" ref={heading} tabIndex={-1}>
        {creating?"Add finding":f?.state==="verified"?"Reopen finding":"Update remediation"}
      </h2>
      {f && <p className="muted">{f.title} · {f.reference}</p>}
    </div>
    {!writable ? <p className="panel notice" role="alert">Your workspace role cannot manage findings.</p>
      : error ? <p className="panel notice" role="alert">{error}</p>
      : creating || f ? <FindingEditor base={base} original={f} done={done} cancel={cancel}/>
      : <p role="status">Loading finding…</p>}
  </section>;
}

function FindingReview({base,id,refresh,writable,openAsset,edit,startInHistory}:{
  base:string;id:string;refresh:number;writable:boolean;openAsset:(id:string)=>void;edit:()=>void;startInHistory:boolean;
}){
  const {data:f,error}=useRecord<Omit<Finding,"history">>(base+"/findings/"+id+"?view=summary",refresh);
  const [view,setView]=useState(startInHistory?"Remediation history":"Overview");
  if(error||!f)return <p role={error?"alert":"status"}>{error||"Loading finding…"}</p>;
  const impact={critical:20,high:15,medium:10,low:5}[f.criticality];
  return <>
    <section className="panel notice finding-reader" aria-label="Finding details">
      <small>{f.reference} · {f.component}</small>
      <div className="resource-head"><h2>{f.title}</h2><strong>Risk {f.risk}/100</strong></div>
      <div className="finding-record-actions">
        <button onClick={()=>openAsset(f.asset_id)}>View asset · {f.hostname}</button>
        {writable&&<button className="primary" onClick={edit}>{f.state==="verified"?"Reopen finding":"Update remediation"}</button>}
      </div>
    </section>
    <ModuleViews label="Finding view" options={["Overview","Remediation history"]} active={view} change={setView}/>
    <RetainedView visible={view==="Overview"}>
      <section className="panel notice finding-overview" aria-label="Finding overview">
      <h2>Finding overview</h2>
      <dl className="finding-metrics">
        <div><dt>Status</dt><dd>{findingLabels[f.state]}</dd></div>
        <div><dt>Owner</dt><dd>{f.owner}</dd></div>
        <div data-risk={f.overdue?"overdue":undefined}><dt>{f.overdue?"Overdue":"Due"}</dt><dd>{f.due}</dd></div>
      </dl>
      {f.scanner_state && <details open={f.state==="review"}>
        <summary>Tenable · {f.scanner_state} · {formatDate(f.scanner_time!)}</summary>
        <div className="finding-disclosure">
          <p>Provider asset · {f.scanner_asset}</p>
          <p>Verification requires a newer fixed result from Tenable. A missing record never closes a finding.</p>
        </div>
      </details>}
      <details><summary>How priority is calculated</summary>
        <div className="finding-disclosure"><p>CVSS {f.cvss} × 6 gives {Math.round(f.cvss*6)} points after rounding. The {f.criticality} asset adds {impact} points. Known exploitation adds {f.exploited?20:0} points.</p></div>
      </details>
      </section>
    </RetainedView>
    <RetainedView visible={view==="Remediation history"}>
      <FindingHistory path={base+"/findings/"+id} refresh={refresh} state={f.state}/>
    </RetainedView>
  </>;
}

function FindingHistory({path,refresh,state}:{path:string;refresh:number;state:string}) {
  const {data,error}=useRecord<Pick<Finding,"history">>(path,refresh);
  return <section className="panel notice" aria-label="Remediation history">
    <h2>Remediation history</h2>
    <ol className="remediation-stages" aria-label="Remediation pipeline">
      {["open","working","review","verified"].map(stage=><li key={stage} data-stage={stage}
        aria-current={stage===state?"step":undefined}>
        <span>{findingLabels[stage]}</span>{stage===state&&<small>Current stage</small>}
      </li>)}
    </ol>
    {error ? <p role="alert">{error}</p> : !data ? <p role="status">Loading remediation history…</p> :
      !data.history.length ? <p>No remediation updates recorded.</p> :
      <div className="finding-history-scroll" role="region" aria-label="Remediation entries" tabIndex={0}>
        <ol className="remediation-timeline" aria-label="Updates, newest first">
          {data.history.map((h,index)=>{
            const previous=data.history[index+1]?.state;
            const transitioned=previous&&previous!==h.state;
            return <li className="finding-entry" key={h.revision} data-stage={h.state}>
              <header>
                <strong>{transitioned?<>{findingLabels[previous]} <span aria-label="to">→</span> {findingLabels[h.state]}</>:findingLabels[h.state]}</strong>
                <time dateTime={h.created_at}>{formatDate(h.created_at)}</time>
              </header>
              <dl><div><dt>Updated by</dt><dd>{h.actor}</dd></div>
                <div><dt>Owner</dt><dd>{h.owner_name}</dd></div><div><dt>Due</dt><dd>{h.due}</dd></div></dl>
              {h.note&&<p>{h.note}</p>}
            </li>;
          })}
        </ol>
      </div>}
  </section>;
}

function FindingEditor({base,original:f,done,cancel}:{base:string;original?:Omit<Finding,"history">;done:(id:string)=>void;cancel:()=>void}){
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
    <div className="wide finding-form-actions">
      <button className="primary" disabled={busy}>{busy?"Saving…":f?"Save update":"Save finding"}</button>
      <button type="button" disabled={busy} onClick={cancel}>Cancel</button>
    </div>
  </form>;
}
createRoot(document.getElementById("root")!).render(<App />);
