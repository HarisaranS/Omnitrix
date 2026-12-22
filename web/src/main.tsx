import { useEffect, useRef, useState } from "react";
import type { FormEvent, ReactNode } from "react";
import { createRoot } from "react-dom/client";
import "./style.css";
import { AuditHandoff } from "./audit-handoff";

type Membership = { subject: string; tenant: string; role: "analyst" | "viewer" | "delegated"; scopes: string[]; dashboard_teams?: string[]; provider?: string; native_oidc?: boolean; native_saml?: boolean };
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
type Evidence = Alert & Omit<EventRecord, "id"> & { event_id: string; ioc_matches?: IOCMatch[]; signin_sequence?: boolean; sequence_events?: { id: string; source_event_id: string; time: number; source: string }[] };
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
  updated_at: string;
};

type Section = "alerts" | "cases" | "events" | "compliance" | "operations" | "rules" | "notifications" | "setup" | "dashboard" | "assets" | "intel";
type Selection = { section: Exclude<Section, "compliance" | "operations" | "rules" | "notifications" | "setup" | "dashboard" | "assets" | "intel"> | "audit"; id: string };
type Page<T> = { items: T[]; next?: string };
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
      ...(options.body ? { "Content-Type": "application/json", "X-Omnitrix-Request": "analyst-console" } : {}),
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
  const [data, setData] = useState<T>();
  const [error, setError] = useState("");
  const [login, setLogin] = useState<string>();
  const [samlEnabled, setSamlEnabled] = useState(false);
  useEffect(() => {
    if (!path) return;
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
  }, [path, refresh]);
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

function App() {
  const [retry, setRetry] = useState(0);
  const { data: memberships, error, login, samlEnabled } = useRecord<Membership[]>("session", retry);
  const [link, setLink] = useState(evidenceLocation);
  const [tenant, setTenant] = useState(() => link?.tenant ?? "");
  const membership = memberships?.find((item) => item.tenant === tenant) ?? (link ? undefined : memberships?.[0]);
  const signedIn = membership ?? memberships?.[0];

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
        <a href="/" className="brand"><span className="brand-mark" aria-hidden="true">◈</span> Omnitrix</a>
        {signedIn && (
          <div className="identity">
            <label htmlFor="workspace">Workspace</label>
            <select id="workspace" value={signedIn.tenant} onChange={(event) => { setLink(undefined); setTenant(event.target.value); }}>
              {memberships?.map((item) => <option key={item.tenant}>{item.tenant}</option>)}
            </select>
            <span className="role">{signedIn.provider ? "MSSP · " + signedIn.provider : signedIn.role}</span>
            {(signedIn.native_oidc || signedIn.native_saml) && <button onClick={signOut}>Sign out</button>}
          </div>
        )}
      </header>
      <main id="main" tabIndex={-1}>
        {signOutError && <p role="alert">{signOutError}</p>}
        {membership ? <Workspace key={membership.tenant} membership={membership} linked={link} /> : (
          <section className="panel notice">
            <h1>Analyst console</h1>
            {error ? <><p role="alert">{samlMessage || error}</p>
              {login && <a href={link ? login + "?return_to=" + encodeURIComponent("/" + window.location.search) : login}>Sign in</a>}
              {samlEnabled && <form className="saml-signin" onSubmit={(event) => {
                event.preventDefault();
                const workspace = String(new FormData(event.currentTarget).get("workspace") ?? "").trim();
                if (!workspace) return;
                const params = new URLSearchParams({ workspace });
                if (link) params.set("return_to", "/" + window.location.search);
                window.location.assign("/auth/saml/login?" + params);
              }}>
                <label htmlFor="saml-workspace">Workspace ID</label>
                <input id="saml-workspace" name="workspace" required maxLength={128} defaultValue={link?.tenant}
                  autoCapitalize="none" spellCheck={false} />
                <button className="primary">Sign in with SAML</button>
              </form>}
              {!login && !samlEnabled && <button onClick={() => setRetry(retry + 1)}>Try again</button>}
            </>
              : memberships && link ? <><p role="alert">This evidence workspace is unavailable.</p><a href="/">Open your workspace</a></> : <p role="status">Loading your workspaces…</p>}
          </section>
        )}
      </main>
    </>
  );
}

const sections = [
  { id: "alerts", label: "Alerts", heading: "Alert queue", scope: "alerts:read" },
  { id: "notifications", label: "Notifications", heading: "Case notifications", scope: "cases:coordinate" },
  { id: "cases", label: "Cases", heading: "Cases", scope: "cases:read" },
  { id: "events", label: "Events", heading: "Event search", scope: "events:read" },
  { id: "assets", label: "Assets", heading: "Asset inventory", scope: "assets:read" },
  { id: "rules", label: "Rules", heading: "Detection rules", scope: "rules:read" },
  { id: "setup", label: "Setup", heading: "Workspace setup", scope: "tenant:setup" },
  { id: "dashboard", label: "Dashboards", heading: "Ingestion and detection", scope: "operations:read" },
  { id: "intel", label: "Threat intel", heading: "Threat intelligence", scope: "operations:read" },
  { id: "operations", label: "Operations", heading: "Ingestion operations", scope: "operations:read" },
  { id: "compliance", label: "Compliance", heading: "Compliance evidence", scope: "compliance:read" },
] as const;

function Workspace({ membership, linked }: { membership: Membership; linked?: Selection }) {
  const permitted = sections.filter((item) => membership.scopes.includes(item.scope));
  const maySeeAlert = membership.scopes.includes("alerts:read") && membership.scopes.includes("events:read");
  const maySeeLink = !linked || (linked.section === "alerts" ? maySeeAlert
    : membership.scopes.includes(linked.section === "audit" ? "compliance:read" : linked.section === "cases" ? "cases:read" : "events:read"));
  const [deniedLink, setDeniedLink] = useState(!maySeeLink);
  const [active, setActive] = useState<Section | undefined>(maySeeLink ? linked?.section === "audit" ? "compliance" : linked?.section : undefined);
  const [selection, setSelection] = useState<Selection | undefined>(maySeeLink ? linked : undefined);
  const [trail, setTrail] = useState<{ section: Section; selection: Selection }[]>([]);
  const heading = useRef<HTMLHeadingElement>(null);
  const detail = useRef<HTMLElement>(null);
  const queueOrigin = useRef<HTMLButtonElement>(null);
  const moveFocus = useRef(false);
  useEffect(() => {
    if (selection && moveFocus.current) {
      moveFocus.current = false;
      detail.current?.focus();
    }
  }, [selection]);
  function clearDetail() {
    setSelection(undefined);
    setTrail([]);
  }
  function closeDetail() {
    clearDetail();
    const origin = queueOrigin.current;
    (origin?.isConnected ? origin : heading.current)?.focus();
    queueOrigin.current = null;
  }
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
  const current = permitted.find((item) => item.id === active) ?? permitted[0];
  const mayWriteCase = membership.scopes.includes("cases:write");

  if (!current) return <p role="status">This workspace has no analyst permissions.</p>;
  const section = current.id;

  function pivot(next: Selection, destination = section) {
    if (selection?.section === next.section && selection.id === next.id) return;
    if (selection) setTrail((items) => [...items.slice(-19), { section, selection }]);
    if (destination !== section) setActive(destination);
    moveFocus.current = true;
    setSelection(next);
  }
  function showCase(id: string) {
    pivot({ section: "cases", id }, "cases");
    setRefresh((count) => count + 1);
  }
  function showEvent(id: string) {
    pivot({ section: "events", id });
  }
  function showAlert(id: string) {
    pivot({ section: "alerts", id });
  }
  return (
    <>
      <nav className="sections" aria-label="Analyst tools">
        {permitted.map((item) => (
          <button key={item.id} aria-current={section === item.id ? "page" : undefined}
            onClick={() => { queueOrigin.current = null; setDeniedLink(false); setActive(item.id); clearDetail(); }}>
            {item.label}{item.id === "notifications" && <NotificationIndicator base={base} refresh={refresh} />}
          </button>
        ))}
      </nav>
      {deniedLink && <div className="panel notice">
        <p role="alert">Your workspace role cannot open this evidence link.</p>
        <button onClick={() => setDeniedLink(false)}>Dismiss</button>
      </div>}
      <div className="heading">
        <h1 tabIndex={-1} ref={heading}>{current.heading}</h1>
        {section !== "events" && section !== "compliance" && section !== "rules" && section !== "setup" && section !== "assets" && <button onClick={() => setRefresh((count) => count + 1)}>Refresh</button>}
      </div>
      <div className={selection ? "workspace with-detail" : "workspace"}>
        {section === "compliance" ? <CompliancePanel base={base} /> : section === "dashboard" ? (
          <DashboardWorkspace base={base} refresh={refresh} membership={membership} />
        ) : section === "assets" ? (
          <AssetInventory base={base} membership={membership} />
        ) : section === "setup" ? (
          <TenantSetup base={base} tenant={membership.tenant} />
        ) : section === "notifications" ? (
          <NotificationInbox base={base} refresh={refresh} changed={() => setRefresh((count) => count + 1)} openCase={showCase} />
        ) : section === "rules" ? (
          <DetectionPanel base={base} membership={membership} />
        ) : section === "intel" ? (
          <ThreatIntelligence base={base} refresh={refresh} canImport={membership.scopes.includes("tenant:setup")} />
        ) : section === "operations" ? (
          <OperationsPanel base={base} refresh={refresh} tenant={membership.tenant} canReplay={membership.scopes.includes("tenant:setup")} />
        ) : section === "events" ? (
          <EventSearch base={base} selected={selection?.section === "events" ? selection.id : undefined}
            onSelect={showEvent} onSearch={clearDetail} />
        ) : (
          <Queue key={section} base={base} section={section} refresh={refresh}
            selected={selection?.section === section ? selection.id : undefined}
            onSelect={section === "cases" || maySeeAlert ? (id, origin, keyboard) => {
              queueOrigin.current = origin;
              moveFocus.current = keyboard;
              setTrail([]);
              setSelection({ section, id });
            } : undefined}
            onFilter={() => { queueOrigin.current = null; clearDetail(); }}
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
              <span>{selection.section === "alerts" ? "Alert details" : selection.section === "cases" ? "Case details" : selection.section === "audit" ? "Audit record" : "Event details"}</span>
              <div className="detail-navigation">
                {!!trail.length && <button onClick={backToEvidence}>Back to previous evidence</button>}
                <button onClick={closeDetail}>Close</button>
              </div>
            </div>
            {selection.section === "alerts" ? (
              <AlertDetail key={selection.id} path={base + "/alerts/" + selection.id} tenant={membership.tenant} refresh={refresh}
                writable={mayWriteCase} showCase={showCase} showEvent={showEvent} />
            ) : selection.section === "cases" ? (
              <CaseDetail key={selection.id} path={base + "/cases/" + selection.id} refresh={refresh}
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
    </>
  );
}

type ComplianceEvidence = { id: string; kind: string; time: string; label: string; href: string };
type ComplianceReport = {
  framework: "soc2" | "iso27001"; edition: string; tenant: string; from: string; to: string;
  generated_at: string; scope: string; version: number;
  sections: { control: string; title: string; evidence: ComplianceEvidence[]; truncated: boolean }[];
};
type AuditEvidence = { id: string; time: string; actor: string; action: string; resource?: string };
const frameworkLabel = { soc2: "SOC 2", iso27001: "ISO 27001" };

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
    const timer = window.setInterval(() => setTick((count) => count + 1), 15000);
    return () => window.clearInterval(timer);
  }, []);
  const { data } = useRecord<{ unread: boolean }>(base + "/notifications/unread", tick + refresh);
  return data?.unread ? <span className="notification-dot" aria-label="Unread notifications" /> : null;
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
  return <section className="panel notice" aria-label="Case notifications">
    {error && <p role="alert">{error}</p>}
    {updateError && <p role="alert">{updateError}</p>}
    {!current && !error && <p role="status">Loading notifications…</p>}
    {current?.items.length === 0 && <p>No case notifications.</p>}
    {current && <ul className="entity-events">
      {current.items.map((item) => <li key={item.id}>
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
  const [step, setStep] = useState<"team" | "connectors" | "verify" | "data" | "aliases">("team");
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
  return <section className="panel notice">
    <nav className="sections" aria-label="Setup steps">
      <button aria-current={step === "team" ? "step" : undefined} onClick={() => setStep("team")}>Team roles</button>
      <button aria-current={step === "connectors" ? "step" : undefined} onClick={() => setStep("connectors")}>Connectors</button>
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
  return <form className="notice search-form" aria-label="Entity editor"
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
    {removing ? <>
      <p>Delete {entity.id}? Future correlation will use the remaining entity mappings.</p>
      <button type="button" disabled={busy} onClick={() => void save(true)}>Confirm delete</button>
      <button type="button" disabled={busy} onClick={() => setRemoving(false)}>Keep entity</button>
    </> : <>
      <button type="button" disabled={busy || rows.length >= 16} onClick={() => {
        setRows([...rows, { key: nextKey, source: "", kind: "identity" }]);
        setNextKey(nextKey + 1);
      }}>Add alias</button>
      <button disabled={busy}>Save entity</button>
      {entity.revision && <button type="button" disabled={busy} onClick={() => setRemoving(true)}>Delete entity</button>}
      <button type="button" disabled={busy} onClick={cancel}>Cancel</button>
    </>}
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
    <p>Use the immutable subject from your identity provider. Analysts can investigate and update cases. Viewers have read-only access.</p>
    <form className="search-form notice" onSubmit={save}>
      <label>Identity subject<input value={subject} onChange={(event) => setSubject(event.target.value)} required maxLength={255} /></label>
      <label>Workspace role<select value={role} onChange={(event) => setRole(event.target.value)}>
        <option value="analyst">Analyst</option><option value="viewer">Viewer</option><option value="remove">Remove access</option>
      </select></label>
      <button disabled={busy}>Save team role</button>
    </form>
    {status && <p role="status">{status}</p>}
    {error && <p role="alert">{error}</p>}
    <ul className="entity-events" aria-label="Workspace team">
      {team.map((person) => <li key={person.subject}>
        <span>{person.subject} · {person.role}{person.source === "scim" ? " · SCIM managed" : person.managed ? "" : " · Deployment managed"}</span>
        {person.managed && <button onClick={() => { setSubject(person.subject); setRole(person.role); }}>Edit {person.subject}</button>}
      </li>)}
    </ul>
  </>;
}

const providerSetup: Record<string, { binary: string; permission: string; guide: string }> = {
  misp: { binary: "misp-connector", permission: "Use a read-only MISP API key and a curated tag for published IDS indicators.", guide: "MISP deployment guide (deploy/MISP.md)" },
  entra: { binary: "entra-connector", permission: "Grant the tenant-specific Entra application Microsoft Graph AuditLog.Read.All and administrator consent.", guide: "Entra deployment guide (deploy/PILOT.md)" },
  cloudtrail: { binary: "cloudtrail-connector", permission: "Use an AWS workload role in the configured account with cloudtrail:LookupEvents. Select the Region containing the management events.", guide: "CloudTrail deployment guide (deploy/CLOUDTRAIL.md)" },
  defender: { binary: "defender-connector", permission: "Grant the Microsoft tenant application Microsoft Graph SecurityAlert.Read.All and administrator consent.", guide: "Defender deployment guide (deploy/DEFENDER.md)" },
};

function SetupConnectors({ path, tenant, connectors, changed }: {
  tenant: string; path: string; connectors: SetupConnector[]; changed: () => void;
}) {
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
    <h2>Connectors</h2>
    <p>Store the collector token in your secret manager. The reference records where your runner should obtain the token. Send events to <code>/api/v1/ingest/events</code>.</p>
    <form className="search-form notice" key={editing?.source ?? "new"} onSubmit={register}>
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
    <button onClick={changed}>Refresh connector verification</button>
    <ul className="entity-events" aria-label="Workspace connectors">
      {connectors.map((item) => <li key={(item.managed ? "managed:" : "deployment:") + item.source}>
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
          <button disabled={busy} onClick={() => setEditing(item)}>Edit {item.source}</button>
          <button disabled={busy} onClick={() => void save("rotate", item.source)}>Rotate {item.source} token</button>
          {item.active && <button disabled={busy} onClick={() => void save("revoke", item.source)}>Revoke {item.source} token</button>}
        </div>}
      </li>)}
    </ul>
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

  useEffect(() => {
    const timer = window.setInterval(() => setRefresh((value) => value + 1), 5000);
    return () => window.clearInterval(timer);
  }, []);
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
    <dl>
      <dt>Assignee</dt><dd>{item.assigned_to || "Unassigned"}</dd>
      <dt>SLA deadline</dt><dd>{item.sla_deadline ? formatDate(item.sla_deadline) : "Pending"} · {slaLabels[item.sla_status]}</dd>
      {item.sla_escalated_at && <><dt>Escalated</dt><dd>{formatDate(item.sla_escalated_at)}</dd></>}
    </dl>
    <details onToggle={(event) => setOpen(event.currentTarget.open)}>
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
  return <form className="search-form notice" onSubmit={submit}>
    <label>Filter analyst IDs<input type="search" value={filter} maxLength={255} onChange={(event) => setFilter(event.target.value)} /></label>
    {roster.data?.truncated && <p>Enter a prefix to narrow the analyst list.</p>}
    <label>Case assignee<select value={assignee} onChange={(event) => setAssignee(event.target.value)}>
      <option value="">Unassigned</option>
      {[...options].map((name) => <option key={name}>{name}</option>)}
    </select></label>
    <label>Handoff note<textarea value={note} onChange={(event) => setNote(event.target.value)} maxLength={1000}
      required={!!item.assigned_to && assignee !== item.assigned_to} /></label>
    <button disabled={busy || assignee === (item.assigned_to ?? "") || !!roster.error}>Save assignment</button>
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
  tested_at?: string; last_dry_run?: DetectionRun;
};

function DetectionPanel({ base, membership }: { base: string; membership: Membership }) {
  const [refresh, setRefresh] = useState(0);
  const [selected, setSelected] = useState("");
  const [creating, setCreating] = useState(false);
  const path = base + "/rules";
  const { data, error } = useRecord<{ items: DetectionVersion[] }>(path, refresh);
  const canAuthor = membership.scopes.includes("rules:author");
  function saved(version: DetectionVersion) {
    setCreating(false);
    setSelected(version.id);
    setRefresh((count) => count + 1);
  }
  return <section className="panel notice">
    {canAuthor && <button onClick={() => setCreating(!creating)}>{creating ? "Cancel new rule" : "New rule"}</button>}
    {creating && <DetectionForm key="new" path={path} saved={saved} />}
    {error && <p role="alert">{error}</p>}
    {!data && !error && <p role="status">Loading rules…</p>}
    {data?.items.length === 0 && <p>No tenant rules yet.</p>}
    {data && <ul className="entity-events" aria-label="Tenant rules">
      {data.items.map((item) => <li key={item.id}>
        <button aria-expanded={item.id === selected} onClick={() => setSelected(item.id === selected ? "" : item.id)}>
          {item.definition.title} · v{item.version} {item.state}
        </button>
        {item.id === selected && <DetectionHistory key={item.id} path={path + "/" + item.id + "/versions"}
          membership={membership} refresh={refresh} saved={saved} />}
      </li>)}
    </ul>}
  </section>;
}

function DetectionForm({ path, original, saved }: {
  path: string; original?: DetectionDefinition; saved: (version: DetectionVersion) => void;
}) {
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [sequence, setSequence] = useState(!!original?.sequence);
  const [stepCount, setStepCount] = useState(original?.sequence?.steps.length ?? 2);
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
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
  return <form className="search-form notice" onSubmit={submit}>
    <label>Rule title<input name="title" maxLength={200} defaultValue={original?.title} required /></label>
    <label>Severity<select name="severity" defaultValue={original?.severity ?? "medium"}>
      {["low", "medium", "high", "critical"].map((level) => <option key={level}>{level}</option>)}
    </select></label>
    <label>Rule type<select value={sequence ? "sequence" : "event"} onChange={(e) => setSequence(e.target.value === "sequence")}>
      <option value="event">Single event</option><option value="sequence">Event sequence</option>
    </select></label>
    {sequence ? <fieldset>
      <legend>Ordered steps</legend>
      <label>Correlation key<select name="correlation_key" defaultValue={original?.sequence?.correlation_key ?? "actor"}>
        {Object.entries(sequenceKeys).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
      </select></label>
      <label>Window minutes<input name="window_minutes" type="number" min={1} max={1440}
        defaultValue={original?.sequence?.window_minutes ?? 10} required /></label>
      {Array.from({ length: stepCount }, (_, index) => {
        const step = original?.sequence?.steps[index];
        return <fieldset key={index}>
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
      <button type="button" disabled={stepCount >= 5} onClick={() => setStepCount(stepCount + 1)}>Add step</button>
      <button type="button" disabled={stepCount <= 2} onClick={() => setStepCount(stepCount - 1)}>Remove last step</button>
    </fieldset> : <>
    <label>Event class<select name="class" defaultValue={original?.class_uid ?? 3002}>
      <option value={3002}>Authentication</option><option value={6003}>API activity</option>
    </select></label>
    <label>Activity ID<input name="activity" type="number" min={0} max={2147483647} defaultValue={original?.activity_id} /></label>
    <label>Status ID<input name="status" type="number" min={0} max={2147483647} defaultValue={original?.status_id} /></label>
    <label>Exact source (optional)<input name="source" maxLength={128} defaultValue={original?.source} /></label>
    </>}
    <label>MITRE ATT&CK technique IDs
      <input name="attack" maxLength={256} placeholder="T1566, T1566.001"
        defaultValue={original?.attack_techniques?.join(", ")} />
    </label>
    <label>Suppression minutes (0 disables)<input name="suppression" type="number" min={0} max={1440}
      defaultValue={original?.suppression_minutes ?? 0} required /></label>
    <label><input type="checkbox" name="enabled" defaultChecked={original?.enabled ?? true} /> Enable after publishing</label>
    <button disabled={busy}>Save draft</button>
    {error && <p role="alert">{error}</p>}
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
  return <div>
    {error && <p role="alert">{error}</p>}
    {!data && !error && <p role="status">Loading versions…</p>}
    {!before && latest && latest.state !== "draft" && membership.scopes.includes("rules:author") &&
      <button onClick={() => setEditing(!editing)}>{editing ? "Cancel draft" : "Draft next version"}</button>}
    {editing && latest && <DetectionForm key={latest.version} path={path} original={latest.definition}
      saved={(item) => { setEditing(false); saved(item); }} />}
    {data?.items.map((item) => <DetectionVersionPanel key={item.version} path={path + "/" + item.version}
      item={item} membership={membership} saved={saved} />)}
    {before > 0 && <button onClick={() => { setBefore(0); setEditing(false); }}>Latest versions</button>}
    {data?.next && <button onClick={() => { setBefore(data.next!); setEditing(false); }}>Older versions</button>}
  </div>;
}

function DetectionVersionPanel({ path, item, membership, saved }: {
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
    <p>{d.title} · {d.severity} · {d.enabled ? "Enabled on publication" : "Disabled on publication"}</p>
    {d.sequence ? <div><p>{d.sequence.window_minutes}-minute window · {sequenceKeys[d.sequence.correlation_key ?? "actor"]}</p><ol>
      {d.sequence.steps.map((step, index) => <li key={index}>
        {step.count} × Class {step.class_uid} · Activity {step.activity_id ?? "any"} · Status {step.status_id ?? "any"} · Source {step.source || "any"}
      </li>)}
    </ol></div> : <p>Class {d.class_uid} · Activity {d.activity_id ?? "any"} · Status {d.status_id ?? "any"} · Source {d.source || "any"}</p>}
    {d.attack_techniques?.length ? <p>MITRE ATT&CK {d.attack_techniques.map((id) =>
      <span key={id}> <AttackTechniqueLink id={id} /></span>)}</p> : null}
    <p>{d.suppression_minutes ? "One alert per " +
      (d.sequence?.correlation_key === "identity" ? "mapped identity" :
        d.sequence?.correlation_key === "device" ? "mapped device" : "source and actor") +
      " in each " + d.suppression_minutes + "-minute interval" : "Suppression off"}</p>
    <p className="muted">Author {item.author}{item.reviewer ? " · Reviewer " + item.reviewer : ""}</p>
    <label>Historical lookback <select value={hours} onChange={(event) => setHours(Number(event.target.value))}>
      <option value={1}>1 hour</option><option value={24}>24 hours</option><option value={168}>7 days</option>
    </select></label>
    <button disabled={busy} onClick={() => void act("dry-run")}>Run historical dry run</button>
    {result && <div>
      <p role="status">{result.matched} {result.matched === 1 ? "match" : "matches"} in {result.scanned} {result.scanned === 1 ? "event" : "events"} before suppression. {result.truncated ? "Sample limited to the 10,000 newest events." : ""}</p>
      <p className="muted">{formatDate(result.from)} to {formatDate(result.to)}</p>
      {result.examples.length > 0 && <ul aria-label="Dry-run evidence">
        {result.examples.map((e) => <li key={e.id}>
          <a href={"/?" + new URLSearchParams({ evidence: "event", tenant: membership.tenant, id: e.id })}>{e.source_event_id}</a>
          {" · "}{e.source} · {formatDate(e.time)}
          {!!e.evidence?.length && <ul aria-label="Matching earlier events">{e.evidence.map((match) => <li key={match.id}>
            <a href={evidenceURL(membership.tenant, "event", match.id)}>{match.source_event_id}</a>
            {" · "}{match.source} · {formatDate(match.time)}
          </li>)}</ul>}
        </li>)}
      </ul>}
    </div>}
    {item.state === "draft" && reviewedByAnotherUser && <>
      <button disabled={busy || (!item.tested_at && !run)} onClick={() => void act("publish")}>Approve and publish</button>
      <button disabled={busy} onClick={() => void act("reject")}>Reject draft</button>
    </>}
    {error && <p role="alert">{error}</p>}
  </details>;
}

type MISPFeedHealth = {
  source: string; active: boolean; stale: boolean; state?: ConnectorPollState; error_code?: string;
  attempt?: number; reported_at?: string; last_synced_at?: string; last_sync_count?: number;
};

function MISPFeedList({ base, refresh, selectFeed }: { base: string; refresh: number; selectFeed: (feed: string) => void }) {
  const [history, setHistory] = useState("");
  const { data, error } = useRecord<{ items: MISPFeedHealth[] }>(base + "/threat-intel/feeds", refresh);
  if (error) return <p role="alert">{error}</p>;
  if (!data?.items.length) return null;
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

function ThreatIntelligence({ base, refresh, canImport }: { base: string; refresh: number; canImport: boolean }) {
  const [localRefresh, setLocalRefresh] = useState(0);
  const [filter, setFilter] = useState("");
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
      setStatus("Imported " + result.imported + " indicators from " + feed + ".");
      setFilter(feed);
      setLocalRefresh((value) => value + 1);
    } catch (failure) {
      setError(failure instanceof SyntaxError ? "Enter a valid JSON array of indicators." : message(failure));
    } finally {
      setBusy(false);
    }
  }

  return <section className="panel notice">
    <MISPFeedList base={base} refresh={refresh} selectFeed={setFilter} />
    {canImport && <details>
      <summary>Import indicator feed</summary>
      <form className="notice search-form" onSubmit={importFeed}>
        <label>Feed name<input name="feed" required maxLength={128} /></label>
        <label>Indicator JSON file<input name="file" type="file" accept=".json,application/json" /></label>
        <label>Indicator JSON<textarea name="content" rows={5} maxLength={500 * 1024}
          placeholder={'[{"kind":"domain","value":"example.org","confidence":80}]'}
          value={content} onChange={(event) => setContent(event.target.value)} /></label>
        <p>Import up to 500 IPv4, IPv6, domain, or SHA-256 indicators. Use <code>active: false</code> to withdraw an indicator.</p>
        <button disabled={busy}>Import indicators</button>
      </form>
    </details>}
    {error && <p role="alert">{error}</p>}
    {status && <p role="status">{status}</p>}
    <form className="search-form" onSubmit={(event) => {
      event.preventDefault();
      setFilter(String(new FormData(event.currentTarget).get("catalogFeed")).trim());
    }}>
      <label>Filter by feed<input name="catalogFeed" maxLength={128} /></label>
      <button>Filter indicators</button>
      {filter && <button type="button" onClick={() => setFilter("")}>Show all feeds</button>}
    </form>
    {listError && <p role="alert">{listError}</p>}
    {!data && !listError && <p role="status">Loading indicators…</p>}
    {data?.limited && <p>Showing the 100 most recently updated indicators.</p>}
    {data?.items.length === 0 && <p>No indicators found.</p>}
    {!!data?.items.length && <div className="dashboard-scroll" tabIndex={0} role="region" aria-label="Indicator catalog"><table>
      <thead><tr><th scope="col">Indicator</th><th scope="col">Type</th><th scope="col">Feed</th><th scope="col">Confidence</th>
        <th scope="col">Status</th><th scope="col">Expires</th></tr></thead>
      <tbody>{data.items.map((item) => <tr key={item.feed + ":" + item.kind + ":" + item.value}>
        <th scope="row"><code>{item.value}</code></th><td>{item.kind}</td><td>{item.feed}</td><td>{item.confidence}</td>
        <td>{!item.active ? "Withdrawn" : new Date(item.expires_at).getTime() <= Date.now() ? "Expired" : "Active"}</td>
        <td>{formatDate(item.expires_at)}</td>
      </tr>)}</tbody>
    </table></div>}
  </section>;
}

type Asset = { id: string; hostname: string; ip: string; owner: string; criticality: string; revision: number };
type AssetEvidence = { id: string; source: string; source_event_id: string; alerts: { id: string; title: string; case_id?: string }[] };

function AssetInventory({ base, membership }: { base: string; membership: Membership }) {
  const [selected, setSelected] = useState("");
  const [after, setAfter] = useState("");
  const [creating, setCreating] = useState(false);
  const [refresh, setRefresh] = useState(0);
  const path = base + "/assets";
  const { data, error } = useRecord<Page<Asset>>(path + (after ? "?after=" + after : ""), refresh);
  const writable = membership.scopes.includes("tenant:setup");
  function changed() {
    setRefresh((value) => value + 1);
  }

  return <div className="asset-inventory">
    <section className="panel notice" aria-label="Workspace assets">
      {writable && <button onClick={() => setCreating(!creating)}>{creating ? "Cancel new asset" : "New asset"}</button>}
      {creating && <AssetForm path={path} saved={(asset) => {
        setCreating(false);
        setAfter("");
        setSelected(asset.id);
        changed();
      }} />}
      {!data && !error && <p role="status">Loading assets…</p>}
      {error && <p role="alert">{error}</p>}
      {data?.items.length === 0 && <p>No assets on this page.</p>}
      <ul className="entity-events">
        {data?.items.map((asset) => <li key={asset.id}>
          <button aria-pressed={asset.id === selected} onClick={() => setSelected(asset.id)}>{asset.hostname}</button>
          <span>{asset.owner} · {asset.criticality}</span>
        </li>)}
      </ul>
      {after && <button onClick={() => setAfter("")}>First asset page</button>}
      {data?.next && <button onClick={() => setAfter(data.next!)}>More assets</button>}
    </section>
    {selected && <AssetDetails key={selected} path={path + "/" + selected} tenant={membership.tenant}
      writable={writable} refresh={refresh} changed={changed} />}
  </div>;
}

function AssetForm({ path, original, saved }: { path: string; original?: Asset; saved: (asset: Asset) => void }) {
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
  return <form className="search-form" onSubmit={submit}>
    <label>Hostname<input name="hostname" required maxLength={253} defaultValue={original?.hostname} /></label>
    <label>IP address (optional)<input name="ip" maxLength={64} defaultValue={original?.ip} /></label>
    <label>Owner<input name="owner" required maxLength={160} defaultValue={original?.owner} /></label>
    <label>Criticality <select name="criticality" defaultValue={original?.criticality ?? "medium"}>
      {["low", "medium", "high", "critical"].map((value) => <option key={value}>{value}</option>)}
    </select></label>
    <button disabled={busy}>Save asset</button>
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
  const { data, error } = useRecord<{ asset: Asset; evidence: Page<AssetEvidence> }>(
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

function DashboardWorkspace({ base, refresh, membership }: { base: string; refresh: number; membership: Membership }) {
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
    <Dashboards key={team} base={base} refresh={refresh} team={team} preference={preference + ":" + team}
      canCustomize={membership.scopes.includes("tenant:setup")} />
  </>;
}

function Dashboards({ base, refresh, canCustomize, team, preference }: { base: string; refresh: number; canCustomize: boolean; team: string; preference: string }) {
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


  function closeEditor() {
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

  return <section className="panel notice">
    <div className="dashboard-toolbar">
      <label>Dashboard period <select aria-label="Dashboard period" value={effectiveRange ?? data?.range ?? ""} disabled={!data}
        onChange={(event) => setRange(event.target.value as DashboardRange)}>
        {!data && <option value="">Loading period…</option>}
        <option value="24h">24 hourly buckets</option>
        <option value="7d">7 daily buckets</option>
      </select></label>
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
      {data && !draft && !manage && !showImport && (team ? !!catalog : canCustomize) && <button type="button" disabled={busy} onClick={() => {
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
    {draft && <form className="dashboard-editor" aria-label="Customize dashboard" onSubmit={(event) => {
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
          <option value="24h">24 hourly buckets</option>
          <option value="7d">7 daily buckets</option>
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
    </form>}
    {!data && <p role={error ? "alert" : "status"}>{error || "Loading dashboards…"}</p>}
    {login && <a href={login}>Sign in again</a>}
    {data && <DashboardResults data={data} widgets={draft?.widgets ?? selected?.layout.widgets ?? data.layout.widgets} />}
  </section>;
}

function dashboardDuration(seconds: number | null) {
  if (seconds === null) return "No samples";
  if (seconds < 60) return seconds.toFixed(1) + " s";
  if (seconds < 3600) return (seconds / 60).toFixed(1) + " min";
  if (seconds < 86400) return (seconds / 3600).toFixed(1) + " h";
  return (seconds / 86400).toFixed(1) + " d";
}

function DashboardResults({ data, widgets }: { data: DashboardData; widgets: DashboardWidget[] }) {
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
    "attack-coverage": () => <AttackCoverage data={data} />,
    "bucket-details": () => <details className="dashboard-detail">
      <summary>Bucket counts and delays</summary>
      <p>Ingestion lag measures event time to receipt. Detection delay measures receipt to alert creation.</p>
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
  if (!tactic) return null;

  const visible = tactic.techniques.filter(({ id }) =>
    filter === "all" || mapped.has(id) === (filter === "mapped"));
  return <section className="attack-coverage" aria-labelledby="attack-dashboard">
    <h2 id="attack-dashboard">MITRE ATT&CK® coverage</h2>
    <p>{data.attack_coverage.length} of {data.attack_catalog_size} Enterprise techniques and sub-techniques mapped by active rules.
      Coverage reflects current rules across dashboard periods.</p>
    <div className="attack-heatmap" role="group" aria-label="Tactic coverage heatmap">
      {tactics.map((item) => {
        const ratio = item.covered / Math.max(1, item.techniques.length);
        const level = ratio === 0 ? 0 : Math.ceil(ratio * 4);
        return <button type="button" key={item.id} data-coverage={level} aria-pressed={item.id === tactic.id}
          aria-controls="attack-techniques" onClick={() => setSelected(item.id)}>
          <strong>{item.name}</strong>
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
  </section>;
}

function DashboardBars({ buckets, field, label }: {
  buckets: DashboardBucket[]; field: "ingested" | "alerts"; label: string;
}) {
  const max = Math.max(1, ...buckets.map((bucket) => bucket[field]));
  return <figure className={"dashboard-figure dashboard-" + field}>
    <figcaption>{label}</figcaption>
    <div className="dashboard-bars" aria-hidden="true">
      {buckets.map((bucket) => <div key={bucket.starts_at} className="dashboard-track"
        title={bucket.starts_at.slice(0, 16).replace("T", " ") + " UTC · " + bucket[field]}>
        <div className="dashboard-bar" style={{ height: bucket[field] / max * 100 + "%" }} />
      </div>)}
    </div>
  </figure>;
}

type OperationsStatus = {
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


function OperationsPanel({ base, refresh, tenant, canReplay }: { base: string; refresh: number; tenant: string; canReplay: boolean }) {
  const [cursor, setCursor] = useState("");
  return <section className="panel notice">
    <OperationsPage key={cursor} base={base} refresh={refresh} cursor={cursor} navigate={setCursor} />
    <FailedRecordsPanel base={base} refresh={refresh} tenant={tenant} canReplay={canReplay} />
  </section>;
}

function OperationsPage({ base, refresh, cursor, navigate }: {
  base: string; refresh: number; cursor: string; navigate: (cursor: string) => void;
}) {
  const path = base + "/operations" + (cursor ? "?after=" + encodeURIComponent(cursor) : "");
  const { data, error, login } = useRecord<OperationsStatus>(path, refresh);
  const [history, setHistory] = useState("");
  return <>
    {cursor && <button onClick={() => navigate("")}>First page</button>}
    {login && <p><a href={login}>Sign in again</a></p>}
    {!data ? <p role={error ? "alert" : "status"}>{error || "Loading ingestion operations…"}</p> : <>
      <h2>Detection queue</h2>
      <p>{data.pending} pending of {data.capacity} capacity</p>
      {data.oldest_pending_at && <p>Oldest pending event received {formatDate(data.oldest_pending_at)}</p>}
      <p className="muted">Checked {formatDate(data.checked_at)}</p>
      <h2>Ingestion sources</h2>
      {data.missing_sources > 0 && <p role="status">{data.missing_sources} active missing-data {data.missing_sources === 1 ? "alert" : "alerts"}</p>}
      {data.sources.length === 0 && <p>{cursor ? "No more sources." : "This tenant has no configured ingestion sources."}</p>}
      <ul>
        {data.sources.map((source) => <li key={source.source}>
          <strong>{source.source}</strong> · {sourceStatus[source.status]}
          <p>{source.last_received_at ? "Last event received " + formatDate(source.last_received_at) : "No events received yet."}
            {" "}Stale after {source.stale_after_minutes} minutes.</p>
          {source.missing_since && <p><strong>Missing data</strong> since {formatDate(source.missing_since)}</p>}
          {source.ingestion_lag_seconds !== undefined && <p>
            Latest ingestion lag {Math.round(source.ingestion_lag_seconds)} s
            {source.ingestion_lag_seconds < 0 ? " · Source clock ahead" : ""}
          </p>}
          <button aria-expanded={history === source.source} onClick={() => setHistory(history === source.source ? "" : source.source)}>
            Health history for {source.source}
          </button>
          {history === source.source && <ConnectorHistory key={source.source}
            path={base + "/operations/health-history?source=" + encodeURIComponent(source.source)} refresh={refresh} />}
          {source.run_state && <p>
            <strong>{connectorStates[source.run_state]}</strong>
            {source.attempt && <> · Attempt {source.attempt}</>}
            {source.error_code && <> · {connectorErrors[source.error_code] ?? "Connector error"}</>}
          </p>}
          {source.reported_at && <p className="muted">
            Status reported {formatDate(source.reported_at)}.
            {source.last_success_at && <> Last successful poll {formatDate(source.last_success_at)}.</>}
          </p>}
        </li>)}
      </ul>
      {data.next && <button onClick={() => navigate(data.next ?? "")}>Next page</button>}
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
    {current && <ol className="entity-events">
      {current.items.map((item) => <li key={item.id}>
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

function FailedRecordsPanel({ base, refresh, tenant, canReplay }: {
  base: string; refresh: number; tenant: string; canReplay: boolean;
}) {
  const [open, setOpen] = useState(false);
  return <details onToggle={(event) => setOpen(event.currentTarget.open)}>
    <summary>Failed records</summary>
    {open && <FailedRecords path={base + "/operations/failed-records"} refresh={refresh} tenant={tenant} canReplay={canReplay} />}
  </details>;
}

function FailedRecords({ path, refresh, tenant, canReplay }: {
  path: string; refresh: number; tenant: string; canReplay: boolean;
}) {
  const [selected, setSelected] = useState("");
  const [updates, setUpdates] = useState(0);
  const { current, error, loading, loadMore } = usePage<FailedRecord>(path, refresh + updates);
  return <div>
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
          <button aria-expanded={selected === item.id} onClick={() => setSelected(selected === item.id ? "" : item.id)}>
            {selected === item.id ? "Close record" : "Review " + (item.source_event_id ?? item.id)}
          </button>
          {selected === item.id && <ReplayEditor key={item.id} path={path + "/" + item.id} saved={() => {
            setSelected(""); setUpdates((count) => count + 1);
          }} />}
        </> : null}
      </li>)}
    </ul>}
    {current?.next && <button disabled={loading} onClick={loadMore}>Older failed records</button>}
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

function CompliancePanel({ base }: { base: string }) {
  const [report, setReport] = useState<ComplianceReport>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const reportHeading = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    if (report) reportHeading.current?.focus();
  }, [report]);

  async function generate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const fields = new FormData(event.currentTarget);
    setBusy(true);
    setReport(undefined);
    setError("");
    try {
      setReport(await api<ComplianceReport>(base + "/compliance/reports", {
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
      <form onSubmit={generate}>
        <label htmlFor="compliance-framework">Framework</label>
        <select id="compliance-framework" name="framework">
          <option value="soc2">SOC 2</option><option value="iso27001">ISO 27001</option>
        </select>
        <label htmlFor="compliance-window">Reporting window</label>
        <select id="compliance-window" name="days" defaultValue="30">
          {[7, 30, 90].map((days) => <option key={days} value={days}>Last {days} days</option>)}
        </select>
        <button type="submit" disabled={busy}>{busy ? "Generating…" : "Generate report"}</button>
      </form>
      <ComplianceSchedules path={base + "/compliance/schedules"} viewReport={setReport} />
      {error && <p role="alert">{error}</p>}
      {report && (
        <div>
          <h2 ref={reportHeading} tabIndex={-1}>{frameworkLabel[report.framework]} evidence report</h2>
          <p>Window <time dateTime={report.from}>{formatDate(report.from)}</time> to <time dateTime={report.to}>{formatDate(report.to)}</time></p>
          <p>Generated <time dateTime={report.generated_at}>{formatDate(report.generated_at)}</time></p>
          <p>{report.scope}</p>
          <button onClick={() => downloadReport(report)}>Download HTML report</button>
          {report.sections.map((section) => (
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

  return <section aria-label="Scheduled compliance reports">
    <h2>Report schedules</h2>
    <div className="dashboard-toolbar">
      <button disabled={busy} onClick={() => setEditor("new")}>New schedule</button>
      <button disabled={busy} onClick={reload}>Refresh schedules and runs</button>
    </div>
    {(error || catalog.error || runs.error) && <p role="alert">{error || catalog.error || runs.error}</p>}
    {status && <p role="status">{status}</p>}
    {editor && <form key={existing?.id ?? "new"} className="search-form notice" aria-label="Compliance schedule editor" onSubmit={submit}>
      <label>Schedule name<input name="name" defaultValue={existing?.name} required maxLength={100} disabled={busy} /></label>
      <label>Report framework<select name="framework" defaultValue={existing?.framework ?? "soc2"} disabled={busy}>
        <option value="soc2">SOC 2</option><option value="iso27001">ISO 27001</option>
      </select></label>
      <label>Frequency<select name="cadence" defaultValue={existing?.cadence ?? "weekly"} disabled={busy}>
        <option value="daily">Daily</option><option value="weekly">Weekly</option>
      </select></label>
      <label>Lookback days<input type="number" name="days" min={1} max={90} defaultValue={existing?.days ?? 7} required disabled={busy} /></label>
      <label>First run (UTC)<input type="datetime-local" name="next_run" disabled={busy}
        aria-describedby="schedule-start-hint" /></label>
      <p id="schedule-start-hint" className="muted">{existing ? "Leave blank to keep the next run time." : "Leave blank to run on the next worker check."}</p>
      <label><span>Enabled</span><input type="checkbox" name="enabled" defaultChecked={existing?.enabled ?? true} disabled={busy} /></label>
      <button disabled={busy} type="submit">Save schedule</button>
      <button disabled={busy} type="button" onClick={() => setEditor(undefined)}>Cancel</button>
    </form>}
    {!catalog.data && !catalog.error && <p role="status">Loading report schedules…</p>}
    {catalog.data?.length === 0 && <p>No report schedules.</p>}
    <ul className="entity-events">
      {catalog.data?.map((item) => <li key={item.id}>
        <strong>{item.name}</strong>
        <p>{frameworkLabel[item.framework]} · {item.cadence} · {item.days} day lookback</p>
        <p>{item.enabled ? <>Next run <time dateTime={item.next_run}>{formatDate(item.next_run)}</time></> : "Paused"}</p>
        <div className="dashboard-toolbar">
          <button disabled={busy} onClick={() => setEditor(item)}>Edit {item.name}</button>
          <button disabled={busy} onClick={() => void save({
            name: item.name, framework: item.framework, cadence: item.cadence, days: item.days, enabled: !item.enabled,
          }, item)}>{item.enabled ? "Pause" : "Resume"} {item.name}</button>
          <button disabled={busy} onClick={() => { runs.setData(undefined); setHistory(item); reload(); }}>Run history for {item.name}</button>
        </div>
      </li>)}
    </ul>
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
      const next = await api<Page<T>>(path + separator + "after=" + encodeURIComponent(current.next));
      setExtra({ origin: data, page: { items: [...current.items, ...next.items], next: next.next } });
    } catch (failure) {
      setMoreError(message(failure));
    } finally {
      setLoading(false);
    }
  }
  return { current, error: error || moreError, loading, loadMore };
}

function Queue({ base, section, refresh, selected, onSelect, openGroupedCase, onFilter }: {
  base: string; section: "alerts" | "cases"; refresh: number; selected?: string;
  onSelect?: (id: string, origin: HTMLButtonElement, keyboard: boolean) => void;
  openGroupedCase?: (id: string) => void;
  onFilter: () => void;
}) {
  const [query, setQuery] = useState("");
  function filter(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const params = new URLSearchParams();
    new FormData(event.currentTarget).forEach((value, name) => {
      if (typeof value === "string" && value) params.set(name, value);
    });
    setQuery(params.toString());
    onFilter();
  }
  return <div className="queue-workspace">
    <form className="panel notice search-form" aria-label="Queue filters" onSubmit={filter}
      onReset={() => { setQuery(""); onFilter(); }}>
      <label>Severity<select name="severity">
        <option value="">Any severity</option>
        {["low", "medium", "high", "critical"].map((level) => <option key={level} value={level}>{level.charAt(0).toUpperCase() + level.slice(1)}</option>)}
      </select></label>
      {section === "cases" && <>
        <label>Case status<select name="status">
          <option value="">Any status</option>
          {Object.entries(statusLabels).map(([status, label]) => <option key={status} value={status}>{label}</option>)}
        </select></label>
        <label>Assignment<select name="assignee">
          <option value="">Any assignment</option><option value="mine">Assigned to me</option><option value="unassigned">Unassigned</option>
        </select></label>
      </>}
      <button type="submit">Apply filters</button>
      <button type="reset">Clear filters</button>
    </form>
    <QueueResults key={query} path={base + "/" + section + (query ? "?" + query : "")} base={base} section={section}
      refresh={refresh} selected={selected} onSelect={onSelect} openGroupedCase={openGroupedCase} filtered={!!query} />
  </div>;
}

function QueueResults({ path, base, section, refresh, selected, onSelect, openGroupedCase, filtered }: {
  path: string; base: string; section: "alerts" | "cases"; refresh: number; selected?: string; filtered: boolean;
  onSelect?: (id: string, origin: HTMLButtonElement, keyboard: boolean) => void;
  openGroupedCase?: (id: string) => void;
}) {
  const { current, error, loading, loadMore } = usePage<Alert | Case>(path, refresh);
  const [grouped, setGrouped] = useState(true);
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
    return <button className="queue-row" aria-pressed={selected === item.id} disabled={!onSelect} onClick={(event) => onSelect?.(item.id, event.currentTarget, event.detail === 0)}>
      <span className="queue-copy">
        <strong>{item.title}</strong>
        <span>{"status" in item ? statusLabels[item.status] + (item.priority_review ? " · Priority review" : "") : item.case_id ? "Linked to case" : "Unassigned"}</span>
      </span>
      <span className="queue-meta">
        <Severity level={item.severity} />
        {"sla_status" in item && item.sla_status === "overdue" && <span>SLA overdue</span>}
        {"assigned_to" in item && item.assigned_to && <span>{item.assigned_to}</span>}
        <time>{"updated_at" in item ? formatDate(item.updated_at) : formatDate(item.created_at)}</time>
      </span>
    </button>;
  }

  if (!current) return <div className="panel notice"><p role={error ? "alert" : "status"}>{error || "Loading queue…"}</p></div>;

  return (
    <section className="panel queue" aria-label={section === "alerts" ? "Alert queue" : "Case queue"}>
      {(error || groupError) && <p className="notice" role="alert">{groupError || error}</p>}
      {section === "alerts" && filtered && openGroupedCase && current.items.length > 0 && <p className="notice">Clear filters to link an alert group to a case.</p>}
      {section === "alerts" && current.items.length > 0 && <label className="triage-toggle">
        <input type="checkbox" checked={grouped} onChange={(event) => setGrouped(event.target.checked)} /> Group related alerts
      </label>}
      {current.items.length === 0 ? <p className="notice">{filtered ? "No records match these filters." : section === "alerts" ? "No alerts yet." : "No cases yet."}</p> : (
        <ul>
          {[...groups.entries()].map(([key, items]) => {
            const lead = items[0];
            if (!lead) return null;
            if (items.length === 1 || "status" in lead) return <li key={key}>{queueRow(lead)}</li>;
            const alerts = items.filter((item): item is Alert => !("status" in item));
            const cases = new Set(alerts.flatMap(({ case_id }) => case_id ? [case_id] : []));
            const canLink = cases.size < 2 && alerts.some((item) => !item.case_id);
            const existing = alerts.find((item) => item.case_id);
            const unassigned = alerts.filter((item) => !item.case_id);
            const toLink = existing ? [existing, ...unassigned.slice(0, 49)] : unassigned.slice(0, 50);
            return <li key={key}>
              {queueRow(lead)}
              <details className="triage-group">
                <summary>{alerts.length} related alerts · {lead.group_actor || lead.group_source || "Same event"}</summary>
                <ul aria-label="Related alerts">{alerts.slice(1).map((item) => <li key={item.id}>{queueRow(item)}</li>)}</ul>
                {cases.size > 1 && <p>These alerts are linked to different cases.</p>}
                {openGroupedCase && !filtered && canLink && <button type="button" disabled={busy}
                  onClick={() => void groupCase(toLink)}>{cases.size ? "Link alerts to case" : "Open case for group"}{unassigned.length + Number(!!existing) > 50 && " (up to 50)"}</button>}
                {openGroupedCase && !canLink && cases.size === 1 && existing?.case_id &&
                  <button type="button" onClick={() => openGroupedCase(existing.case_id!)}>View group case</button>}
              </details>
            </li>;
          })}
        </ul>
      )}
      {current.next && <div className="notice"><button disabled={loading} onClick={loadMore}>{loading ? "Loading…" : "Load more"}</button></div>}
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

function AlertDetail({ path, tenant, refresh, writable, showCase, showEvent }: {
  path: string; tenant: string; refresh: number; writable: boolean; showCase: (id: string) => void; showEvent: (id: string) => void;
}) {
  const { data, error } = useRecord<Evidence>(path, refresh);
  const [opening, setOpening] = useState(false);
  const [actionError, setActionError] = useState("");
  async function openCase() {
    setOpening(true);
    setActionError("");
    try {
      const item = await api<Case>(path + "/case", { method: "POST", body: "{}" });
      showCase(item.id);
    } catch (failure) {
      setActionError(message(failure));
      setOpening(false);
    }
  }

  if (error || !data) return <p className="notice" role={error ? "alert" : "status"}>{error || "Loading evidence…"}</p>;
  return (
    <div className="detail-body">
      <Severity level={data.severity} />
      <h2>{data.title}</h2>
      <p><a href={evidenceURL(tenant, "alert", path.slice(path.lastIndexOf("/") + 1))}>Permanent alert link</a></p>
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
      {!!data.sequence_events?.length && <section aria-label={data.signin_sequence ? "Matching sign-in sequence" : "Matching event sequence"}>
        <h3>{data.signin_sequence ? "Matching sign-in sequence" : "Matching event sequence"}</h3>
        <ol className="entity-events">
          {data.sequence_events.map((item) => <li key={item.id}>
            <a href={evidenceURL(tenant, "event", item.id)}>{item.source_event_id}</a>
            <span>{data.signin_sequence ? "Failed sign-in" : "Matching event"} · {item.source} · {formatDate(item.time)}</span>
          </li>)}
          <li><a href={evidenceURL(tenant, "event", data.event_id)}>{data.source_event_id}</a>
            <span>{data.signin_sequence ? "Successful sign-in" : "Triggering event"} · {data.source} · {formatDate(data.event.time)}</span></li>
        </ol>
      </section>}
      <button onClick={() => showEvent(data.event_id)}>{data.event.firewall ? "Open firewall event" : "Open source event"}</button>
      <details open><summary>Normalized event</summary><pre>{JSON.stringify(data.event, null, 2)}</pre></details>
      {data.raw !== undefined && <details><summary>Raw evidence</summary><pre>{data.raw}</pre></details>}
      {data.event.endpoint && <EndpointSnapshots path={path} tenant={tenant} refresh={refresh} />}
      <InvestigationGraph path={path + "/graph"} tenant={tenant} refresh={refresh} />
      <EntityTimeline path={path + "/investigation"} tenant={tenant} refresh={refresh} showEvent={showEvent} />
      {actionError && <p role="alert">{actionError}</p>}
      {data.case_id ? <button className="primary" onClick={() => showCase(data.case_id!)}>View case</button> :
        writable && <button className="primary" disabled={opening} onClick={openCase}>{opening ? "Opening…" : "Open case"}</button>}
    </div>
  );
}

function EventRows({ items, selected, onSelect }: {
  items: EventRecord[]; selected?: string; onSelect: (id: string) => void;
}) {
  return (
    <ul>
      {items.map((item) => (
        <li key={item.id}>
          <button className="queue-row" aria-pressed={item.id === selected} onClick={() => onSelect(item.id)}>
            <span className="queue-copy">
              <strong>{item.event.message || item.source_event_id}</strong>
              <span>{item.event.actor || item.source}</span>
            </span>
            <span className="queue-meta"><time>{formatDate(item.event.time)}</time></span>
          </button>
        </li>
      ))}
    </ul>
  );
}

function searchPath(base: string, query = "", source = "", actor = "") {
  return base + "/events?" + new URLSearchParams({ q: query, source, actor, to: new Date().toISOString() });
}

function EventSearch({ base, selected, onSelect, onSearch }: {
  base: string; selected?: string; onSelect: (id: string) => void; onSearch: () => void;
}) {
  const [path, setPath] = useState(() => searchPath(base));
  const [archive, setArchive] = useState(false);
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const values = new FormData(event.currentTarget);
    setPath(searchPath(base, String(values.get("query")), String(values.get("source")), String(values.get("actor"))));
    onSearch();
  }
  return (
    <section className="panel queue" aria-label="Event search results">
      <button type="button" aria-pressed={archive} onClick={() => setArchive((value) => !value)}>Event archive</button>
      {archive ? <ArchivedEventList path={base + "/event-archive"} onSelect={onSelect} /> : <>
      <form className="search-form notice" onSubmit={submit}>
        <label>Actor or message<input name="query" type="search" maxLength={160} /></label>
        <label>Source<input name="source" maxLength={128} /></label>
        <label>Exact actor<input name="actor" maxLength={256} /></label>
        <button type="submit">Search last 24 hours</button>
      </form>
      <EventSearchResults key={path} path={path} selected={selected} onSelect={onSelect} />
      </>}
    </section>
  );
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

function EventSearchResults({ path, selected, onSelect }: {
  path: string; selected?: string; onSelect: (id: string) => void;
}) {
  const { current, error, loading, loadMore } = usePage<EventRecord>(path, 0);
  return (
    <>
      {error && <p className="notice" role="alert">{error}</p>}
      {!error && !current && <p className="notice" role="status">Loading events…</p>}
      {current?.items.length === 0 && <p className="notice">No matching events.</p>}
      {current?.items.length ? <EventRows items={current.items} selected={selected} onSelect={onSelect} /> : null}
      {current?.next && <div className="notice"><button disabled={loading} onClick={loadMore}>{loading ? "Loading…" : "Load more"}</button></div>}
    </>
  );
}


type GraphKind = "entity" | "identity" | "device" | "event" | "alert" | "case" | "indicator";
type GraphNode = { key: string; kind: GraphKind; label: string; context?: string; record_id?: string };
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

function InvestigationGraph({ path, tenant, refresh }: { path: string; tenant: string; refresh: number }) {
  const [open, setOpen] = useState(false);
  return <details onToggle={(event) => setOpen(event.currentTarget.open)}>
    <summary>Investigation graph</summary>
    {open && <GraphNeighborhood path={path} tenant={tenant} refresh={refresh} />}
  </details>;
}

function GraphNeighborhood({ path, tenant, refresh }: { path: string; tenant: string; refresh: number }) {
  const { data, error } = useRecord<GraphData>(path, refresh);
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
      <p><a href={evidenceURL(tenant, "event", data.id)}>Permanent event link</a></p>
      <p>Event ID <code>{data.id}</code></p>
      <p>{data.source} · {formatDate(data.event.time)}</p>
      {data.archived_at && <p>Retrieved from archive · {formatDate(data.archived_at)}</p>}
      {data.event.message && <p>{data.event.message}</p>}
      {data.event.endpoint && <DefenderEvidence evidence={data.event.endpoint} />}
      {data.event.firewall && <FirewallTraffic evidence={data.event.firewall} />}
      <details open><summary>Normalized event</summary><pre>{JSON.stringify(data.event, null, 2)}</pre></details>
      {data.raw !== undefined && <details><summary>Raw evidence</summary><pre>{data.raw}</pre></details>}
      {!data.archived_at && <InvestigationGraph path={path + "/graph"} tenant={tenant} refresh={0} />}
      {alertID && showAlert && <button onClick={() => showAlert(alertID)}>View alert</button>}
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

function evidenceURL(tenant: string, kind: "alert" | "event" | "case", id: string) {
  return "/?" + new URLSearchParams({ evidence: kind, tenant, id });
}

function CaseActivityTimeline({ path, membership, refresh, writable, changed }: {
  path: string; membership: Membership; refresh: number; writable: boolean; changed: () => void;
}) {
  const [open, setOpen] = useState(false);
  return <details onToggle={(event) => setOpen(event.currentTarget.open)}>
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
  return <form className="notice search-form" aria-label="Investigation task editor" onSubmit={submit}>
    <label>Task title<input value={title} required maxLength={200} onChange={(event) => setTitle(event.target.value)} /></label>
    {canAssign && <CaseTaskOwner base={base} owner={owner} change={setOwner} />}
    <button disabled={busy || !title.trim()}>Save task</button>
    <button type="button" disabled={busy} onClick={cancel}>Cancel task edit</button>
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
  return <details onToggle={(event) => setOpen(event.currentTarget.open)}>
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
  return <form className="notice search-form" onSubmit={upload}>
    <label>Evidence file<input type="file" required disabled={busy} onChange={(event) => {
      setFile(event.target.files?.[0]); setUploadID(crypto.randomUUID()); setError(""); setStatus("");
    }} /></label>
    <label>Acquisition note<textarea maxLength={1000} disabled={busy} value={note}
      onChange={(event) => setNote(event.target.value)} /></label>
    <p className="muted">Up to 4 MiB per file. Files download as attachments.</p>
    <button disabled={busy || !file}>{busy ? "Uploading…" : "Upload evidence"}</button>
    {status && <p role="status">{status}</p>}
    {error && <p role="alert">{error}</p>}
  </form>;
}

function CaseDetail({ path, base, refresh, writable, saved, showAlert, membership, showEvent }: {
  path: string; base: string; refresh: number; writable: boolean; saved: () => void; membership: Membership; showAlert?: (id: string) => void; showEvent?: (id: string) => void;
}) {
  const { data, error, setData } = useRecord<Case>(path, refresh);
  if (error || !data) return <p className="notice" role={error ? "alert" : "status"}>{error || "Loading case…"}</p>;
  return (
    <div className="detail-body">
      <Severity level={data.severity} />
      <h2>{data.title}</h2>
      <p className="muted">Updated {formatDate(data.updated_at)}</p>
      <p><a href={evidenceURL(membership.tenant, "case", data.id)}>Permanent case link</a></p>
      {showAlert && <button onClick={() => showAlert(data.alert_id)}>View alert evidence</button>}
      {data.priority_review && <p>Priority review active</p>}
      {data.disposition_held && <p>Disposition hold active</p>}
      {writable && !data.disposition_held ? <CaseEditor key={data.revision} item={data} path={path} saved={(updated) => { setData(updated); saved(); }} /> : (
        <dl><dt>Status</dt><dd>{statusLabels[data.status]}</dd><dt>Notes</dt><dd>{data.note || "No notes yet."}</dd></dl>
      )}
      {membership.scopes.includes("events:read") && <CaseArtifactPanel key={"artifact:" + data.id}
        path={path} refresh={refresh} writable={writable} changed={saved} />}
      <CaseClosureReports key={"closure:" + data.id} path={path} tenant={membership.tenant} refresh={refresh}
        canExport={membership.scopes.includes("alerts:read") && membership.scopes.includes("events:read")} />
      <CaseChecklist key={data.id} path={path} base={base} refresh={refresh} writable={writable}
        canAssign={membership.scopes.includes("cases:coordinate")} changed={saved} />
      <CaseActivityTimeline path={path} membership={membership} refresh={refresh} writable={writable} changed={saved} />
      <CaseAssignments path={path} base={base} item={data} refresh={refresh}
        canAssign={membership.scopes.includes("cases:coordinate")} saved={(updated) => { setData(updated); saved(); }} />
      {membership.scopes.includes("cases:coordinate") && <CaseIntegrations path={path + "/integrations"}
        canCreate={membership.scopes.includes("cases:jira")} />}
      {showEvent && data.has_endpoint_evidence && <EndpointSnapshots path={base + "/alerts/" + data.alert_id}
        tenant={membership.tenant} refresh={refresh} />}
      {showEvent && <InvestigationGraph path={path + "/graph"} tenant={membership.tenant} refresh={refresh} />}
      {showEvent && <EntityTimeline path={"tenants/" + encodeURIComponent(membership.tenant) + "/alerts/" + data.alert_id + "/investigation"}
        tenant={membership.tenant} refresh={refresh} showEvent={showEvent} />}
      {showEvent && <CopilotPanel path={path + "/copilot"} revision={data.revision} refresh={refresh} writable={writable} showEvent={showEvent} />}
      <ResponsePanel path={path + "/responses"} refresh={refresh} membership={membership} changed={saved} />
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
    <details onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary>Response playbooks</summary>
      {open && <ResponseActions path={path} refresh={refresh} membership={membership} changed={changed} />}
    </details>
  );
}

function ResponseActions({ path, refresh, membership, changed }: {
  path: string; refresh: number; membership: Membership; changed: () => void;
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
  const [choice, setChoice] = useState("hold_disposition");
  const [authoring, setAuthoring] = useState(false);
  const [stepCount, setStepCount] = useState(1);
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

  function create(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const fields = new FormData(event.currentTarget);
    const steps = Array.from({ length: stepCount }, (_, index) => ({
      action: fields.get("action-" + index),
      duration_minutes: Number(fields.get("duration-" + index)),
      case_status: fields.get("status-" + index),
      severity: fields.get("severity-" + index),
    }));
    void send<AuthoredPlaybook>(catalogPath, { title: fields.get("title"), steps }, (item) => {
      catalog.setData((items) => [...(items ?? []), item]);
      refreshCatalog((value) => value + 1);
      setChoice(item.id);
      setAuthoring(false);
      setStepCount(1);
      setPreview(undefined);
    });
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
        {authoring && <form className="search-form" aria-label="New playbook" onSubmit={create}>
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
          {stepCount < 2 ? <button disabled={busy} type="button" onClick={() => setStepCount(2)}>Add step</button>
            : <button disabled={busy} type="button" onClick={() => setStepCount(1)}>Remove last step</button>}
          <button disabled={busy} type="submit">Save playbook</button>
        </form>}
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
          <button disabled={busy} type="submit">Dry run</button>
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
    <form onSubmit={submit}>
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

createRoot(document.getElementById("root")!).render(<App />);
