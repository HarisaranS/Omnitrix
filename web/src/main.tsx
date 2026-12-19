import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import { createRoot } from "react-dom/client";
import "./style.css";

type Membership = { subject: string; tenant: string; role: "analyst" | "viewer"; native_oidc?: boolean };
type Alert = {
  id: string;
  title: string;
  severity: string;
  case_id?: string;
  created_at: string;
  rule_id: string;
  rule_version: number;
};
type Evidence = Alert & {
  source: string;
  source_event_id: string;
  received_at: string;
  event: { time: number; actor?: string; message?: string };
  raw?: string;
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
  updated_at: string;
};

type Section = "alerts" | "cases";
type Selection = { section: Section; id: string };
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
  constructor(message: string, readonly loginURL?: string) {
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
  if (!response.ok) throw new APIError(body.error ?? "The request failed.", body.login_url === "/auth/login" ? body.login_url : undefined);
  return body as T;
}

function message(error: unknown) {
  return error instanceof Error ? error.message : "The request failed.";
}

function useRecord<T>(path: string, refresh: number) {
  const [data, setData] = useState<T>();
  const [error, setError] = useState("");
  const [login, setLogin] = useState<string>();
  useEffect(() => {
    const request = new AbortController();
    setError("");
    setLogin(undefined);
    api<T>(path, { signal: request.signal }).then(
      (value) => { if (!request.signal.aborted) setData(value); },
      (failure: unknown) => {
        if (request.signal.aborted) return;
        setData(undefined);
        setError(message(failure));
        if (failure instanceof APIError) setLogin(failure.loginURL);
      },
    );
    return () => request.abort();
  }, [path, refresh]);
  return { data, error, login, setData };
}

function Severity({ level }: { level: string }) {
  return <span className={"severity severity-" + level}>{level}</span>;
}

function App() {
  const [retry, setRetry] = useState(0);
  const { data: memberships, error, login } = useRecord<Membership[]>("session", retry);
  const [tenant, setTenant] = useState("");
  const membership = memberships?.find((item) => item.tenant === tenant) ?? memberships?.[0];

  const [signOutError, setSignOutError] = useState("");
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
        {membership && (
          <div className="identity">
            <label htmlFor="workspace">Workspace</label>
            <select id="workspace" value={membership.tenant} onChange={(event) => setTenant(event.target.value)}>
              {memberships?.map((item) => <option key={item.tenant}>{item.tenant}</option>)}
            </select>
            <span className="role">{membership.role}</span>
            {membership.native_oidc && <button onClick={signOut}>Sign out</button>}
          </div>
        )}
      </header>
      <main id="main">
        {signOutError && <p role="alert">{signOutError}</p>}
        {membership ? <Workspace key={membership.tenant} membership={membership} /> : (
          <section className="panel notice">
            <h1>Analyst console</h1>
            {error ? <><p role="alert">{error}</p>{login ? <a href={login}>Sign in</a> : <button onClick={() => setRetry(retry + 1)}>Try again</button>}</>
              : <p role="status">Loading your workspaces…</p>}
          </section>
        )}
      </main>
    </>
  );
}

function Workspace({ membership }: { membership: Membership }) {
  const [section, setSection] = useState<Section>("alerts");
  const [selection, setSelection] = useState<Selection>();
  const [refresh, setRefresh] = useState(0);
  const base = "tenants/" + encodeURIComponent(membership.tenant);
  const alerts = section === "alerts";
  function navigate(to: Section) {
    setSection(to);
    setSelection(undefined);
  }
  function showCase(id: string) {
    setSection("cases");
    setSelection({ section: "cases", id });
    setRefresh((count) => count + 1);
  }
  return (
    <>
      <nav className="sections" aria-label="Analyst tools">
        <button aria-current={alerts ? "page" : undefined} onClick={() => navigate("alerts")}>Alerts</button>
        <button aria-current={!alerts ? "page" : undefined} onClick={() => navigate("cases")}>Cases</button>
      </nav>
      <div className="heading">
        <h1>{alerts ? "Alert queue" : "Cases"}</h1>
        <button onClick={() => setRefresh(refresh + 1)}>Refresh</button>
      </div>
      <div className={selection ? "workspace with-detail" : "workspace"}>
        <Queue key={section} base={base} section={section} refresh={refresh}
          selected={selection?.section === section ? selection.id : undefined}
          onSelect={(id) => setSelection({ section, id })} />
        {selection && (
          <section className="panel detail" aria-label="Investigation details">
            <div className="detail-toolbar">
              <span>{selection.section === "alerts" ? "Alert details" : "Case details"}</span>
              <button onClick={() => setSelection(undefined)}>Close</button>
            </div>
            {selection.section === "alerts" ? (
              <AlertDetail key={selection.id} path={base + "/alerts/" + selection.id} refresh={refresh}
                writable={membership.role === "analyst"} showCase={showCase} />
            ) : (
              <CaseDetail key={selection.id} path={base + "/cases/" + selection.id} refresh={refresh}
                writable={membership.role === "analyst"} saved={() => setRefresh((count) => count + 1)}
                showAlert={(id) => setSelection({ section: "alerts", id })} />
            )}
          </section>
        )}
      </div>
    </>
  );
}

function Queue({ base, section, refresh, selected, onSelect }: {
  base: string; section: Section; refresh: number; selected?: string; onSelect: (id: string) => void;
}) {
  const path = base + "/" + section;
  const { data, error } = useRecord<Page<Alert | Case>>(path, refresh);
  const [extra, setExtra] = useState<{ origin: Page<Alert | Case>; page: Page<Alert | Case> }>();
  const [moreError, setMoreError] = useState("");
  const [loading, setLoading] = useState(false);
  const current = extra && extra.origin === data ? extra.page : data;

  async function loadMore() {
    if (!data || !current?.next) return;
    setLoading(true);
    setMoreError("");
    try {
      const next = await api<Page<Alert | Case>>(path + "?after=" + encodeURIComponent(current.next));
      setExtra({ origin: data, page: { items: [...current.items, ...next.items], next: next.next } });
    } catch (failure) {
      setMoreError(message(failure));
    } finally {
      setLoading(false);
    }
  }

  if (!current) return <div className="panel notice"><p role={error ? "alert" : "status"}>{error || "Loading queue…"}</p></div>;

  return (
    <section className="panel queue" aria-label={section === "alerts" ? "Alert queue" : "Case queue"}>
      {(error || moreError) && <p className="notice" role="alert">{error || moreError}</p>}
      {current.items.length === 0 ? <p className="notice">{section === "alerts" ? "No alerts yet." : "No cases yet."}</p> : (
        <ul>
          {current.items.map((item) => (
            <li key={item.id}>
              <button className="queue-row" aria-pressed={selected === item.id} onClick={() => onSelect(item.id)}>
                <span className="queue-copy">
                  <strong>{item.title}</strong>
                  <span>{"status" in item ? statusLabels[item.status] : item.case_id ? "Linked to case" : "Unassigned"}</span>
                </span>
                <span className="queue-meta">
                  <Severity level={item.severity} />
                  <time>{"updated_at" in item ? formatDate(item.updated_at) : formatDate(item.created_at)}</time>
                </span>
              </button>
            </li>
          ))}
        </ul>
      )}
      {current.next && <div className="notice"><button disabled={loading} onClick={loadMore}>{loading ? "Loading…" : "Load more"}</button></div>}
    </section>
  );
}

function AlertDetail({ path, refresh, writable, showCase }: {
  path: string; refresh: number; writable: boolean; showCase: (id: string) => void;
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
      <dl>
        <dt>Source</dt><dd>{data.source}</dd>
        <dt>Source event ID</dt><dd>{data.source_event_id}</dd>
        <dt>Event time</dt><dd>{formatDate(data.event.time)}</dd>
        <dt>Received</dt><dd>{formatDate(data.received_at)}</dd>
        <dt>Rule version</dt><dd>{data.rule_version}</dd>
      </dl>
      <details open><summary>Normalized event</summary><pre>{JSON.stringify(data.event, null, 2)}</pre></details>
      {data.raw !== undefined && <details><summary>Raw evidence</summary><pre>{data.raw}</pre></details>}
      {actionError && <p role="alert">{actionError}</p>}
      {data.case_id ? <button className="primary" onClick={() => showCase(data.case_id!)}>View case</button> :
        writable && <button className="primary" disabled={opening} onClick={openCase}>{opening ? "Opening…" : "Open case"}</button>}
    </div>
  );
}

function CaseDetail({ path, refresh, writable, saved, showAlert }: {
  path: string; refresh: number; writable: boolean; saved: () => void; showAlert: (id: string) => void;
}) {
  const { data, error, setData } = useRecord<Case>(path, refresh);
  if (error || !data) return <p className="notice" role={error ? "alert" : "status"}>{error || "Loading case…"}</p>;
  return (
    <div className="detail-body">
      <Severity level={data.severity} />
      <h2>{data.title}</h2>
      <p className="muted">Updated {formatDate(data.updated_at)}</p>
      <button onClick={() => showAlert(data.alert_id)}>View alert evidence</button>
      {writable ? <CaseEditor key={data.revision} item={data} path={path} saved={(updated) => { setData(updated); saved(); }} /> : (
        <dl><dt>Status</dt><dd>{statusLabels[data.status]}</dd><dt>Notes</dt><dd>{data.note || "No notes yet."}</dd></dl>
      )}
    </div>
  );
}

function CaseEditor({ item, path, saved }: { item: Case; path: string; saved: (item: Case) => void }) {
  const [status, setStatus] = useState(item.status);
  const [note, setNote] = useState(item.note);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSaving(true);
    setError("");
    try {
      const updated = await api<Case>(path, { method: "PATCH", body: JSON.stringify({ status, note, revision: item.revision }) });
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
      {error && <p role="alert">{error}</p>}
      <button type="submit" className="primary" disabled={saving}>{saving ? "Saving…" : "Save disposition"}</button>
    </form>
  );
}

createRoot(document.getElementById("root")!).render(<App />);
