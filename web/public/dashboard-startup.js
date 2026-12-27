// Start the first dashboard read while the console bundle loads.
(() => {
  const params = new URLSearchParams(location.search);
  if (params.has("evidence") || params.has("id")) return;
  const page = params.get("page");
  if (page && page !== "dashboard") return;
  const tenant = params.get("tenant");
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 5000);
  const session = fetch("/api/v1/session", {signal:controller.signal, headers:{Accept:"application/json"}})
    .then(async response => {
      if (!response.ok) return;
      const memberships = await response.json();
      return Array.isArray(memberships) ? memberships : undefined;
    })
    .catch(() => undefined);
  window.omnitrixSessionStartup = session;
  const views = new URLSearchParams(location.hash.slice(1));
  const view = views.get("dashboard");
  const request = session
    .then(memberships => {
      if (!memberships || (view && view !== "Overview")) return;
      const membership = tenant ? memberships.find(item => item.tenant === tenant) : memberships[0];
      if (typeof membership?.tenant !== "string" || !membership.scopes?.includes("operations:read") ||
          membership.dashboard_teams?.length) return;
      const path = "tenants/" + encodeURIComponent(membership.tenant) + "/dashboard?catalog=omit&view=overview";
      return fetch("/api/v1/" + path, {signal:controller.signal, headers:{Accept:"application/json"}})
        .then(async response => response.ok ? {path, subject:membership.subject, data:await response.json()} : undefined);
    })
    .catch(() => undefined)
    .finally(() => clearTimeout(timeout));

  window.omnitrixDashboardStartup = request;
  // Retain this response only for the initial workspace render.
  setTimeout(() => {
    if (window.omnitrixSessionStartup === session) delete window.omnitrixSessionStartup;
    if (window.omnitrixDashboardStartup === request) delete window.omnitrixDashboardStartup;
  }, 5000);
})();
