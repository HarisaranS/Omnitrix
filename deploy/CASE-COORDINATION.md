# Case ownership and SLA escalation

Apply [012_case_coordination.sql](../db/012_case_coordination.sql) before upgrading the API and workers. Run at least one instance in `all` or `worker` mode to deliver escalations. API replicas and workers use the same tenant configuration.

## Assignment and handoff

A direct analyst can assign an open or investigating case to any direct analyst in the same tenant. The assignee picker filters the tenant roster by analyst ID. Handing a case to another analyst or clearing an existing assignment requires a handoff note. The case revision protects simultaneous disposition and assignment edits.

Cases show the current assignee and assignment history. The incoming analyst receives an in-app notification with a link to the case. The handoff note stays in the case history. The audit log attributes the assignment, handoff, or unassignment to the acting analyst and records the case revision and former and new owners. Notifications are personal, tenant-scoped, and can be marked as read.

## SLA policy

Each new case receives a deadline from its severity at opening. Defaults are 60 minutes for critical, 240 for high, 1,440 for medium, and 4,320 for low. Existing active cases without deadlines are initialized by the worker using their original creation times. Cases previously closed without a deadline receive one if reopened. A policy change applies to subsequently initialized cases.

```json
{
  "case_slas": [{
    "tenant": "example",
    "minutes_by_severity": {"critical": 30, "high": 120},
    "escalation_recipients": ["on-call-analyst"]
  }]
}
```

Severity overrides accept 1–43,200 minutes. Escalation recipients must be direct analysts in the same tenant. Configure up to 32 escalation recipients per tenant.

If a case remains open or investigating after its deadline, the worker sends one in-app escalation to the eligible assignee and the configured escalation recipients. With no eligible assignee or configured recipient, the tenant's direct analysts receive it. The escalation marker, notifications, and audit entry share one database transaction. Reopening retains the original deadline and escalation marker. Disposition records whether a case met its deadline, including cases resolved after the deadline before the next sweep. SOC 2 and ISO 27001 response evidence includes assignment and escalation audit records.
