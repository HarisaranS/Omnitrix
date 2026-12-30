export const connectorFamilies = [
  "Identity and collaboration", "Cloud", "Endpoint and host", "Network and email",
  "SIEM and SOAR", "Threat intelligence and exposure", "Case integrations",
] as const;
export type ConnectorFamily = typeof connectorFamilies[number];

type CatalogEntry = {
  name: string;
  coverage: string;
  guide: string;
  method: "Native API" | "Host collector" | "Syslog" | "CEF forwarding" | "HTTPS intake" | "Case integration";
  setup: "Workspace Setup" | "Deployment-managed" | "Tenable settings" | "Case integration settings";
};

const webhook = {setup:"Workspace Setup", guide:"SYSLOG-GATEWAY"} as const;
const api = {method:"Native API", setup:"Deployment-managed"} as const;
const cef = {method:"CEF forwarding", setup:"Workspace Setup", guide:"SIEM-AND-CEF"} as const;
const cases = {method:"Case integration", setup:"Case integration settings", guide:"CASE-INTEGRATIONS"} as const;

export const connectorCatalog: Record<ConnectorFamily, readonly CatalogEntry[]> = {
  "Identity and collaboration": [
    {...api, name:"Microsoft Entra", coverage:"Sign-in logs", setup:"Workspace Setup", guide:"PILOT"},
    {...api, name:"Microsoft 365", coverage:"Unified audit logs", guide:"M365-AUDIT"},
    {...api, name:"Google Workspace", coverage:"Login, Admin, and Drive audit reports", guide:"GOOGLE-WORKSPACE-AUDIT"},
    {...api, name:"Okta System Log", coverage:"Organization audit and sign-in events", guide:"OKTA-SYSTEM-LOG"},
  ],
  "Cloud": [
    {...api, name:"AWS CloudTrail", coverage:"Management events", setup:"Workspace Setup", guide:"CLOUDTRAIL"},
  ],
  "Endpoint and host": [
    {...api, name:"Microsoft Defender for Endpoint", coverage:"Alerts with device and file evidence", setup:"Workspace Setup", guide:"DEFENDER"},
    {...api, name:"CrowdStrike Falcon", coverage:"Falcon alerts", guide:"FALCON"},
    {...api, name:"SentinelOne", coverage:"Endpoint threats and Cloud Detection alerts", guide:"SENTINELONE"},
    {...api, name:"Palo Alto Networks Cortex XDR", coverage:"Cortex XDR 5.x issues", guide:"CORTEX-XDR"},
    {...api, name:"Trend Micro Vision One", coverage:"Workbench alerts and Observed Attack Techniques", guide:"VISION-ONE"},
    {method:"Host collector", setup:"Workspace Setup", name:"Windows Event Log", coverage:"Windows Security failed sign-ins (event 4625)", guide:"WINDOWS-EVENTS"},
    {method:"Host collector", setup:"Workspace Setup", name:"Linux journald", coverage:"OpenSSH system journal events", guide:"JOURNALD"},
    {...cef, name:"CrowdStrike Falcon", coverage:"Forwarded endpoint security events"},
    {...cef, name:"SentinelOne", coverage:"Forwarded endpoint security events"},
    {...cef, name:"Palo Alto Networks Cortex XDR", coverage:"Forwarded XDR events"},
    {...cef, name:"Trend Micro Deep Security", coverage:"Forwarded workload security events"},
    {...cef, name:"Trend Micro Apex One", coverage:"Forwarded endpoint security events"},
  ],
  "Network and email": [
    {...webhook, method:"Syslog", name:"RFC 5424 Syslog gateway", coverage:"Generic Syslog and common OpenSSH authentication events"},
    {...webhook, method:"Syslog", name:"Fortinet FortiGate", coverage:"Firewall traffic and denied connections"},
    {...webhook, method:"Syslog", name:"BIND 9 DNS", coverage:"QNAME policy blocks"},
    {...webhook, method:"Syslog", name:"Fortinet FortiMail", coverage:"Blocked phishing messages"},
    {...cef, name:"Palo Alto Networks PAN-OS", coverage:"Forwarded firewall events"},
    {...cef, name:"Check Point", coverage:"Forwarded firewall events"},
    {...cef, name:"Zscaler", coverage:"Forwarded security events"},
  ],
  "SIEM and SOAR": [
    {...api, name:"Microsoft Sentinel", coverage:"Incidents and individual alerts", guide:"SENTINEL"},
    {...api, name:"Splunk", coverage:"Saved search exports", guide:"SIEM-AND-CEF"},
    {...api, name:"Wazuh", coverage:"Wazuh v5 findings", guide:"SIEM-AND-CEF"},
    {...api, name:"IBM QRadar", coverage:"Offenses", guide:"QRADAR"},
    {...api, name:"Palo Alto Networks Cortex XSOAR", coverage:"Cortex XSOAR 8 incidents", guide:"CORTEX-XSOAR"},
    {...api, name:"Splunk SOAR", coverage:"Case containers", guide:"SPLUNK-SOAR"},
    {...api, name:"IBM QRadar SOAR", coverage:"Organization-scoped incidents", guide:"QRADAR-SOAR"},
    {...api, name:"ServiceNow Security Incident Response", coverage:"Security incidents from the Table API", guide:"SERVICENOW-SIR"},
    {method:"HTTPS intake", setup:"Workspace Setup", name:"Generic webhook", coverage:"Normalized OCSF-based event batches", guide:"TENANT-SETUP"},
  ],
  "Threat intelligence and exposure": [
    {...api, name:"MISP", coverage:"Published indicators with an approved feed tag", setup:"Workspace Setup", guide:"MISP"},
    {...api, name:"Tenable Vulnerability Management", coverage:"Vulnerability findings, asset matching, and rescan verification", setup:"Tenable settings", guide:"TENABLE"},
  ],
  "Case integrations": [
    {...cases, name:"Slack", coverage:"Case escalation notifications"},
    {...cases, name:"Jira", coverage:"Case-linked tickets, status, and comments"},
  ],
};
