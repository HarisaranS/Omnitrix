# Cross-source investigation

The **Entity timeline** is available from an alert and its case. It shows the alert event and up to 50 matching device observations and identity events within 15 minutes on either side of it, newest first. Each entry links to the normalized event and its retained evidence. Late arrivals can appear on refresh. Access requires both alert and event read permissions in the selected workspace.

## Configure verified aliases

Apply [021_endpoint_timeline.sql](../db/021_endpoint_timeline.sql) outside an enclosing transaction so PostgreSQL can create the device index concurrently. Use identical mappings on each API replica.

Add entries to the protected Omnitrix configuration under `entities`. Identity aliases use the exact source and normalized actor. Entra uses the user object ID and CloudTrail uses the AWS principal ARN when available, or the principal ID otherwise. Map an AWS role session only when you can attribute the exact identity to the entity. Defender aliases use the exact collector source and Defender for Endpoint device ID together with the originating Microsoft tenant ID. The Defender source can be registered in workspace Setup or configured statically.

```json
{
  "entities": [{
    "tenant": "example",
    "id": "operations-analyst",
    "aliases": [
      {"source": "entra", "actor": "c436b1fe-74f8-443f-b3d6-b255dc38095c"},
      {"source": "aws-cloudtrail", "actor": "arn:aws:iam::123456789012:user/analyst"},
      {"source": "defender", "device_id": "defender-device-id", "provider_tenant_id": "27a2794b-5be3-4357-8400-cd8b30bf6333"}
    ]
  }]
}
```

Each entity accepts 2–16 aliases. An alias belongs to at most one entity in each workspace. Map a device to an identity only when you can verify the association. Hostnames and display names are shown for context and are not used as join keys. The timeline evaluates all stable device IDs on a Defender alert; an event that matches multiple aliases appears once. A matched event does not expand the timeline into other entities.

Without a verified mapping, the timeline shows exact same-source actor or Defender device ID matches. Defender matches also require the same Microsoft tenant. A Defender observation without a stable device ID remains available as alert evidence. Mappings apply at read time to retained events, including observations collected before this upgrade. Reads are audited and new Copilot summaries use the same correlation rules.
