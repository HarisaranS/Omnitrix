# Cross-source investigation

The **Entity timeline** is available from an alert and its case. It shows the alert event and up to 50 matching events in a 15-minute window on either side of it, ordered newest first by event time. Each entry links to the original normalized event and retained evidence. Late arrivals can appear on refresh. Access requires both alert and event read permissions within the selected tenant.

## Map identities

Apply [009_entity_timeline.sql](../db/009_entity_timeline.sql) before deploying the new application. Run it outside an enclosing transaction so PostgreSQL can create the index concurrently. Configure the same mappings on each API replica.

Add an `entities` array to the protected Omnitrix configuration. Each entry identifies one investigated entity within a tenant. Use an exact pair of collector source name and normalized actor for each alias. The Entra connector uses the user object ID. The CloudTrail connector uses the AWS principal ARN when available and the principal ID otherwise. Verify the mapping before adding it. For role sessions, map an exact session identifier only when you can attribute it to the entity.

```json
{
  "entities": [{
    "tenant": "example",
    "id": "operations-analyst",
    "aliases": [
      {"source": "entra", "actor": "c436b1fe-74f8-443f-b3d6-b255dc38095c"},
      {"source": "aws-cloudtrail", "actor": "arn:aws:iam::123456789012:user/analyst"}
    ]
  }]
}
```

Each source must appear in the tenant's collector configuration. Each entity accepts 2–16 aliases, and each source-and-actor pair can belong to only one entity in that tenant. Without a mapping, the timeline matches the exact actor within the alert's source. The API applies mappings at read time, including to existing events, and records timeline reads in the tenant audit log. Newly generated Copilot summaries use the same matching rules.
