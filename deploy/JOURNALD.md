# Linux journald connector

Run the connector on a Linux host with systemd-journald and `journalctl`. This release selects system journal entries from `sshd` and `sshd-session`. It maps supported OpenSSH failed password, public key, and keyboard-interactive messages to Omnitrix's **Failed sign-in** detection. Other selected SSH messages remain searchable. The evidence includes the journal cursor, timestamp, and selected fields such as the original message, host, boot ID, unit, and priority. [Journal query options](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html) · [Journal field formats](https://www.freedesktop.org/software/systemd/man/latest/systemd.journal-fields.html)

1. Register a **Generic webhook** source in **Setup → Connectors**. Save its token in a protected file on the connector host. Use a dedicated workspace/source credential and spool directory. Omnitrix derives the destination workspace from the credential.
2. Build with `go build -trimpath -o journald-connector ./cmd/journald-connector`. Install the binary and run it as a dedicated account with read access to the system journal. The [example systemd unit](omnitrix-journald.service) assumes the account `omnitrix-journald`, journal access via the `systemd-journal` group, and the configuration file `/etc/omnitrix/journald.env`.
3. Configure the environment and start the job. Check the collector service log and the source in **Operations**. Verify a recent SSH failure in **Events** and its alert in **Alerts**.

| Setting | Value |
| --- | --- |
| `JOURNALD_HOST_ID` | Stable identifier unique within the workspace source |
| `JOURNALD_SPOOL_DIR` | Dedicated persistent directory with mode `0700` |
| `JOURNALD_SPOOL_BATCHES` | Outstanding batch limit, default 256, from 1 to 4096. Each batch contains up to eight entries |
| `OMNITRIX_INGEST_URL` | HTTPS intake URL ending in `/api/v1/ingest/events` |
| `OMNITRIX_COLLECTOR_TOKEN_FILE` | Protected file containing this workspace/source credential |
| `JOURNALD_DIRECTORY` | Optional absolute directory of journal files for isolated replay. The default reads the host system journal |

The first run reads retained SSH entries oldest first. The connector writes each batch and its final cursor to disk before reading ahead. It resumes after the newest queued or acknowledged cursor, retries with stable IDs, and releases batches after intake acknowledges every event. A full spool pauses journal reads. Size persistent journal storage and the spool for expected outages. Entries removed by journald before they are durably queued are outside the delivery guarantee. If a saved cursor is unavailable, the connector reports the gap and keeps forwarding any existing batches. Investigate journal retention before choosing a fresh spool to replay the surviving records.

Drain the spool before rotating the token. Use a fresh spool for a different host, workspace source, or journal directory. The connector opens no inbound listener.
