# Connector setup (credentials on your tenant)

All live connectors are **off** until env vars are set. Tests use recorded HTTP mocks; production needs the app registrations below.

## Microsoft 365 / Graph (Teams, OneDrive, SharePoint, mail)

| Variable | Purpose |
|----------|---------|
| `DLP_GRAPH_TENANT_ID` | Directory tenant UUID |
| `DLP_GRAPH_CLIENT_ID` | App registration application ID |
| `DLP_GRAPH_CLIENT_SECRET` | Client secret |
| `DLP_GRAPH_DRIVES` | Comma-separated drive IDs for delta sync |
| `DLP_GRAPH_MAILBOXES` | Mailbox UPNs for Sent Items delta |
| `DLP_GRAPH_TEAMS` | `teamId/channelId` pairs for Teams message pull |

**Azure app registration**

1. Entra ID → App registrations → New → name `DLP-Collector`.
2. Certificates & secrets → client secret → copy to `DLP_GRAPH_CLIENT_SECRET`.
3. API permissions (application, admin consent):
   - `ChannelMessage.Read.All` (Teams messages)
   - `Files.Read.All` or `Sites.Selected` (OneDrive/SharePoint)
   - `Mail.Read` (restricted with Exchange application access policy to listed mailboxes)
4. Optional: Application access policy limiting `Mail.Read` to `DLP_GRAPH_MAILBOXES`.

Trigger: `python -m dlp.cli graph-collect` or cloud ingest marker `__teams_fixtures__` / IM `__live__` when creds present.

## Slack

| Variable | Purpose |
|----------|---------|
| `DLP_SLACK_BOT_TOKEN` | `xoxb-…` bot token |
| `DLP_SLACK_SIGNING_SECRET` | Events API signature verification |
| `DLP_SLACK_CHANNELS` | Channel IDs to poll (`conversations.history`) |
| `DLP_SLACK_WORKSPACE` | Label in events (e.g. `acme.slack.com`) |

**Slack app**

1. api.slack.com → Create app → scoped to workspace.
2. OAuth scopes: `channels:history`, `groups:history`, `im:history` (read-only).
3. Install to workspace; copy bot token.
4. Event Subscriptions: enable; set Request URL to your DLP webhook (verify with signing secret).

## Google Workspace (Drive)

Client module: `dlp/connectors/google_drive.py` (`DriveClient`) — JWT service account, domain-wide
delegation (`DLP_GWS_SUBJECT`), Changes API pagination, per-file permission scan, and `429` backoff.

| Variable | Purpose |
|----------|---------|
| `DLP_GWS_CLIENT_EMAIL` | Service account email |
| `DLP_GWS_PRIVATE_KEY` | PEM private key (or path via `DLP_GWS_KEY_FILE`) |
| `DLP_GWS_SUBJECT` | User to impersonate (domain-wide delegation) |
| `DLP_GWS_DRIVE_IDS` | Shared drives or folder/drive IDs for `changes.list` |
| `DLP_GWS_DOMAIN` | Internal domain for external-share detection (default from subject) |

**Google Cloud**

1. IAM → Service accounts → create → key JSON.
2. Admin console → Security → API controls → Domain-wide delegation → add client ID with scope `https://www.googleapis.com/auth/drive.readonly`.
3. Map JSON fields to env vars above.

Trigger: cloud ingest when credentials are set (`google_drive.ingest_live`), or call `DriveClient` from automation.

## Rate limits

Graph and Slack clients retry `429`/`503` with `Retry-After` backoff (see `dlp/graph.py`, `dlp/connectors/slack_api.py`).

## PDPA

Connectors ingest message/file **content for DLP inspection only**. No keystroke logging, face recognition, or screen-photo detection. Screenshot/shadow features remain policy-off by default.