"""Cloud channel: SaaS applications and cloud object storage (CASB / DSPM-style, API mode).

Native input is a normalized JSON record per activity, produced by thin collectors per provider
(see docs/INTEGRATIONS.md and CLOUD_PROVIDERS below):

SaaS (`source`: m365 | gworkspace | box | slack)
  {id, ts, source, operation: upload|share|download, user, tenant,
   file: {name, size, sha256, content?, labels[], encrypted?},
   share: {scope: anyone|external|internal|users, recipients[]},   # share only
   managed_device: bool, file_count: int, bytes: int}              # download only
Storage (`source`: s3 | azure_blob | gcs | oss)
  {id, ts, source, operation: object_created|object_scan|exposure_change, user?, bucket, key?, public: bool,
   object: {...same as file...}, change: {setting, from, to}}       # exposure_change only

Normalization
  * saas_upload      destination = "saas:<tenant>"   (sanctioned tenants are internal, see org.sanctioned_cloud)
  * saas_share       destinations = recipients, or ["anyone"] for anyone-with-the-link
  * saas_download    destination = "device:managed" | "device:unmanaged"
  * storage_object   destination = "public" if the bucket is public, else "<scheme>://<bucket>"
  * storage_exposure destination = "public" when a bucket/container becomes publicly readable

API mode observes activity after it happens; "block" is remediation (revoke link, restore public-access
block, remove external access) and "quarantine" moves the item to a restricted location. Preventing an
upload *before* it completes requires an inline CASB / SWG (the network channel).
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..idfile import groups_for
from ..models import Action, Channel, ContentPart, Decision, DlpEvent, Visibility
from . import im_slack, im_teams
from .base import Connector, EnforcementResult

SAAS = {"m365", "gworkspace", "box", "slack"}
STORAGE = {"s3": "s3", "azure_blob": "azblob", "gcs": "gs", "oss": "oss"}

# provider -> what API mode can observe / inspect / remediate, and the production integration + permissions.
CLOUD_PROVIDERS: dict[str, dict[str, str]] = {
    "Microsoft 365 (OneDrive, SharePoint, Teams files)": {
        "observe": "uploads, sharing links, external sharing, downloads (Unified Audit Log)",
        "inspect": "file content via Microsoft Graph download; sensitivity labels",
        "remediate": "delete sharing link / remove external permission; move to quarantine library",
        "integration": "Office 365 Management Activity API + Microsoft Graph",
        "permissions": "ActivityFeed.Read; Files.Read.All + Sites.Read.All (inspect); Sites.ReadWrite.All (remediate)",
    },
    "Google Workspace (Drive)": {
        "observe": "uploads, visibility changes (anyone with link / external), downloads (Drive audit log)",
        "inspect": "file content via Drive API export/download; Drive labels",
        "remediate": "delete permission / restrict link; move to quarantine shared drive",
        "integration": "Admin SDK Reports API + Drive API (domain-wide delegation)",
        "permissions": "admin.reports.audit.readonly; drive.readonly (inspect); drive (remediate)",
    },
    "Box": {
        "observe": "uploads, shared links, collaborations, downloads (enterprise events stream)",
        "inspect": "file content via Box API; Box Shield classifications",
        "remediate": "remove shared link / collaboration; move to quarantine folder",
        "integration": "Box enterprise events (admin_logs_streaming) + Files API",
        "permissions": "Manage enterprise properties; Read/Write all files (app access level: enterprise)",
    },
    "Slack (Enterprise Grid)": {
        "observe": "files shared to channels incl. Slack Connect (external) and DMs",
        "inspect": "file and message content via Discovery API",
        "remediate": "tombstone / delete file or message (Discovery API)",
        "integration": "Slack Audit Logs API + Discovery API",
        "permissions": "auditlogs:read; discovery:read (inspect); discovery:write (remediate) - Enterprise Grid only",
    },
    "Amazon S3": {
        "observe": "object writes, bucket policy / ACL / Block Public Access changes (CloudTrail, EventBridge)",
        "inspect": "object content (GetObject) or Amazon Macie findings",
        "remediate": "PutPublicAccessBlock; tag + move object to quarantine bucket",
        "integration": "EventBridge (S3 + CloudTrail) -> collector; optional Macie",
        "permissions": "s3:GetObject, s3:GetBucketPolicyStatus (inspect); s3:PutBucketPublicAccessBlock, s3:PutObjectTagging (remediate)",
    },
    "Azure Blob Storage": {
        "observe": "blob created, container access level / anonymous access changes (Event Grid, Activity Log)",
        "inspect": "blob content (Storage Blob Data Reader) or Defender for Storage sensitive-data findings",
        "remediate": "set allowBlobPublicAccess=false / container private; move blob to quarantine container",
        "integration": "Event Grid system topic -> collector",
        "permissions": "Storage Blob Data Reader (inspect); Storage Account Contributor (remediate)",
    },
    "Google Cloud Storage": {
        "observe": "object finalize, IAM changes granting allUsers (Pub/Sub notifications, Cloud Audit Logs)",
        "inspect": "object content or Sensitive Data Protection (DLP API) findings",
        "remediate": "enforce public access prevention; move object to quarantine bucket",
        "integration": "Pub/Sub notifications + Cloud Audit Logs sink -> collector",
        "permissions": "storage.objects.get (inspect); storage.buckets.update (remediate)",
    },
    "Alibaba Cloud OSS": {
        "observe": "object created, bucket ACL / policy changes (OSS event notification via EventBridge, ActionTrail)",
        "inspect": "object content (GetObject) or Data Security Center findings",
        "remediate": "PutBucketAcl private / Block Public Access; move object to quarantine bucket",
        "integration": "EventBridge (OSS events + ActionTrail) -> collector",
        "permissions": "oss:GetObject (inspect); oss:PutBucketAcl, oss:PutBucketPublicAccessBlock (remediate)",
    },
}

REMEDIATION = {
    ("saas_share", Action.BLOCK): "revoke the sharing link / external permission",
    ("saas_share", Action.QUARANTINE): "move the file to the quarantine location and remove sharing",
    ("saas_upload", Action.BLOCK): "remove the uploaded file (API mode cannot stop the upload itself)",
    ("saas_upload", Action.QUARANTINE): "move the uploaded file to quarantine",
    ("saas_download", Action.BLOCK): "suspend the user's app session (downloads already happened)",
    ("storage_exposure", Action.BLOCK): "re-apply the bucket's public-access block",
    ("storage_object", Action.BLOCK): "restrict the object ACL / re-apply public-access block",
    ("storage_object", Action.QUARANTINE): "move the object to the quarantine bucket",
}


class CloudConnector(Connector):
    id = "cloud-apis"
    channel = Channel.CLOUD
    capabilities = {
        "observe": ["SaaS uploads, sharing (incl. anyone-links, external), downloads",
                    "object storage writes and public-exposure changes"],
        "inspect": ["file / object content via provider APIs where permitted", "sensitivity labels"],
        "block": ["API-mode remediation after the fact: revoke links, restore public-access blocks, quarantine "
                  "- simulated in prototype"],
        "cannot": ["prevent an upload before it completes (needs inline CASB/SWG)",
                   "encrypted or password-protected files", "apps not connected to the collector (shadow IT -> network channel)"],
        "providers": CLOUD_PROVIDERS,
    }

    def __init__(self, directory: dict[str, dict] | None = None, fixtures_dir: Path | None = None):
        super().__init__()
        self.directory = directory or {}
        self.fixtures_dir = fixtures_dir

    def _normalize(self, raw: Any) -> list[DlpEvent]:
        if isinstance(raw, str):
            if raw.strip() == "__casb_scan__":
                from ..casb_scan import findings_to_events, load_fixture_findings
                return findings_to_events(load_fixture_findings(self._fixtures_path()))
            if raw.strip() == "__slack_fixtures__":
                return im_slack.ingest_raw("__fixtures__", self._fixtures_path(), self.directory)
            if raw.strip() == "__teams_fixtures__":
                return im_teams.ingest_raw("__fixtures__", self._fixtures_path(), self.directory)
            recs = [json.loads(l) for l in raw.splitlines() if l.strip()]
        elif isinstance(raw, dict):
            recs = [raw]
        else:
            recs = list(raw)
        out: list[DlpEvent] = []
        for r in recs:
            src = (r.get("source") or r.get("provider") or "").lower()
            # SaaS file share/upload events (cloud_events.jsonl) keep the legacy cloud shape;
            # IM Discovery fixtures (text-only) use im_slack.event_from_record.
            if src == "slack" and not r.get("file"):
                out.append(im_slack.event_from_record(r, self.directory))
            elif src in ("teams", "m365_teams"):
                out.append(im_teams.event_from_record(r, self.directory))
            else:
                out.append(self._one(r))
        return out

    def _fixtures_path(self) -> Path:
        return self.fixtures_dir or Path("fixtures")

    @staticmethod
    def _part(f: dict | None, default_name: str) -> tuple[list[ContentPart], Visibility]:
        if not f:
            return [], Visibility.METADATA_ONLY
        name = f.get("name") or default_name
        if f.get("encrypted") or f.get("truncated"):
            reason = ("file is encrypted / password-protected" if f.get("encrypted") else
                      "download stopped at the collector size limit; the file was not fully inspected")
            parts = []
            if f.get("content") is not None and not f.get("encrypted"):
                parts.append(ContentPart(name, f["content"], f.get("size", len(f["content"])), f.get("sha256"),
                                         f.get("labels", [])))
            parts.append(ContentPart(name, None, f.get("size", 0), f.get("sha256"), f.get("labels", []), False, reason))
            return parts, Visibility.UNINSPECTABLE
        if f.get("content") is not None:
            return [ContentPart(name, f["content"], f.get("size", len(f["content"])), f.get("sha256"),
                                f.get("labels", []))], Visibility.CONTENT
        return [ContentPart(name, None, f.get("size", 0), f.get("sha256"), f.get("labels", []), False,
                            "collector sent metadata only (content not fetched)")], Visibility.METADATA_ONLY

    def _one(self, r: dict) -> DlpEvent:
        src, op = r.get("source"), r.get("operation")
        user = r.get("user")
        groups = r.get("groups") or groups_for(self.directory, user)
        attrs: dict[str, Any] = {"provider": src, "operation": op}
        if src in SAAS:
            parts, vis = self._part(r.get("file"), "file")
            tenant = f"saas:{r.get('tenant', 'unknown')}".lower()
            attrs["tenant"] = tenant
            if op == "upload":
                et, dests, bytes_out = "saas_upload", [tenant], (r.get("file") or {}).get("size", 0)
            elif op == "share":
                sh = r.get("share") or {}
                attrs["share_scope"] = sh.get("scope")
                dests = ["anyone"] if sh.get("scope") == "anyone" else [x.lower() for x in sh.get("recipients", [])]
                et, bytes_out = "saas_share", (r.get("file") or {}).get("size", 0)
            elif op == "download":
                dests = ["device:managed" if r.get("managed_device") else "device:unmanaged"]
                et, bytes_out = "saas_download", int(r.get("bytes", 0))
                attrs["file_count"] = r.get("file_count", 1)
            else:
                raise ValueError(f"unknown SaaS operation {op!r}")
        elif src in STORAGE:
            scheme = STORAGE[src]
            loc = f"{scheme}://{r['bucket']}".lower()
            attrs.update({"bucket": loc, "public": bool(r.get("public"))})
            if op in ("object_created", "object_scan"):
                parts, vis = self._part(r.get("object"), r.get("key", "object"))
                et, bytes_out = "storage_object", (r.get("object") or {}).get("size", 0)
                dests = ["public"] if r.get("public") else [loc]
                attrs["object_key"] = r.get("key")
            elif op == "exposure_change":
                parts, vis, bytes_out, et = [], Visibility.METADATA_ONLY, 0, "storage_exposure"
                attrs["change"] = r.get("change")
                dests = ["public"] if r.get("public") else [loc]
            else:
                raise ValueError(f"unknown storage operation {op!r}")
        else:
            raise ValueError(f"unknown cloud source {src!r}")
        return DlpEvent(Channel.CLOUD, f"cloud-{src}", et, r["ts"], user, groups, r.get("tenant") or r.get("bucket"),
                        dests[0] if dests else None, dests, None, parts, vis, int(bytes_out or 0), r.get("id"), attrs)

    def enforce(self, decision: Decision) -> EnforcementResult:
        what = REMEDIATION.get((decision.event.event_type, decision.effective_action))
        planned = REMEDIATION.get((decision.event.event_type, decision.action))
        if what:
            detail = f"[SIMULATED] {self.id} would {what}"
        elif planned and decision.mode == "monitor":
            detail = f"[SIMULATED] monitor mode: alert only; with cloud enforcement enabled it would {planned}"
        else:
            detail = f"[SIMULATED] {self.id} would apply '{decision.effective_action.value}'"
        return EnforcementResult(self.id, decision.action, decision.effective_action, True, detail)
