"""User activity monitoring event taxonomy (console labels)."""
from __future__ import annotations

# Endpoint + extension event types the product records (see agent/agent.go inboxEventTypes).
UAM_EVENT_LABELS: dict[str, str] = {
    "device_mount": "Removable device connected",
    "file_copy": "File written to removable media",
    "browser_upload": "Browser file upload",
    "browser_paste": "Browser paste",
    "browser_form": "Web form submission",
    "ai_prompt": "Generative AI prompt or submission",
    "network_share_copy": "Network share copy",
    "cloud_sync_copy": "Cloud sync folder copy",
    "print_job": "Print job",
    "clipboard_copy": "Clipboard copy",
    "rdp_clipboard": "RDP redirected clipboard",
    "inspection_missed": "Inspection timeout (fail-open)",
    "log_sensitive_data": "Sensitive data in logs",
}


def label(event_type: str) -> str:
    return UAM_EVENT_LABELS.get(event_type, event_type.replace("_", " ").title())