/** Mirrors dlp/uam.py labels for incident drawers. */
export const UAM_EVENT_LABELS: Record<string, string> = {
  device_mount: "Removable device connected",
  file_copy: "File written to removable media",
  browser_upload: "Browser file upload",
  browser_paste: "Browser paste",
  browser_form: "Web form submission",
  ai_prompt: "Generative AI prompt or submission",
  network_share_copy: "Network share copy",
  cloud_sync_copy: "Cloud sync folder copy",
  print_job: "Print job",
  clipboard_copy: "Clipboard copy",
  rdp_clipboard: "RDP redirected clipboard",
  inspection_missed: "Inspection timeout (fail-open)",
  log_sensitive_data: "Sensitive data in logs",
};

export function uamLabel(eventType: string | undefined): string {
  if (!eventType) return "—";
  return UAM_EVENT_LABELS[eventType] ?? eventType.replace(/_/g, " ");
}