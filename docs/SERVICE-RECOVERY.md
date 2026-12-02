# Windows service recovery

During an install or upgrade, the agent checks both Windows Service Control Manager recovery settings. It requests restarts after 5 seconds, 15 seconds and then 30 seconds for subsequent failures, with a one-hour reset interval. The second setting enables recovery for a service-reported failure, which the signed updater uses to restart the agent. If Windows rejects either setting, the command reports the failed operation and the Windows error.

Roll out through the existing pilot ring. On a managed test endpoint, inspect the installed service with `sc.exe qfailure DLPAgent` and `sc.exe qfailureflag DLPAgent`. Verify a restart in an authorized service-failure exercise, confirm the next successful heartbeat, and verify that an approved maintenance stop stays stopped. A running process that hangs needs separate detection. The server can surface its missed heartbeats.

If an install fails after writing the service configuration, correct the reported access or platform error and retry through the authorized upgrade path with the existing configuration. For rollback, deploy the previous signed agent using the existing ring rollback workflow. Recheck both SCM settings on the pilot endpoint after rollback.

## Recovery from an unresponsive print provider

With print monitoring enabled, the agent starts a short-lived copy of its installed executable to read the Windows spooler. Job metadata returns over a pipe. A five-second deadline bounds the query. On failure the agent logs a status message, resumes the service loop, and waits one minute before retrying the spooler. The PrintService Event Log continues to be polled independently. Its commands also have five-second deadlines. A failed initial Event Log read preserves the cursor so the next poll can retry the startup lookback window.

Transient jobs that disappear during the retry interval may only be observable through Event 307. If that log is unavailable too, print coverage is incomplete. Native printer calls, Windows provider latency and the CPU cost of starting the snapshot process on each normal poll should be checked on a pilot endpoint with representative printer mappings. Use the existing signed agent rollback to restore the previous polling behavior. This feature requires no server or database change.

## Authorized maintenance stops

An accepted stop cancels routine heartbeat, policy-fetch, update-download and queue-replay requests. The service makes a best-effort final heartbeat with a separate three-second reporting budget. The final report includes queue depth and pending tamper events. It sends up to 50 events per request, newest batch first, so a recent approval can reach the server during shutdown. Its response cannot trigger a policy fetch, queue replay or installation of an offered update.

The stop command confirms the stopped state through the Windows Service Control Manager. A caller using an approved code waits with query access while the service performs its own stop. If the state cannot be confirmed, the command reports an error. The authorized-group command also makes its own best-effort report with a three-second timeout before requesting a stop. Other local work, including a file operation already in progress, can affect total shutdown time.

If a final heartbeat fails, the agent saves the unacknowledged shutdown events under `%ProgramData%\DLPAgent\shutdown-audit` using Windows DPAPI and the existing data-directory ACLs. A routine heartbeat from the same device ID and server URL retries one retained batch of up to 25 records alongside current events. The agent removes the file after a successful heartbeat response. If the server commits events and its response is lost, the audit trail can contain duplicates. The original event timestamp and approval request ID travel with the retry.

The agent retains up to 256 batches for each device ID and server URL. It logs local storage failures and capacity exhaustion and preserves older files. Check the endpoint log and available disk space if retained batches accumulate. The three-second deadline applies to network reporting. Saving outstanding records also requires local disk time. Recovery requires the original data directory and machine DPAPI keys. An abrupt process termination before the final report and a completed uninstall that removes the directory are outside this recovery path.

During a pilot, stop the agent with an approved maintenance code while the API is unreachable. Restart it, restore connectivity, then verify the original request ID in the server audit trail and check that the corresponding batch clears locally. Confirm SCM state for both approval paths. Before rolling back through the signed agent ring, allow retained batches to drain. Prior versions leave those files unprocessed. No database or credential migration is required.
