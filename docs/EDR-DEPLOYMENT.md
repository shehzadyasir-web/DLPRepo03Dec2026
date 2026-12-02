# Deploying the DLP agent alongside EDR / antivirus

How to roll the DLP endpoint agent out on PCs that already run an EDR or antivirus product, so that neither
product blocks the other. It is based on the pilot rounds in `docs/PILOT-HYPERV.md`. The status of each product is
given exactly: **tested** means a pilot round ran with that product; **not tested** means the advice is general
and must be checked on a pilot PC first.

| Product | Status | Result |
|---|---|---|
| Microsoft Defender (19 ASR rules in block, Controlled Folder Access, PUA, network protection, cloud High) | **Tested** (round 2, Windows 11 VM) | No conflict, no exclusion needed |
| Bitdefender GravityZone EDR (BEST 8.26) | **Tested** (round 3 VM, round 3b physical laptop) | No conflict for the installed agent; **fresh unsigned builds are blocked** when started from a build or automation folder |
| Kaspersky Endpoint Security | **Not tested** (install was blocked in the lab) | - |
| CrowdStrike Falcon, SentinelOne, Sophos, Trend Micro, ESET | **Not tested** | - |

## 1. What the agent does that an EDR may notice

These are normal for a DLP product but resemble techniques EDRs look for. Tell the EDR team before the pilot.

| Behaviour | Component | Why it is needed |
|---|---|---|
| Runs as a protected **LocalSystem service** (`DLPAgent`) whose stop/delete rights are removed from Administrators | `dlp-agent.exe` | Tamper resistance: stopping it needs a signed `DLPA1` code |
| Locks down the ACLs of `C:\Program Files\DLP Agent` and `C:\ProgramData\DLPAgent` | service | Users must not edit the policy or the binaries |
| Starts a **user-session helper** from the `Run` key (`DLPAgentHelper`) and the clipboard component (`DLPClipGuard`) | `dlp-agent.exe user-helper`, `dlp-clipguard.exe` | Watches mapped shares and sync folders in the user's context; shows warn/block dialogs |
| **Watches directories** (ReadDirectoryChangesW) and **polls removable drives** | service, helper | Detects copies to USB, shares, OneDrive/Dropbox folders |
| **Moves files** out of USB / share / sync folders into a quarantine and leaves a stub `.txt` | service, helper | Block and quarantine actions. Looks like ransomware-style file activity to some heuristics |
| Reads the **clipboard** and hooks clipboard changes in RDP sessions | `dlp-clipguard.exe` | Clipboard channel |
| Is started by Chrome/Edge as a **native messaging host** (`chrome-extension://...` argument) | `dlp-agent.exe` | Browser channel (uploads, pastes, AI prompts) |
| **Replaces its own executable** on self-update (signed `DLPU1` manifest, keeps the previous binary for rollback) | service | Agent updates |
| Talks HTTPS to the DLP server only | service, helper | Heartbeat, policy, events |

## 2. Before the pilot

1. **Code-sign every executable** (`dlp-agent-*.exe`, `dlp-clipguard-*.exe`) with the company's code-signing
   certificate and an RFC 3161 timestamp. Most EDR products trust by publisher; an unsigned build will
   eventually be blocked or sent for sandbox analysis. (Bitdefender blocked fresh unsigned builds in the lab.)
2. Publish releases from the **DLP server**, not from a protected endpoint. In round 3, launching new
   executables from an automation session on the endpoint was blocked; the agent's own self-update was not.
3. Agree with the EDR team on the **exclusion type** (section 3) and on who changes the EDR policy. In the lab only
   the dedicated **Test** policy was changed, never the production policy.
4. Pick 3-5 pilot PCs per EDR product and OS version.

## 3. Exclusions

Prefer, in this order: **trust by certificate / publisher** > **by SHA-256 hash** (must be updated for every
release) > **by path**. Never exclude a whole drive, a user-writable folder or a process name alone.

| What | Value |
|---|---|
| Publisher (once signed) | the subject of your code-signing certificate |
| Program folder | `C:\Program Files\DLP Agent\` (`dlp-agent.exe`, `dlp-clipguard.exe`) |
| Data folder (policy, quarantine, logs) | `C:\ProgramData\DLPAgent\` |
| Service | `DLPAgent` |
| Native messaging host name | `com.acme.dlp` |
| Network | the DLP server's HTTPS address |

Exclusion scope: **on-access / real-time scanning and behaviour monitoring (ATC/IDS/ransomware mitigation)** for the
paths above. Do **not** exclude the quarantine folder from on-demand scans: quarantined files are user data and
should still be scanned for malware.

Rounds 2 and 3 ran **without any exclusion** for `C:\Program Files\DLP Agent`; the table above is the fallback if a
product does flag the agent.

## 4. Product notes

**Microsoft Defender / Defender for Endpoint** (tested without MDE)
- No exclusion was needed with the strictest ASR settings. Keep Defender's platform and signatures current: an
  out-of-date Defender in round 2 gave misleading results.
- With MDE, the ASR rule "block executable files unless they meet a prevalence, age or trusted list criterion"
  may block a newly released agent until it is signed and has prevalence. Add the publisher as an indicator
  ("Allow" certificate indicator) before rollout. *Not tested with MDE.*

**Bitdefender GravityZone** (tested)
- Installed agent, updates, USB, share and OneDrive channels: no verdict against any DLP file.
- Fresh unsigned executables in a build folder or started by scripts were blocked. Build and test only in an
  excluded build folder; for production, sign the binaries and add a certificate exclusion.
- **Device Control:** allow approved USB devices by **USB device ID** (`USB\VID_xxxx&PID_xxxx\<serial>`) "from
  discovered devices"; the DLP agent then inspects files written to allowed devices (verified in round 3b).
- **Content Control / Data Protection:** keep off, or point it at different data, so the two products do not
  both act on the same file.
- Lab automation (PowerShell `-EncodedCommand`, scheduled tasks as another user) was correctly flagged. That was
  the test harness, not the product.

**Other EDRs (not tested):** the same pattern applies. Sign the binaries, trust the publisher, watch the EDR console
during the pilot for detections that mention `dlp-agent.exe` or `dlp-clipguard.exe`, and look especially at
ransomware or file-move heuristics (quarantine moves) and clipboard-monitoring alerts.

## 5. Pilot checks per EDR product

Run them on each pilot PC after installing the agent. Record the result in `docs/PILOT-HYPERV.md`.

1. The agent installs and the service starts. In the console, the Agents tab shows it **protected** and with a
   recent heartbeat.
2. The EDR console shows **no detection, quarantine or block** naming a DLP file.
3. USB: copying the synthetic card file is detected (and blocked if the policy blocks).
4. Share and OneDrive: the same file is moved to quarantine within a few seconds, with its stub.
5. Browser: a synthetic card number pasted into a test page is detected. Clipboard: likewise for an RDP session,
   if used.
6. Self-update: publish a new signed release to the pilot ring; the agent applies it and reports `healthy`.
7. Uninstall with an approved `DLPA1` code works, and the EDR does not flag the removal.
8. CPU and memory: compare with round 2 (service about 0.3 % of one core and 76 MB).

## 6. If the EDR blocks the agent

- Do **not** turn the EDR off or widen exclusions on your own: raise it with the EDR owner. Follow the same rule as
  the lab, where the EDR was never worked around.
- Collect the detection name, the file hash and the EDR's own event ID. Check the agent log
  (`C:\ProgramData\DLPAgent\agent.log`) and the console's Agents tab (tamper events such as `service_stop` or `binary_changed`).
- An agent that the EDR stops shows up on the server as **silent** (no heartbeat), and as a tamper event if
  the service was stopped. The Overview page counts both.
