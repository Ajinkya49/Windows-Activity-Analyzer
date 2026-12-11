# WinSec Triage — Windows Security Event Log Triage Tool

An educational, beginner-friendly **browser-based Security Operations Center (SOC) triage tool** for exploring Windows Security Event Viewer CSV exports.

> **Privacy Guarantee:** Your Windows event logs are analysed locally inside your browser. Files are **not** uploaded to any server, sent to any AI provider, tracked, or transmitted anywhere.

> **Educational Disclaimer:** Findings highlight activity that may deserve investigation and **do not prove malicious behaviour or compromise**. Only analyse logs from systems you own or are authorised to investigate.

---

## Project Purpose

Cybersecurity students often learn Windows Event IDs in isolation—memorising that `4625` means failed logon or `4720` means account creation—without seeing how SOC analysts connect events together.

**WinSec Triage** helps beginners:
1. Understand what common Windows security events mean in plain English.
2. See how individual events correlate into investigative stories (for example, repeated failed logons followed by a successful logon, or account creation followed by privileged group addition).
3. Practise evaluating **possible benign explanations** alongside **suggested investigation steps**.

---

## What Are Windows Event Logs & What Is SOC Triage?

- **Windows Event Logs** are structured records created by Windows and installed services whenever authentication, account changes, process launches, service installations, or audit-log actions occur.
- **SOC Triage** is the initial review process a security analyst performs to separate routine noise from activity that needs deeper investigation—looking at *who*, *what*, *when*, *where*, and *what happened right before or after*.

---

## How to Run Locally on Windows (Nothing to Install)

You do **not** need Node.js, Python, Docker, or a web server to run this tool on your Windows laptop:

1. Download or copy the project folder onto your laptop (`index.html`, `styles.css`, `triage-engine.js`, `samples-data.js`, `script.js`, and `samples/`).
2. Double-click **`index.html`** to open it in Microsoft Edge, Google Chrome, or Firefox.
3. Either click one of the **Demo Data** buttons or upload a `.csv` file from the `samples/` folder (or your own Event Viewer export).

### Hosting as a Static Website Later
Because this project uses plain HTML, CSS, and vanilla JavaScript, you can upload the files directly to any static host (such as GitHub Pages, Netlify, Cloudflare Pages, or an internal lab web server) with no build pipeline or backend required.

---

## How to Export Suitable Windows Event Data

### Method 1: Windows Event Viewer (GUI)
1. Press `Win + R`, type `eventvwr.msc`, and press Enter.
2. Expand **Windows Logs** → **Security**.
3. On the right-hand **Actions** pane, click **Filter Current Log…** and optionally filter by Event IDs such as `4624, 4625, 4688, 4720, 4726, 4728, 4732, 1102`.
4. Click **Save All Events As…** (or **Save Filtered Log File As…**).
5. Change **Save as type** to **CSV (Comma Separated) (*.csv)** and save the file.
6. Upload that CSV into WinSec Triage.

### Method 2: Built-in Windows PowerShell (Consistent Columns)
Depending on Windows version and locale, Event Viewer’s GUI CSV export can sometimes format columns inconsistently or omit detail fields. Built-in Windows PowerShell produces clean UTF-8 CSV exports without installing extra software:

```powershell
Get-WinEvent -FilterHashtable @{
  LogName = 'Security'
  Id      = 4624, 4625, 4688, 4720, 4726, 4728, 4732, 1102
} -MaxEvents 500 |
  Select-Object TimeCreated, Id, LevelDisplayName, ProviderName, MachineName, Message |
  Export-Csv -Path .\security-events.csv -NoTypeInformation -Encoding UTF8
```

*(Version 1 intentionally parses CSV exports only and does **not** parse binary `.evtx` files.)*

---

## Supported Event IDs

| Event ID | Name | Default Priority | What It Helps You Investigate |
| :--- | :--- | :--- | :--- |
| **4624** | Successful Logon | Informational | Account, timestamp, source IP, workstation, logon type |
| **4625** | Failed Logon | Low (higher when repeated) | Mistyped passwords, stale credentials, password guessing |
| **4688** | Process Created | Informational | Process name, parent process, command line, account |
| **4720** | User Account Created | Medium | New local/domain accounts and who created them |
| **4726** | User Account Deleted | Low | Account offboarding or cleanup of temporary accounts |
| **4728** | Member Added to Global Security Group | Medium (High if privileged group) | Privilege changes such as Domain Admins |
| **4732** | Member Added to Local Security Group | Medium (High if privileged group) | Privilege changes such as local Administrators |
| **1102** | Audit Log Cleared | High | Potential defence evasion or log maintenance |
| **4104** | PowerShell Script Block Logging *(optional)* | Informational (Medium if obfuscated) | Visibility into PowerShell commands and encoded scripts |
| **7045** | Service Installed *(optional)* | Medium | New software services or persistence mechanisms |

---

## Detection & Correlation Rules

1. **Rule 1 — Repeated Failed Logons (`4625`)**
   - Triggers when an account reaches the configurable failed-logon threshold (default: **5** attempts, optionally within a **10-minute** window when timestamps parse reliably).
2. **Rule 2 — Failed Logons Followed by Success (`4625` → `4624`)**
   - Highlights sequences where repeated failed logons for an account are followed by a successful logon (`High` investigative priority).
3. **Rule 3 — Account Created Then Privilege Added (`4720` → `4728` / `4732`)**
   - Correlates new account creation followed by group membership addition for the same target account (`High` when added to privileged groups like `Administrators` or `Domain Admins`).
4. **Rule 4 — Security Audit Log Cleared (`1102`)**
   - Flags `1102` events as `High` priority because clearing the Security log removes audit evidence, while noting legitimate maintenance possibilities.
5. **Rule 5 — Administrative / Privilege Activity Summary**
   - Summarises `4720`, `4726`, `4728`, `4732`, `7045`, and `1102` together in one view for analyst review without falsely linking unrelated users.

### Explainable Investigation Scoring
Rather than showing opaque numbers like `"93% malicious"`, each finding displays an **additive investigation score** showing exact contributing factors (for example, `+10 repeated failed logins`, `+20 successful logon following failures`, `+25 privileged group change`, `+30 security log cleared`). This is an **educational prioritisation aid**, not a probability of compromise.

---

## Default Thresholds
- **Failed login threshold:** `5` failed attempts per account
- **Failed login time window:** `10` minutes (when timestamps are reliably parsed; `0` = full dataset)

Thresholds vary significantly between real environments and can be adjusted or reset in the UI.

---

## Included Fictional Sample Datasets

All usernames, hostnames, and IP addresses in `samples/` are strictly fictional and use private IP ranges:

- `samples/normal-windows-events.csv` — Routine logons, normal applications, and a single mistyped password. Expected: Informational baseline only.
- `samples/password-guessing.csv` — Repeated `4625` failures for `jsmith` followed by a `4624` logon. Expected: *Possible Password Guessing Followed By Success*.
- `samples/account-persistence.csv` — `4720` account creation (`temp-admin`) followed by `4732` addition to `Administrators`. Expected: *New Account Granted Privileges*.
- `samples/suspicious-admin-activity.csv` — Mixed scenario with failed/successful logons, account creation, `Domain Admins` addition, service install (`7045`), encoded PowerShell (`4104`), and audit log clearing (`1102`).

---

## False Positives & Honest Limitations

- **False Positives Are Normal:** A burst of `4625` events followed by `4624` often happens when a legitimate user forgets a changed password or an old mapped drive reconnects. Always verify context before escalating.
- **CSV Format Differences:** Column names and `Message` formatting differ across Windows versions, languages, and export methods.
- **Missing Telemetry:** Not every Windows event includes a source IP (for example, local console events), and `4688` command-line or `4104` PowerShell logging only appear if auditing policies are enabled.
- **Regional Timestamp Formats:** If exported timestamps cannot be parsed consistently by the browser, the tool documents the limitation and falls back to CSV row order.
- **Not a SIEM or EDR:** Static browser analysis cannot replace enterprise telemetry, multi-host correlation, endpoint process trees, or human analyst judgement.

---

## Privacy & Security Architecture

- **Zero Network Transmissions:** All CSV parsing, Event ID mapping, and correlation happen locally in browser memory via `FileReader`. No backend, database, cookie, tracker, analytics script, or external API is used.
- **Untrusted Input Handling:** Every value read from an uploaded CSV is rendered strictly via DOM `textContent` APIs—never injected as raw HTML—preventing HTML or JavaScript injection from maliciously crafted log entries.

---

## Future Improvement Ideas (Roadmap Beyond Version 1)
- Direct client-side `.evtx` binary log parsing
- Sysmon Event IDs (e.g., Process Create `1`, Network Connect `3`, Registry `13`)
- Deeper PowerShell `4104` deobfuscation helpers
- Interactive parent-child process-tree visualisation (`4688`)
- Optional MITRE ATT&CK technique tagging
- Login-time anomaly baselining & scheduled task (`4698`) / Windows Defender analysis
- Printable / exportable offline incident triage reports
