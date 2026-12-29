# Case 001: LSASS memory read by PowerShell on WORKSTATION5

| | |
|---|---|
| **Alert** | LSASS process access on `WORKSTATION5.theshire.local`, 2020-08-07 14:32:56 UTC |
| **Verdict** | **Escalate**: confirmed credential dumping |
| **Confidence** | High |
| **Host** | `WORKSTATION5.theshire.local` (172.18.39.5) |
| **Account** | `THESHIRE\pgustavo`, elevated token (High integrity) |
| **Malicious process** | `powershell.exe`, PID 1648, ProcessGuid `{297bc33e-65d0-5f2d-8207-000000000400}` |
| **Command and control** | `http://10.10.10.5/admin/get.php` |
| **Data** | OTRF Security Datasets, `empire_mimikatz_logonpasswords_2020-08-07103224.json` (6,026 events, 3 hosts) |
| **Event IDs** | `event_id` column of the `events` table built by `scripts/load.py` |

## Summary

A PowerShell process running as `THESHIRE\pgustavo` with administrator rights was controlled
remotely through an Empire agent that called home to `10.10.10.5` over HTTP every ~5 seconds.
At 14:32:56 UTC it loaded the Windows libraries Mimikatz depends on and opened LSASS with
permission to read its memory, which is how logon credentials are stolen. Two independent log
sources (Sysmon and the Windows Security log) record the same access, so the alert is a true
positive. Any credential cached on WORKSTATION5 at that time should be treated as compromised.

## Timeline (UTC)

The host logs local time (`EventTime`, UTC-4) next to UTC (`UtcTime`, `@timestamp`). All times
below are UTC; Security log times were converted.

| Time | Event IDs | What happened |
|---|---|---|
| before 14:32:18 | none | PowerShell PID 1648 starts with an encoded launcher command (see *Launcher*). The start itself is outside the recording. |
| 14:32:22.751 | 7, Security 6 | First recorded beacon to `10.10.10.5:80` |
| 14:32:22 to 14:35:19 | 35 × Sysmon 3, 35 × Security 5156 | Beacons every ~5.2 s to the same address, for the whole recording |
| 14:32:45.616 to .755 | 202, 209, 226 | PowerShell management modules load (task execution starting) |
| 14:32:45.863 | 826 | DNS query for its own hostname, `WORKSTATION5` → 172.18.39.5 |
| 14:32:45.881 | 282, Security 303 | Spawns `whoami.exe /user` as `THESHIRE\pgustavo`, High integrity: the operator checks who they are |
| 14:32:55.821 to 14:32:56.540 | 2430 to 2450 | Loads 18 DLLs in under a second, including `cryptdll`, `samlib`, `vaultcli`, `WinSCard`, `hid`, `netapi32`, `logoncli` |
| 14:32:56.540 | **2451** | **Opens `lsass.exe` (PID 768) with `GrantedAccess 0x1010`** (query + read memory). CallTrace ends in `UNKNOWN(000002EE319439BF)` |
| 14:32:56 | Security **2460**, **2461** | Security log confirms: handle to `lsass.exe` requested with `0x1010` (4656), then memory read with `0x10` (4663) |
| 14:35:19.697 | 6016 | Last recorded beacon; the agent is still active when the recording ends |

## Evidence

| # | Claim | Event IDs | Why it supports the claim |
|---|---|---|---|
| 1 | PowerShell read LSASS memory | 2451 | Sysmon 10: `SourceImage` powershell.exe, `TargetImage` lsass.exe, `GrantedAccess 0x1010` = `PROCESS_QUERY_LIMITED_INFORMATION` (0x1000) + `PROCESS_VM_READ` (0x10) |
| 2 | The read is confirmed by a second log source | 2460, 2461 | Security 4656 requests the same `0x1010` on lsass.exe; 4663 records the actual `0x10` (read) access |
| 3 | The access is out of place | 818, 822, 4206 | The only other LSASS accesses come from `svchost.exe` with `0x1000` or `0x2000`, which cannot read memory |
| 4 | The code that read LSASS was not loaded from a file on disk | 2451 | The CallTrace ends in `UNKNOWN(...)`: memory not backed by a module, typical of code loaded reflectively in memory |
| 5 | Mimikatz was being prepared | 2430 to 2450 | A burst of credential-related DLLs within one second of the access; the same combination detection rules use for in-memory Mimikatz |
| 6 | The process is remote-controlled (C2) | 35 Sysmon 3 events, ids 7 to 6016; 35 Security 5156 events, ids 6 to 6014 | One destination (`10.10.10.5:80`), plain HTTP, regular ~5.2 s interval, for the whole life of the process |
| 7 | The process is an Empire stager | 282 (`ParentCommandLine`) | Launched as `powershell.exe -noP -sta -w 1 -enc …`. The decoded command disables script block logging, bypasses AMSI, and downloads tasks from `http://10.10.10.5/admin/get.php` with a browser user agent and RC4-encrypted traffic |
| 8 | The attacker has administrator rights | 282, 303 | `IntegrityLevel High`, `TokenElevationType %%1937` (full elevated token). Reading LSASS requires this |
| 9 | The operator checked their identity | 282, 303 | `whoami.exe /user`, child of PID 1648, 11 s before the LSASS access |

### Launcher

The parent command line recorded in event 282 holds the process's own launch command,
Base64-encoded UTF-16 (`-enc`). Decoded, it:

1. Turns off PowerShell **script block logging** in the running session.
2. Sets `amsiInitFailed`, disabling the **Anti-Malware Scan Interface** for this process.
3. Creates a `WebClient` with an Internet Explorer 11 user agent and the system proxy.
4. Downloads from `http://10.10.10.5` + `/admin/get.php` with a session cookie, decrypts the
   response with RC4, and executes it: the standard Empire HTTP stager.

Step 1 explains why the PowerShell logs (4,644 events on WORKSTATION5) show pipeline executions
with an empty command line (`.`, for example event 2259) instead of the attacker's script.

## MITRE ATT&CK mapping

| Tactic | Technique | Evidence |
|---|---|---|
| Execution | T1059.001 Command and Scripting Interpreter: PowerShell | 282 (launcher), all PowerShell activity |
| Defense Evasion | T1027 Obfuscated Files or Information (encoded command) | 282 |
| Defense Evasion | T1562.001 Impair Defenses: Disable or Modify Tools (AMSI bypass, script block logging off) | 282 (decoded), 2259 |
| Defense Evasion | T1620 Reflective Code Loading (suspected) | 2451 CallTrace |
| Discovery | T1033 System Owner/User Discovery | 282, 303 |
| Command and Control | T1071.001 Application Layer Protocol: Web Protocols | 7 to 6016, 6 to 6014 |
| Command and Control | T1573.001 Encrypted Channel: Symmetric Cryptography (RC4) | 282 (decoded) |
| **Credential Access** | **T1003.001 OS Credential Dumping: LSASS Memory** | **2451, 2460, 2461**, 2430 to 2450 |

## What I don't know

- **How the stager got there.** PID 1648 started before the recording, so there is no process
  creation event and no parent. Initial access (phishing, lateral movement, a user running a
  script) cannot be determined from this data.
- **Which credentials were taken, and whether they left the host.** The C2 traffic content is
  not logged. Beacons continue after the dump, so the output was most likely sent back through
  the same channel, but the logs can't show it.
- **What `10.10.10.5` is.** It is internal address space. Whether it is a compromised internal
  machine or an attacker-controlled host is unknown.
- **Whether the stolen credentials were used.** The recording ends at 14:35:21 UTC. Logons
  from WORKSTATION5 to `MORDORDC` (domain controller) or `WORKSTATION6` were not investigated.
- **What the operator ran.** Script block logging was disabled by the stager, so commands
  between beacons are not visible.
- **The CallTrace interpretation** in claim 4 is an inference, not a direct observation.

## Recommended actions

All actions need analyst approval.

1. Isolate WORKSTATION5 from the network, keeping it powered on for memory forensics.
2. Reset the password of `THESHIRE\pgustavo` and of every account with a session on
   WORKSTATION5 around 14:32 UTC. Treat any privileged account as compromised.
3. Block `10.10.10.5` and search proxy and firewall logs for `/admin/get.php` and the user agent
   `Mozilla/5.0 (Windows NT 6.1; WOW64; Trident/7.0; rv:11.0) like Gecko` on other hosts.
4. Investigate `10.10.10.5` itself.
5. Check `MORDORDC` and `WORKSTATION6` for logons from WORKSTATION5 or by `pgustavo` after 14:32 UTC.
6. Longer term: enable LSA protection (RunAsPPL) or Credential Guard, and alert on encoded
   PowerShell commands and on non-system processes opening LSASS with `PROCESS_VM_READ`.

## Queries

Queries were run in DuckDB against `soc.duckdb`, in this order. Dead ends are kept.

```sql
-- 1. Which processes accessed LSASS? (found 4: 3 x svchost, 1 x powershell)
SELECT event_id, UtcTime, Hostname, SourceImage, GrantedAccess, CallTrace
FROM events WHERE TargetImage ILIKE '%lsass.exe' ORDER BY UtcTime;

-- 2. Every event of the suspicious process (102 events)
SELECT EventID, count(*) AS n, min(UtcTime), max(UtcTime)
FROM events WHERE ProcessGuid = '{297bc33e-65d0-5f2d-8207-000000000400}'
GROUP BY ALL ORDER BY n DESC;

-- 3. Dead end: no process creation event for it (started before the recording)
SELECT * FROM events
WHERE EventID = 1 AND ProcessGuid = '{297bc33e-65d0-5f2d-8207-000000000400}';

-- 4. Recording window, to explain the dead end (starts 14:32:18 UTC)
SELECT min(UtcTime), max(UtcTime) FROM events;

-- 5. Network destinations of the process (1 destination, 35 connections)
SELECT DestinationIp, DestinationPort, count(*) AS n, min(UtcTime), max(UtcTime)
FROM events
WHERE ProcessGuid = '{297bc33e-65d0-5f2d-8207-000000000400}' AND EventID = 3
GROUP BY ALL;

-- 6. DLLs loaded by the process (burst right before the LSASS access)
SELECT event_id, UtcTime, ImageLoaded FROM events
WHERE ProcessGuid = '{297bc33e-65d0-5f2d-8207-000000000400}' AND EventID = 7
ORDER BY UtcTime;

-- 7. Child processes (whoami.exe; its ParentCommandLine holds the encoded launcher)
SELECT event_id, UtcTime, Image, CommandLine, User, IntegrityLevel, ParentCommandLine
FROM events WHERE ParentProcessGuid = '{297bc33e-65d0-5f2d-8207-000000000400}';

-- 8. Second source: Security log handles on LSASS
SELECT event_id, EventTime, EventID, ProcessName, ObjectName, AccessMask
FROM events
WHERE Channel = 'Security' AND EventID IN (4656, 4663) AND ObjectName ILIKE '%lsass%';

-- 9. Firewall view of the C2 traffic
SELECT EventID, count(*) FROM events
WHERE DestAddress = '10.10.10.5' OR DestinationIp = '10.10.10.5' GROUP BY ALL;
```
