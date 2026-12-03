# PrintNightmare: the print spooler loads anyone's driver as SYSTEM (2021)

| | |
|---|---|
| **Date** | CVE-2021-1675 patched 2021-06-08 and re-rated to RCE 2021-06-21; public exploits 2021-06-29/30; CVE-2021-34527 published 1–2 July 2021; out-of-band fix 2021-07-06/07 |
| **CVE / CVSS** | CVE-2021-34527, NVD and Microsoft CVSS 3.1 **8.8** (network, low privileges); the related CVE-2021-1675 is still scored 7.8 with a local vector on NVD |
| **CISA KEV** | both added 2021-11-03; CISA Emergency Directive 21-04 issued 2021-07-13 |
| **Affected** | essentially every supported Windows client and server, wherever the Print Spooler service runs (on by default, including on domain controllers) |
| **Bug class** | missing authorisation check in a privileged RPC function: any authenticated user could install a "printer driver" that the SYSTEM-level spooler then loads |
| **Impact** | remote code execution as SYSTEM for any domain user, and local privilege escalation for any logged-on user; on a domain controller that is the whole domain. No count of affected organisations was published |

## Timeline
- **2021-06-08**: June Patch Tuesday fixes CVE-2021-1675, first described as a local privilege
  escalation; Microsoft re-rates it as remote code execution on 2021-06-21.
- **2021-06-29 / 06-30**: researchers who thought they were looking at CVE-2021-1675 publish
  exploit code; it works on fully patched servers. CERT/CC publishes VU#383432; CISA warns.
- **2021-07-01 / 07-02**: Microsoft assigns the new CVE-2021-34527, "similar but distinct", with
  workarounds only.
- **2021-07-06 / 07-07**: out-of-band updates. Researchers show that hosts with insecure
  Point and Print settings stay exploitable; Microsoft calls that configuration "vulnerable by design".
- **2021-07-13**: CISA Emergency Directive 21-04: disable the spooler on every domain controller
  by the next day, and patch everything else by 2021-07-20.
- **2021-08-10**: updates make "only administrators can install printer drivers" the default.
- **2022-03-15**: CISA and FBI (AA22-074A) describe Russian state-sponsored actors who used
  PrintNightmare in an NGO from May 2021, combined with an MFA "fail open" trick.

## How it works
The Print Spooler (`spoolsv.exe`) runs as SYSTEM and exposes RPC interfaces for managing printers
and drivers: MS-RPRN and the asynchronous MS-PAR, reachable over the `\pipe\spoolss` named pipe.

1. **A driver install anyone could call.** `RpcAddPrinterDriverEx` (and `RpcAsyncAddPrinterDriver`)
   didn't check properly that the caller was allowed to install drivers. Any authenticated user
   could call it, remotely over SMB or locally (CERT/CC).
2. **The caller chooses the files.** A driver description names its files, and one of them can be
   a path to a DLL the attacker controls, including a UNC path on their own server.
3. **SYSTEM loads it.** The spooler copies the files into `C:\Windows\System32\spool\drivers\x64\3\`
   and loads the DLL into its own SYSTEM process.

The June patch closed one path through the same function; the public exploits used another, which
is why a second CVE followed. **Point and Print**, a legacy feature that lets clients pull drivers
from a print server, mattered too: if Group Policy suppressed its warning and elevation prompts
(`NoWarningNoElevationOnInstall` non-zero), the July patch didn't help. In August Microsoft
changed the default so only administrators could install drivers.

```mermaid
flowchart LR
  U[Any domain user] -->|RpcAddPrinterDriverEx<br/>over \pipe\spoolss| S[spoolsv.exe on<br/>server or DC]
  S -->|copies driver files| F[spool\drivers\x64\3\evil.dll]
  F -->|loads as SYSTEM| X[Attacker code<br/>as SYSTEM]
  X --> D[Admin rights,<br/>credential theft, DCSync]
```

## Attack chain
This follows the intrusion in AA22-074A, where PrintNightmare was one step:

| Step | What happened | ATT&CK |
|---|---|---|
| Guess a password | Brute-force a dormant account that had no MFA device enrolled | [T1110.001 Password Guessing](https://attack.mitre.org/techniques/T1110/001/) |
| Log in | Enrol their own MFA device for it and use it as a valid account | [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) |
| Become admin | Exploit PrintNightmare to get SYSTEM and then admin rights | [T1068 Exploitation for Privilege Escalation](https://attack.mitre.org/techniques/T1068/) |
| Disable MFA | Edit the DC's `hosts` file so MFA calls fail, and the MFA client "fails open" | [T1556 Modify Authentication Process](https://attack.mitre.org/techniques/T1556/) |
| Come and go | VPN and RDP to domain controllers with the stolen accounts | [T1133 External Remote Services](https://attack.mitre.org/techniques/T1133/) |

All five IDs are from AA22-074A. Used remotely against a server, the same bug also fits
[T1210 Exploitation of Remote Services](https://attack.mitre.org/techniques/T1210/) (this cookbook's mapping).

## Use case: attacker side
See [ethics & legal](../../ethics-and-legal.md). This note doesn't show exploit code. What an
assessor takes from it:

- **Check service exposure, not just patch level.** A running spooler on a domain controller is a
  finding even on a patched DC: spooler bugs kept coming (CVE-2021-34481, CVE-2021-36958) and the
  spooler is also the target of authentication-coercion tricks ([AD attacks](../../20-windows/ad-attacks.md)).
- **Read the policy, not just the build.** Point and Print settings can reopen a patched bug; read
  them from the registry during a configuration review ([Windows privilege escalation](../../20-windows/privilege-escalation.md)).
- **Old features are attack surface.** Point and Print exists for convenience in 1990s networks.
  Report legacy services that run everywhere but are needed on a few hosts ([reporting](../../30-red-team/reporting.md)).

## Use case: defender side
- **Signals:**
  - `Microsoft-Windows-PrintService/Admin` event **808**: the spooler failed to load a plug-in
    module, naming the DLL path;
  - `Microsoft-Windows-PrintService/Operational` event **316**: a printer driver was added, listing
    its files (this channel may need enabling);
  - Sysmon 11 and 7: `spoolsv.exe` writing and then loading a DLL under `spool\drivers\x64\3\`;
    Sysmon 1: `spoolsv.exe` starting `rundll32.exe`, `cmd.exe` or `powershell.exe`;
  - Security 5145 (detailed file share auditing): remote access to `IPC$` with target `spoolss`.
- **Ready-made content:** SigmaHQ's CVE-2021-1675 rules (808, 316, 5145, file events, spooler DLL
  loads, Zeek DCE/RPC driver-install calls) and "Suspicious Spool Service Child Process"; Splunk's
  "PrintNightmare CVE-2021-34527" analytic story.
- **Mitigation:**
  - apply the July 2021 updates or later, and keep `RestrictDriverInstallationToAdministrators`
    at 1 (the default since August 2021) under `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint`;
  - keep `NoWarningNoElevationOnInstall` and `UpdatePromptSettings` at 0 (Point and Print prompts on);
  - **disable the spooler on domain controllers** and on any server that doesn't print
    (`Stop-Service Spooler; Set-Service Spooler -StartupType Disabled`), or at least set
    "Allow Print Spooler to accept client connections" to Disabled;
  - from AA22-074A: disable dormant accounts in AD and in the MFA system, and make MFA fail closed.
- **On Linux:** CUPS print servers are a separate code base, but the lesson carries: don't run a
  network print service on hosts that never print ([Linux hardening](../../10-linux/hardening-cis-lynis.md)).

### Detection in practice
A legitimate driver install also writes and loads DLLs, so the strongest signal is a DLL that the
spooler wrote and loaded that isn't in your known-driver baseline, or a spooler child process.
This Python script correlates Sysmon events 11, 7 and 1 (tested on Splunk's recording of the
exploit, and silent on a benign sample):

```python
"""Hunt PrintNightmare-style driver abuse in Sysmon XML (one <Event> per record).
usage: python3 spooler_dll_hunt.py sysmon.xml [baseline_dlls.txt]"""
import re, sys
from collections import defaultdict

DATA = re.compile(r"<Data Name='(\w+)'>([^<]*)<")
EID = re.compile(r"<EventID>(\d+)<")
TIME = re.compile(r"SystemTime='([^'.]+)")
DRIVERS = re.compile(r"\\spool\\drivers\\", re.I)
OK_CHILD = {"werfault.exe", "splwow64.exe"}

baseline = set()
if len(sys.argv) > 2:  # known-good driver DLL names, one per line
    baseline = {l.strip().lower() for l in open(sys.argv[2]) if l.strip()}

written, loaded, children = defaultdict(list), defaultdict(list), []
for ev in open(sys.argv[1], encoding="utf-8", errors="replace").read().split("</Event>"):
    m = EID.search(ev)
    if not m or "spoolsv.exe" not in ev.lower():
        continue
    eid, d, t = m.group(1), dict(DATA.findall(ev)), TIME.search(ev).group(1)
    if eid == "11" and d.get("Image", "").lower().endswith("spoolsv.exe"):
        f = d.get("TargetFilename", "")
        if DRIVERS.search(f) and f.lower().endswith(".dll"):
            written[f.rsplit("\\", 1)[1].lower()].append(t)
    elif eid == "7" and d.get("Image", "").lower().endswith("spoolsv.exe"):
        f = d.get("ImageLoaded", "")
        if DRIVERS.search(f):
            loaded[f.rsplit("\\", 1)[1].lower()].append(t)
    elif eid == "1" and d.get("ParentImage", "").lower().endswith("spoolsv.exe"):
        if d.get("Image", "").rsplit("\\", 1)[-1].lower() not in OK_CHILD:
            children.append((t, d.get("Image"), d.get("CommandLine")))

hits = 0
for dll in sorted(set(written) & set(loaded) - baseline):
    hits += 1
    print(f"WROTE+LOADED {dll:16} first write {min(written[dll])}  loads {len(loaded[dll])}")
for t, img, cmd in sorted(children):
    hits += 1
    print(f"CHILD        {t}  {img}  [{cmd}]")
print(f"{hits} finding(s)")
sys.exit(1 if hits else 0)
```

Build the baseline from the drivers your print servers actually use
([Sysmon](../../20-windows/sysmon.md)).

## Lab it
No exploitation: hunt the recorded attack, then audit a Windows host's exposure.

1. **Get the data.** From Splunk's attack_data (via `https://media.githubusercontent.com/media/splunk/attack_data/master/datasets/attack_techniques/`),
   download `T1547.012/printnightmare/windows-sysmon.log` (about 36 MB),
   `windows-printservice_admin.log` and `windows-printservice_operational.log`.
2. **Read the spooler's own logs.** In the Admin log, find event 808 naming
   `C:\Windows\system32\spool\DRIVERS\x64\3\evil.dll`; in the Operational log, event 316
   "Printer driver 1234 ... Files:- UNIDRV.DLL, kernelbase.dll, evil.dll".
3. **Audit a host.** On a Windows VM, read the exposure without changing anything:
   `Get-Service Spooler`, `(Get-CimInstance Win32_ComputerSystem).DomainRole` (4 or 5 means a DC),
   and `Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint'`.
   A missing `RestrictDriverInstallationToAdministrators` value means the safe default (1).
4. **Hunt with and without a baseline.** Run `python3 spooler_dll_hunt.py windows-sysmon.log`
   (5 findings, because the attacker's driver also copies real system DLL names). Then put
   `unidrv.dll` and `kernelbase.dll` in `base.txt` and run it again with `base.txt` as the second
   argument.
5. **Expected output** of the baseline run (real, from the Splunk recording; exit code 1):

    ```text
    WROTE+LOADED evil.dll         first write 2021-07-01T16:20:25  loads 2
    CHILD        2021-07-01T16:20:36  C:\Windows\System32\rundll32.exe  [rundll32.exe]
    CHILD        2021-07-01T16:20:47  C:\Windows\System32\rundll32.exe  [rundll32.exe]
    3 finding(s)
    ```

## Lessons
- Turn off services a host doesn't need, especially on domain controllers; the spooler on a DC was
  attack surface for years before this bug ([AD hardening](../../20-windows/ad-hardening.md)).
- A patch can be incomplete and a CVE can be mislabelled: test whether the public exploit is
  blocked, and watch for follow-up advisories ([threat intelligence](../../40-blue-team/threat-intelligence.md)).
- Compatibility settings (Point and Print prompts) can quietly undo a fix; audit them as part of
  patch verification ([Windows privilege escalation](../../20-windows/privilege-escalation.md)).
- Correlate several weak signals (file write, DLL load, odd child) into one strong one
  ([detection engineering](../../40-blue-team/detection-engineering-sigma.md)).
- Dormant accounts and fail-open MFA turned a privilege-escalation bug into domain access: disable
  what nobody uses ([incident response](../../40-blue-team/incident-response-lifecycle.md)).

## Sources
- [CERT/CC VU#383432](https://kb.cert.org/vuls/id/383432) (2021-06-30): mechanism, the June patch not stopping public exploits, workarounds
- [Microsoft KB5005010](https://support.microsoft.com/en-us/servicing/os/windows/2021/07/kb5005010-restricting-installation-of-new-printer-drivers-after-applying-the-july-6-2021-updates): July updates, Point and Print registry values
- [Microsoft KB5005652](https://support.microsoft.com/en-us/servicing/os/windows/2021/08/kb5005652-manage-new-point-and-print-default-driver-installation-behavior-cve-2021-34481): August 2021 admin-only default
- [CISA ED 21-04](https://www.cisa.gov/news-events/directives/ed-21-04-mitigate-windows-print-spooler-service-vulnerability-closed) (2021-07-13): required actions and dates
- [CERT-EU Security Advisory 2021-033](https://www.cert.europa.eu/publications/security-advisories/2021-033/): timeline, re-rating, related CVEs
- [Rapid7: PrintNightmare patch does not remediate vulnerability](https://www.rapid7.com/blog/post/2021/06/30/cve-2021-1675-printnightmare-patch-does-not-remediate-vulnerability/) (2021-06-30): reproduction on a patched Server 2019
- [CISA/FBI AA22-074A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa22-074a) (2022-03-15): Russian state-sponsored use with MFA fail-open
