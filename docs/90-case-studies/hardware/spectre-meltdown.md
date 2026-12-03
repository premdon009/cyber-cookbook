# Spectre and Meltdown (2018)

| | |
|---|---|
| **Date** | variants 1 and 2 reported to Intel, AMD and ARM on 1 June 2017, variant 3 that summer; made public on 3 January 2018, six days before the planned date |
| **CVE / CVSS** | three CVEs, each CVSS 3.x **5.6** (NVD): CVE-2017-5753 (Spectre variant 1), CVE-2017-5715 (Spectre variant 2), CVE-2017-5754 (Meltdown, variant 3) |
| **CISA KEV** | no, none of the three is in the catalog (checked against the 2026-11-30 release) |
| **Affected** | Meltdown: most Intel CPUs of the time and one ARM core (Cortex-A75); AMD said it was not affected. Spectre: nearly every modern out-of-order CPU, including Intel, AMD and ARM |
| **Bug class** | hardware design flaw: speculative execution leaves traces in the CPU cache, which a timing side channel (CWE-203) can read back as data |
| **Impact** | code that can run on a machine, including JavaScript in a browser, could read memory it was never allowed to see: kernel memory, another process, or another VM on a shared host. No in-the-wild attack was confirmed; the cost was years of patching and lost performance |

## Timeline
- **1990s onward**: out-of-order, speculative execution becomes standard in desktop and server
  CPUs. The flaw is in that design, not in one product.
- **2017-06-01**: Jann Horn of Google Project Zero reports variants 1 and 2 to Intel, AMD and ARM;
  he reports variant 3 (Meltdown) later that summer. Researchers at Graz University of Technology,
  Cyberus Technology and Paul Kocher with his collaborators find the same bugs independently.
- **2017-12**: Apple's iOS 11.2 and macOS 10.13.2 include the first Meltdown mitigations. On
  12-23 Linux merges page-table isolation (KPTI), based on the Graz team's KAISER paper, into 4.15-rc6.
- **2018-01-02**: The Register reports a "kernel memory leaking" Intel flaw, pieced together from
  the Linux patches. The coordinated disclosure date was 9 January.
- **2018-01-03**: Google publishes early, citing press reports and growing speculation; Project
  Zero, the researchers (meltdownattack.com) and Intel follow. Microsoft ships Windows updates six
  days before Patch Tuesday (ADV180002, for example KB4056892). Firefox 57.0.4 (01-04) and Chrome 63
  (from 01-05) coarsen timers and switch off `SharedArrayBuffer`.
- **2018-01-22**: Intel tells customers to stop deploying its new microcode because it causes
  reboots on some systems. Microsoft ships KB4078130 a few days later to turn the variant 2
  mitigation off on affected machines.
- **2018-01-28**: Linux 4.15 is released with KPTI, retpoline (a technique from Paul Turner at
  Google against variant 2, implemented in the kernel by David Woodhouse and others) and the new
  `/sys/devices/system/cpu/vulnerabilities/` files. Stable 4.14.11 and 4.14.14 got the backports.
- **2018-05-21**: two more variants are disclosed: 3a, Rogue System Register Read (CVE-2018-3640),
  and 4, Speculative Store Bypass (CVE-2018-3639). Foreshadow (L1TF, 2018), MDS (2019) and later
  families follow.
- **2021-03-01**: researcher Julien Voisin writes that working Spectre exploits for Linux and
  Windows were uploaded to VirusTotal in February. BleepingComputer reports that they came from a
  leaked copy of Immunity's CANVAS, a commercial pentest tool.
- **2021-03-12**: Google publishes `leaky.page`, a JavaScript proof of concept that leaks about
  1 kB/s on Chrome 88, to show that Spectre in the browser is practical.

## How it works
A modern CPU doesn't wait. When it reaches a branch whose outcome isn't known yet (for example "is
`x` smaller than the array length?"), it **guesses** and runs ahead. If the guess was wrong, it
throws the results away, so the program never sees them. But the work it did still changed the
**cache**: memory it touched is now faster to read. Timing a memory read (a cache *hit* takes tens of
nanoseconds, a *miss* hundreds) tells you whether something was touched. That turns a thrown-away
calculation into a readable signal.

The three original variants use this in different ways:

- **Meltdown (variant 3).** On affected CPUs, a user program's read of *kernel* memory is checked
  for permission only when the instruction retires. Before the fault arrives, the value has already
  been used to touch a cache line chosen by that value. The program catches the fault and times its
  own memory to read the value back. Every OS mapped the whole kernel (and often all physical memory)
  into each process, so this read everything. The fix, **KPTI / KVA shadow**, unmaps the kernel while
  user code runs, which costs time on every system call.
- **Spectre variant 1 (bounds check bypass).** The attacker trains a branch such as an array bounds
  check, then supplies an out-of-bounds index. The CPU speculatively reads past the array and leaks
  the byte through the cache. The victim is code in another privilege domain (the kernel, a sandbox,
  another site's data in the same browser process). Fixes are per code path: `lfence` barriers and
  index masking, added by compilers and kernel developers.
- **Spectre variant 2 (branch target injection).** The branch predictor is shared, so the attacker
  can train an *indirect* jump in the victim to speculatively go to a "gadget" of the attacker's
  choice. Fixes: retpoline, and microcode features IBRS, IBPB and STIBP that limit or flush the
  predictor. Newer CPUs have enhanced IBRS in hardware.

Why the disclosure was so hard:

- **No log, no trace.** Exploitation reads memory through timing, with ordinary instructions. The
  researchers noted it leaves no traces in normal log files. Defenders can only manage *exposure*.
- **Many layers had to change at once:** CPU microcode (through firmware and OS updates), every
  OS kernel, hypervisors, compilers, browsers and cloud hosts, under one embargo. Microsoft even
  held back the January update from PCs until their antivirus vendor set a compatibility registry
  key, because some antivirus products were incompatible with the fix.
- **Mitigations cost speed.** KPTI hurt syscall-heavy loads on older CPUs without PCID; early
  microcode caused reboots. Some admins turned mitigations off, which is why exposure checks matter.

```mermaid
sequenceDiagram
  participant A as Attacker code (user mode / JavaScript)
  participant CPU as CPU (speculative execution)
  participant C as Cache
  participant S as Secret (kernel or other domain)
  A->>C: flush a probe array from the cache
  A->>CPU: trigger a mispredicted branch or a faulting read
  CPU->>S: speculatively read the secret byte
  CPU->>C: speculatively touch probe[secret] (loads one line)
  CPU-->>A: squash: results discarded, fault suppressed
  A->>C: time a read of every probe line
  Note over A,C: the one fast line reveals the secret byte
```

## Attack chain
No real-world attack using these bugs was confirmed. The chain below is the threat model that drove
the response, from the papers and vendor advisories.

| Step | What happened | ATT&CK |
|---|---|---|
| Get code onto the CPU | A malicious or compromised web page runs JavaScript in the victim's browser (the Spectre paper's browser demo), or the attacker rents a VM on the same cloud host | [T1189 Drive-by Compromise](https://attack.mitre.org/techniques/T1189/), [T1059.007 JavaScript](https://attack.mitre.org/techniques/T1059/007/) |
| Check the target | Read the CPU model and the mitigation status before trying | [T1082 System Information Discovery](https://attack.mitre.org/techniques/T1082/) |
| Read across a boundary | Leak passwords, keys, cookies or tokens from the kernel, another process, another site, or (Meltdown on Xen PV guests) the host and other guests | [T1212 Exploitation for Credential Access](https://attack.mitre.org/techniques/T1212/) |
| Break KASLR, escalate | Leaked kernel addresses defeat address randomisation, making a separate kernel exploit reliable | [T1068 Exploitation for Privilege Escalation](https://attack.mitre.org/techniques/T1068/) |
| Weaken the host (with admin rights) | Turn mitigations off through the registry or boot flags so a later read works | [T1112 Modify Registry](https://attack.mitre.org/techniques/T1112/) |

## Use case: attacker side
Test only machines you own or are authorised to test; see [ethics & legal](../../ethics-and-legal.md).
Side-channel exploits are research tools, not pentest staples, and this case ships none. What a
red team or pentest should do instead:

- **Report exposure, not a leak.** A host that shows `Vulnerable` in its sysfs files, a Windows
  server with the override set to 3, or a hypervisor without the vendor's fixes is a finding in its
  own right. You don't need to demonstrate a read.
- **Think multi-tenant.** The real risk is wherever untrusted code shares a CPU with secrets:
  shared cloud hosts, CI runners, browsers, plugin and sandbox hosts.
- **Use it as an argument for depth.** A low CVSS score (5.6) hides the fact that this broke the
  isolation every other control assumes. Explain the impact in terms of which boundary fails.

## Use case: defender side
- **Signals:** there are no reliable exploitation signals in logs. Research has used CPU
  performance counters (for example, cache-miss rates) to spot side-channel loops, but no
  mainstream EDR rule does this well. Watch instead for:
  - hosts whose kernel reports `Vulnerable` for any CPU issue;
  - boot command lines with `mitigations=off`, `nopti` or `nospectre_v2`;
  - Windows registry values that switch the mitigations off (`FeatureSettingsOverride`);
  - firmware/BIOS and microcode versions older than the vendor's fixed releases.
- **Mitigation:**
  - Patch all layers: OS kernel, CPU microcode (through BIOS updates or the OS), hypervisor, browser.
  - Cloud providers patched their hosts; you still patch your guest OS and its kernel.
  - Keep untrusted code apart: browser site isolation, separate VMs or dedicated hosts for
    sensitive tenants, no shared CI runners for secrets.
  - Web apps that need `SharedArrayBuffer` must opt in to cross-origin isolation (COOP + COEP).
- **What would have broken the chain earlier:** isolation by *process or VM*, not by language
  sandbox or page tables alone. The browser fix (one site per process) is the clearest example.
- **On Windows:** client versions turn the KVA shadow and branch-target mitigations on once the
  update and microcode are installed. For Windows Server, KB4072698 gives the registry values
  (`FeatureSettingsOverride`, `FeatureSettingsOverrideMask`) that turn the protections on or off,
  so check what each server is set to. Run the check below or Microsoft's
  `SpeculationControl` module from the PowerShell Gallery.

### Detection in practice
On Linux, the kernel reports its own view in sysfs. This script prints it and flags anything
vulnerable or turned off at boot (tested on kernel 6.18; the files exist from 4.15 and in distro
backports):

```bash
#!/bin/bash
# spec_exposure.sh - report CPU speculative-execution exposure as the running kernel sees it.
# Reads /sys/devices/system/cpu/vulnerabilities (kernel 4.15+ and distro backports) and the
# boot command line. Any "Vulnerable" line, or a boot flag that turns mitigations off, is a finding.
VULN_DIR=${VULN_DIR:-/sys/devices/system/cpu/vulnerabilities}
CMDLINE=${CMDLINE:-/proc/cmdline}
echo "== host $(hostname)  kernel $(uname -r)"
echo "== cpu  $(awk -F': ' '/^model name/ { print $2; exit }' /proc/cpuinfo)"
if [ ! -d "$VULN_DIR" ]; then
  echo "!! $VULN_DIR missing: kernel predates the January 2018 fixes, treat as unpatched"; exit 2
fi
found=0
for f in "$VULN_DIR"/*; do
  status=$(cat "$f" 2>/dev/null)
  case "$status" in
    Vulnerable*) printf '!! %-22s %s\n' "$(basename "$f")" "$status"; found=1 ;;
    *)           printf '   %-22s %s\n' "$(basename "$f")" "$status" ;;
  esac
done
echo "== boot flags that weaken mitigations"
flags=$(grep -oE '(^| )(mitigations=off|nopti|pti=off|nospectre_v[12]|spectre_v2=off|nospec_store_bypass_disable|spec_store_bypass_disable=off)' "$CMDLINE" | tr -d ' ')
if [ -n "$flags" ]; then echo "!! $flags"; found=1; else echo "   none"; fi
exit $found
```

It exits 1 on any finding, so cron, Ansible or an EDR scheduled query can alert on the exit code.

On Windows, this PowerShell 5.1 script flags the registry override and, if Microsoft's
`SpeculationControl` module is installed, adds its summary:

```powershell
# Get-SpecExposure.ps1 - flag registry settings that switch off the Spectre/Meltdown mitigations,
# then show Microsoft's own report if the SpeculationControl module is installed. Windows PowerShell 5.1+.
$mm = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management'
$p  = Get-ItemProperty -Path $mm -ErrorAction SilentlyContinue
$ov = $p.FeatureSettingsOverride; $mask = $p.FeatureSettingsOverrideMask
"== $env:COMPUTERNAME  build $([Environment]::OSVersion.Version)"
"== CPU  $((Get-CimInstance Win32_Processor | Select-Object -First 1).Name)"
if ($null -eq $ov) {
    "   FeatureSettingsOverride not set: Windows defaults apply"
} elseif (($ov -band 3) -eq 3) {
    "!! FeatureSettingsOverride=$ov Mask=$mask : CVE-2017-5715 and CVE-2017-5754 mitigations DISABLED"
} else {
    "   FeatureSettingsOverride=$ov Mask=$mask : custom setting, compare with Microsoft KB4072698"
}
if (Get-Module -ListAvailable -Name SpeculationControl) {
    Import-Module SpeculationControl
    Get-SpeculationControlSettings -Quiet |
        Select-Object BTIWindowsSupportEnabled, BTIHardwarePresent, KVAShadowRequired, KVAShadowWindowsSupportEnabled
} else {
    "   SpeculationControl module not installed (Install-Module SpeculationControl -Scope CurrentUser)"
}
```

To catch the change when it happens, this Sigma rule fires on Sysmon event 13 (registry value set)
when someone writes the "disable" value:

```yaml
title: Spectre/Meltdown Mitigations Disabled via Registry
id: 4d70ffa8-8c2f-4ebf-9d88-b3083269f77e
status: experimental
description: |
  FeatureSettingsOverride=3 (with FeatureSettingsOverrideMask=3) turns off the Windows mitigations
  for CVE-2017-5715 (branch target injection) and CVE-2017-5754 (Meltdown) at the next reboot.
  Admins sometimes do this to win back performance; an attacker who already has admin rights may do
  it to make a later side-channel read work. Either way it should go through change control.
references:
  - https://msrc.microsoft.com/update-guide/vulnerability/ADV180002
author: cyber-cookbook
date: 2026-12-03
tags:
  - attack.stealth
  - attack.t1112
logsource:
  product: windows
  category: registry_set
detection:
  selection:
    TargetObject|endswith: '\Control\Session Manager\Memory Management\FeatureSettingsOverride'
    Details: 'DWORD (0x00000003)'
  condition: selection
falsepositives:
  - Approved performance tuning on isolated hosts (record the exception)
level: medium
```

## Lab it
There is no safe exploit lab for this case, and you don't need one. You measure exposure, flip the
mitigations in a VM and catch the change, and see the browser fix. Use snapshot VMs in the
[home lab](../../lab/index.md).

1. **Inventory.** On a Linux VM run `./spec_exposure.sh`; on a Windows VM run
   `.\Get-SpecExposure.ps1`. On a recent CPU most lines say `Not affected` or `Mitigation: …`.
2. **Measure the baseline cost.** Time a syscall-heavy job on the Linux VM:
   `time dd if=/dev/zero of=/dev/null bs=1 count=2000000` (four million tiny `read`/`write`
   calls). Note the `sys` time.
3. **Turn mitigations off (lab VM only).** Snapshot first. On Linux, add `mitigations=off` to
   `GRUB_CMDLINE_LINUX` in `/etc/default/grub`, run `sudo update-grub` and reboot. On Windows, with
   [Sysmon](../../20-windows/sysmon.md) running, set both values:
   `reg add "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management" /v FeatureSettingsOverride /t REG_DWORD /d 3 /f`,
   then the same with `/v FeatureSettingsOverrideMask`.
4. **Detect.** Rerun both scripts, and the `dd` timing. Look for Sysmon event 13 for
   `FeatureSettingsOverride` and convert the Sigma rule for your SIEM
   ([Sigma detection engineering](../../40-blue-team/detection-engineering-sigma.md)). On older Intel
   CPUs without PCID the `sys` time drops visibly; on new ones the difference is small.
5. **See the browser fix.** Save this as `coi_server.py` next to an `index.html`, run
   `python3 coi_server.py`, open both URLs and type `crossOriginIsolated` and
   `typeof SharedArrayBuffer` in the developer console. Only port 8002, which sends COOP and COEP,
   returns `true` and `"function"`:

    ```python
    # coi_server.py - serve the current folder on 127.0.0.1:8001 (plain) and :8002 (cross-origin isolated)
    import http.server, threading

    class Isolated(http.server.SimpleHTTPRequestHandler):
        def end_headers(self):
            self.send_header("Cross-Origin-Opener-Policy", "same-origin")
            self.send_header("Cross-Origin-Embedder-Policy", "require-corp")
            super().end_headers()

    for port, handler in ((8001, http.server.SimpleHTTPRequestHandler), (8002, Isolated)):
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        print(f"http://127.0.0.1:{port}/")
    threading.Event().wait()
    ```

6. **Clean up and compare.** Revert both VMs to their snapshots. Expected output of
   `spec_exposure.sh` with `mitigations=off` on an older Intel VM (illustrative):

    ```text
    == host lab-ubu20  kernel 5.4.0-42-generic
    == cpu  Intel(R) Core(TM) i5-4590 CPU @ 3.30GHz
       ...                    (other files trimmed)
    !! mds                    Vulnerable; SMT Host state unknown
    !! meltdown               Vulnerable
    !! spec_store_bypass      Vulnerable
    !! spectre_v1             Vulnerable: __user pointer sanitization and usercopy barriers only; no swapgs barriers
    !! spectre_v2             Vulnerable, IBPB: disabled, STIBP: disabled
       tsx_async_abort        Not affected
    == boot flags that weaken mitigations
    !! mitigations=off
    ```

## Lessons
- A boundary is only as strong as the hardware under it. Kernel/user separation, covered in
  [how an OS works](../../00-foundations/how-an-os-works.md), assumed the CPU enforced it; Meltdown
  showed it didn't, during speculation.
- Shared hardware means shared risk: VMs, containers and cloud tenants on one host share caches
  and predictors ([virtualization & containers](../../00-foundations/virtualization-and-containers.md),
  [shared responsibility](../../60-cloud-containers/shared-responsibility-iam.md)).
- Timing is data. The same lesson applies to a non-constant-time MAC check
  ([applied crypto attacks](../../70-specialties/applied-crypto-attacks.md)).
- When an attack leaves no logs, manage exposure: inventory kernel, microcode and mitigation
  settings, and alert when someone turns a mitigation off
  ([hardening with CIS & Lynis](../../10-linux/hardening-cis-lynis.md)).
- A CVSS score of 5.6 can still mean years of industry-wide work. Rank by which boundary breaks
  and who shares it with you, not only by the score
  ([reporting](../../30-red-team/reporting.md)).

## Sources
- [Google Project Zero: Reading privileged memory with a side-channel](https://projectzero.google/2018/01/reading-privileged-memory-with-side.html) (Jann Horn, 3 January 2018): the three variants and the report dates
- [Google Security Blog: Today's CPU vulnerability](https://security.googleblog.com/2018/01/todays-cpu-vulnerability-what-you-need.html) (3 January 2018): why disclosure came before the 9 January date
- [Meltdown and Spectre](https://meltdownattack.com/): the papers, the independent discoverers and the FAQ (no traces in logs); [Meltdown (USENIX Security 2018)](https://meltdownattack.com/meltdown.pdf), [Spectre (IEEE S&P 2019)](https://spectreattack.com/spectre.pdf)
- [NVD: CVE-2017-5753](https://nvd.nist.gov/vuln/detail/CVE-2017-5753), [CVE-2017-5715](https://nvd.nist.gov/vuln/detail/CVE-2017-5715), [CVE-2017-5754](https://nvd.nist.gov/vuln/detail/CVE-2017-5754): scores and CWEs
- [Microsoft ADV180002](https://msrc.microsoft.com/update-guide/vulnerability/ADV180002), [KB4072698 (Windows Server guidance)](https://support.microsoft.com/en-us/help/4072698), [KB4072699 (antivirus compatibility key)](https://support.microsoft.com/en-us/help/4072699) and [KB4078130 (variant 2 mitigation off)](https://support.microsoft.com/en-us/help/4078130): the updates, registry values and the `SpeculationControl` module
- [Intel INTEL-SA-00088](https://www.intel.com/content/www/us/en/security-center/advisory/intel-sa-00088.html): affected processors and microcode
- [Linux kernel: hardware vulnerabilities](https://docs.kernel.org/admin-guide/hw-vuln/index.html) and the [`/sys/devices/system/cpu/vulnerabilities` ABI](https://docs.kernel.org/admin-guide/hw-vuln/spectre.html): status strings and boot parameters
- [CERT/CC VU#584653](https://www.kb.cert.org/vuls/id/584653): vendor status list
- [Mozilla: Mitigations landing for new class of timing attack](https://blog.mozilla.org/security/2018/01/03/mitigations-landing-new-class-timing-attack/) and [Chromium: side-channel attack mitigations](https://www.chromium.org/Home/chromium-security/ssca/): the browser changes
- [Google Security Blog: A Spectre proof-of-concept for a Spectre-proof web](https://security.googleblog.com/2021/03/a-spectre-proof-of-concept-for-spectre.html) (12 March 2021)
- [Julien Voisin: Spectre exploits in the wild](https://dustri.org/b/spectre-exploits-in-the-wild.html) (1 March 2021) and [BleepingComputer's report](https://www.bleepingcomputer.com/news/security/working-windows-and-linux-spectre-exploits-found-on-virustotal/) linking them to CANVAS
- [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
