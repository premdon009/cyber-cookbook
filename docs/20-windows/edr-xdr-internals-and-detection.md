# EDR/XDR internals, tampering & detection

**Level:** L4 · **Platforms:** Windows (concepts apply to Linux EDR) · **ATT&CK:** [T1562.001 → T1685](https://attack.mitre.org/techniques/T1685/) (formerly T1562.001), [T1055](https://attack.mitre.org/techniques/T1055/), [T1106](https://attack.mitre.org/techniques/T1106/) · **Lab:** your own Windows VM with Sysmon + Defender

## What & why
Endpoint Detection and Response (EDR) — and its cross-source sibling XDR — is the sensor most modern
attacks have to survive. Knowing **how an EDR observes** a host explains both why certain attacker
tradecraft exists and, far more usefully for a defender, **what tampering with the sensor looks like**.
This note is written defender-first and stays at **concepts + detection**: it explains the telemetry
sources and names the evasion *categories* so you can hunt for them. It does **not** provide working
bypasses, unhooking code or AMSI patches — that line is drawn on the [ethics page](../ethics-and-legal.md),
exactly as in [C2 concepts](../30-red-team/c2-concepts.md). L4; builds on
[Windows internals](internals-tokens-services-registry.md) and [Sysmon](sysmon.md).

## How it works
An EDR gathers telemetry from several layers at once. Redundancy is the point: defeating one source
should still leave evidence in another.

```mermaid
flowchart TD
  subgraph Kernel
    KC[Kernel callbacks<br/>process/thread/image/registry]
    MINI[Minifilter: file I/O]
    ETWTI[ETW Threat-Intelligence provider]
  end
  subgraph User["User mode"]
    HOOK[ntdll inline hooks]
    AMSI[AMSI: script/scan]
  end
  KC --> AGENT[EDR agent]
  MINI --> AGENT
  ETWTI --> AGENT
  HOOK --> AGENT
  AMSI --> AGENT
  AGENT --> CLOUD[(XDR cloud: correlate across hosts, identity, email)]
```

| Source | What it sees | Where it lives |
|---|---|---|
| **Kernel callbacks** | process/thread create, image load, registry, handle ops | kernel driver (`PsSetCreateProcessNotifyRoutine`, etc.) |
| **ETW**, incl. the **Threat-Intelligence** provider | API-level events (alloc/protect, remote thread) hard to see from user mode | kernel → ETW |
| **User-mode hooks** | in-process API calls via inline hooks in `ntdll.dll` | injected agent DLL |
| **AMSI** | script / in-memory content handed to a scanner before execution | `amsi.dll` in the host process |
| **Sysmon** (free) | a defender-controlled subset of the above | your own config |

**Evasion, as categories to detect (concept only).** Adversaries try to shrink what reaches the agent:
*unhooking* (restoring a clean `ntdll` so user-mode hooks miss calls — [T1562.001 → T1685](https://attack.mitre.org/techniques/T1685/)),
*direct/indirect syscalls* (invoking `Nt*` without the hooked stub — [T1106](https://attack.mitre.org/techniques/T1106/)),
*ETW patching* (blinding the TI provider — formerly T1562.006), and
*AMSI bypass* (neutering the in-process scanner). The defensive insight: each of these **modifies memory
the sensor also watches**, so the tampering itself is a high-fidelity signal — you don't need the
payload to catch the attempt.

## Linux / Windows

=== "Windows"

    ```powershell
    # Inventory the sensor surface you are protecting (defensive baselining)
    Get-MpComputerStatus | Select AMEngineVersion, RealTimeProtectionEnabled, IsTamperProtected
    # Is Sysmon's own driver/altitude present? (a missing/altered minifilter is suspicious)
    fltmc filters
    # ETW sessions currently running (a stopped security session is a lead)
    logman query -ets | findstr /i "Sysmon DefenderApiLogger EventLog-"
    ```

=== "Linux"

    ```bash
    # Linux EDRs lean on eBPF/auditd rather than ntdll hooks; check the sensor is loaded
    auditctl -s            # auditd status: enabled + backlog
    bpftool prog show 2>/dev/null | head   # loaded eBPF programs (sensor hooks)
    # A sudden unload of the security LKM / eBPF program is the Linux equivalent signal
    ```

## Red view
Only in your own lab; read [Ethics & legal](../ethics-and-legal.md) first.

- Evasion aims to **reduce telemetry**, not to be invisible: unhooking, direct syscalls
  ([T1106](https://attack.mitre.org/techniques/T1106/)), reflective loading
  ([T1620](https://attack.mitre.org/techniques/T1620/)) and dynamic API resolution
  ([T1027.007](https://attack.mitre.org/techniques/T1027/007/)) all try to avoid the *user-mode* view.
- They rarely beat the **kernel/ETW** view at the same time, which is why defenders anchor detection
  there. Injection into a trusted process ([T1055](https://attack.mitre.org/techniques/T1055/)) still
  trips image-load and remote-thread callbacks.
- Disabling or tampering with the agent itself ([T1562.001 → T1685](https://attack.mitre.org/techniques/T1685/),
  formerly T1562.001) is loud: tamper-protection events, service stops, and driver unloads.

## Blue view
- **Artifacts:** Sysmon **EID 7** (image load, incl. unsigned/odd `ntdll` copies), **EID 8**
  (CreateRemoteThread), **EID 10** (ProcessAccess to `lsass`), **EID 25** (process tampering);
  Defender tamper-protection events; `Microsoft-Windows-Threat-Intelligence` ETW; service-stop
  **7034/7036** and driver load **6**.
- **Detection:** alert on the *tampering*, not the payload — a process mapping a fresh private copy of
  `ntdll`, a security ETW session stopping, AMSI returning "not detected" after a patch, or the agent
  service dying unexpectedly.
- **Prevention / hardening:** enable **tamper protection**, run the EDR driver as PPL/ELAM, protect
  Sysmon config, apply [WDAC/AppLocker allow-listing](privilege-escalation.md), and forward sensor-health
  to the SIEM so **silence alerts**.
- **D3FEND:** [Process Code Segment Verification](https://d3fend.mitre.org/technique/d3f:ProcessCodeSegmentVerification/)
  (detect patched/hooked code pages) and [System Call Analysis](https://d3fend.mitre.org/technique/d3f:SystemCallAnalysis/).

### Detection in practice
A Sysmon image-load rule for the classic "unhooking" tell — a process loading a **second, non-system**
copy of `ntdll.dll` / `kernel32.dll` from outside `System32` (legitimate processes map the one in
`System32`). Tested with `sigma check`:

```yaml
title: Suspicious second copy of a core DLL loaded (possible unhooking)
id: 6f3b2a51-9c0e-4a3d-8e2a-7c1b9d2f4a10
status: experimental
logsource:
  product: windows
  category: image_load
detection:
  selection:
    ImageLoaded|endswith:
      - '\ntdll.dll'
      - '\kernel32.dll'
  filter_system:
    ImageLoaded|startswith:
      - 'C:\Windows\System32\'
      - 'C:\Windows\SysWOW64\'
  condition: selection and not filter_system
level: high
tags:
  - attack.defense-impairment
  - attack.t1685
falsepositives:
  - Rare self-contained apps shipping their own runtime; baseline before alerting.
```

Pair it with a rule on security ETW sessions stopping and on the EDR service entering stopped state —
the three together are hard to evade at once.

## Lab it
1. **Lab:** a Windows VM with [Sysmon](sysmon.md) (SwiftOnSecurity config) and Defender on; ship events
   to your [SIEM](../40-blue-team/siem-wazuh-elastic-splunk.md).
2. **Observe normal:** note that `ntdll.dll` loads only from `System32` across your processes (EID 7).
3. **Simulate tampering safely:** stop the Sysmon service (`sc stop Sysmon`) and toggle a Defender
   setting; watch for the service-stop and tamper events — this stands in for "attacker blinds sensor".
4. **Detect:** load the Sigma rule above into your pipeline and confirm the sensor-health alerts fire.
5. **Expected result** (illustrative):

    ```text
    EventID 7036  Service "Sysmon64" entered the stopped state.
    -> SIEM alert: "Security sensor stopped on WIN10-LAB" (T1685, formerly T1562.001)
    ```

## Check yourself
1. Name three telemetry sources an EDR uses and why the redundancy matters.
2. Why is tampering with the sensor often easier to detect than the payload it was hiding?
3. What does a process loading a private copy of `ntdll.dll` from a temp path suggest?
4. Which telemetry layer do user-mode unhooking and direct syscalls *not* defeat?
5. Why should EDR/Sysmon health (silence) be a monitored, alertable signal?

## Go deeper
- [MITRE ATT&CK — Impair Defenses (T1685)](https://attack.mitre.org/techniques/T1685/) — the tampering techniques to detect.
- [Sysmon configuration (SwiftOnSecurity)](https://github.com/SwiftOnSecurity/sysmon-config) — a strong baseline for image-load and process-access coverage.
- [Elastic Security research blog](https://www.elastic.co/security-labs) — deep, free write-ups on EDR evasion *and the detections for it*.
