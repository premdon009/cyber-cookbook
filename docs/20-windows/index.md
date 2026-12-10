# Windows & Active Directory

Windows internals, telemetry and the Active Directory attack/defence core.

!!! success "Status"
    Written in phase **P2**. Each note uses the [recipe format](../note-templates/recipe.md).
    New to Windows? Start with [Windows essentials](../00-foundations/windows-essentials.md).
    PowerShell (logging, CLM, JEA) is covered in [PowerShell for security](../00-foundations/powershell-for-security.md).

## Notes

| Note | Level | Status |
|---|---|---|
| [Windows internals: tokens, services, registry](internals-tokens-services-registry.md) | L1 | ✅ |
| [Windows event logs: the IDs that matter](event-logs.md) | L1 | ✅ |
| [Sysmon deep dive](sysmon.md) | L2 | ✅ |
| [Persistence: Run keys, services, tasks, WMI](persistence.md) | L2 | ✅ |
| [Local privilege escalation](privilege-escalation.md) | L2 | ✅ |
| [Credential storage: SAM, LSASS, DPAPI](credential-storage.md) | L2 | ✅ |
| [Active Directory fundamentals: domains, trusts, GPO, ACLs](ad-fundamentals.md) | L2 | ✅ |
| [Kerberos & NTLM explained](kerberos-ntlm.md) | L3 | ✅ |
| [AD attacks: Kerberoasting, AS-REP, delegation, ACL abuse, ADCS](ad-attacks.md) | L3 | ✅ |
| [Lateral movement: SMB, WinRM, WMI, RDP](lateral-movement.md) | L3 | ✅ |
| [AD hardening: tiering, LAPS, Protected Users, ADCS hygiene](ad-hardening.md) | L3 | ✅ |
| [EDR/XDR internals & detection](edr-xdr-internals-and-detection.md) | L4 | ✅ |
| [Privileged Access Management (PAM)](privileged-access-management.md) | L4 | ✅ |
| [Windows forensics artifacts](forensics-artifacts.md) | L3 | ✅ |

## Main labs for this section

GOAD, Metasploitable 3 Windows, EVTX-ATTACK-SAMPLES, OTRF Security-Datasets. See the [resource catalog](../resources/index.md).
