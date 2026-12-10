# ID verification

Every cited ATT&CK, D3FEND and ATLAS ID is checked before a phase lands. Indexed from
[AGENTS.md](../../AGENTS.md); not published on the site. Helpers are in `scripts/dev/`
([workflow.md](workflow.md) §3).

## 1. ATT&CK

**IDs get renumbered.** The current release split the old Defense Evasion tactic: TA0005 is now
**Stealth**, and the new **TA0112 Defense Impairment** holds T1685/T1686. Its Sigma tag is
`attack.defense-impairment`; `sigma check` rejects `attack.defense-evasion`.

An old technique URL still returns 200, but only as a `meta refresh` redirect page, so
`check_links.py` won't flag it. Before landing, check every cited ID:

- `scripts/dev/attack_check.sh ID…` (or IDs on stdin) prints `OK` or `REDIRECT->newID`;
- `scripts/dev/attack_redirects.py .` sweeps every ID in `docs/` (skips `docs/dev/`);
- offline: fetch `enterprise-attack/enterprise-attack.json` from `mitre-attack/attack-stix-data`
  into scratch, run `build_attack_ids.py enterprise-attack.json > attack_ids.tsv` (ID, status,
  replacement via `revoked-by`), then `ids_check.py attack_ids.tsv NOTE…`.

Cite the new ID and write "(formerly T…)" after it. **Never cite a bare T1562** ("Impair Defenses"
now redirects to T1685): cite the specific promoted ID.

| Old ID | Current | Seen in |
|---|---|---|
| T1562.001 | T1685 | before P2 |
| T1562.004 | T1686 | before P2 |
| T1070.002 | T1685.006 | before P2 |
| T1070.001 | T1685.005 | P2 |
| T1562.002 | T1685.001 | P2 |
| T1574.002 | merged into T1574.001 | P2 |
| T1562 (parent) | redirects to T1685 | P4 |
| T1562.008 | T1685.002 | depth audit |
| T1562.007 | T1686.001 | depth audit |
| T1656 Impersonation | T1684.001 Social Engineering: Impersonation | P7a |
| T1219 (RMM software) | T1219 is now "Remote Access Tools"; RMM/remote-desktop software is T1219.002 | W1 |

**Mobile ATT&CK** is a separate matrix (e.g. T1444, T1409 in the Android note); verify those URLs
by hand.

## 2. D3FEND

D3FEND is a SPA: any path returns 200, so `check_links.py` cannot catch a wrong ID. Verify each
cited `d3f:` technique against `https://d3fend.mitre.org/api/technique/d3f:<Name>.json`
(empty or non-JSON = invalid).

- **Invalid, do not use:** `ProcessMemoryTamperingDetection` (use `ProcessCodeSegmentVerification`
  for memory-injection detection), `MultifactorAuthentication` (no hyphen),
  `MandatoryAccessControl`, `StrongCryptography`.
- **Verified valid (P4–P5):** `ProcessCodeSegmentVerification`, `Multi-factorAuthentication`
  (**note the hyphen**), `SystemCallFiltering`, `ProcessSegmentExecutionPrevention`,
  `StackFrameCanaryValidation`, `Hardware-basedProcessIsolation`, `ExecutableAllowlisting`,
  `CredentialRotation`, `AccountLocking`, `UserAccountPermissions`,
  `SystemConfigurationPermissions`, `NetworkTrafficFiltering`, `MessageEncryption`,
  `CertificatePinning`, `CredentialTransmissionScoping`, `ApplicationConfigurationHardening`.

## 3. ATLAS

The ATLAS site is a SPA too, so cite `AML.T…` IDs as plain text. Verify them against the release
YAML from `mitre-atlas/atlas-data` `dist/v6/` (the old `dist/ATLAS.yaml` is deprecated;
`ATLAS-latest.yaml` names the current file):

```bash
uvx --with pyyaml python -I scripts/dev/atlas_check.py ATLAS.yaml docs/80-ai/*.md
```

AML.T0056/T0057 are absent in the 2026.11 release; the OWASP/ATLAS note cites them on purpose as
stale examples, so expect those two to be reported.

## 4. OWASP Top 10

**OWASP Top 10:2025 is the current release** (list at https://top10.owasp.org/2025;
`owasp.org/Top10/2025/` 308-redirects to it). A03 is now *Software Supply Chain Failures*; use
the 2025 names.
