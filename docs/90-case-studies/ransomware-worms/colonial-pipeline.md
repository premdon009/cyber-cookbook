# Colonial Pipeline: one forgotten VPN profile shuts a fuel pipeline (2021)

| | |
|---|---|
| **Date** | ransom note found about 05:00 EDT on 2021-05-07; ransom paid 2021-05-08; restart began the evening of 2021-05-12; part of the ransom seized 2021-06-07 |
| **CVE / CVSS** | none: no software vulnerability. The way in was a valid password on a VPN profile without MFA |
| **CISA KEV** | n/a; CISA/FBI advisory AA21-131A on DarkSide published 2021-05-11 |
| **Affected** | Colonial Pipeline Company's IT network (business and billing systems); the pipeline's operational technology (OT) was shut down as a precaution, and CISA found no sign the attackers reached it |
| **Bug class** | access-control and asset-inventory failure: a legacy remote-access profile, "not intended to be in use", that accepted single-factor logins |
| **Impact** | 5,500 miles of pipeline and about 260 delivery points in 13 states and Washington, DC stopped for about five days; about 75 bitcoin paid, of which the US Department of Justice recovered 63.7 BTC |

## Timeline
- **2020-08**: the DarkSide ransomware-as-a-service operation begins (CISA).
- **2021-05-07, about 05:00 EDT**: an employee finds a ransom note on an IT system. The control
  center orders a stop; the pipeline shutdown starts at 05:55 and is confirmed at 06:10.
  That evening the CEO decides to negotiate.
- **2021-05-08**: Colonial pays about 75 bitcoin. The CEO later said the decryptor it received
  worked but was "not a perfect tool".
- **2021-05-10**: the FBI attributes the attack to DarkSide. **2021-05-11**: CISA and FBI publish
  AA21-131A with mitigations; IOCs follow.
- **2021-05-12, evening**: the pipeline restart begins.
- **2021-05-27**: TSA issues its first security directive for pipelines: report incidents to
  CISA, name a cybersecurity coordinator, and review practices.
- **2021-06-07 / 06-08**: DOJ announces the seizure of 63.7 BTC; the CEO testifies to the Senate
  that the attacker used a legacy VPN profile with single-factor authentication.

## How it works
There was no exploit. The CEO told the Senate the attacker "exploited a legacy virtual private
network (VPN) profile that was not intended to be in use". Answering senators' questions, he
added that normal remote access required a hardware token, but this profile "did only have
single-factor authentication. It was a complicated password." How
the attacker got it was still under investigation at the hearing, and no primary source has
said since, so this note doesn't guess.

From there the attack followed DarkSide's usual ransomware-as-a-service model:

1. **Affiliates break in, the core group supplies the tools.** DarkSide affiliates run the
   intrusion; the operators provide the encryptor, the leak site and the payment portal, and take
   a share (CISA).
2. **Encrypt and extort.** DarkSide encrypts files with Salsa20 and protects the keys with RSA;
   some variants delete Volume Shadow Copies first. It also steals data to threaten publication.
3. **IT stopped OT.** The ransomware hit business systems, not pipeline control. Colonial still
   stopped the pipeline, partly as a precaution and partly because it couldn't run billing and
   track deliveries without IT.

The lesson is about the gap, not the malware: an unmonitored second door that skips MFA makes MFA
on the front door irrelevant.

```mermaid
flowchart LR
  P[Password for a<br/>legacy VPN profile] -->|single factor| V[VPN gateway]
  V --> IT[IT network]
  IT -->|RaaS affiliate tools| R[DarkSide encryptor<br/>on business systems]
  R -->|billing down,<br/>precaution| OT[Pipeline OT<br/>shut down, not breached]
  R --> M[Ransom paid:<br/>~75 BTC]
```

## Attack chain
| Step | What happened | ATT&CK |
|---|---|---|
| Remote access | Log in through the VPN, a remote service meant for staff | [T1133 External Remote Services](https://attack.mitre.org/techniques/T1133/) |
| Valid credential | The legacy profile's password, with no second factor | [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) |
| Move and persist | DarkSide affiliates use RDP between hosts | [T1021.001 Remote Desktop Protocol](https://attack.mitre.org/techniques/T1021/001/) |
| Hide C2 traffic | Tor for command and control | [T1090.003 Multi-hop Proxy](https://attack.mitre.org/techniques/T1090/003/) |
| Block recovery | Some DarkSide variants delete shadow copies | [T1490 Inhibit System Recovery](https://attack.mitre.org/techniques/T1490/) |
| Encrypt | Ransomware on IT systems, plus data theft | [T1486 Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486/) |

T1133, T1090.003 and T1486 are in AA21-131A, which describes DarkSide in general rather than this
intrusion; T1078, T1021.001 and T1490 are this cookbook's mapping.

## Use case: attacker side
See [ethics & legal](../../ethics-and-legal.md). There's nothing to exploit here, and that's the
point. What an assessor takes from it:

- **Enumerate every way in, not just the main one.** Old VPN profiles, test portals, vendor
  accounts and second gateways are exactly what an inventory misses. Ask for the full list of
  remote-access paths and test each one's authentication ([methodology and scoping](../../30-red-team/methodology-scoping-roe.md)).
- **Test MFA coverage, not MFA existence.** "We have MFA" is true until one profile, protocol or
  legacy client skips it. Report the exceptions with evidence ([reporting](../../30-red-team/reporting.md)).
- **Ask what IT outage stops operations.** A tabletop that asks "can we still bill if IT is down?"
  finds the dependency that turned a ransomware incident into a fuel shortage.

## Use case: defender side
- **Signals:**
  - a successful VPN logon by a dormant, retired or ownerless account, or one that passed with a
    password alone;
  - failed VPN logons for accounts that don't exist (someone testing old credentials);
  - Windows 4624 logon type 10 (RDP) from the VPN address pool to servers that don't normally
    get it;
  - `vssadmin delete shadows`, `wmic shadowcopy delete` or `bcdedit` recovery changes before
    encryption;
  - Tor traffic or Cobalt Strike beacons from internal hosts.
- **Ready-made content:** AA21-131A's IOC package and malware analysis report; SigmaHQ's "Shadow
  Copies Deletion Using Operating Systems Utilities" and its Cobalt Strike rules.
- **Mitigation:**
  - MFA on every remote-access path, with no exceptions for legacy profiles (AA21-131A);
  - an owned, reviewed inventory of VPN profiles and accounts, and retirement means deletion;
  - segment IT from OT, and plan how operations run if IT is down;
  - offline, tested backups and a rehearsed ransomware plan; keep RDP off the internet.
- **On Linux:** if your VPN is OpenVPN or WireGuard on Linux, the same review applies: export
  the auth log (or RADIUS accounting) and compare it with the account inventory every month.

### Detection in practice
The control that failed was an inventory, so the detection is a review. This Python script
compares VPN logons (exported from the gateway or RADIUS) with the inventory of profiles you
believe exist, and flags any logon that a retired, ownerless or MFA-exempt profile made:

```python
"""Flag VPN logons that bypass the strong-authentication rule.
usage: python3 vpn_access_review.py vpn_auth.csv vpn_inventory.csv
vpn_auth.csv:      time,account,src_ip,factors,result   (export from the VPN gateway / RADIUS)
vpn_inventory.csv: account,owner,status,mfa            (what you believe should exist)"""
import csv, sys

inv = {r["account"]: r for r in csv.DictReader(open(sys.argv[2]))}
findings = []
for r in csv.DictReader(open(sys.argv[1])):
    acct, why = r["account"], []
    rec = inv.get(acct)
    if rec is None:
        why.append("account not in inventory")
    else:
        if rec["status"] != "active":
            why.append(f"inventory status '{rec['status']}'")
        if not rec["owner"]:
            why.append("no owner")
        if rec["mfa"] == "none":
            why.append("MFA not required for this profile")
    if r["result"] == "success" and "+" not in r["factors"]:
        why.append("single-factor success")
    if why:
        findings.append(f"{r['time']} {r['result']:7} {acct:15} from {r['src_ip']:13} " + "; ".join(why))

# inventory rows that should be fixed even if nobody has logged on with them yet
for acct, rec in inv.items():
    if rec["status"] == "active" and rec["mfa"] == "none":
        findings.append(f"{'(inventory)':20} {'':7} {acct:15} active profile without MFA")

print("\n".join(findings) or "no findings")
sys.exit(1 if findings else 0)
```

Real gateways log the factor in different ways (a RADIUS attribute, a separate "token
challenge" line), so adapt the `factors` column to what yours records
([log sources](../../40-blue-team/log-sources.md)).

## Lab it
The logs here are synthetic; the dates and accounts are invented.

1. **Write the inventory.** `vpn_inventory.csv` with four rows: `a.khan,IT ops,active,token`,
   `j.ortiz,Finance,active,token`, `svc-backup,IT ops,active,none` and `legacy-vpn01,,retired,none`.
2. **Write the auth log.** `vpn_auth.csv` with normal `password+token` successes for `a.khan` and
   `j.ortiz`, two `password`-only successes for `legacy-vpn01` from `192.0.2.77`, and one failure
   for `old.contractor` from the same IP.
3. **Predict, then run.** Before running, write down which lines you expect to see and why; then
   run `python3 vpn_access_review.py vpn_auth.csv vpn_inventory.csv`.
4. **Fix and re-run.** Delete `legacy-vpn01`, set `svc-backup` to `token` (or remove it), drop
   the bad log lines, and confirm the script prints `no findings` and exits 0. If you run a VPN in
   your [home lab](../../lab/index.md), repeat with its real log.
5. **Expected output** of step 3 (exit code 1):

    ```text
    2026-01-15T02:47:19Z success legacy-vpn01    from 192.0.2.77    inventory status 'retired'; no owner; MFA not required for this profile; single-factor success
    2026-01-15T02:49:03Z failure old.contractor  from 192.0.2.77    account not in inventory
    2026-01-19T22:11:54Z success legacy-vpn01    from 192.0.2.77    inventory status 'retired'; no owner; MFA not required for this profile; single-factor success
    (inventory)                  svc-backup      active profile without MFA
    ```

## Lessons
- MFA is only as strong as its least-covered path: inventory every remote-access profile and
  enforce MFA on all of them ([shared responsibility and IAM](../../60-cloud-containers/shared-responsibility-iam.md)).
- Retiring an account means deleting it, and the review that proves it is a detection in its own
  right ([threat hunting](../../40-blue-team/threat-hunting.md)).
- Plan for IT ransomware stopping OT: know which business systems operations depend on before an
  incident forces the decision ([incident response](../../40-blue-team/incident-response-lifecycle.md)).
- Shadow-copy deletion is a late but reliable ransomware warning; alert on it everywhere
  ([detection engineering](../../40-blue-team/detection-engineering-sigma.md)). The
  [RDP password spray → RansomHub](rdp-spray-ransomhub.md) case shows the earlier signals in the same playbook.

## Sources
- [CISA/FBI AA21-131A: DarkSide ransomware](https://www.cisa.gov/news-events/cybersecurity-advisories/aa21-131a) (2021-05-11, revised): TTPs, ATT&CK IDs, mitigations, no OT movement
- [Joseph Blount, written Senate testimony](https://web.archive.org/web/20230107004028/https://www.hsgac.senate.gov/imo/media/doc/Testimony-Blount-2021-06-08.pdf) (2021-06-08, archived): times, shutdown scale, legacy VPN profile, restart
- [DOJ: Department of Justice seizes $2.3 million in cryptocurrency paid to DarkSide](https://www.justice.gov/archives/opa/pr/department-justice-seizes-23-million-cryptocurrency-paid-ransomware-extortionists-darkside) (2021-06-07, archived): ransom and seizure amounts
- [FBI statement on compromise of Colonial Pipeline networks](https://www.fbi.gov/news/press-releases/fbi-statement-on-compromise-of-colonial-pipeline-networks) (2021-05-10): attribution to DarkSide
- [TSA: DHS announces new cybersecurity requirements for critical pipeline owners and operators](https://www.tsa.gov/news/press/releases/2021/05/27/dhs-announces-new-cybersecurity-requirements-critical-pipeline) (2021-05-27): the first security directive
