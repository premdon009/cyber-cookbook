# SolarWinds SUNBURST: a backdoor shipped in a signed update (2020)

| | |
|---|---|
| **Date** | intrusion into SolarWinds by autumn 2019; trojanised Orion updates signed and released March–June 2020; disclosed 2020-12-13 |
| **CVE / CVSS** | none for SUNBURST: it was malicious code compiled into a genuine build, not a flaw. CVE-2020-10148 (Orion API authentication bypass, NVD 9.8) is a *separate* bug used to plant a different web shell, SUPERNOVA |
| **CISA KEV** | SUNBURST: n/a (no CVE). CISA issued Emergency Directive 21-01 on 2020-12-13; CVE-2020-10148 was added to KEV on 2021-11-03 |
| **Affected** | SolarWinds Orion Platform 2019.4 HF5, 2020.2 RC1, 2020.2 RC2, 2020.2 and 2020.2 HF1; the backdoor sat in `SolarWinds.Orion.Core.BusinessLayer.dll` |
| **Bug class** | software supply-chain compromise: build-pipeline tampering, so the vendor's own certificate signed the backdoor |
| **Impact** | SolarWinds told about 33,000 customers; "fewer than 18,000" may have installed an affected version. The actor activated only a small, chosen subset, including US federal agencies and FireEye, then moved into their Microsoft 365 tenants |

## Timeline
- **2019 (autumn)**: the actor is inside SolarWinds' environment. Microsoft says that from October
  2019 it tested its ability to insert code by adding empty classes to Orion. How it first got in
  has not been published.
- **2020-02-20**: build timestamp of SUNSPOT, the implant that injected SUNBURST into Orion builds
  (CrowdStrike).
- **2020-03-24**: SolarWinds signs a backdoored `SolarWinds.Orion.Core.BusinessLayer.dll`; trojanised
  updates are signed and posted through May, and SolarWinds' 8-K covers updates released March to June 2020.
- **2020-12-08**: FireEye discloses that a state-sponsored actor stole its red-team tools.
- **2020-12-13**: FireEye publishes its SUNBURST analysis (actor UNC2452, later merged into APT29);
  CISA issues ED 21-01 ordering agencies to disconnect or power down affected Orion servers.
- **2020-12-14/15**: SolarWinds files an 8-K and releases 2019.4 HF6 and 2020.2.1 HF2. The C2 domain
  `avsvmcloud[.]com` is redirected to a Microsoft-controlled address, which stops implants that
  hadn't moved beyond the first stage.
- **2021-01-11**: CrowdStrike publishes its analysis of SUNSPOT.
- **2021-03-08**: SolarWinds revokes the code-signing certificate used on the affected builds.
- **2021-04-15**: the US government attributes the campaign to Russia's foreign intelligence service (SVR).

## How it works
The actor didn't break into customers. It broke into the vendor's **build process**, so customers
installed the backdoor themselves through a signed, routine update.

1. **Tamper with the build.** On SolarWinds' build server, SUNSPOT ran as a scheduled task and
   watched for `MsBuild.exe`. When an Orion build started, it swapped one source file
   (`InventoryManager.cs`) for a version carrying SUNBURST, then put the original back afterwards.
   It hid compiler warnings and checked file hashes so that builds never failed.
2. **Ship it signed.** The output was a normal Orion DLL, signed with SolarWinds' real certificate and
   delivered from SolarWinds' update site. Signature checks passed because the signature was genuine.
3. **Wait, then check.** SUNBURST ran only inside the Orion business-layer process, stayed dormant for
   about two weeks, required a domain-joined host, and quit if it found security or forensic tools
   from a hashed blocklist.
4. **Beacon over DNS.** It looked up a generated subdomain of `avsvmcloud[.]com` that encoded the
   victim's AD domain name. The IP address in the reply told the implant to keep waiting, stop, or
   continue. The operators used the encoded domains to pick which victims to activate.
5. **Hands-on for the chosen few.** Selected victims got TEARDROP or RAINDROP, memory-only loaders for
   Cobalt Strike, then quiet lateral movement with valid credentials.
6. **Into the cloud.** With domain admin, the actor stole AD FS token-signing certificates or added
   federation trusts to forge SAML tokens (**Golden SAML**) and read mail through Microsoft 365.
   Forged tokens pass MFA checks because the cloud assumes the on-premises side did MFA.

```mermaid
flowchart LR
  B[SolarWinds build server<br/>SUNSPOT swaps source] --> S[Signed Orion DLL<br/>with SUNBURST]
  S -->|official update| C[~18,000 customer<br/>Orion servers]
  C -->|DGA DNS to avsvmcloud.com| O{Operator selects?}
  O -->|no| D[stay dormant / stop]
  O -->|yes| T[TEARDROP → Cobalt Strike]
  T --> A[AD admin → AD FS<br/>signing cert]
  A --> G[Golden SAML →<br/>Microsoft 365 mail]
```

## Attack chain
| Step | What happened | ATT&CK |
|---|---|---|
| Poison the product | SUNSPOT injects SUNBURST into Orion builds | [T1195.002 Compromise Software Supply Chain](https://attack.mitre.org/techniques/T1195/002/) |
| Ride the signature | Backdoor signed with SolarWinds' genuine certificate | [T1553.002 Code Signing](https://attack.mitre.org/techniques/T1553/002/) |
| Beacon | Victim-encoding subdomains of `avsvmcloud[.]com` | [T1568.002 Domain Generation Algorithms](https://attack.mitre.org/techniques/T1568/002/), [T1071.004 DNS](https://attack.mitre.org/techniques/T1071/004/) |
| Forge identity | Golden SAML tokens from a stolen AD FS signing certificate | [T1606.002 SAML Tokens](https://attack.mitre.org/techniques/T1606/002/) |
| Collect | Mail read through Microsoft Graph and Exchange | [T1114.002 Remote Email Collection](https://attack.mitre.org/techniques/T1114/002/) |

T1195.002, T1553.002 and T1568.002 are from CISA's AA20-352A; T1606.002 matches OTRF's Golden SAML
dataset; T1114.002 is this cookbook's mapping.

## Use case: attacker side
See [ethics & legal](../../ethics-and-legal.md). Nothing here is runnable; SUNBURST samples should
not be handled outside an isolated malware lab. What it means for an assessment:

- **The build system is production.** Ask how build servers are isolated, who can log in, and whether
  builds are reproducible. A build host that developers RDP into is a finding
  ([methodology and scoping](../../30-red-team/methodology-scoping-roe.md)).
- **Monitoring tools are privileged.** Orion held credentials for and reached into everything it
  monitored, so compromising it compromised the network. Inventory tools like it in scoping.
- **Identity federation is a single point of failure.** Whoever holds the AD FS signing key can be
  anyone in the cloud tenant; the same idea appears in [Storm-0558](../identity-cloud/storm-0558.md).

## Use case: defender side
- **Signals:**
  - DNS lookups of `*.avsvmcloud[.]com`; after 2020-12-15, answers of `20.140.0.1` mean a host was still beaconing;
  - **any** public DNS lookup or internet connection from a monitoring server that should talk only to your devices;
  - the SUNBURST named pipe `583da945-62af-10e8-4902-a8f205c72b2e` (Sysmon events 17/18);
  - federation changes in Entra ID (new federated domain, changed token-signing certificate), and
    credentials added to service principals;
  - SAML tokens with unusual lifetimes or no matching AD FS sign-in event.
- **Ready-made content:** SigmaHQ's `rules-emerging-threats/2020/TA/SolarWinds-Supply-Chain/` rules,
  `pipe_created_susp_malicious_namedpipes.yml` (includes the SUNBURST pipe) and
  `microsoft365_new_federated_domain_added_exchange.yml`; FireEye's published countermeasures.
- **Mitigation:**
  - image, then disconnect affected Orion servers; treat every host Orion monitored as possibly
    compromised and rebuild from trusted sources;
  - if domain admin may have been lost: rotate the AD FS token-signing certificate twice, reset
    `krbtgt` twice, rotate service accounts, and audit federation trusts and service principals;
  - deny internet egress from monitoring servers, and protect token-signing keys with an HSM.
- **On Windows:** Orion runs on Windows Server, so host telemetry matters: Sysmon DNS queries (event
  22) and named pipes ([Sysmon](../../20-windows/sysmon.md)), and AD FS events 1200/1202 to compare
  against cloud sign-ins ([Kerberos and NTLM](../../20-windows/kerberos-ntlm.md) covers the `krbtgt` reset).

### Detection in practice
SUNBURST's network traffic was designed to look like Orion's own telemetry. The durable lesson is
that a monitoring server has very few reasons to resolve public names, so list every one. This
script reads a Zeek `dns.log` and prints each external name the given servers looked up:

```python
"""orion_dns_egress.py - list the external names a monitoring server (e.g. SolarWinds Orion) resolves.
A monitoring server talks to your own devices; any public name it looks up needs a reason.
Input: a Zeek dns.log (TSV with a '#fields' header). Usage: python3 orion_dns_egress.py dns.log ORION_IP [ORION_IP...]
Internal suffixes in INTERNAL are ignored; names ending in a known SUNBURST C2 domain are marked IOC."""
import sys
from collections import Counter

INTERNAL = (".corp.example", ".in-addr.arpa", ".local")
IOC = ("avsvmcloud.com",)

path, hosts = sys.argv[1], set(sys.argv[2:])
fields, seen = [], Counter()
for line in open(path, encoding="utf-8"):
    line = line.rstrip("\n")
    if line.startswith("#fields"):
        fields = line.split("\t")[1:]
        continue
    if not line or line.startswith("#"):
        continue
    r = dict(zip(fields, line.split("\t")))
    if r.get("id.orig_h") not in hosts:
        continue
    q = r.get("query", "-").lower().rstrip(".")
    if q == "-" or q.endswith(INTERNAL):
        continue
    seen[(q, r.get("answers", "-"))] += 1
for (q, ans), n in sorted(seen.items()):
    tag = "IOC " if q.endswith(IOC) else "NEW "
    print(f"{tag} {q}  x{n}  answers={ans}")
sys.exit(1 if seen else 0)
```

Set `INTERNAL` to your own domains. Expect a few legitimate names (the vendor's update server); write
those down as approved and investigate the rest. Long, random-looking labels under one parent domain
are the DGA pattern to look for ([threat hunting](../../40-blue-team/threat-hunting.md)).

## Lab it
Don't run SUNBURST. Practise the egress review on synthetic Zeek data, then the Golden SAML stage on
public datasets.

1. **Write `dns.log`.** Start with Zeek's headers: a `#separator \x09` line, then a tab-separated
   `#fields` line with `ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto query answers`.
   Add tab-separated rows from the "Orion" server `10.0.5.10`: an internal device name, a reverse lookup,
   `downloads.solarwinds.com`, and two lookups of a random-looking
   `<label>.appsync-api.us-east-1.avsvmcloud.com` answered with `20.140.0.1`. Add a workstation
   row from `10.0.7.44` that should be ignored.
2. **Run it.** `python3 orion_dns_egress.py dns.log 10.0.5.10; echo rc=$?`.
3. **Decide.** The vendor update name may be approved; the IOC line means the server ran SUNBURST
   and the whole Orion estate is in scope for incident response.
4. **Golden SAML data.** OTRF Security-Datasets has a compound dataset,
   `datasets/compound/GoldenSAMLADFSMailAccess`, with AD FS, Entra ID and Microsoft 365 logs of a
   forged-token mail-access run. Find the federated sign-in that has no matching AD FS event.
5. **Expected output** (illustrative, from the synthetic file):

    ```text
    IOC  7cbtailjomqle1pjvr2d32n2crqhbbo.appsync-api.us-east-1.avsvmcloud.com  x2  answers=20.140.0.1
    NEW  downloads.solarwinds.com  x1  answers=192.0.2.80
    rc=1
    ```

## Lessons
- A valid signature proves who built a file, not that the build was clean; protect and monitor
  build systems like domain controllers ([threat intelligence](../../40-blue-team/threat-intelligence.md)).
- Tightly scoped egress turns a stealthy implant into an obvious anomaly
  ([log sources](../../40-blue-team/log-sources.md)).
- Recovering from domain compromise means recovering identity: `krbtgt`, AD FS keys, federation trusts
  ([AD hardening](../../20-windows/ad-hardening.md)).
- Cloud trust inherits on-premises weakness; Golden SAML made MFA irrelevant
  ([Azure & Entra ID](../../60-cloud-containers/azure-entra.md)).
- In a supply-chain incident, scope is every system the trusted tool touched
  ([incident response](../../40-blue-team/incident-response-lifecycle.md)).

## Sources
- [Mandiant/FireEye: SUNBURST backdoor analysis](https://cloud.google.com/blog/topics/threat-intelligence/evasive-attacker-leverages-solarwinds-supply-chain-compromises-with-sunburst-backdoor) (2020-12-13): signing date, DGA, dormancy, TEARDROP, tradecraft
- [CrowdStrike: SUNSPOT technical analysis](https://www.crowdstrike.com/en-us/blog/sunspot-malware-technical-analysis/) (2021-01-11): the build implant
- [CISA ED 21-01](https://www.cisa.gov/news-events/directives/ed-21-01-mitigate-solarwinds-orion-code-compromise): affected versions and required actions
- [CISA AA20-352A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa20-352a): ATT&CK mapping, SAML abuse, sinkhole, SVR attribution
- [SolarWinds 8-K](https://www.sec.gov/Archives/edgar/data/1739942/000162828020017451/swi-20201214.htm) (2020-12-14): customer counts and release window
- [SolarWinds security advisory](https://www.solarwinds.com/sa-overview/securityadvisory): SUNBURST vs SUPERNOVA, certificate revocation
- [Microsoft: Analyzing Solorigate](https://www.microsoft.com/en-us/security/blog/2020/12/18/analyzing-solorigate-the-compromised-dll-file-that-started-a-sophisticated-cyberattack-and-how-microsoft-defender-helps-protect/) (2020-12-18): October 2019 test code, the DLL's behaviour
- [CERT/CC VU#843464](https://kb.cert.org/vuls/id/843464): CVE-2020-10148 and SUPERNOVA
