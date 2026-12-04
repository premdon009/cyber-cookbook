# LastPass: two incidents and the vault backups (2022)

| | |
|---|---|
| **Date** | incident 1: 2022-08-08 to 2022-08-12; incident 2: 2022-08-12 to 2022-10-26; disclosed 2022-08-25, 2022-11-30 and 2022-12-22; full account 2023-03-01 |
| **CVE / CVSS** | none in LastPass's products. Incident 2 exploited a Plex Media Server bug on an engineer's home computer; the UK ICO's penalty notice cites [CVE-2020-5741](https://nvd.nist.gov/vuln/detail/CVE-2020-5741) / 7.2 |
| **CISA KEV** | CVE-2020-5741 added 2023-03-10, nine days after LastPass's full account |
| **Affected** | LastPass's development environment and source code (incident 1); its cloud backup storage holding the customer database and encrypted vault backups (incident 2) |
| **Bug class** | developer endpoint compromise, secrets reachable from a personal computer, and backups that let an attacker crack every user's vault offline |
| **Impact** | backups of customer account data and of encrypted vaults copied. Unencrypted fields (such as site URLs) were readable at once; encrypted fields are as strong as each user's master password. Later cryptocurrency thefts have been linked to cracked vaults |

## Timeline
- **2022-08-08**: an attacker starts working in LastPass's cloud development environment through a
  software engineer's corporate laptop. How the laptop was first compromised was never determined.
- **2022-08-12**: LastPass's security team is alerted and incident 1 ends. The same day, the
  attacker begins working against LastPass's cloud storage, which becomes incident 2.
- **2022-08-25**: first disclosure: part of the development environment was accessed and source code
  and technical information taken; no customer data or vaults. A 2022-09-15 update says the activity
  was limited to four days in August.
- **2022-09-08 to 2022-09-22**: the attacker copies five backup shards of customer vault data.
- **2022-10-26**: last attacker activity seen in the cloud-storage environment.
- **2022-11-30**: LastPass says an unauthorised party used information from the August incident to
  reach "certain elements of our customers' information" in a third-party cloud storage service.
- **2022-12-22**: LastPass confirms the attacker copied a customer-data backup and encrypted vault
  backups, and that unencrypted fields such as website URLs were included.
- **2023-03-01**: the full two-incident account: a keylogger on a DevOps engineer's home computer
  captured the master password to that engineer's corporate vault, which held the keys to the backups.
- **2023-09-05**: KrebsOnSecurity reports researchers linking more than USD 35 million in
  cryptocurrency thefts, from over 150 victims, to seed phrases stored in LastPass vaults.
- **2025-03-06**: in a filing to seize about USD 24 million, US federal prosecutors say they have
  probable cause that the attackers behind the LastPass breach used a password from a victim's
  vault in a USD 150 million theft in January 2024. LastPass says it has not seen conclusive evidence.
- **2025-12-11**: the UK Information Commissioner's Office announces a **GBP 1,228,283** fine on
  LastPass UK Ltd (notice dated 2025-11-20, down from GBP 2.7 million proposed in May 2025) for
  failing to secure the data of 1,631,410 UK users.

## How it works
Two separate intrusions, the second built on what the first stole.

1. **Incident 1, the developer.** The attacker took over a software engineer's corporate laptop and
   rode their authenticated session into the development environment. They took technical
   documentation and **14 of about 200 source repositories**. Some repositories held cleartext
   embedded credentials, stored certificates and encrypted production credentials.
2. **Choosing the next target.** Only **four DevOps engineers** held the decryption keys for the
   cloud backups. Using what incident 1 revealed, plus data from an unrelated third-party breach, the
   attacker picked one of them.
3. **Incident 2, the home computer.** The attacker exploited "a vulnerable third-party media
   software package" on that senior DevOps engineer's **home computer**, gaining remote code
   execution, and planted a keylogger. LastPass never named the software; the ICO's penalty notice
   says it was a Plex Media Server version with a known high-risk flaw and cites CVE-2020-5741, a
   deserialization bug fixed in 2020 that lets an authenticated attacker run code.
4. **The master password.** The keylogger captured the engineer's master password after they had
   passed MFA, so the attacker could open and export the engineer's corporate LastPass vault. Its shared folders
   held encrypted notes with the **AWS access keys** and the **decryption keys** for the backups.
5. **The backups.** With valid keys, the attacker's access to the S3 backup storage looked like the
   DevOps team's normal work. AWS GuardDuty alerts about unusual IAM role use eventually showed it.
6. **Offline cracking.** Each vault is encrypted with a key derived from the user's master password
   by **PBKDF2-SHA256**. With a copy of the vault the attacker can guess master passwords offline at
   whatever speed their hardware allows. A higher iteration count makes each guess slower; a long,
   unique master password makes the guessing hopeless. LastPass said vaults used **100,100**
   iterations, but researchers found older accounts still at 5,000 or even as low as 1, because the
   2018 upgrade never reached every account; the default is now 600,000. The 12 unencrypted fields,
   mostly site URLs, let attackers pick out vaults worth cracking first, such as those listing
   cryptocurrency sites.

```mermaid
flowchart LR
  A[Engineer's corporate laptop<br/>vector unknown] --> B[Dev environment:<br/>14 repos, docs]
  B --> C[Who holds the keys?<br/>4 DevOps engineers]
  C --> D[Vulnerable media server<br/>on a home computer]
  D --> E[Keylogger: master password<br/>for corporate vault]
  E --> F[AWS keys + backup<br/>decryption keys]
  F --> G[S3 backups: customer DB<br/>+ encrypted vaults]
  G --> H[Offline cracking of<br/>weak master passwords]
```

The ICO's penalty notice tells incident 2 slightly differently from LastPass: it says the attacker
got past MFA with a stolen trusted-device cookie, and that the engineer's personal and business
vaults were linked under one master password, and its dates differ a little. Both accounts agree
that one person's home computer could unlock the company's backups.

## Attack chain
| Step | What happened | ATT&CK |
|---|---|---|
| Use the developer's access | Session on a compromised engineer laptop into the dev environment | [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) |
| Steal code | 14 repositories, some with embedded credentials | [T1552.001 Credentials In Files](https://attack.mitre.org/techniques/T1552/001/) |
| Hit the home computer | Exploit Plex Media Server and install a keylogger | [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/), [T1056.001 Keylogging](https://attack.mitre.org/techniques/T1056/001/) |
| Open the corporate vault | Master password typed after MFA; vault shared folders exported | [T1555.005 Password Managers](https://attack.mitre.org/techniques/T1555/005/) |
| Reach backups | AWS keys used against S3 like the DevOps team would | [T1078.004 Cloud Accounts](https://attack.mitre.org/techniques/T1078/004/), [T1530 Data from Cloud Storage](https://attack.mitre.org/techniques/T1530/) |
| Crack vaults | Guess master passwords offline against PBKDF2 | [T1110.002 Password Cracking](https://attack.mitre.org/techniques/T1110/002/) |

This mapping is the cookbook's own. LastPass published none, and the T1190 row assumes the media
server was reachable from the internet, which neither LastPass nor the ICO states.

## Use case: attacker side
See [ethics & legal](../../ethics-and-legal.md). No legal engagement includes an employee's home
computer, which is exactly why it was the weak point. What an assessor can look at in scope:

- **Who can decrypt the backups?** List every person and role that can reach backup storage *and*
  its keys. Four people was a small number, but each was a single point of failure.
- **Where do those people sign in from?** If key custodians can open the corporate vault from an
  unmanaged device, the device is in scope in all but name. Report it as a finding.
- **What's in the repositories?** Secrets in source code turn a code theft into an infrastructure
  breach ([web deep dives](../../30-red-team/web-deep-dives.md), [password attacks](../../30-red-team/password-attacks.md)).
- **How expensive is a guess?** Note the KDF and iteration count of any password store you assess,
  and whether old accounts were ever upgraded.

## Use case: defender side
- **Signals:**
  - incident 1: an engineer's session reaching the dev environment through a commercial VPN; the
    laptop's EDR agent going quiet; logs lost to anti-forensics or an OS upgrade;
  - incident 2: a privileged AWS role reading backup buckets from an IP or ASN it never used before,
    reported by GuardDuty as anomalous IAM behaviour; bulk `GetObject` on backup prefixes;
  - a corporate password-manager vault holding infrastructure keys opened from a new device.
- **Ready-made content:** GuardDuty's IAM anomaly finding types and S3 protection; CloudTrail with
  **S3 data events** turned on (they are off by default and needed to see `GetObject`).
- **Mitigation (LastPass's own list, 2023-03-01):** replace the affected hardware and rotate every
  credential, certificate and secret; hardware security keys for engineers; managed EDR; replace the
  VPN with zero-trust access; no long-lived IAM users; IP restrictions and alerting on S3 and IAM.
- **What would have broken the chain earlier:** keeping backup decryption keys out of any vault
  reachable from personal devices; requiring a second person to use them; customers choosing long
  master passwords and raising old, low iteration counts.
- **On Windows:** the keylogger ran on the engineer's own computer, so corporate Windows logs saw
  nothing. On managed endpoints, Sysmon event 7 (image loaded) or EDR alerts on unexpected keyboard
  hooks and media servers listening on public interfaces are the closest signals ([Sysmon](../../20-windows/sysmon.md)).

### Detection in practice
Backup storage is read by a small, regular set of jobs and people from a small set of addresses, so
a read from a new address stands out. This script reads CloudTrail logs with S3 data events, learns
each principal's source IPs over a baseline period, then flags reads of chosen buckets from new IPs:

```python
"""s3_backup_new_source.py - flag reads of sensitive S3 buckets by a principal from a source IP that
principal has not used before. Input: CloudTrail logs with S3 data events (files holding
{"Records": [...]}, a JSON list, or JSON lines), oldest first is not required.
Usage: python3 s3_backup_new_source.py BUCKET[,BUCKET...] BASELINE_DAYS FILE..."""
import json, sys
from collections import defaultdict
from datetime import datetime, timedelta

READS = {"GetObject", "ListObjects", "ListObjectsV2", "HeadObject", "GetBucketPolicy"}
buckets = set(sys.argv[1].split(","))
baseline = timedelta(days=int(sys.argv[2]))

def load(path):
    text = open(path, encoding="utf-8-sig").read().strip()
    if text.startswith("["):
        return json.loads(text)
    if text.startswith("{") and "\n{" not in text:
        return json.loads(text).get("Records", [])
    return [json.loads(l) for l in text.splitlines() if l.strip()]

def when(r):
    return datetime.fromisoformat(r["eventTime"].replace("Z", "+00:00"))

recs = sorted((r for f in sys.argv[3:] for r in load(f)), key=when)
if not recs:
    sys.exit("no records")
cutoff = when(recs[0]) + baseline
seen = defaultdict(set)                     # principal -> source IPs seen
alerts = defaultdict(lambda: {"n": 0, "keys": set()})
for r in recs:
    ident = r.get("userIdentity", {})
    who = ident.get("arn") or ident.get("principalId", "?")
    ip = r.get("sourceIPAddress", "?")
    p = r.get("requestParameters") or {}
    if r.get("eventName") not in READS or p.get("bucketName") not in buckets:
        seen[who].add(ip)
        continue
    if when(r) >= cutoff and ip not in seen[who]:
        a = alerts[(who, ip, p["bucketName"])]
        a["n"] += 1
        if p.get("key"):
            a["keys"].add(p["key"])
        a.setdefault("first", r["eventTime"])
    else:
        seen[who].add(ip)
for (who, ip, b), a in alerts.items():
    print(f"{a['first']}  {who}  from new IP {ip}  read s3://{b}  {a['n']} calls, {len(a['keys'])} objects")
sys.exit(1 if alerts else 0)
```

Any API call by the principal counts towards its known IPs, so a stolen key used first for
something harmless will be learned; keep the baseline window before the period you're hunting. In a
SIEM the same logic is a "first seen" rule keyed on principal and source IP
([AWS security](../../60-cloud-containers/aws-security.md), [threat hunting](../../40-blue-team/threat-hunting.md)).

## Lab it
Nothing here needs a target. Practise the detection, then see why the iteration count matters.

1. **Build CloudTrail data.** Write a synthetic `cloudtrail.json` (`{"Records": [...]}`), each record
   with `eventTime`, `eventName`, `userIdentity.arn`, `sourceIPAddress` and `requestParameters`
   (`bucketName`, `key`). Give a role `DevOpsBackup` two weeks of nightly `PutObject` and `GetObject`
   calls on `prod-vault-backups` from one corporate IP.
2. **Plant the theft.** Add five bursts, a few days apart, of `ListObjectsV2` and `GetObject` by the same
   role from a new IP.
3. **Detect.** Run `python3 s3_backup_new_source.py prod-vault-backups 7 cloudtrail.json`; exit code 1
   means a hit. Run it again with another bucket name to see it stay quiet.
4. **Real data, optional.** In an AWS free-tier account, enable a CloudTrail trail with S3 data events
   for one test bucket, read a test object from two networks, and run the script on the delivered logs.
   [Stratus Red Team](https://github.com/DataDog/stratus-red-team) can generate other cloud-attack
   events to practise on.

    !!! warning "Cost"
        S3 data events are billed per event and GuardDuty has a 30-day trial. Use one test bucket,
        then delete the trail.

5. **Feel the KDF cost.** Time one guess at different PBKDF2 iteration counts with Python's
   `hashlib.pbkdf2_hmac("sha256", password, salt, n)` for n = 1, 5000, 100100 and 600000. Multiply
   by the number of candidate passwords to see why both length and iterations matter. GPUs are much
   faster than one CPU core, but the ratios between counts stay the same.
6. **Expected output** (illustrative, from the synthetic data):

    ```text
    2022-09-08T02:00:00Z  arn:aws:sts::111122223333:assumed-role/DevOpsBackup/eng4  from new IP 203.0.113.77  read s3://prod-vault-backups  20 calls, 15 objects
    ```

## Lessons
- Whoever can decrypt the backups is a target. Keep those keys off personal devices and behind two
  people ([shared responsibility and IAM](../../60-cloud-containers/shared-responsibility-iam.md)).
- A stolen backup is a stolen database, minus the rate limiting. Assume offline cracking and size
  the KDF accordingly ([crypto basics](../../00-foundations/crypto-basics.md)).
- Encrypt every field that tells an attacker what is valuable, not just the passwords. URLs in clear
  told attackers whose vault to crack first ([applied crypto attacks](../../70-specialties/applied-crypto-attacks.md)).
- Secrets in source code turn a code leak into an infrastructure breach; scan and rotate
  ([detection as code](../../50-purple-team/detection-as-code.md)).
- For the identity side of the same lesson, see [Uber 2022](uber-2022.md).

## Sources
- [LastPass: Notice of recent security incident](https://web.archive.org/web/20241029175444/https://blog.lastpass.com/posts/notice-of-recent-security-incident) (archived copy): the 2022 sequence of updates
- [LastPass: 2022-12-22 update](https://web.archive.org/web/20240314160840/https://blog.lastpass.com/posts/2022/12/notice-of-recent-security-incident) (archived copy): customer data and vault backups, unencrypted fields
- [LastPass: Security incident update and recommended actions](https://web.archive.org/web/20240320060629/https://blog.lastpass.com/posts/2023/03/security-incident-update-recommended-actions) (2023-03-01, archived copy): both incidents, keylogger, four engineers, mitigations
- [LastPass: Incident 2, additional details](https://web.archive.org/web/20230302003343/https://support.lastpass.com/help/incident-2-additional-details-of-the-attack) (archived copy): the home computer, the vault, GuardDuty
- [NVD: CVE-2020-5741](https://nvd.nist.gov/vuln/detail/CVE-2020-5741): the Plex Media Server bug the press linked to incident 2
- [UK ICO: Penalty notice, LastPass UK Ltd](https://ico.org.uk/media2/xfbl1uaa/lastpass-uk-ltd-penalty-notice.pdf) (2025-11-20) and [announcement](https://ico.org.uk/about-the-ico/media-centre/news-and-blogs/2025/12/password-manager-provider-fined) (2025-12-11): Plex and CVE-2020-5741, the regulator's account, fine and UK user count
- [KrebsOnSecurity: Experts fear crooks are cracking keys stolen in LastPass breach](https://krebsonsecurity.com/2023/09/experts-fear-crooks-are-cracking-keys-stolen-in-lastpass-breach/) (2023-09-05): cryptocurrency thefts and iteration counts
- [KrebsOnSecurity: Feds link $150M cyberheist to 2022 LastPass hacks](https://krebsonsecurity.com/2025/03/feds-link-150m-cyberheist-to-2022-lastpass-hacks/) (2025-03): the federal seizure filing
- [TRM Labs: stolen crypto from the 2022 LastPass breach](https://www.trmlabs.com/resources/blog/trm-traces-stolen-crypto-from-2022-lastpass-breach-on-chain-indicators-suggest-russian-cybercriminal-involvement) (2025-12): laundering traced on-chain; original intrusion still unattributed
