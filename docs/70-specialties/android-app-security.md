# Mobile app security (Android)

**Level:** L3 · **Platforms:** Android · **ATT&CK:** [T1444](https://attack.mitre.org/techniques/T1444/) (Mobile), [T1409](https://attack.mitre.org/techniques/T1409/) (Mobile) · **Lab:** your own APKs + emulator

## What & why
Mobile apps put a slice of the backend in the user's hands, and that changes the threat model: the
attacker *owns the device*. Anything the app stores, hardcodes, or trusts the client to enforce is
exposed. Android is the open platform to learn on — you can pull an APK apart, read its code, and hook
it at runtime with free tools. The industry framework is **OWASP MAS** (the MASVS standard + MASTG
testing guide). This note is an L3 introduction to static and dynamic analysis of Android apps,
anchored to that framework.

## How it works
An APK is a zip: compiled Dalvik bytecode (`classes.dex`), resources, native libraries, and the
**AndroidManifest** (components, permissions). Static analysis decompiles and reads it; dynamic
analysis runs it on an emulator and observes/hooks it. The recurring findings are a short list.

```mermaid
flowchart LR
  APK[APK = zip] --> M[Manifest: components, permissions]
  APK --> DEX[classes.dex → decompile to Java]
  APK --> LIB[native .so libraries]
  DEX --> S[Static: secrets, logic, endpoints]
  RUN[Run on emulator] --> D[Dynamic: hook with Frida, intercept TLS]
```

The MASVS-aligned issues you look for first:

| Area | Typical finding | MASVS theme |
|---|---|---|
| Storage | Secrets/tokens in SharedPreferences, SQLite, logs ([T1409](https://attack.mitre.org/techniques/T1409/)) | STORAGE |
| Crypto | Hardcoded keys, ECB, weak random | CRYPTO |
| Network | No TLS validation / no pinning → interceptable | NETWORK |
| Platform | Exported activities/services, insecure `WebView`, `exported=true` | PLATFORM |
| Code | Client-side "security", debuggable builds, no obfuscation of secrets | CODE / RESILIENCE |
| Auth | Trusting the client to enforce authorisation | AUTH |

## Linux / Windows

=== "Linux"

    ```bash
    # Static triage of an APK you own / are allowed to test:
    apktool d app.apk -o app_src          # decode manifest + resources + smali
    jadx -d out app.apk                   # decompile DEX to readable Java
    grep -rniE 'http://|api[_-]?key|password|secret' out/ | head   # low-hanging secrets

    # Who signed it? A repackaged app (T1444) carries a different certificate:
    apksigner verify --print-certs app.apk | grep -i 'SHA-256 digest'

    # Automated static report: MobSF in a container, then upload the APK in its web UI
    docker run --rm -p 127.0.0.1:8000:8000 opensecurity/mobile-security-framework-mobsf:latest
    ```

=== "Windows"

    ```powershell
    # apktool, jadx, apksigner and MobSF all run on Windows (JDK + Android SDK build-tools).
    # The emulator (AVD) comes with Android Studio; adb talks to it:
    adb devices
    adb shell pm list packages -3                        # third-party apps on the device
    adb shell dumpsys package com.example.labapp |
      Select-String 'versionName|flags=|DEBUGGABLE|ALLOW_BACKUP'
    adb shell run-as com.example.labapp ls shared_prefs  # works only if the app is debuggable

    # Where does the app keep data? Pull SharedPreferences (debuggable lab build) and read it:
    adb shell run-as com.example.labapp cat shared_prefs/prefs.xml
    # Dynamic hooking with Frida (lab only): frida -U -f com.example.labapp -l hook.js
    ```

## Red view
Mobile testing is static (decompile, read) plus dynamic (run on an emulator, hook with Frida, intercept
TLS through a proxy). Only test apps you own or are explicitly authorised to assess — reversing and
intercepting someone else's app/traffic is off-limits ([ethics & legal](../ethics-and-legal.md)).
Repackaging a legit app as a trojan is [T1444](https://attack.mitre.org/techniques/T1444/) and is
exactly what store review and signing defend against — understand it, don't do it.

- Static (decompile → find secrets/logic) then dynamic (hook → bypass client checks) in a lab
- Tools: [apktool](https://apktool.org/), [jadx](https://github.com/skylot/jadx), [MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF), [Frida](https://github.com/frida/frida)
- ATT&CK (Mobile): [T1409](https://attack.mitre.org/techniques/T1409/) (Stored Application Data), [T1444](https://attack.mitre.org/techniques/T1444/) (Masquerade as Legitimate Application)

## Blue view
- **Artifacts:** for app *developers*, the artifacts are in the build — manifest flags (`debuggable`,
  `exported`, `usesCleartextTraffic`), the keystore, and crash/telemetry logs that may leak data
- **Detection:** scan the APK in CI with [MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF);
  on the backend, detect tampered/repackaged clients via signing checks and server-side attestation,
  and never trust client-enforced authorisation
- **Prevention / hardening:** follow MASVS — encrypted storage via the Keystore, TLS with validation
  (and pinning for high-value apps), no secrets in the client, `exported=false` by default, release
  builds non-debuggable, and enforce all authorisation **server-side**
- **D3FEND:** [Certificate Pinning](https://d3fend.mitre.org/technique/d3f:CertificatePinning/),
  [Application Configuration Hardening](https://d3fend.mitre.org/technique/d3f:ApplicationConfigurationHardening/)

### Detection in practice
**Gate the build on the manifest.** The fastest high-value checks are in `AndroidManifest.xml`. This
script reads an apktool-decoded manifest and exits non-zero on a HIGH finding, so it can fail a CI
job on its own:

```python
"""manifest_audit.py AndroidManifest.xml -- flag risky settings in an apktool-decoded manifest."""
import sys
import xml.etree.ElementTree as ET

A = "{http://schemas.android.com/apk/res/android}"   # the android: namespace
root = ET.parse(sys.argv[1]).getroot()
app = root.find("application")
findings = []

for sev, attr, why in [("HIGH", "debuggable", "release build is debuggable"),
                       ("HIGH", "usesCleartextTraffic", "plain HTTP allowed"),
                       ("WARN", "allowBackup", "app data may be included in device backups")]:
    if app.get(A + attr) == "true":
        findings.append(f"{sev:5} application {attr}=true: {why}")

for tag in ("activity", "service", "receiver", "provider"):
    for c in app.iter(tag):
        exported = c.get(A + "exported")
        has_filter = c.find("intent-filter") is not None
        # Implicitly exported if it has an intent-filter and no explicit value (targetSdk < 31).
        if (exported == "true" or (exported is None and has_filter)) and not c.get(A + "permission"):
            if c.find("intent-filter/category[@" + A + "name='android.intent.category.LAUNCHER']") is None:
                findings.append(f"WARN  exported {tag} without permission: {c.get(A + 'name')}")

print("\n".join(findings) or "no findings")
sys.exit(1 if any(f.startswith("HIGH") for f in findings) else 0)
```

Run [MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF) next to it for the wider
storage, crypto and code findings. MobSF has a REST API, so the same pipeline can upload the APK,
scan it and fail on high-severity results; the endpoints and the API key are listed on your
instance's `/api_docs` page.

**On the backend: detect repackaged or tampered clients** ([T1444](https://attack.mitre.org/techniques/T1444/)).
The server can't see the phone, but it can ask Google to vouch for it. The
[Play Integrity API](https://developer.android.com/google/play/integrity) returns a signed verdict
on whether the app binary is the one you published and whether the device passes integrity checks.
If your backend logs each decoded verdict as a JSON line, this finds the requests to distrust:

```bash
jq -r 'select(.verdict.appIntegrity.appRecognitionVerdict != "PLAY_RECOGNIZED"
         or ((.verdict.deviceIntegrity.deviceRecognitionVerdict // []) | index("MEETS_DEVICE_INTEGRITY") | not))
  | [.ts, .user, .verdict.appIntegrity.appRecognitionVerdict,
     ((.verdict.deviceIntegrity.deviceRecognitionVerdict // ["NONE"]) | join(","))] | @tsv' \
  integrity.jsonl
```

`UNRECOGNIZED_VERSION` means the binary isn't one Play knows for your package: a modified or
re-signed build. Decide the response server-side (step-up auth, read-only mode, block), never in
the client. On managed fleets, MDM compliance (for example "device must pass integrity" and "block
sideloading") and Play Protect alerts are the device-side signals.

## Lab it
1. **Lab:** an Android Studio emulator (AVD), apktool, jadx, MobSF in Docker, and an app built to be
   tested: the OWASP [MAS crackmes](https://mas.owasp.org/crackmes/) (UnCrackable Level 1 is a good
   start) or a deliberately weak app you build yourself.
2. **Static:** decode it with `apktool`, decompile with `jadx`, and run `manifest_audit.py` on the
   decoded manifest. Look in the Java output for the check that blocks you (for example, root
   detection).
3. **Automated:** upload the APK to MobSF and compare its manifest and code findings with yours.
4. **Dynamic (lab only):** install it on the emulator and use [Frida](https://github.com/frida/frida)
   to bypass the client-side check. Then answer: what should the *server* have enforced instead?
5. **Defend:** fix the manifest in your own build (or note the fixes) and re-run the audit. Expected
   on a deliberately weak build (illustrative):

    ```text
    $ python3 manifest_audit.py app_src/AndroidManifest.xml; echo "exit=$?"
    HIGH  application debuggable=true: release build is debuggable
    HIGH  application usesCleartextTraffic=true: plain HTTP allowed
    WARN  application allowBackup=true: app data may be included in device backups
    WARN  exported activity without permission: .AdminActivity
    WARN  exported provider without permission: .NotesProvider
    exit=1
    $ python3 manifest_audit.py fixed/AndroidManifest.xml; echo "exit=$?"
    no findings
    exit=0
    ```

## Check yourself
1. Why does "the attacker owns the device" make client-side security checks nearly worthless?
2. Which manifest settings are the quickest static wins to review, and why?
3. What does certificate pinning defend against, and when is it worth the operational cost?
4. Why does an exported content provider without a permission matter more than an exported launcher activity?
5. A Play Integrity verdict says `UNRECOGNIZED_VERSION`. What has probably happened to the app, and why must the response be decided on the server?

## Go deeper
- [OWASP MAS (MASVS + MASTG)](https://mas.owasp.org/) — the standard and the testing guide
- [MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF) — automated static/dynamic analysis
- [Applied cryptography attacks](applied-crypto-attacks.md) — the crypto-misuse findings show up in mobile too
