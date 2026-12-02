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
    grep -ri "http://\|apikey\|password\|secret" out/ | head   # low-hanging secrets

    # Automated static + dynamic report:
    #   MobSF ingests the APK and flags storage/crypto/network/platform issues.
    ```

=== "Windows"

    ```powershell
    # The same tools (apktool, jadx, MobSF) run on Windows with a JDK + Android SDK.
    # Dynamic analysis uses the Android emulator (AVD) from Android Studio.
    # Frida hooks the running app to bypass client-side checks IN YOUR LAB:
    #   frida -U -f com.example.app -l hook.js
    Get-FileHash .\app.apk -Algorithm SHA256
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

## Lab it
1. Lab: an emulator (Android Studio AVD) + a deliberately weak app you build, or an open-source APK you're allowed to test
2. Static: `jadx` it and find a hardcoded string or an exported component in the manifest
3. Dynamic: run [MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF) for a full report, then use [Frida](https://github.com/frida/frida) to bypass a client-side check and confirm the server should have enforced it

## Check yourself
1. Why does "the attacker owns the device" make client-side security checks nearly worthless?
2. Which manifest settings are the quickest static wins to review, and why?
3. What does certificate pinning defend against, and when is it worth the operational cost?

## Go deeper
- [OWASP MAS (MASVS + MASTG)](https://mas.owasp.org/) — the standard and the testing guide
- [MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF) — automated static/dynamic analysis
- [Applied cryptography attacks](applied-crypto-attacks.md) — the crypto-misuse findings show up in mobile too
