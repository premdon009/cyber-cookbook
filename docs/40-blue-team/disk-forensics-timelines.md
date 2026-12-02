# Disk forensics & timelines

**Level:** L3 · **Platforms:** Linux / Windows · **ATT&CK:** reconstructs the full [attack chain](https://attack.mitre.org/) from artifacts · **Lab:** [Autopsy](https://www.autopsy.com/), [The Sleuth Kit](https://www.sleuthkit.org/), [Plaso](https://plaso.readthedocs.io/), [Timesketch](https://timesketch.org/)

## What & why
Disk forensics answers "what happened on this machine, and when?" from persistent storage after an
incident. The central deliverable is a **timeline**: a single, time-ordered sequence of filesystem
and artifact events that turns scattered evidence into a narrative — malware dropped at 14:02,
executed at 14:03, persistence written at 14:05. This is an L3 DFIR skill. It is **cross-OS method**
here: acquisition, timeline building and analysis workflow. The per-OS artifacts (what a prefetch
file or a bash history actually means) live in
[Windows forensics artifacts](../20-windows/forensics-artifacts.md) and
[Linux forensics & live response](../10-linux/forensics-live-response.md) — this note is how you
turn those artifacts into a timeline.

## How it works
Four stages, in order, each preserving the integrity of the last:

```mermaid
flowchart LR
  A[Acquire: image + hash] --> V[Verify: hash matches]
  V --> E[Extract: filesystem + artifacts]
  E --> T[Timeline: super-timeline]
  T --> An[Analyze: narrative + pivots]
```

**Acquire and verify.** Work on a **copy**, never the original. Image the disk (bit-for-bit) and
record a hash (SHA-256) at acquisition; re-hash to prove the image never changed. Use a write
blocker for physical disks. This is the chain of custody that makes findings defensible.

**Timeline layers.** A good timeline merges several sources of time:

| Layer | Linux | Windows |
|---|---|---|
| Filesystem MACB times | ext4/XFS via TSK `fls`/`mactime` | NTFS `$MFT`, `$STDINFO` vs `$FILENAME` |
| Execution evidence | logs, shell history, systemd | Prefetch, Amcache, SRUM, UserAssist |
| Persistence | cron, systemd units, `~/.*rc` | Run keys, services, scheduled tasks |
| Logs | journald / `/var/log` | EVTX event logs |

[Plaso](https://plaso.readthedocs.io/) (`log2timeline`) parses dozens of these into one
**super-timeline**; [Timesketch](https://timesketch.org/) lets a team explore it, tag events and
pivot together.

**`$STDINFO` vs `$FILENAME` (NTFS).** Attackers *timestomp* the easily writable `$STANDARD_INFORMATION`
times ([T1070.006](https://attack.mitre.org/techniques/T1070/006/)) but usually not the `$FILE_NAME`
attribute. A mismatch between the two is a classic tell that timestamps were forged — a reason to
build the timeline from multiple sources, not one.

## Linux / Windows

=== "Linux"

    ```bash
    # Acquire + verify (image to off-host evidence storage)
    sudo dd if=/dev/sdb of=/mnt/evidence/case.img bs=4M conv=noerror,sync status=progress
    sha256sum /mnt/evidence/case.img | tee /mnt/evidence/case.img.sha256

    # The Sleuth Kit: filesystem timeline (bodyfile -> mactime)
    fls -r -m / /mnt/evidence/case.img > bodyfile
    mactime -b bodyfile -d -y > fs_timeline.csv

    # Super-timeline with Plaso, then load into Timesketch
    log2timeline.py --storage-file case.plaso /mnt/evidence/case.img
    psort.py -o l2tcsv -w super_timeline.csv case.plaso
    ```

    [UAC](https://github.com/tclahr/uac) collects live Linux artifacts; interpretation is in
    [Linux forensics & live response](../10-linux/forensics-live-response.md).

=== "Windows"

    ```powershell
    # Eric Zimmerman's tools parse the key NTFS/registry artifacts into CSV
    MFTECmd.exe -f 'D:\$MFT' --csv out --csvf mft.csv          # full filesystem timeline
    PECmd.exe -d C:\Windows\Prefetch --csv out                 # execution evidence
    AmcacheParser.exe -f C:\Windows\appcompat\Programs\Amcache.hve --csv out
    RECmd.exe --bn BatchExamples\Kroll_Batch.reb -d C:\ --csv out   # registry autoruns/USB/etc.

    # Build a super-timeline over an image with Plaso (runs on Windows too)
    log2timeline.py --storage-file case.plaso E:\case.E01
    ```

    [Eric Zimmerman's tools](https://ericzimmerman.github.io/) and
    [RegRipper 4.0](https://github.com/keydet89/RegRipper4.0) are the workhorses; artifact meaning is
    in [Windows forensics artifacts](../20-windows/forensics-artifacts.md).

## Red view
Only in your own lab; read [Ethics & legal](../ethics-and-legal.md) first.

Understanding anti-forensics tells you which evidence to trust:

- **Timestomping** ([T1070.006](https://attack.mitre.org/techniques/T1070/006/)) forges times;
  defeated by cross-checking `$FILENAME`, logs, and `$UsnJrnl`/`$LogFile`.
- **Log and artifact clearing** ([T1070](https://attack.mitre.org/techniques/T1070/)): deleting
  prefetch, clearing event logs, wiping history. Deleted ≠ gone — carving and the
  [`$MFT`](../20-windows/forensics-artifacts.md) often recover the record. Off-host logs are
  untouched.
- **Living in memory / fileless** leaves little on disk — which is exactly why disk forensics pairs
  with [memory forensics](memory-forensics-volatility.md).

## Blue view
- **Artifacts:** the verified image + hash, the super-timeline, and the analysis notes. Chain of
  custody (who acquired, when, hashes) is part of the artifact.
- **Detection:** forensics is post-hoc, but the findings become [detections](detection-engineering-sigma.md):
  each artifact that revealed the attack (an Amcache entry, a Run key, a prefetch) is something a
  SIEM or EDR could have alerted on live.
- **Prevention / hardening:** preserve the artifacts attackers erase — forward EVTX off-host, enable
  `$UsnJrnl`, keep prefetch enabled, and extend log retention so a weeks-late timeline is possible.
- **D3FEND:** maps to [File Analysis](https://d3fend.mitre.org/technique/d3f:FileAnalysis/) and
  system artifact analysis countermeasures.

## Lab it
1. Lab: image a VM you compromised in your lab (or use a provided image from
   [CyberDefenders](https://cyberdefenders.org/)).
2. Attack side: you already have the attack; note the real times so you can grade your timeline.
3. Detection side: build a super-timeline with [Plaso](https://plaso.readthedocs.io/), load it into
   [Timesketch](https://timesketch.org/) or open the image in [Autopsy](https://www.autopsy.com/),
   and reconstruct the drop → execute → persist sequence. Show the three key rows.

## Check yourself
1. Why work from a hashed image copy instead of the live disk, and what does re-hashing prove?
2. What is a super-timeline, and which tool builds one from many artifact types?
3. How does `$FILENAME` vs `$STDINFO` expose timestomping?

## Go deeper
- [The Sleuth Kit](https://www.sleuthkit.org/) + [Autopsy](https://www.autopsy.com/) — the open
  foundation of disk forensics; Autopsy adds a GUI, keyword search and carving.
- [Plaso documentation](https://plaso.readthedocs.io/) — super-timeline tooling and the parsers it
  ships.
- [SANS posters & cheat sheets](https://www.sans.org/posters/) — the Windows/Linux artifact and
  timeline reference sheets.
