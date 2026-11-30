# SSH: config, keys & hardening

**Level:** L1 · **Platforms:** Linux (OpenSSH on Windows noted) · **ATT&CK:** [T1021.004](https://attack.mitre.org/techniques/T1021/004/), [T1098.004](https://attack.mitre.org/techniques/T1098/004/), [T1110](https://attack.mitre.org/techniques/T1110/), [T1552.004](https://attack.mitre.org/techniques/T1552/004/) · **Lab:** home-lab Kali + Linux VM

## What & why
SSH is how admins reach Linux servers, so it's also how attackers reach them: by guessing
passwords, by stealing private keys, or by adding their own key to `authorized_keys` so that they
can come back whenever they like. A well-configured `sshd` (keys only, no root login, a short
allow-list of users, logs forwarded) closes most of these paths, and it takes about ten lines of
config. This note covers how the protocol authenticates, how keys work, how to harden the server
and client, and what an SSH intrusion looks like in the logs.

## How it works

```mermaid
sequenceDiagram
  participant C as Client (ssh)
  participant S as Server (sshd)
  C->>S: TCP 22, protocol versions
  C->>S: Key exchange (e.g. curve25519 / sntrup761x25519 / mlkem768x25519)
  S-->>C: Host key signature
  Note over C: Check host key against ~/.ssh/known_hosts (TOFU)
  C->>S: User auth: publickey (proof of private key) or password
  S-->>C: Success → channel(s): shell, exec, sftp, port forwards
```

1. **Transport:** both sides agree on a key exchange and ciphers, and derive session keys. The
   server proves its identity with its **host key**, and the client remembers it in `known_hosts`
   (trust on first use). A changed host key gives the big `REMOTE HOST IDENTIFICATION HAS CHANGED`
   warning, which means a rebuild or a man in the middle.
2. **User authentication:** with **public key** auth, the client signs a challenge with its private
   key, and the server checks the signature against `~/.ssh/authorized_keys`. The private key never
   leaves the client. A passphrase encrypts the private key at rest, and `ssh-agent` holds the
   decrypted key in memory.
3. **Channels:** one connection can carry a shell, commands, SFTP, local/remote/dynamic port
   forwards and agent forwarding. These last features are why SSH is also a tunnelling tool.

**Config files.** The server reads `/etc/ssh/sshd_config` plus `/etc/ssh/sshd_config.d/*.conf`
(through an `Include` at the top on modern distros). The client reads `~/.ssh/config` and
`/etc/ssh/ssh_config`. For most keywords, **the first value read wins**. A drop-in included at the
top therefore overrides a line further down the main file, which surprises many people. Always
check the *effective* config with `sshd -T`.

**Permissions matter.** `sshd` (with `StrictModes yes`) refuses keys if `~`, `~/.ssh` or
`authorized_keys` is writable by others. Use `700` for `~/.ssh` and `600` for private keys and
`authorized_keys`.

## Linux / Windows

=== "Linux"

    ```bash
    # Client: keys
    ssh-keygen -t ed25519 -a 100 -C "alice@lab"       # -a = KDF rounds for the passphrase
    ssh-copy-id -i ~/.ssh/id_ed25519.pub alice@10.10.10.20
    ssh-keygen -lf ~/.ssh/id_ed25519.pub               # fingerprint
    ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub   # (on server) compare with first-connect prompt

    # Server: effective config + validation
    sudo sshd -T | grep -Ei 'permitroot|password|kbdinteractive|pubkey|allow|maxauth|x11|forwarding'
    sudo sshd -t && sudo systemctl reload ssh          # test config, then reload (sshd on RHEL)

    # Who has access?
    sudo find / -xdev -name authorized_keys -exec ls -l {} \; -exec cat {} \; 2>/dev/null
    ss -tlnp | grep ':22'
    ```

    A hardened drop-in, `/etc/ssh/sshd_config.d/00-hardening.conf` (named `00-` so it is read first):

    ```text
    PermitRootLogin no
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    PubkeyAuthentication yes
    AuthenticationMethods publickey
    AllowGroups ssh-users
    MaxAuthTries 3
    LoginGraceTime 30
    X11Forwarding no
    AllowAgentForwarding no
    AllowTcpForwarding no          # allow per-user with a Match block if needed
    PermitTunnel no
    ClientAliveInterval 300
    ClientAliveCountMax 2
    LogLevel VERBOSE               # logs the key fingerprint used for each login
    ```

    Restrict a single key in `authorized_keys` (for backups or automation):

    ```text
    from="10.10.10.5",restrict,command="/usr/local/bin/backup-receive" ssh-ed25519 AAAA... backup@lab
    ```

=== "Windows"

    ```powershell
    Get-WindowsCapability -Online | Where-Object Name -like 'OpenSSH*'   # built-in OpenSSH client/server
    Get-Service sshd                                                      # server service
    notepad C:\ProgramData\ssh\sshd_config                                # same keywords as Linux
    ```

    Admin users' keys go in `C:\ProgramData\ssh\administrators_authorized_keys`, not in the user
    profile. The native Windows equivalents (RDP, WinRM) are covered in [Windows](../20-windows/index.md) (phase P2).

## Red view
Read [ethics & legal](../ethics-and-legal.md) first. Only do this in your lab.

- **Remote services: SSH ([T1021.004](https://attack.mitre.org/techniques/T1021/004/)):** logging in
  with valid credentials, either found (in config files, history or backups) or guessed.
- **Brute force ([T1110.001](https://attack.mitre.org/techniques/T1110/001/) guessing,
  [T1110.003](https://attack.mitre.org/techniques/T1110/003/) spraying):** only works where
  `PasswordAuthentication yes` is still on. Internet-facing SSH sees this constantly.
- **Private keys ([T1552.004](https://attack.mitre.org/techniques/T1552/004/)):** unencrypted
  `id_*` files in home directories, backups, CI runners or repos, plus `known_hosts` and
  `~/.ssh/config`, which tell the attacker *where* those keys work (lateral movement).
- **SSH authorized keys ([T1098.004](https://attack.mitre.org/techniques/T1098/004/)):** after a
  compromise, appending a key to `authorized_keys` is the classic quiet persistence.
- **Session/agent hijacking ([T1563.001](https://attack.mitre.org/techniques/T1563/001/)):** root on
  a jump host can use another user's forwarded `ssh-agent` socket. This is why
  `AllowAgentForwarding no` and `ProxyJump` are safer than `ssh -A`.
- **Tunnelling ([T1572](https://attack.mitre.org/techniques/T1572/)):** SSH port forwards used to
  pivot into internal networks. Pivoting is covered in the Red team section (phase P3).

## Blue view
- **Artifacts:**
    - `auth.log` / `secure` or `journalctl -u ssh`: `Accepted publickey for alice from 10.10.10.5
      port 51122 ssh2: ED25519 SHA256:…` (with `LogLevel VERBOSE`, the key fingerprint tells you
      *which* key), `Failed password`, `Invalid user`, `Connection closed by authenticating user`.
    - `wtmp` (`last`), `btmp` (`lastb`).
    - Modification times and contents of every `authorized_keys`. auditd keys `ssh_keys` and
      `sshd_config` from the [logging note](logging-journald-auditd.md).
- **Detection:**

    ```bash
    # brute force: failed attempts per source IP
    sudo journalctl -u ssh --since today | grep -E 'Failed|Invalid user' |
      grep -oE 'from [0-9.]+' | sort | uniq -c | sort -rn | head
    # successful logins after many failures from the same IP = likely success of a guess
    sudo grep 'Accepted' /var/log/auth.log | awk '{print $1,$2,$3,$9,$11}'
    # map key fingerprints back to authorized_keys entries
    ssh-keygen -lf ~alice/.ssh/authorized_keys
    ```

    Useful SIEM rules include *N failures then a success from one IP*, *login from an IP or ASN
    never seen before*, *authorized_keys modified outside change windows*, and *sshd_config
    changed*. SigmaHQ has Linux rules for SSH and authorized_keys changes; Wazuh ships SSH brute
    force rules out of the box.
- **Prevention / hardening:**
    - Keys only (`PasswordAuthentication no`, `KbdInteractiveAuthentication no`), with passphrases
      on private keys. For bigger estates, **SSH certificates** signed by a CA, with short lifetimes.
    - `PermitRootLogin no` and an `AllowGroups` allow-list. Admins log in as themselves and use sudo.
    - Firewall SSH to management networks only ([firewalling](firewalling-nftables-ufw.md)), or
      put it behind a VPN or bastion host. Moving the port only cuts log noise; it is not a control.
    - Rate limiting with fail2ban or the firewall. MFA through PAM if you must allow passwords.
    - Disable agent, X11 and TCP forwarding unless a user needs them.
    - Audit regularly with [ssh-audit](https://github.com/jtesta/ssh-audit) (weak algorithms) and an
      inventory of every `authorized_keys` file.
- **D3FEND:** Multi-factor Authentication (D3-MFA), Strong Password Policy (D3-SPP), Inbound
  Traffic Filtering (D3-ITF). See [D3FEND](https://d3fend.mitre.org/).

## Lab it
1. **Lab:** home-lab Kali attacker and a Linux VM on the isolated network
   ([hypervisor & network](../lab/hypervisor-and-network.md)). [Metasploitable 3](https://github.com/rapid7/metasploitable3)
   also works as a weakly configured target.
2. **Attack side:** leave `PasswordAuthentication yes` on the target, create `lowpriv` with a
   weak password from a short list you wrote yourself, and run a small, rate-limited password
   guessing test from Kali (e.g. Hydra with a 10-word list). After it works, add a *test* key to
   `~lowpriv/.ssh/authorized_keys` to simulate T1098.004.
3. **Detection side:** count the failures per IP with the one-liner above, find the `Accepted
   password` line that follows them, and spot the new key with `ssh-keygen -lf` and the auditd
   `ssh_keys` events. Then apply the hardening drop-in, run `sshd -T` to confirm it, and repeat the
   guessing test. Confirm that it now fails with `Permission denied (publickey)`.

## Check yourself
1. Why does a line in `/etc/ssh/sshd_config.d/00-hardening.conf` override the same keyword later in `sshd_config`?
2. What does a passphrase on a private key protect against, and what doesn't it protect against?
3. What's the risk of `ssh -A` to a shared jump host, and what should you use instead?
4. Which log line tells you *which* key was used for a login, and which setting enables it?
5. Name two `authorized_keys` options that limit what a key can do.

## Go deeper
- [sshd_config(5)](https://man7.org/linux/man-pages/man5/sshd_config.5.html): every server keyword.
- [Mozilla OpenSSH guidelines](https://infosec.mozilla.org/guidelines/openssh): an opinionated hardened baseline.
- [ssh-audit](https://github.com/jtesta/ssh-audit): checks server and client algorithms.
- [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks): the SSH server section of any Linux benchmark.
- [Arch Wiki - Security](https://wiki.archlinux.org/title/Security) and its OpenSSH page.
- [HackTricks](https://hacktricks.wiki/): the SSH pentesting page, to see the attacker's checklist.
