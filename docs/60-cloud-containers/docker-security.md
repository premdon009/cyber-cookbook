# Docker security: images, sockets, escapes

**Level:** L3 · **Platforms:** Linux (mainly) · **ATT&CK:** [T1610](https://attack.mitre.org/techniques/T1610/) · **Lab:** your own Docker host

## What & why
A container is not a VM — it's a set of Linux processes isolated by **namespaces** and limited by
**cgroups**, sharing the host kernel (see [containers, namespaces & cgroups](../10-linux/containers-namespaces-cgroups.md)
and [virtualization & containers](../00-foundations/virtualization-and-containers.md)). That shared
kernel is the whole security story: weak isolation, a mounted Docker socket, or a `--privileged`
container lets an attacker **escape to the host**. The three things to get right are **images** (what's
inside), the **Docker socket** (whoever can reach it owns the host), and **runtime restrictions** (what
a container may do). This is the single-host foundation for [Kubernetes](kubernetes-security.md).

## How it works
The Docker daemon runs as root and exposes an API over a socket. A container shares the host kernel, so
isolation is only as strong as the namespaces, capabilities and seccomp/AppArmor profile applied to it.
Escapes almost always come from handing a container too much.

```mermaid
flowchart TB
  IMG[Image: base + layers + deps] --> C[Container process]
  C -->|namespaces + cgroups| ISO[Isolation from host]
  C -. mounted docker.sock .-> D[Docker daemon = root on host]
  C -. --privileged / cap-add .-> K[Direct kernel/device access]
  D --> ESC[Escape to host - T1611]
  K --> ESC
```

The escape routes, and what closes them:

| Route | Why it escapes | Fix |
|---|---|---|
| Mounted `/var/run/docker.sock` | Container can tell the daemon to run anything as root | Never mount the socket into a container |
| `--privileged` | Drops most isolation; raw device access | Never in production; use specific `--cap-add` if any |
| Added capabilities (`SYS_ADMIN`, `SYS_PTRACE`) | Kernel operations enabling breakout | Drop all caps, add back the minimum |
| Running as root in-container | Container-root often == host-root paths | `USER` non-root; user namespaces |
| Vulnerable / bloated image | More CVEs, [T1610](https://attack.mitre.org/techniques/T1610/) Deploy Container | Minimal base, scan, pin digests |

## Linux / Windows

=== "Linux"

    ```bash
    # Inspect what a container was granted (the audit questions):
    docker inspect <ctr> --format '{{.HostConfig.Privileged}} {{.HostConfig.CapAdd}} {{.Mounts}}'

    # Sweep every running container for the two worst grants:
    docker ps -q | xargs docker inspect \
      --format '{{.Name}} privileged={{.HostConfig.Privileged}} {{range .Mounts}}{{.Source}} {{end}}' |
      grep -E 'privileged=true|docker\.sock'

    # Scan an image for CVEs, misconfig and secrets before running it:
    trivy image <image>:<tag>

    # Run with least privilege (the opposite of --privileged):
    docker run --read-only --cap-drop=ALL --security-opt no-new-privileges \
      --user 1000:1000 <image>

    # Live feed of container starts, for a quick look without a SIEM:
    docker events --filter event=start --format '{{.Actor.Attributes.name}} {{.Actor.Attributes.image}}'
    ```

=== "Windows"

    ```powershell
    # Docker Desktop runs Linux containers in a managed VM; the image, socket and
    # capability rules are identical. Windows-specific checks:
    docker context inspect                                   # which daemon/endpoint am I talking to?
    docker info --format '{{.OSType}} {{.SecurityOptions}}'  # linux/windows engine, seccomp etc.

    # The daemon must never listen on TCP without TLS (2375 = plaintext, 2376 = TLS):
    Get-NetTCPConnection -LocalPort 2375,2376 -State Listen -ErrorAction SilentlyContinue

    # Windows containers: Hyper-V isolation gives each container its own kernel.
    docker run --rm --isolation=hyperv mcr.microsoft.com/windows/nanoserver:ltsc2022 cmd /c ver
    ```

## Red view
Container "attacks" in this cookbook stay at the standard escape *concepts* — socket mount, privileged
mode, dangerous capabilities — and how a defender removes them. No weaponised breakout exploit; the
goal is understanding why each control matters. **Lab host you own only** — see
[ethics & legal](../ethics-and-legal.md).

- Enumerate the container's grants → if socket/privileged/caps are present, that *is* the escape
- Tools: [docker-bench-security](https://github.com/docker/docker-bench-security) to audit the host, [Trivy](https://github.com/aquasecurity/trivy) for images
- ATT&CK: [T1610](https://attack.mitre.org/techniques/T1610/) (Deploy Container), [T1611](https://attack.mitre.org/techniques/T1611/) (Escape to Host), [T1613](https://attack.mitre.org/techniques/T1613/) (Container Discovery)

## Blue view
- **Artifacts:** Docker daemon logs, auditd rules on `docker.sock` and container runtimes, and
  **[Falco](https://falco.org/)** runtime events (shell-in-container, sensitive mounts, privilege changes)
- **Detection:** Falco rules for "terminal shell in container", "write below /etc on host mount",
  unexpected `docker.sock` access, and a container launching with `privileged`; alert on new containers
  from unapproved images
- **Prevention / hardening:** minimal non-root images, `--cap-drop=ALL`, seccomp + AppArmor profiles,
  no socket mounts, read-only root FS, and image scanning in CI. Run [docker-bench-security](https://github.com/docker/docker-bench-security)
- **D3FEND:** [System Call Filtering](https://d3fend.mitre.org/technique/d3f:SystemCallFiltering/) (seccomp),
  [Executable Allowlisting](https://d3fend.mitre.org/technique/d3f:ExecutableAllowlisting/),
  [Hardware-based Process Isolation](https://d3fend.mitre.org/technique/d3f:Hardware-basedProcessIsolation/)

### Detection in practice
**Runtime: Falco.** A custom rule in `/etc/falco/falco_rules.local.yaml` that fires when someone
opens an interactive shell inside a container (the usual first step after `docker exec` or a
web-app RCE). It builds on the `spawned_process` and `container` macros from Falco's default rules:

```yaml
- rule: Lab Interactive Shell in Container
  desc: An interactive shell started inside a container, e.g. docker exec -it <ctr> sh
  condition: >
    spawned_process and container
    and proc.name in (bash, sh, zsh, ash, dash)
    and proc.tty != 0
  output: >
    Interactive shell in container (user=%user.name container=%container.name
    image=%container.image.repository shell=%proc.name parent=%proc.pname cmdline=%proc.cmdline)
  priority: NOTICE
  tags: [container, shell, mitre_execution, T1609]
```

Falco's maintained rule files also cover privileged and sensitive-mount containers; check which
ruleset (stable, incubating, sandbox) your install loads before writing your own.

**Host: auditd on the socket.** Whoever talks to the Docker socket controls the host, so record
every process that touches it (the CIS Docker Benchmark asks for the same). Use the real path:
`/var/run` is a symlink to `/run` on modern distros.

```bash
# /etc/audit/rules.d/docker.rules
-w /run/docker.sock -p rwa -k docker_sock
-w /usr/bin/dockerd -p x -k docker_daemon
-w /etc/docker/ -p wa -k docker_config

# Who used the socket? (look for anything that isn't the docker CLI or your orchestrator)
sudo ausearch -k docker_sock -i | grep -E 'comm=|exe=' | sort | uniq -c | sort -rn | head
```

## Lab it
1. **Lab:** a Linux VM you own with Docker, [Falco](https://falco.org/) (package or container
   install), [Trivy](https://github.com/aquasecurity/trivy) and auditd. Snapshot it first.
2. **Audit:** run [docker-bench-security](https://github.com/docker/docker-bench-security) and the
   inspect sweep above. Note every WARN about the daemon, socket and containers.
3. **Socket risk, safely:** start a throwaway container with
   `-v /run/docker.sock:/var/run/docker.sock` and the docker CLI inside it. Run `docker ps` from
   inside: it lists the **host's** containers. That is the whole lesson: the socket is the host.
   Remove the container.
4. **Detect:** add the auditd rules and the Falco rule above, then `docker exec -it <ctr> sh`
   into any running container and check both sources.
5. **Confirm:** Falco and auditd both recorded it (illustrative values):

    ```text
    Falco  16:42:07.311 Notice Interactive shell in container (user=root container=web1
           image=nginx shell=sh parent=runc cmdline=sh)
    auditd type=PATH name=/run/docker.sock ... comm="docker" exe="/usr/bin/docker" key="docker_sock"
    ```

## Check yourself
1. Why does mounting the Docker socket into a container effectively give it root on the host?
2. A container is not a VM — what single fact about its isolation drives every escape route?
3. Which runtime flags turn a default container into a least-privilege one?
4. Why audit the Docker socket at the host rather than trying to detect its abuse from inside containers?
5. The Falco rule requires a TTY (`proc.tty != 0`). Which attack does that miss (hint: a web-app RCE running `sh -c`), and what second condition would catch it?

## Go deeper
- [containers, namespaces & cgroups](../10-linux/containers-namespaces-cgroups.md) — the kernel primitives under all of this
- [Falco](https://falco.org/) — runtime detection for container threats
- [Kubernetes security](kubernetes-security.md) — the same risks multiplied across a cluster
