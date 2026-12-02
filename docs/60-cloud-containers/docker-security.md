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

    # Scan an image for CVEs, misconfig and secrets before running it:
    trivy image <image>:<tag>

    # Run with least privilege (the opposite of --privileged):
    docker run --read-only --cap-drop=ALL --security-opt no-new-privileges \
      --user 1000:1000 <image>
    ```

=== "Windows"

    ```powershell
    # Docker Desktop on Windows runs Linux containers in a managed VM, which adds a
    # layer between container and the Windows host. The image + socket + capability rules
    # are identical. Check the daemon isn't exposed on TCP without TLS:
    docker context inspect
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

## Lab it
1. Lab: a Docker host you own + [Falco](https://falco.org/)
2. Launch a container with `-v /var/run/docker.sock:/var/run/docker.sock`, observe how trivially it controls the host, then remove it and re-test
3. Scan an old image with [Trivy](https://github.com/aquasecurity/trivy); watch a Falco rule fire when you `docker exec` a shell into a running container

## Check yourself
1. Why does mounting the Docker socket into a container effectively give it root on the host?
2. A container is not a VM — what single fact about its isolation drives every escape route?
3. Which runtime flags turn a default container into a least-privilege one?

## Go deeper
- [containers, namespaces & cgroups](../10-linux/containers-namespaces-cgroups.md) — the kernel primitives under all of this
- [Falco](https://falco.org/) — runtime detection for container threats
- [Kubernetes security](kubernetes-security.md) — the same risks multiplied across a cluster
