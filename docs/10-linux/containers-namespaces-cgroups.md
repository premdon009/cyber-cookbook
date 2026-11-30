# Containers from the host's view: namespaces, cgroups

**Level:** L3 · **Platforms:** Linux (Windows equivalents noted) · **ATT&CK:** [T1611](https://attack.mitre.org/techniques/T1611/), [T1610](https://attack.mitre.org/techniques/T1610/), [T1613](https://attack.mitre.org/techniques/T1613/) · **Lab:** Vulhub / the lab Docker host

## What & why
A container isn't a small VM. It is an **ordinary Linux process** that the kernel shows a
restricted view of the system (namespaces), limits in resources (cgroups) and strips of
privileges (capabilities, seccomp, AppArmor/SELinux). Every container on a host **shares the host
kernel**. That one fact explains container security: isolation is only as strong as the kernel
features and the configuration, and a single misconfiguration (a privileged container, a mounted
Docker socket) turns "root in a container" into "root on the host". Defenders need to see
containers from the host side to investigate them and to spot escapes. This L3 note builds on
[how an OS works](../00-foundations/how-an-os-works.md) and
[virtualization & containers](../00-foundations/virtualization-and-containers.md); cloud and
Kubernetes attacks come later in the Cloud & containers section.

## How it works

```mermaid
flowchart TB
  subgraph host[Host: one Linux kernel]
    K[Kernel<br/>namespaces · cgroups · capabilities · seccomp · LSM]
    subgraph c1[Container A = process tree]
      P1[PID 1 in its namespace<br/>= PID 4242 on the host]
    end
    subgraph c2[Container B = process tree]
      P2[PID 1 in its namespace<br/>= PID 5170 on the host]
    end
    RT[containerd / runc<br/>dockerd + /var/run/docker.sock]
  end
  RT -- creates --> c1
  RT -- creates --> c2
  c1 -- syscalls --> K
  c2 -- syscalls --> K
```

### Namespaces: what a process can see
| Namespace | Isolates | Escape-relevant note |
|---|---|---|
| `mnt` | the mount table / filesystem view | bind-mounting host paths (`/`, `/var/run/docker.sock`) undoes it |
| `pid` | process IDs | `--pid=host` shows and lets you signal every host process |
| `net` | interfaces, routes, ports | `--network=host` puts the container on the host's stack |
| `uts` | hostname | low risk |
| `ipc` | System V IPC, POSIX message queues | `--ipc=host` shares host shared memory |
| `user` | UID/GID mapping | with a user namespace, container root maps to an unprivileged host UID: the strongest single hardening step. Most Docker setups don't enable it by default. |
| `cgroup` | the view of the cgroup tree | hides the host's hierarchy |
| `time` | boot/monotonic clocks (newer kernels) | low risk |

### cgroups: what a process can use
Control groups (v2 is standard on current distros, mounted at `/sys/fs/cgroup`) limit and
account for CPU, memory, PIDs and I/O. They protect against a container starving the host
(fork bombs, memory exhaustion), and they **label** every process with its container. That is
the easiest way to map a host PID back to a container.

### Privilege controls
- **Capabilities:** Docker drops most of root's capabilities by default. `CAP_SYS_ADMIN`,
  `CAP_SYS_PTRACE`, `CAP_SYS_MODULE` and `CAP_DAC_READ_SEARCH` are the dangerous ones to add back.
- **seccomp:** the default profile blocks a few dozen risky syscalls (such as `kexec_load` and
  `open_by_handle_at`).
- **LSM:** AppArmor (`docker-default`) or SELinux labels confine file access.
- **`--privileged`** turns nearly all of this off: all capabilities, all devices, no seccomp, no
  AppArmor. A privileged container is root on the host with extra steps.

## Linux / Windows

=== "Linux"

    ```bash
    # Namespaces from the host: list them, and see which ones a process is in
    lsns                                    # all namespaces and their owning processes
    ls -l /proc/<pid>/ns/                   # namespace inode IDs for one process
    sudo nsenter -t <pid> -n ss -tlpn       # run a host tool *inside* the container's net namespace

    # Map a host PID to its container
    cat /proc/<pid>/cgroup                  # contains the container ID (docker-<id>.scope / cri-containerd-<id>)
    systemd-cgls --no-pager | head -40
    ps -eo pid,user,cgroup:60,cmd | grep -E 'docker|containerd' | head

    # How risky is a running container?
    docker ps --format '{{.ID}} {{.Image}} {{.Names}}'
    docker inspect <id> --format \
      'priv={{.HostConfig.Privileged}} caps={{.HostConfig.CapAdd}} pid={{.HostConfig.PidMode}} net={{.HostConfig.NetworkMode}} user={{.Config.User}}'
    docker inspect <id> --format '{{json .Mounts}}'     # look for /, /etc, docker.sock, /proc
    grep -E 'Cap(Eff|Bnd)|Seccomp|NoNewPrivs' /proc/<pid>/status
    capsh --decode=<CapEff hex>             # turn the capability mask into names

    # Feel the mechanism: a user + pid namespace with no container runtime at all
    unshare --user --map-root-user --pid --fork --mount-proc bash -c 'id; ps -ef'

    # cgroup limits for a container (cgroup v2, systemd driver)
    cat /sys/fs/cgroup/system.slice/docker-<id>.scope/memory.max
    ```

=== "Windows"

    ```powershell
    docker ps; docker inspect <id> --format '{{.HostConfig.Isolation}}'   # process vs hyperv isolation
    ```

    Windows containers use job objects and silos instead of namespaces and cgroups; Windows
    internals are covered in the [Windows section](../20-windows/index.md).

## Red view
- **Precondition:** code execution inside a container (for example through a vulnerable web app
  in it), or access to something that can *start* containers. Lab only, see
  [ethics & legal](../ethics-and-legal.md).
- **Discovery first** ([T1613](https://attack.mitre.org/techniques/T1613/)): am I in a container
  (`/.dockerenv`, `/proc/1/cgroup`), which capabilities do I have, which host paths are mounted,
  is a runtime socket reachable, am I in Kubernetes (service-account token under
  `/var/run/secrets/kubernetes.io/`)?
- **Escape classes** ([T1611](https://attack.mitre.org/techniques/T1611/), conceptual):
    - **Privileged container or dangerous capability**: with all devices and `CAP_SYS_ADMIN`, the
      host's disk and kernel interfaces are reachable.
    - **Mounted runtime socket** (`/var/run/docker.sock`): whoever can talk to the Docker API can
      start a new privileged container with the host's `/` mounted
      ([T1610](https://attack.mitre.org/techniques/T1610/)). The same reasoning makes membership of
      the `docker` group equivalent to root (see [privilege escalation](privilege-escalation.md)).
    - **Sensitive host mounts** (`/`, `/etc`, `/root/.ssh`, `/proc`, a `hostPath` in Kubernetes):
      write to the host directly.
    - **Shared host namespaces** (`--pid=host`, `--network=host`): see and touch host processes or
      services bound to localhost.
    - **Kernel and runtime bugs**: the kernel is shared, so a kernel privesc is also an escape.
      runc has had escape bugs too (CVE-2019-5736, and CVE-2024-21626 "Leaky Vessels").
- **Supply-chain angle:** a malicious or backdoored image ([T1525](https://attack.mitre.org/techniques/T1525/))
  or an image built on the host ([T1612](https://attack.mitre.org/techniques/T1612/)).
- HackTricks' Docker breakout pages and [Kubernetes Goat](https://madhuakula.com/kubernetes-goat/)
  cover the specifics in a lab setting.

## Blue view
- **Artifacts:**
    - `docker events` / containerd events: `create`, `start`, `exec` actions with their options.
      `docker exec` into a production container is suspicious by itself.
    - dockerd logs (`journalctl -u docker`), and Kubernetes API audit logs for `pods/exec` and for
      pods created with `privileged: true` or `hostPath`.
    - On the host, container processes are visible in `ps` and in auditd with their real host
      PIDs. Their filesystem changes are in the overlay **upperdir**
      (`docker inspect <id> --format '{{.GraphDriver.Data.UpperDir}}'`), so `docker diff <id>`
      lists every file the container added or changed: gold for
      [forensics](forensics-live-response.md).
- **Detection:**
    - auditd on the runtime socket and the client binary:

        ```bash
        -w /var/run/docker.sock -p rwxa -k docker_sock
        -w /usr/bin/docker -p x -k docker_cli
        ```

    - Alert on containers started with `--privileged`, `--pid=host`, `--network=host`, added
      `SYS_ADMIN`/`SYS_PTRACE`/`SYS_MODULE`, or mounts of `/`, `/etc`, `/proc` or `docker.sock`.
    - Runtime detection: [Falco](https://falco.org/) (CNCF, open source) ships default rules for
      "terminal shell in container", "launch privileged container", sensitive mounts and writes
      below `/etc` inside containers. SigmaHQ has a few container rules as well.
    - A process in a container's cgroup whose mount or PID namespace is the **host's** (compare
      `/proc/<pid>/ns/mnt` with `/proc/1/ns/mnt`) points to an escape.
- **Prevention / hardening:**
    - Never `--privileged` in production; drop all capabilities and add back only what's needed
      (`--cap-drop=ALL --cap-add=...`); `--security-opt no-new-privileges`.
    - Run as a non-root user in the image (`USER 10001`), enable **user-namespace remapping**
      (`userns-remap`) or rootless Docker/Podman.
    - Don't mount the Docker socket into containers; treat the `docker` group as root.
    - Keep the default seccomp and AppArmor/SELinux profiles; use a read-only root filesystem.
    - Set cgroup limits (`--memory`, `--pids-limit`, `--cpus`).
    - Patch the kernel and runc; scan images; in Kubernetes enforce the Pod Security Admission
      `restricted` profile.
    - Audit hosts with the CIS Docker Benchmark ([docker-bench-security](https://github.com/docker/docker-bench-security))
      and see [hardening with CIS & Lynis](hardening-cis-lynis.md).
- **D3FEND:** Application/Container isolation and Process Analysis families
  ([d3fend.mitre.org](https://d3fend.mitre.org/)).

## Lab it
1. **Lab:** the Docker host from [Web & CVE targets](../lab/web-and-cve-targets.md) (isolated, with
   a snapshot), plus any [Vulhub](https://vulhub.org/) web environment as the "compromised app".
2. **Attack side:** start three containers yourself: a default one, one with
   `--privileged`, and one with `-v /var/run/docker.sock:/var/run/docker.sock`. From a shell in
   each, answer the discovery questions above (capabilities via `grep Cap /proc/self/status`,
   mounts via `cat /proc/self/mountinfo`, socket presence) and write down which escape class each
   one is open to and why. Use HackTricks' Docker breakout pages to confirm your reasoning; on
   the privileged container, prove host access in a harmless way (read the host's `/etc/hostname`).
3. **Detection side:** from the host, map each container's PID to its container ID via
   `/proc/<pid>/cgroup`, run `docker inspect` to flag the risky options, check `docker events` for
   the creation and `exec` events, and if you have Falco installed, show the alert for the shell in
   the privileged container. Run `docker diff` on each container and explain every changed file.

## Check yourself
1. Why is "containers share the host kernel" the most important sentence about container security?
2. Which namespace stops container root from being host root, and why isn't it on by default?
3. What does `--privileged` actually turn off?
4. Why is access to `/var/run/docker.sock` equivalent to root on the host?
5. Given a suspicious host PID, how do you find which container it belongs to and what files it changed?

## Go deeper
- `man 7 namespaces`, `man 7 cgroups`, `man 7 capabilities`: the kernel mechanisms in detail.
- [HackTricks](https://hacktricks.wiki/): Docker security and breakout sections.
- [Kubernetes Goat](https://madhuakula.com/kubernetes-goat/): intentionally vulnerable cluster scenarios.
- [Vulhub](https://vulhub.org/): containerised CVE targets for the lab.
- [docker-bench-security](https://github.com/docker/docker-bench-security): CIS Docker Benchmark checks.
- Related: [privilege escalation](privilege-escalation.md) · [forensics & live response](forensics-live-response.md) · [Cloud & containers section](../60-cloud-containers/index.md).
