# Virtualization & containers

**Level:** L0 · **Platforms:** Linux / Windows · **ATT&CK:** [T1610](https://attack.mitre.org/techniques/T1610/), [T1611](https://attack.mitre.org/techniques/T1611/), [T1564.006](https://attack.mitre.org/techniques/T1564/006/) · **Lab:** [home lab](../lab/hypervisor-and-network.md) hypervisor + Docker host

## What & why
Your whole lab runs on virtualization: VMs give you targets you can break, snapshot and restore,
and containers give you vulnerable apps (DVWA, Juice Shop, Vulhub) in seconds. Production runs on
it too. Cloud servers are VMs and modern apps ship as containers, so attackers target the
isolation boundaries, and defenders have to know what a VM or a container can and can't see.
This L0 note explains both, how they differ in isolation strength, and how to use them safely for
the [home lab](../lab/index.md). The host-side internals (namespaces, cgroups) are covered at L3 in
[Containers from the host's view](../10-linux/containers-namespaces-cgroups.md).

## How it works

```mermaid
flowchart TB
  subgraph vm[Virtual machines]
    direction TB
    h1[Hardware] --> hv["Hypervisor<br/>(type 1: ESXi, Hyper-V, KVM, Proxmox<br/>type 2: VirtualBox, VMware Workstation)"]
    hv --> g1["Guest OS 1<br/>own kernel"] --> a1[Apps]
    hv --> g2["Guest OS 2<br/>own kernel"] --> a2[Apps]
  end
  subgraph ct[Containers]
    direction TB
    h2[Hardware] --> k["Host OS kernel (shared)"]
    k --> rt["Container runtime<br/>(containerd / runc, Docker, Podman)"]
    rt --> c1["Container 1<br/>namespaces + cgroups"]
    rt --> c2["Container 2<br/>namespaces + cgroups"]
  end
```

**Virtual machines.** A hypervisor uses CPU features (Intel VT-x, AMD-V) to run whole guest
operating systems, each with **its own kernel**, on virtual hardware. **Type 1** hypervisors run on
bare metal (ESXi, Hyper-V, KVM/Proxmox, Xen). **Type 2** hypervisors run as an app on a normal OS
(VirtualBox, VMware Workstation). The VM boundary is strong: escaping needs a bug in the
hypervisor itself, which is rare and valuable.

**Containers.** A container is a normal Linux process that the kernel *fences in*:

- **Namespaces** give it its own view of PIDs, mounts, network, hostname, users and IPC, so it
  "thinks" it's alone.
- **cgroups** limit how much CPU, memory and I/O it can use.
- **Capabilities, seccomp, AppArmor/SELinux** trim what root inside the container may do.
- An **image** is a stack of read-only layers (the OCI format), plus a thin writable layer
  per container.

All containers on a host **share the host kernel**. The boundary is only as strong as the kernel
and the configuration, which makes it weaker than a VM boundary. A container started with
`--privileged`, with the host's `/` or `/var/run/docker.sock` mounted, or with `CAP_SYS_ADMIN` is
barely isolated at all. (Windows containers and WSL 2 differ: WSL 2 runs a real Linux kernel in a
lightweight Hyper-V VM.)

**VM networking modes** (this is what keeps your lab from leaking):

| Mode | Guest can reach | Others can reach the guest | Use in the lab |
|---|---|---|---|
| NAT | Internet via the host | No (unless you forward ports) | Updating the attacker VM, *before* connecting to targets |
| Bridged | Your real LAN and the internet | Yes, it's a real LAN host | **Avoid for vulnerable VMs** |
| Host-only | Host + other host-only VMs | Host only | The isolated lab network |
| Internal / LAN segment | Other VMs on that segment only | No | Strongest isolation; route through an OPNsense VM |

**Snapshots** save a VM's disk (and optionally memory) so you can roll back after every exercise.
Take one before each lab and revert afterwards. They're also how analysts detonate malware
safely: run it, observe, revert.

## Linux / Windows

=== "Linux"

    ```bash
    # Am I in a VM or a container?
    systemd-detect-virt                         # kvm, vmware, oracle, docker, podman, none ...
    cat /sys/class/dmi/id/product_name 2>/dev/null
    ls -la /.dockerenv 2>/dev/null; cat /proc/1/cgroup   # container hints
    grep -cE 'vmx|svm' /proc/cpuinfo            # >0: CPU supports hardware virtualization

    # KVM / libvirt (Proxmox and virt-manager use this)
    virsh list --all
    virsh snapshot-create-as kali pre-lab "before Bandit"; virsh snapshot-revert kali pre-lab

    # Containers
    docker ps -a; docker images
    docker run --rm -it --name t1 alpine sh     # throwaway container
    docker inspect t1 --format '{{.HostConfig.Privileged}} {{.HostConfig.CapAdd}} {{json .Mounts}}'
    docker top t1                               # the container's processes, as seen from the host
    ps -ef | grep -v grep | grep containerd-shim   # containers are just host processes
    lsns                                        # list namespaces on the host
    podman run --rm -it alpine sh               # rootless alternative: no root daemon
    ```

=== "Windows"

    ```powershell
    # Am I in a VM? Hardware support?
    Get-CimInstance Win32_ComputerSystem | Select-Object Manufacturer, Model   # "VMware", "innotek GmbH", "Microsoft Corporation / Virtual Machine"
    systeminfo | Select-String 'Hyper-V'
    Get-ComputerInfo -Property HyperV*

    # Hyper-V (Windows Pro/Enterprise)
    Get-VM; Checkpoint-VM -Name Win10-Lab -SnapshotName 'pre-lab'
    Get-VMSnapshot -VMName Win10-Lab; Restore-VMSnapshot -VMName Win10-Lab -Name 'pre-lab' -Confirm:$false
    Get-VMSwitch | Select-Object Name, SwitchType          # External / Internal / Private

    # VirtualBox
    & 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe' list vms
    & 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe' snapshot 'Kali' take 'pre-lab'

    # WSL 2 and Docker Desktop
    wsl -l -v
    docker ps -a
    ```

## Red view
Only in your own lab or with written permission: see [Ethics & legal](../ethics-and-legal.md).

- **Deploy container ([T1610](https://attack.mitre.org/techniques/T1610/))**: an attacker with
  access to a Docker API or Kubernetes cluster starts their own container to run code
  (cryptominers are a common outcome), often from a public image.
- **Escape to host ([T1611](https://attack.mitre.org/techniques/T1611/))**: breaking out of the
  container boundary. Most real escapes are **misconfigurations**, not kernel 0-days: a
  `--privileged` container, a mounted `docker.sock` (which hands over control of the Docker
  daemon, and so the host), a mounted host `/`, or broad capabilities. Kernel bugs shared with the
  host also count. This page only covers the idea; [Kubernetes Goat](https://madhuakula.com/kubernetes-goat/)
  and the P5 cloud/containers section cover it hands-on.
- **Container and resource discovery ([T1613](https://attack.mitre.org/techniques/T1613/))**: an
  attacker inside a container checks where they are (`/.dockerenv`, cgroups, mounted secrets,
  service-account tokens).
- **Run virtual instance ([T1564.006](https://attack.mitre.org/techniques/T1564/006/))**: some
  ransomware groups have installed a lightweight hypervisor and run their payload inside a VM, so
  the host's security tools couldn't see the process. Watch for hypervisor software appearing
  where it shouldn't.
- **Hypervisors as targets**: an ESXi or Proxmox host controls every VM on it, so management
  interfaces are high-value targets. That's why they must never face the internet.

## Blue view
- **Artifacts:** Docker daemon logs (`journalctl -u docker`), `docker events`, container
  creation in the Kubernetes audit log; on Windows, new hypervisor drivers and services (7045, for
  example VirtualBox's `VBoxSup`), and VM disk files (`.vdi`, `.vmdk`, `.vhdx`) on machines that
  shouldn't have them.
- **Detection:** alert on privileged containers and dangerous mounts. A Sigma-style sketch over
  Linux process creation:

    ```yaml
    title: Docker container started privileged or with the host socket mounted
    logsource: { product: linux, category: process_creation }
    detection:
      selection_docker:
        Image|endswith: ['/docker', '/podman', '/nerdctl']
        CommandLine|contains: ' run '
      selection_risky:
        CommandLine|contains: ['--privileged', 'docker.sock', '-v /:/', '--pid=host', '--net=host', 'SYS_ADMIN']
      condition: selection_docker and selection_risky
    level: high
    ```

    Also watch access to the socket with auditd: `-w /var/run/docker.sock -p rwxa -k docker_sock`.
    Runtime tools such as [Falco](https://falco.org/) do this kind of detection for containers.
- **Prevention / hardening:** don't run `--privileged`; never mount `docker.sock` into
  workloads; run as a non-root user in the container (`USER` in the Dockerfile) and prefer rootless
  Podman/Docker; drop capabilities (`--cap-drop ALL`); keep the default seccomp/AppArmor profiles;
  use small, pinned, scanned images. For VMs: keep vulnerable guests on host-only or internal
  networks, patch the hypervisor, and keep management interfaces off the internet.
- **D3FEND:** Executable Allowlisting (D3-EAL) for which images may run. See [MITRE D3FEND](https://d3fend.mitre.org/).

## Lab it
1. Lab: build the base from [Hypervisor & network](../lab/hypervisor-and-network.md), then the
   Docker host from [Web & CVE targets](../lab/web-and-cve-targets.md).
2. Attack side: on the Docker host, start `alpine` twice, once normally and once with
   `--privileged`. In each, compare `cat /proc/self/status | grep Cap`, `ls /dev | wc -l` and
   `mount | wc -l`. The privileged container sees the host's devices and has every capability:
   that is the misconfiguration behind most escapes. (Stop there; don't go further than
   comparing.)
3. Detection side: run `docker events` in another terminal while you do step 2, then find the
   `--privileged` start in your auditd `EXECVE` records (or in the sketch rule above, if you load
   it into Wazuh). Finally, take a snapshot of your Linux VM, delete `/etc/motd`, and revert, so
   that rolling back becomes a habit.

## Check yourself
1. Why is a VM boundary generally stronger than a container boundary?
2. Which two kernel features make a process into a container, and what does each one do?
3. Which network mode should vulnerable lab VMs use, and why never bridged?
4. Why is mounting `/var/run/docker.sock` into a container roughly the same as giving it root on the host?
5. How would you tell from inside a shell that you are in a Docker container?

## Go deeper
- [Kubernetes Goat](https://madhuakula.com/kubernetes-goat/): intentionally vulnerable cluster to learn container attacks and defences.
- [Vulhub](https://vulhub.org/): CVE environments as Docker Compose files, the main lab target source.
- [HackTricks](https://hacktricks.wiki/): Docker and container security pages (read the defence side too).
- [Arch Wiki - Security](https://wiki.archlinux.org/title/Security): general hardening, including sandboxing.
- `man 7 namespaces`, `man 7 cgroups`, the [Docker security docs](https://docs.docker.com/engine/security/).
- Next: [Containers from the host's view](../10-linux/containers-namespaces-cgroups.md) (L3).
