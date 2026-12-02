# Kubernetes security: RBAC, pods, network policies

**Level:** L4 · **Platforms:** Linux · **ATT&CK:** [T1610](https://attack.mitre.org/techniques/T1610/) · **Lab:** [Kubernetes Goat](https://madhuakula.com/kubernetes-goat/)

## What & why
Kubernetes orchestrates containers across a cluster, and it multiplies every [Docker risk](docker-security.md)
by the number of nodes while adding its own: a powerful API server, **RBAC** that is easy to make
over-permissive, **service-account tokens** mounted into every pod by default, and flat pod networking
unless you add **network policies**. The attacker's dream is a pod they can exec into whose
service-account token lets them talk to the API server and create more privileged pods. This is an L4
topic because securing it means reasoning about identity, workload and network together.

## How it works
Everything goes through the **API server**, authorised by **RBAC**. Each pod gets a service-account
token; if that account has broad rights, a compromised pod inherits them. Without network policies,
any pod can reach any other. The classic escalation: compromise a pod → read its token → use RBAC to
create a privileged/host-mounting pod → escape to the node.

```mermaid
flowchart LR
  P[Compromised pod] --> T[Mounted SA token]
  T --> API[API server]
  API -->|over-broad RBAC| NEW[Create privileged pod]
  NEW --> NODE[hostPath / privileged → node - T1611]
  P -. no NetworkPolicy .-> OTHER[Reach any other pod]
```

What to lock down, in priority order:

| Area | Risk | Control |
|---|---|---|
| RBAC | `cluster-admin` sprawl, wildcard verbs | Least-privilege Roles, no wildcards, audit bindings |
| Service-account tokens | Auto-mounted into every pod | `automountServiceAccountToken: false` unless needed |
| Pod security | privileged / hostPath / hostNetwork pods | Pod Security Admission (`restricted`), block host mounts |
| Networking | Flat — any pod to any pod | Default-deny `NetworkPolicy`, allow explicitly |
| Secrets | Env-var secrets leak to logs/metadata | Mount as files, encrypt at rest, external secret store |
| Images | Unscanned, untrusted registries | Scan with [Trivy](https://github.com/aquasecurity/trivy), admission policy on sources |

## Linux / Windows

=== "Linux"

    ```bash
    # RBAC audit — the first thing to check on any cluster:
    kubectl auth can-i --list                              # what can THIS identity do?
    kubectl get clusterrolebindings -o wide                # who holds cluster-admin?

    # Find pods that are over-privileged (the escape surface):
    kubectl get pods -A -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.spec.containers[*].securityContext.privileged}{"\n"}{end}'

    # Benchmark the cluster against CIS:
    kube-bench run
    ```

=== "Windows"

    ```powershell
    # kubectl is the same CLI on Windows. A default-deny network policy is the
    # single highest-value control to apply per namespace:
    #   kind: NetworkPolicy; spec.podSelector: {}; policyTypes: [Ingress, Egress]
    kubectl get networkpolicy -A
    ```

## Red view
Cluster "attacks" here stay conceptual and lab-scoped: enumerate RBAC and tokens, show how an
over-broad service account lets a pod talk to the API server and schedule a privileged pod, and how
that reaches the node. No breakout exploit code; the lesson is why each control (RBAC, PSA, network
policy) removes a step. **Lab clusters you own only** — see [ethics & legal](../ethics-and-legal.md).

- Pod foothold → SA token → API server → privileged pod → node ([T1611](https://attack.mitre.org/techniques/T1611/) Escape to Host)
- Tools: [kube-bench](https://github.com/aquasecurity/kube-bench) (CIS), [Prowler](https://github.com/prowler-cloud/prowler) (K8s plugin)
- ATT&CK: [T1610](https://attack.mitre.org/techniques/T1610/), [T1613](https://attack.mitre.org/techniques/T1613/), [T1552.007](https://attack.mitre.org/techniques/T1552/007/) (Container API), [T1609](https://attack.mitre.org/techniques/T1609/) (Container Admin Command)

## Blue view
- **Artifacts:** **API-server audit logs** (the core record — who called what verb on which resource),
  [Falco](https://falco.org/) runtime events, and controller/kubelet logs
- **Detection:** alert on `exec`/`attach` into pods, creation of privileged or hostPath pods,
  `ClusterRoleBinding` changes granting broad rights, anonymous API access, and service-account tokens
  used from outside the cluster
- **Prevention / hardening:** Pod Security Admission `restricted`, default-deny NetworkPolicies,
  least-privilege RBAC with no wildcards, disable token automount, encrypt secrets at rest, and an
  admission controller that rejects unscanned/untrusted images
- **D3FEND:** [User Account Permissions](https://d3fend.mitre.org/technique/d3f:UserAccountPermissions/) (RBAC),
  [Network Traffic Filtering](https://d3fend.mitre.org/technique/d3f:NetworkTrafficFiltering/) (network policies),
  [System Call Filtering](https://d3fend.mitre.org/technique/d3f:SystemCallFiltering/)

## Lab it
1. Lab: [Kubernetes Goat](https://madhuakula.com/kubernetes-goat/) on a local `kind`/`minikube` cluster you own
2. Work a scenario where a pod's service-account token reaches the API server; capture the API-server audit entries
3. Apply a default-deny NetworkPolicy and least-privilege RBAC, re-run, and confirm the path is now blocked

!!! warning "Lab only"
    Run Kubernetes Goat on a **local, isolated** cluster — it deploys intentionally vulnerable workloads.
    Never expose it to a network you don't control, and delete the cluster when finished.

## Check yourself
1. Why is an auto-mounted service-account token in every pod a problem, and how do you remove it where it isn't needed?
2. What does a default-deny NetworkPolicy change about lateral movement inside a cluster?
3. Which log is the authoritative record of "who did what" in a cluster, and what should you alert on in it?

## Go deeper
- [Kubernetes Goat](https://madhuakula.com/kubernetes-goat/) — guided, intentionally vulnerable scenarios
- [kube-bench](https://github.com/aquasecurity/kube-bench) — measure a cluster against the CIS benchmark
- [Docker security](docker-security.md) — the single-node risks this note scales up
