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
    # RBAC audit, the first thing to check on any cluster:
    kubectl auth can-i --list                              # what can THIS identity do?
    kubectl auth can-i --list --as=system:serviceaccount:default:default   # ...and a pod's default SA?
    kubectl get clusterrolebindings -o json |
      jq -r '.items[] | select(.roleRef.name == "cluster-admin")
             | .metadata.name + "  " + ([.subjects[]? | .kind + "/" + .name] | join(", "))'

    # Pods that are over-privileged (the escape surface):
    kubectl get pods -A -o json | jq -r '.items[]
      | select(any(.spec.containers[]; .securityContext.privileged == true)
               or any(.spec.volumes[]?; .hostPath != null))
      | .metadata.namespace + "/" + .metadata.name'

    # Enforce the restricted Pod Security Standard on a namespace, then benchmark the cluster:
    kubectl label ns lab pod-security.kubernetes.io/enforce=restricted --overwrite
    kube-bench run
    ```

=== "Windows"

    ```powershell
    # kubectl is the same CLI on Windows. Apply a default-deny policy to a namespace
    # (the single highest-value network control) straight from a here-string:
    @'
    apiVersion: networking.k8s.io/v1
    kind: NetworkPolicy
    metadata:
      name: default-deny-all
      namespace: lab
    spec:
      podSelector: {}
      policyTypes: [Ingress, Egress]
    '@ | kubectl apply -f -

    kubectl get networkpolicy -A
    # Which pods still auto-mount a service-account token?
    kubectl get pods -A -o json | ConvertFrom-Json | Select-Object -ExpandProperty items |
      Where-Object { $_.spec.automountServiceAccountToken -ne $false } |
      ForEach-Object { "$($_.metadata.namespace)/$($_.metadata.name)" }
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

### Detection in practice
**Decide what the API server records.** The audit policy is evaluated top-down and the first
matching rule wins. This one keeps full detail for the attack-relevant calls, metadata only for
secrets (never log their contents), and drops the noise:

```yaml
apiVersion: audit.k8s.io/v1
kind: Policy
omitStages: ["RequestReceived"]
rules:
  - level: None                       # high-volume system noise
    users: ["system:kube-proxy"]
    verbs: ["watch"]
  - level: RequestResponse            # exec / attach / port-forward into pods
    resources:
      - group: ""
        resources: ["pods/exec", "pods/attach", "pods/portforward"]
  - level: RequestResponse            # any RBAC change
    resources:
      - group: "rbac.authorization.k8s.io"
        resources: ["roles", "rolebindings", "clusterroles", "clusterrolebindings"]
  - level: Request                    # pod specs on create/update (privileged? hostPath?)
    verbs: ["create", "update", "patch"]
    resources:
      - group: ""
        resources: ["pods"]
  - level: Metadata                   # who touched secrets, but not their values
    resources:
      - group: ""
        resources: ["secrets", "configmaps"]
  - level: Metadata                   # everything else: who, what, when
```

**Exec into a pod** ([T1609](https://attack.mitre.org/techniques/T1609/) Container
Administration Command) as a Sigma rule over the audit log:

```yaml
title: Kubernetes Exec Into a Pod
id: 9463e632-0201-4a3d-9e64-dc65585be0aa
status: experimental
description: Someone opened an exec session into a running pod through the API server.
references:
    - https://attack.mitre.org/techniques/T1609/
author: cyber-cookbook lab
date: 2026-12-02
tags:
    - attack.execution
    - attack.t1609
logsource:
    product: kubernetes
    service: audit
detection:
    selection:
        verb: create
        objectRef.resource: pods
        objectRef.subresource: exec
    condition: selection
falsepositives:
    - Operators debugging in dev namespaces (scope the alert to production namespaces)
level: medium
```

**Privileged or hostPath pod created** ([T1610](https://attack.mitre.org/techniques/T1610/),
the step before [T1611](https://attack.mitre.org/techniques/T1611/)), straight from the JSON
audit log with `jq`:

```bash
jq -r 'select(.verb == "create" and .objectRef.resource == "pods"
              and .objectRef.subresource == null and .stage == "ResponseComplete")
  | select(any(.requestObject.spec.containers[]?; .securityContext.privileged == true)
           or any(.requestObject.spec.volumes[]?; .hostPath != null))
  | [.requestReceivedTimestamp, .user.username, .objectRef.namespace, .objectRef.name] | @tsv' \
  /var/log/kubernetes/audit.log
```

A `system:serviceaccount:...` username in that output is the pattern from the diagram above: a
pod's token being used to create a more powerful pod.

## Lab it
1. **Lab:** a local `kind` or `minikube` cluster you own, with API-server auditing turned on using
   the policy above (kind's [auditing guide](https://kind.sigs.k8s.io/docs/user/auditing/) shows
   the config), then [Kubernetes Goat](https://madhuakula.com/kubernetes-goat/) deployed on it.
2. **Attack side:** work a Kubernetes Goat scenario where a pod's service-account token reaches the
   API server. Note each `kubectl` call you make from inside the pod.
3. **Detect side:** find those calls in the audit log, then run the exec and privileged-pod
   queries above. Identify which `user.username` made each call.
4. **Harden:** apply default-deny NetworkPolicies, least-privilege RBAC for that service account,
   `automountServiceAccountToken: false` where it isn't needed, and the `restricted` Pod Security
   label on the namespace.
5. **Re-run and confirm:** the same path now fails, and the audit log shows the denials
   (illustrative values):

    ```text
    before: 2026-12-02T18:01:12Z  system:serviceaccount:goat:default  goat  privileged-pod   (created)
    after:  2026-12-02T18:20:47Z  create pods  goat  responseStatus.code=403
            reason: violates PodSecurity "restricted:latest": privileged (container "c" must not set privileged=true)
    ```

!!! warning "Lab only"
    Run Kubernetes Goat on a **local, isolated** cluster — it deploys intentionally vulnerable workloads.
    Never expose it to a network you don't control, and delete the cluster when finished.

## Check yourself
1. Why is an auto-mounted service-account token in every pod a problem, and how do you remove it where it isn't needed?
2. What does a default-deny NetworkPolicy change about lateral movement inside a cluster?
3. Which log is the authoritative record of "who did what" in a cluster, and what should you alert on in it?
4. Why does the audit policy log secrets at `Metadata` level only, and what would go wrong at `RequestResponse`?
5. In the audit log, what tells you a privileged pod was created by a pod's service account rather than by a human operator?

## Go deeper
- [Kubernetes Goat](https://madhuakula.com/kubernetes-goat/) — guided, intentionally vulnerable scenarios
- [kube-bench](https://github.com/aquasecurity/kube-bench) — measure a cluster against the CIS benchmark
- [Docker security](docker-security.md) — the single-node risks this note scales up
