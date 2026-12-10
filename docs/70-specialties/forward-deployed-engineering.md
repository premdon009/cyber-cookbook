# Forward Deployed Engineering (FDE)

**Level:** L4 · **Type:** career / specialty track · **Labs:** self-hosted only

## What & why
A Forward Deployed Engineer sits **between a product and a customer's messy reality**: part software
engineer, part solutions architect, part on-site firefighter. You deploy and integrate a product into
an environment you don't control — strange networks, legacy data, air-gapped sites, tight security
rules — and make it deliver value fast, then feed what you learn back to the core product. For a
security-minded engineer it is a strong fit: the job is 60% systems and integration, 30% debugging
production, 10% doing it all without weakening the customer's security posture. This track is a
study path, not a recipe; it reuses the cookbook's Linux, cloud/container and AI notes and adds the
operating model, integration and production-debugging skills an FDE lives on. Everything here is
practised in **your own self-hosted lab** — see [ethics & legal](../ethics-and-legal.md).

## The role at a glance

```mermaid
flowchart LR
  D[Discover<br/>customer env + goals] --> I[Integrate<br/>data + identity + APIs]
  I --> S[Ship<br/>deploy, prod ops]
  S --> F[Feedback<br/>to core product]
  F -.-> D
```

## Module 1 — Operating model & discovery
Understand how an FDE actually works before the tech: embedding with a customer, scoping a pilot to a
measurable outcome, and mapping the environment (network reachability, identity, data sources,
change-control and security constraints) before you touch anything.

- **Skills:** requirement discovery, drawing the as-is architecture, finding the one workflow worth
  automating first, and writing it up so both sides agree.
- **Cookbook ties:** [methodology & scoping](../30-red-team/methodology-scoping-roe.md) teaches the
  same discipline of scoping and rules of engagement; [reporting](../30-red-team/reporting.md) teaches
  writing findings for a non-technical owner.

## Module 2 — Enterprise integration & data pipelines
The core FDE craft: wiring a product into systems that already exist. APIs and auth, moving and
shaping data, and keeping it observable.

- **Skills:** REST/gRPC and webhooks; OAuth2 / OIDC for service-to-service auth; batch vs streaming
  data; idempotency and retries; schema mapping and validation; structured logs, metrics and traces.
- **Cookbook ties:** [HTTP/TLS & sessions](../00-foundations/http-tls-sessions.md),
  [shared responsibility & IAM](../60-cloud-containers/shared-responsibility-iam.md) for identity,
  and the [AI data notes](../80-ai/rag-retrieval.md) when the pipeline feeds a model.

## Module 3 — Production, networking & air-gapped ops
Deploying and debugging where you have limited access and no internet. This is where Linux fluency pays off.

- **Skills:** systemd units and logs, socket/port debugging, packet capture, syscall tracing;
  container and Kubernetes troubleshooting; offline/air-gapped installs (mirrored registries, signed
  bundles); reading a failing deploy under pressure.
- **Cookbook ties:** [processes, systemd & cron](../10-linux/processes-systemd-cron.md),
  [logging: journald & auditd](../10-linux/logging-journald-auditd.md),
  [nftables/ufw firewalling](../10-linux/firewalling-nftables-ufw.md),
  [Docker security](../60-cloud-containers/docker-security.md) and
  [Kubernetes security](../60-cloud-containers/kubernetes-security.md). Core moves: `systemctl status`
  / `journalctl -u`, `ss -tlnp`, `tcpdump`, `strace -f -e trace=network`, `kubectl describe`/`logs`.

## Module 4 — Cyber & applied-AI FDE workflows
Where FDE meets this cookbook's subject. Deploy security and AI products into customer environments
**without lowering their security bar**.

- **Cyber FDE:** stand up a SIEM/EDR pilot, onboard log sources, tune detections to the customer's
  baseline, and hand over runbooks. Ties: [log sources](../40-blue-team/log-sources.md),
  [SIEM](../40-blue-team/siem-wazuh-elastic-splunk.md),
  [detection engineering](../40-blue-team/detection-engineering-sigma.md),
  and the [arsenal](../arsenal/index.md) cards for the tools you'll deploy.
- **Applied-AI FDE:** integrate an LLM feature safely — retrieval, tools/MCP, evals, guardrails, cost
  and latency. Ties: [RAG](../80-ai/rag-retrieval.md),
  [tool calling & agents](../80-ai/tool-calling-agents.md),
  [MCP](../80-ai/mcp-model-context-protocol.md),
  [sandboxing & human-in-the-loop](../80-ai/sandboxing-hitl.md),
  [guardrails](../80-ai/ai-defences-guardrails.md) and
  [red-teaming AI](../80-ai/red-teaming-ai-tools.md).

## Module 5 — Self-hosted capstone labs & interview prep
Prove the track by building, end to end, in your [home lab](../lab/index.md) and [AI lab](../lab/ai-lab.md):

1. **Integration capstone:** deploy a self-hosted app (e.g. a SIEM) behind a reverse proxy with OIDC
   auth, ingest two different log sources, and ship metrics/traces with OpenTelemetry.
2. **Air-gapped capstone:** repeat a container deploy with no internet — mirror the images, verify
   signatures, install offline, and document every manual step.
3. **Applied-AI capstone:** add a RAG feature with an eval set and a guardrail, then red-team it with
   garak and record what you fixed.
- **Interview prep:** be ready to whiteboard a discovery, debug a broken deploy out loud
  (`journalctl`, `ss`, `tcpdump`, `kubectl describe`), and explain a trade-off you made for the
  customer's security. Practise explaining systems simply — the FDE's real skill.

## Module 6 — Curated reading
- [The Twelve-Factor App](https://12factor.net/) — the baseline for deployable, config-clean services.
- [Brendan Gregg — Linux performance](https://www.brendangregg.com/linuxperf.html) — the methodology for debugging production Linux.
- [OWASP API Security Top 10](https://owasp.org/API-Security/editions/2023/en/0x11-t10/) — the risks every integration must avoid.
- [OpenTelemetry docs](https://opentelemetry.io/docs/) — logs, metrics and traces as one standard.
- [OAuth 2.0](https://oauth.net/2/) and [how OpenID Connect works](https://openid.net/developers/how-connect-works/) — the auth you'll wire up repeatedly.
- [Kubernetes — debug](https://kubernetes.io/docs/tasks/debug/) and [Docker daemon troubleshooting](https://docs.docker.com/engine/daemon/troubleshoot/) — when a deploy won't come up.
- [Anthropic cookbook](https://github.com/anthropics/anthropic-cookbook) and [OpenAI cookbook](https://github.com/openai/openai-cookbook) — worked patterns for applied-AI integration.
- [Palantir open source & engineering](https://github.com/palantir) — a company whose FDE model popularised the role.

## Check yourself
1. What does an FDE do in the discovery phase, and why before any integration work?
2. Which three Linux commands would you reach for first to debug a service that won't start or can't be reached?
3. What changes about a container deploy when the site is air-gapped?
4. When integrating an LLM feature for a customer, which four concerns must you address beyond "it works"?
5. Why is "explain a system simply" a core FDE skill, not a soft extra?

## Go deeper
- [Home lab](../lab/index.md) and [AI lab](../lab/ai-lab.md) — where every capstone here is built.
- [Cloud & containers](../60-cloud-containers/index.md) — the deployment surfaces FDEs live on.
- [Compliance & product security](../40-blue-team/compliance-standards.md) — the bar a customer deploy must not lower.
