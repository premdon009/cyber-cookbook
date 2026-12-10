# Compliance & product security: NIST CSF, EU CRA, SSDLC

**Level:** L3 · **Type:** program / governance primer · **Pairs with:** [AI governance](../80-ai/ai-governance.md)

## What & why
Technical controls live inside a **program**, and the program is usually shaped by a framework or a
law. This page is a short map of the three that matter most for a defender who wants to speak the
language of risk and audit: **NIST CSF 2.0** (how to organise a security program), the **EU Cyber
Resilience Act** (a law that makes product security mandatory for anything with a digital element
sold in the EU), and **SSDLC / product security** (how you build software so it is secure by design,
via NIST's SSDF and OWASP SAMM). None of these is a checklist you "pass" once; they are ways to show
that risk is being managed on purpose. They complement the AI-specific governance in
[AI governance](../80-ai/ai-governance.md) — same discipline, different subject.

## NIST CSF 2.0
The Cybersecurity Framework is a common vocabulary for organising a security program around outcomes,
not products. Version 2.0 (2024) added **Govern** as a top-level function, so there are now **six**:

```mermaid
flowchart LR
  G[GOVERN<br/>strategy, roles, risk] --> I[IDENTIFY<br/>assets, risk]
  I --> P[PROTECT<br/>safeguards]
  P --> D[DETECT<br/>find events]
  D --> R[RESPOND<br/>act on incidents]
  R --> C[RECOVER<br/>restore]
  C -.feeds back.-> G
```

- **Govern** — risk strategy, roles, policy, supply-chain risk (new, and now wraps the other five).
- **Identify / Protect / Detect / Respond / Recover** — the familiar lifecycle.
- It is **outcome-based and voluntary**: you map your controls to *Categories* and *Subcategories*,
  then use *Tiers* (1–4) and *Profiles* (current vs target) to show direction of travel. Most of this
  cookbook's blue-team notes slot under Detect/Respond; the [IR lifecycle](incident-response-lifecycle.md)
  is Respond + Recover.

## EU Cyber Resilience Act (CRA)
The CRA (Regulation (EU) 2024/2847) is the first horizontal **law** that makes cybersecurity mandatory
for "products with digital elements" — hardware and software — placed on the EU market. Key ideas:

- **Secure by design and by default**, across the whole lifecycle, not just at launch.
- **Vulnerability handling obligations:** a coordinated disclosure policy, free security updates for a
  defined support period, and an SBOM (software bill of materials).
- **Reporting:** actively exploited vulnerabilities and severe incidents must be reported to ENISA
  (early warning within 24 hours).
- **Timeline:** entered into force in 2024; the main obligations apply from **11 December 2027**, so it
  is a now-problem for product teams. Non-compliance carries fines up to €15M or 2.5% of turnover.

The CRA is why [product security](#ssdlc-secure-development) is no longer optional for vendors — it
turns SSDLC practices into legal requirements.

## SSDLC: secure development { #ssdlc-secure-development }
Secure Software Development Lifecycle means building security into every stage rather than bolting it
on. Two free, well-known references:

- **NIST SSDF (SP 800-218)** — the *Secure Software Development Framework*: four practice groups —
  **Prepare the Organization (PO)**, **Protect the Software (PS)**, **Produce Well-Secured Software
  (PW)**, and **Respond to Vulnerabilities (RV)**. It is the practice set most CRA and US federal
  guidance point to.
- **OWASP SAMM** — the *Software Assurance Maturity Model*: lets you score and improve maturity across
  Governance, Design, Implementation, Verification and Operations, in measurable levels.

Practically, SSDLC is: threat-model the design, keep dependencies and SBOMs current (the
[supply-chain](../90-case-studies/index.md) cases show why), test with SAST/DAST/secret-scanning in
CI (see [detection-as-code](../50-purple-team/detection-as-code.md) for the same CI discipline on the
defensive side), and have a vulnerability-handling process ready before you ship.

## How it fits together
Think of it as three layers: **CSF** organises the *program*, **SSDF/SAMM** organise how you *build*,
and the **CRA** is the *law* that increasingly makes both mandatory for products. A control in this
cookbook (say, logging and alerting on auth failures) is a CSF *Detect* outcome, an SSDF *PW/RV*
practice when it is built into your own product, and CRA evidence when that product ships to the EU.

## Check yourself
1. What did NIST CSF 2.0 add as a new top-level function, and why does it "wrap" the others?
2. Name three obligations the EU CRA places on makers of products with digital elements.
3. From what date do the CRA's main obligations apply, and why does that make it urgent now?
4. What are the four practice groups of the NIST SSDF (SP 800-218)?
5. How would a single control (e.g. MFA on admin access) show up differently under CSF, SSDF and the CRA?

## Go deeper
- [NIST Cybersecurity Framework 2.0](https://www.nist.gov/cyberframework) — the framework and quick-start guides, free.
- [EU Cyber Resilience Act](https://digital-strategy.ec.europa.eu/en/policies/cyber-resilience-act) — the Commission's overview and the regulation text.
- [NIST SSDF (SP 800-218)](https://csrc.nist.gov/pubs/sp/800/218/final) — the secure-development practice framework, free.
- [OWASP SAMM](https://owaspsamm.org/) — measure and improve software-assurance maturity, free.
- [AI governance: NIST AI RMF, ISO 42001, EU AI Act](../80-ai/ai-governance.md) — the same discipline for AI systems.
