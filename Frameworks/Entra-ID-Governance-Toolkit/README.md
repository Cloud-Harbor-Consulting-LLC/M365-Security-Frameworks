# Entra ID Governance Toolkit

Practical Microsoft Entra ID Governance automation, starting with Access Reviews and extending to Lifecycle Workflows and Privileged Identity Management governance. Part of the Cloud Harbor Consulting M365 Security Frameworks.

> **Status: Preview (eig-v0.2.0-preview)**

## What this framework does

Standing access that no one reviews is how guest sprawl and privilege creep take hold. This framework automates the recurring governance controls that keep access time-bound and auditable: scheduled Access Reviews with a clear reviewer chain, a deny-by-default decision when no one responds, and a retained evidence trail for audit. The scripts are PowerShell 7 against the Microsoft Graph Identity Governance API, and each one is paired with a plain-language contract doc so an adopter can read what it does before running it.

## Scope

- v0.1.0-preview: Access Reviews automation. 2 starter scripts (quarterly guest access review, dormant admin role review).
- **v0.2.0-preview: Agent Identity Governance Delta Pack**, in [`Agent-Identity/`](Agent-Identity/README.md). Five read-only evidence controls for Microsoft Entra Agent ID:
  - **EIG-AG001:** every agent has a sponsor.
  - **EIG-AG002:** every sponsor is active and supported.
  - **EIG-AG003:** sponsorship has a succession path.
  - **EIG-AG004:** Conditional Access covers agents (beta Graph).
  - **EIG-AG005:** risky agents have a response (beta, preview).

  One script, `Get-EIGAgentEvidence.ps1`, writes the evidence as JSON (with a schema) and a Markdown administrator report. It runs delegated or app-only, with 8 read-only Graph permissions, and never changes the tenant. A sanitized sample of the output, labelled as sample data, is in `Agent-Identity/Examples/`.
- v1.0 target: Lifecycle Workflows and PIM governance scripts, a recurring Access Review over agent identities (candidate EIG-AR003), and agent controls for technical owners and access-package expiration.

## Framework principles

1. Time-bound access by default. Access is granted for a window, not in perpetuity, and every grant has a review date.
2. Reviewer accountability with a sign-off trail. Every review names a responsible reviewer and records the decision.
3. Recurrence enforcement at the workflow level. Reviews repeat on a fixed cadence so governance does not depend on someone remembering.
4. Evidence retention for audit. Review outcomes are retained as audit evidence, not discarded when the review closes.

## Naming convention

`EIG-[Domain][Number]-[Description]`

| Prefix | Domain |
|--------|--------|
| EIG-AR | Access Reviews |
| EIG-AG | Agent Identity Governance (evidence controls) |
| EIG-LW | Lifecycle Workflows |
| EIG-PIM | Privileged Identity Management governance |

## Scripts inventory

| Script | Purpose | Status |
|--------|---------|--------|
| EIG-AR001-QuarterlyGuestAccessReview | Quarterly Access Review of all B2B guests | Available (v0.1.0-preview) |
| EIG-AR002-DormantAdminRoleReview | Monthly review of admin role assignments dormant 30+ days | Available (v0.1.0-preview) |
| Agent-Identity/Get-EIGAgentEvidence | Read-only evidence for EIG-AG001 to EIG-AG005 | Preview (v0.2.0-preview) |

## Business case

2 executive business case documents are available in `Business-Case/`:

- [ROI-ENTRA-GOVERNANCE.md](Business-Case/ROI-ENTRA-GOVERNANCE.md) — ROI and risk-reduction case for the Entra ID Governance Toolkit specifically: Access Review automation savings, reviewer chain design, audit evidence retention, and compliance alignment for the EIG scripts.
- [ROI-ENTRA-ID-P2.md](Business-Case/ROI-ENTRA-ID-P2.md) — Business case for the Entra ID P2 license that powers this toolkit. Covers P1 vs P2 feature comparison, P2-exclusive controls used in this repo, per-user licensing cost, operational savings, compliance mapping (SOC 2, ISO 27001:2022, NIST SP 800-53 Rev 5), and a CFO-ready summary with licensing path guidance (P2 now, Entra ID Governance for 3-year plans).

## Deployment workflow

Each script is self-invoking. There is no unified deployer. The Agent Identity evidence script only reads; see [its README](Agent-Identity/README.md) to run it. Access Reviews are recurring configurations rather than one-shot deployments, so an adopter tunes the parameters at the top of each script and runs it once to stand the review up in their tenant. A unified runner may follow in a later release if adopter demand warrants.

## Prerequisites

- PowerShell 7 or later.
- The `Microsoft.Graph.Authentication` module.
- A Microsoft Entra ID P2 license (required for Access Reviews and PIM).
- Microsoft Graph scopes: `AccessReview.ReadWrite.All`, `AccessReview.ReadWrite.Membership`, and `RoleManagement.ReadWrite.Directory` for the dormant admin role review.
- Agent Identity Delta Pack: Microsoft Entra Agent ID, and 8 read-only Graph permissions listed in [its README](Agent-Identity/README.md#prerequisites).

## Repository

Part of [M365-Security-Frameworks](https://github.com/Cloud-Harbor-Consulting-LLC/M365-Security-Frameworks). Licensed under MIT.
