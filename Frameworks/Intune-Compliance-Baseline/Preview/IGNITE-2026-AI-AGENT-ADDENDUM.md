# Intune Compliance Baseline: Ignite 2026 AI-agent addendum

**Status:** preview, documentation only. Published 2026-12-09; Microsoft sources re-read 2026-12-09. Every capability here is a Microsoft preview feature or is new since Microsoft Ignite 2026, and **none of it has been tested in a tenant**. This addendum doesn't change the stable [ICB v1.0 templates](../README.md), and nothing in it is deployed by `Deploy-ICBaseline.ps1`.

This document explains how Intune helps an organization discover, restrict, contain and evidence **supported** local AI agents on managed Windows devices. Microsoft's coverage is partial and changing. Read section 4 before planning a rollout.

## Contents

1. [Scope and audience](#1-scope-and-audience)
2. [Capability-status matrix](#2-capability-status-matrix)
3. [Software compliance workflow](#3-software-compliance-workflow)
4. [Detection limitations](#4-detection-limitations)
5. [Microsoft Execution Containers (MXC)](#5-microsoft-execution-containers-mxc)
6. [Evidence collection](#6-evidence-collection)
7. [Safe implementation guidance](#7-safe-implementation-guidance)
8. [Sources](#8-sources)

## 1. Scope and audience

**Audience:** Intune administrators, endpoint security teams, security architects, and organizations evaluating local AI agents on managed Windows devices.

**In scope:**

- Windows 10 and 11 devices enrolled in Intune and joined to Microsoft Entra ID.
- Local AI agents that are installed as a **Win32 app or a Microsoft Store app**, or that Microsoft names as supported by a capability in section 2.
- The path from an Intune compliance result to a Conditional Access decision, as the ICB baseline already defines it ([POLICY-DESIGN.md](../Design/POLICY-DESIGN.md) section 6 and [CA-ICB-INTEGRATION.md](../../Conditional-Access-Baseline/Design/CA-ICB-INTEGRATION.md)).

**Out of scope:**

- macOS, iOS/iPadOS, Android and Linux. Microsoft announced macOS controls (Allowed and Denied Binaries on supervised Macs running macOS 27 or later), and says they don't create a universal containment boundary. This addendum doesn't cover them.
- Agent identities in Microsoft Entra (Agent ID). Those are identity controls, not device controls.
- Cloud-hosted agents and agents on devices that Intune doesn't manage.

**Test status labels used in this document:**

| Label | Meaning |
|---|---|
| Documentation-tested | The configuration path and behaviour were checked against a Microsoft Learn page that documents the capability. Nothing was run in a tenant. |
| Untested | Microsoft has announced the capability (for example in a blog post), but no Microsoft Learn page documenting its configuration was found on the date shown. Nothing was run in a tenant. |

No capability in this addendum is tenant-tested. Where this document describes what a user or administrator will see, that description comes from Microsoft's documentation, not from observation.

## 2. Capability-status matrix

Status as of **2026-12-09**. Microsoft's preview features can change without notice. Re-check each source before you rely on a row. Where Microsoft doesn't state a fact, the cell says "Not stated by Microsoft as of 2026-12-09".

| Capability | Source (date) | Release status | Licensing or enrollment | Platforms and agent types | Test status | Known limitations |
|---|---|---|---|---|---|---|
| **Software compliance policy** (restricted software) | [What's new in Intune at Ignite](https://techcommunity.microsoft.com/blog/microsoftintuneblog/what%E2%80%99s-new-in-microsoft-intune-at-microsoft-ignite/4570003) (2026-11-17, updated 2026-11-18); [Governing local AI agents with Intune](https://techcommunity.microsoft.com/blog/IntuneCustomerSuccess/a-guide-to-governing-local-ai-agents-with-intune/4573284) (2026-11-17) | Public preview | Licensing not stated by Microsoft as of 2026-12-09. Devices must be enrolled in Intune. | Windows. Any host app installed as a Win32 app (identified by MSI product code) or a Store app (identified by package full name). | Untested | Evaluates app identifiers, not agent identity. Editor extensions, npm packages and standalone executables can't be selected. One agent may need several entries. No Microsoft Learn page found as of 2026-12-09. See section 4. |
| **Device-level app inventory** | [App inventory](https://learn.microsoft.com/en-us/intune/app-management/deployment/enhanced-app-inventory) (updated 2026-07-01); Ignite blog above | Public preview per the Ignite blog. The Learn page carries no preview or GA label. | Licensing not stated by Microsoft as of 2026-12-09. Needs a Windows "Properties catalog" configuration profile with ApplicationProperties assigned; devices report nothing until it is. | Windows 10 and 11, Intune-enrolled and Entra joined. Registered Win32 and Store apps. macOS, iOS/iPadOS and Android are "planned". | Documentation-tested | Agents that aren't registered Win32 or Store apps may not appear. Collection runs several times a day on device check-in. The Learn page describes a per-device view only, with no export. |
| **Discovered apps** | [Discovered apps](https://learn.microsoft.com/en-us/intune/app-management/discovered-apps) (updated 2026-07-01) | No preview or GA label on the page | Licensing not stated by Microsoft as of 2026-12-09. Win32 inventory needs the Intune Management Extension and applies to company-owned devices only. | Windows Win32 apps (add/remove programs) and modern apps. | Documentation-tested | Win32 refresh every 24 hours; modern apps every 7 days from enrollment. A new device with no signed-in Entra user can take up to 7 days for its first Win32 inventory. Co-managed devices using the ConfigMgr client apps workload don't follow this schedule. Microsoft calls app inventory the "intended long-term replacement". |
| **Defender local AI agent discovery** | [Defender support matrix](https://learn.microsoft.com/en-us/defender-endpoint/ai-agent-support-matrix) (updated 2026-11-13); [Defender discovery GA post](https://techcommunity.microsoft.com/blog/MicrosoftThreatProtectionBlog/now-generally-available-discover-local-ai-agents-with-microsoft-defender/4568216) (2026-10-28) | Generally available, except scenarios the matrix marks preview (WSL, some macOS VS Code extensions) | The blog says discovery and runtime protection "will be available" for Defender for Endpoint P2 and higher. Devices onboarded to Defender for Endpoint. | Windows and macOS. The blog cites more than 50 supported agents and MCP servers; the matrix lists them. | Documentation-tested | Covers the agents in Microsoft's matrix only. It is a Defender capability, not an Intune one; it is listed because it is a discovery input to step 1 of section 3. |
| **Microsoft Execution Containers (MXC)** | [MXC overview](https://learn.microsoft.com/windows/apps/develop/mxc/) (updated 2026-12-03); Governing local AI agents (2026-11-17) | The Intune post says "generally available on Windows 11". The MXC Learn overview carries no GA or preview label for MXC itself. | Microsoft describes MXC as open source. Licensing for its use with Intune not stated by Microsoft as of 2026-12-09. | Windows 11 for Intune governance. The Learn overview also describes MXC backends for Linux and macOS. Only agents built to use MXC. Microsoft names GitHub Copilot CLI and OpenAI Codex CLI as initial coverage. | Untested | The agent's developer must build on MXC; an administrator can't add MXC to an agent. Microsoft says available features and restrictions "depend on the MXC release, backend, and host". See section 5. |
| **Intune agent containment policy** (for MXC) | MXC overview (updated 2026-12-03); Ignite blog (2026-11-17, updated 2026-11-18); Governing local AI agents (2026-11-17) | **Private preview** per the MXC Learn overview: "Intune configuration of MXC policies is in private preview". The Ignite post says "rolling out"; the guide's checklist says "Preview the agent containment policy". | Licensing not stated by Microsoft as of 2026-12-09 | Windows 11. MXC-enabled agents that Defender identifies. | Untested | No Microsoft Learn page documents the policy's configuration as of 2026-12-09. The MXC overview mentions it in one line and says support "varies by agent and scenario". See section 5. |
| **Defender AI agent runtime protection** | [Overview](https://learn.microsoft.com/en-us/defender-endpoint/ai-agent-runtime-protection-overview) and [configuration](https://learn.microsoft.com/en-us/defender-endpoint/configure-ai-agent-runtime-protection) (both updated 2026-11-20); support matrix (2026-11-13); [Intune what's new](https://learn.microsoft.com/en-us/intune/intune-service/fundamentals/whats-new) (updated 2026-12-08) | **Preview** per the Defender Learn pages, the support matrix and the Defender blog. The Intune what's new (service release 2610) says the Intune template is generally available. Treated here as preview until Microsoft's pages agree. | Defender for Endpoint Plan 2, Microsoft 365 E5, Microsoft Agent 365 or Microsoft 365 E7. Defender Antivirus active with real-time protection. | Windows. Agent-native inspection and network inspection for the agents in Microsoft's support matrix (for example Claude Code and GitHub Copilot CLI). Intune's what's new (service release 2611) also adds macOS settings catalog entries "AI Agent Network Inspection" and "AI Agent Protection"; the Defender pages document Windows only. | Documentation-tested | Audit, Block or Disabled. Network inspection doesn't cover agents that use certificate pinning or HTTP/3. Prompt evidence collection, when on, sends prompts and tool-call arguments to the cloud without redaction, and Microsoft says an upcoming Defender Antivirus platform release turns it on by default. Microsoft lists known issues for the preview, including Claude Code in Block mode continuing to process a tool response after a block. |
| **Local AI Agent Baseline (OpenClaw)** | Governing local AI agents (2026-11-17); [properties catalog](https://learn.microsoft.com/en-us/intune/device-configuration/collect-device-properties) (updated 2026-09-28) | Preview, introduced May 2026 | Licensing not stated by Microsoft as of 2026-12-09 | Windows. OpenClaw and the runtimes it uses (Node.js, WSL). | Untested | Configures WSL and adds firewall rules that block outbound TCP from Node.js. Microsoft warns this "may impact more than OpenClaw". The properties catalog has a Local AI Agent category for discovering OpenClaw. |

**What the matrix doesn't claim:**

- No row covers every local agent. Each capability covers the apps or agents Microsoft names for it.
- None of these capabilities is part of ICB v1.0. ICB v1.0 contains only generally available compliance settings ([README](../README.md)).

## 3. Software compliance workflow

This workflow restricts a known agent host app on a pilot group of Windows devices, and uses the Conditional Access policy that already requires a compliant device. It follows Microsoft's documented steps. **It hasn't been run in a tenant.** Values in braces, such as `{product-code}`, are placeholders, not real identifiers.

**Before you start:**

- ICB is deployed, with the tenant setting "Mark devices with no compliance policy assigned as" set to Not compliant ([POLICY-DESIGN.md](../Design/POLICY-DESIGN.md) section 7.1).
- A Conditional Access policy requires a compliant device for the pilot users on Windows. In the Conditional Access Baseline that is CA-COV008 ([CA-ICB-INTEGRATION.md](../../Conditional-Access-Baseline/Design/CA-ICB-INTEGRATION.md) section 4.1).
- An app inventory profile (section 2) is assigned to the pilot devices.
- You have read section 7.

### Steps

1. **Discover a supported host app.** Find the agent's host app in app inventory or Discovered apps for the pilot devices. Defender's local AI agent discovery can tell you which agents are present. Only Win32 and Store apps can be restricted (section 4).
2. **Record its identifier.** In app inventory, collect the optional "Platform-specific app ID" property. Record:
   - the **MSI product code** for a Win32 app, for example `{product-code}`;
   - the **package full name** for a Store app, for example `{package-full-name}`.

   Record the app name, publisher, version, the device you read it from, and the date. Microsoft doesn't state whether one identifier matches every version of an app, so check the identifier again after each app update.
3. **Classify it.** Mark the app approved, restricted or pending review, with the business owner and the reason. Only restricted apps go into the policy.
4. **Create the restricted-software entry.** In the Intune admin center, create a software compliance policy for Windows and add the identifier from step 2 as a restricted software entry. Add one entry per host app if the agent has several. Write a custom message that names the app, why it is restricted, and how to remove it.
5. **Assign the policy to a pilot group.** Use a small, dedicated device or user group, not an ICB persona group. Section 7 explains why.
6. **The device becomes noncompliant when the app is found.** Intune marks a targeted device noncompliant when it finds the restricted software. Microsoft hasn't stated how quickly this happens, or whether the policy has a grace period like the actions in [POLICY-DESIGN.md](../Design/POLICY-DESIGN.md) section 5.
7. **Conditional Access applies.** The device's compliance state reaches Microsoft Entra, and the existing compliant-device policy blocks it, **for the whole device**, even while the agent isn't running. In the Conditional Access Baseline, a hybrid Entra joined device passes CA-COV008 whatever its compliance state ([POLICY-DESIGN.md](../Design/POLICY-DESIGN.md) section 6), so a hybrid-joined device isn't blocked by this workflow.
8. **The user sees the remediation message.** The custom message from step 4 explains what is wrong and how to fix it.
9. **The user removes the app and recovery is verified.** The user uninstalls the app and requests a compliance check (for example from Company Portal). Verify that:
   - Intune shows the device compliant;
   - the Entra device object shows it compliant (propagation can lag; see the failure-mode matrix in [CA-ICB-INTEGRATION.md](../../Conditional-Access-Baseline/Design/CA-ICB-INTEGRATION.md) section 5);
   - the user's next sign-in succeeds.
10. **Record any approved exception.** Where business use is approved, record the app, the identifier, the users or devices, the approver, the reason and a review date. Then exclude those devices or users from the policy assignment, or remove the entry. An exception that lives only in someone's memory is not an exception.

## 4. Detection limitations

- **It checks app identifiers, not agent identity.** Software compliance matches an installed host app by its MSI product code or package full name. It doesn't know what an agent is or does. An agent renamed, repackaged or installed another way isn't matched.
- **Some delivery methods can't be selected.** Microsoft says editor extensions, npm packages and standalone executables aren't available to select in this preview. Many local agents ship this way. A command-line agent installed with npm, or an agent that runs as an editor extension, isn't restricted by this policy.
- **One agent may need several entries.** An agent with several supported host apps needs a restricted software entry for each.
- **Inventory only sees registered apps.** App inventory and Discovered apps list Win32 and Store apps. Agents that aren't registered that way may not appear.
- **Device join state matters.** App inventory covers Entra joined devices. Discovered apps' Win32 inventory covers company-owned devices only.
- **Timing delays a live demonstration:**
  - Discovered apps refreshes Win32 apps every 24 hours and Store apps every 7 days.
  - A new device can take up to 7 days for its first Win32 inventory.
  - App inventory collects several times a day, on device check-in.
  - Compliance evaluation and the Entra device object can each lag. Plan a demonstration on a device that has been enrolled and inventoried for at least a week.
- **Runtime protection and containment cover named agents only.** Defender runtime protection covers the agents in its support matrix. MXC covers only agents built on it. Neither is a general control for every local agent.

## 5. Microsoft Execution Containers (MXC)

MXC is a separate control from software compliance. Software compliance decides whether a device with an app on it is trusted. MXC limits what a supported agent can reach while it runs.

**What Microsoft describes (documentation only, untested):**

- **An execution boundary on Windows 11.** MXC is a policy-driven execution boundary for agent tasks. The agent's developer builds on the MXC SDK; an administrator can't add MXC to an agent that doesn't use it.
- **File access.** The Intune agent containment policy (Endpoint security > Agent containment) sets folder and directory access to deny, read-only or read-write. Microsoft's example allows a project repository and denies a credentials folder.
- **Network access.** The policy sets network access separately for local loopback and external connections.
- **A ceiling, not a grant.** Windows compares the agent's container request with the Intune policy. Requests within it are granted; requests above it are denied.
- **Coverage.** Initial coverage is the MXC-enabled agents Microsoft names: GitHub Copilot CLI and OpenAI Codex CLI as of 2026-12-09. Microsoft says it is expanding coverage.

**Status:** the Intune post calls MXC generally available on Windows 11. The MXC Learn overview (updated 2026-12-03) says Intune configuration of MXC policies is in **private preview**, with support varying by agent and scenario. The Intune posts say "rolling out" and "preview". No Microsoft Learn page documents the Intune policy's configuration as of 2026-12-09.

**ICB position:** **no MXC control enters the ICB v1.0 templates.** MXC is a configuration control, not a compliance check, and it covers only named agents. This addendum will be revised if Microsoft documents the Intune policy and the demo tenant tests it.

## 6. Evidence collection

Collect the following for each pilot, and keep it with the change record. Each item notes where Microsoft documents it.

| Evidence | How to collect it |
|---|---|
| App inventory or Discovered apps export | Discovered apps: **Export** from the Discovered apps pane gives a .csv file. App inventory: Microsoft documents a per-device view (Devices > device > All Apps > App Inventory), with no export, as of 2026-12-09. Take a dated screenshot. |
| Device compliance state | The device's compliance page in the Intune admin center, before and after remediation, showing the software compliance policy's result. |
| Restricted-software policy configuration | The policy's settings and assignments, with each entry's identifier, and the date. |
| Conditional Access result | The user's Entra sign-in log entry, showing the compliant-device policy's result (failure while noncompliant, success after recovery). |
| Exception or remediation record | The record from step 10 of section 3, or the remediation ticket. |
| Timestamp and release-status record | The date of the test, and the release status of each capability used, from section 2, re-checked that day. |

**Optional: export through Microsoft Graph.** Intune reports can be exported with `POST /deviceManagement/reports/exportJobs`, on beta and v1.0. The body takes `reportName`, `filter`, `select`, `format` (csv by default, or json) and `localizationType`. You poll the job until it completes and download from a URL that expires. Throttling is 100 requests per tenant per minute. **Microsoft's export page doesn't list the report names for discovered apps or compliance**, and doesn't state the permissions needed. Confirm a report name in Microsoft's documentation before you cite it in evidence.

## 7. Safe implementation guidance

- **Pilot first.** Use a pilot group, a dedicated test device, and a controlled test application that isn't a business tool, so a block costs nothing.
- **Keep the pilot off ICB devices in observation mode.** Intune combines every compliance policy that targets a device, and the most restrictive result wins ([POLICY-DESIGN.md](../Design/POLICY-DESIGN.md) section 5.2). A software compliance policy on a device that ICB is observing can make that device noncompliant, and blocked, while the rest of the baseline is still only reporting. ICB's prerequisite that no other compliance policy targets its devices (section 7.1) applies here.
- **Plan exclusions and rollback before you assign the policy:**
  - Keep emergency access accounts excluded from the compliant-device policy, as the Conditional Access Baseline already does.
  - Know how to remove the assignment or the entry, and how long recovery takes (compliance check, then Entra propagation).
  - Have a help desk script for the remediation message.
- **Device-wide noncompliance blocks all corporate access from the device.** It isn't limited to the agent or to AI services. Every app behind a compliant-device policy is blocked until the app is removed and the device is compliant again. Microsoft states this applies even while the agent isn't running.
- **Start Defender runtime protection in Audit.** Microsoft recommends reviewing Audit results for one to two weeks before Block. Decide on prompt evidence collection deliberately, because it sends prompts and tool-call arguments to the cloud without redaction. Microsoft says an upcoming Defender Antivirus platform release turns it on by default, so set it explicitly in policy rather than relying on the default.
- **Test the OpenClaw baseline on a pilot group.** Its WSL and Node.js controls can affect other developer tools.
- **Re-check the sources.** Release status, licensing and coverage in section 2 can change. Re-read them on the day you implement.

## 8. Sources

Read 2026-11-20, 2026-11-25 and 2026-12-09. Dates are each page's last-updated date on 2026-12-09.

| Source | Date |
|---|---|
| [What's new in Microsoft Intune at Microsoft Ignite](https://techcommunity.microsoft.com/blog/microsoftintuneblog/what%E2%80%99s-new-in-microsoft-intune-at-microsoft-ignite/4570003) | 2026-11-17, updated 2026-11-18 |
| [A guide to governing local AI agents with Intune](https://techcommunity.microsoft.com/blog/IntuneCustomerSuccess/a-guide-to-governing-local-ai-agents-with-intune/4573284) | 2026-11-17 |
| [Discovered apps](https://learn.microsoft.com/en-us/intune/app-management/discovered-apps) | 2026-07-01 |
| [App inventory](https://learn.microsoft.com/en-us/intune/app-management/deployment/enhanced-app-inventory) | 2026-07-01 (first read 2026-11-25) |
| [Collect device properties (properties catalog)](https://learn.microsoft.com/en-us/intune/device-configuration/collect-device-properties) | 2026-09-28 (first read 2026-11-25) |
| [Export Intune reports using Graph APIs](https://learn.microsoft.com/en-us/intune/device-management/reports/export-graph-apis) | 2026-11-09 |
| [What's new in Microsoft Intune](https://learn.microsoft.com/en-us/intune/intune-service/fundamentals/whats-new) | 2026-12-08 (first read 2026-11-25) |
| [Microsoft Execution Containers](https://learn.microsoft.com/windows/apps/develop/mxc/) | 2026-12-03 (first read 2026-11-25) |
| [AI agent runtime protection overview (Preview)](https://learn.microsoft.com/en-us/defender-endpoint/ai-agent-runtime-protection-overview) | 2026-11-20 (first read 2026-11-25) |
| [Set up AI agent runtime protection (Preview)](https://learn.microsoft.com/en-us/defender-endpoint/configure-ai-agent-runtime-protection) | 2026-11-20 (first read 2026-11-25) |
| [Defender AI agent support matrix](https://learn.microsoft.com/en-us/defender-endpoint/ai-agent-support-matrix) | 2026-11-13 (first read 2026-11-25) |
| [Now generally available: discover local AI agents with Microsoft Defender](https://techcommunity.microsoft.com/blog/MicrosoftThreatProtectionBlog/now-generally-available-discover-local-ai-agents-with-microsoft-defender/4568216) | 2026-10-28 (first read 2026-11-25) |

Related framework documents:

- [Intune Compliance Baseline README](../README.md)
- [ICB policy design](../Design/POLICY-DESIGN.md)
- [Conditional Access Baseline: ICB integration](../../Conditional-Access-Baseline/Design/CA-ICB-INTEGRATION.md)
