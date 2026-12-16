**SAMPLE DATA. Sanitized example output, not a tenant result.**

# Agent Identity Governance evidence

## Summary

| Control | Status | Pass | Fail | Exception | Not assessable | Preview |
|---|---|---|---|---|---|---|
| EIG-AG001: Every agent has a sponsor | Pass | 5 | 0 | 0 | 0 | No |
| EIG-AG002: Every sponsor is active and supported | Pass | 5 | 0 | 0 | 0 | No |
| EIG-AG003: Sponsorship has a succession path | Fail | 0 | 5 | 0 | 0 | No |
| EIG-AG004: Conditional Access covers agents | Pass | 4 | 0 | 0 | 0 | Yes |
| EIG-AG005: Risky agents have a response | Pass | 2 | 0 | 0 | 0 | Yes |

**Inventory:** agent identities: 4, blueprints: 1, blueprint principals: 3, agent users: 0, risky agents: 2.

**Preview dependencies:**

- `beta /identity/conditionalAccess/policies` (EIG-AG004): The agent conditions includeAgentIdServicePrincipals, excludeAgentIdServicePrincipals and agentIdServicePrincipalFilter exist only in beta.
- `beta /identityProtection/riskyAgents` (EIG-AG005): Microsoft Entra ID Protection for agents is in preview and not available in v1.0.

## Findings needing action

### EIG-AG003: Sponsorship has a succession path

| Object type | Display name | Object ID | Status | Reason | Response |
|---|---|---|---|---|---|
| agentIdentity | Helpdesk Triage Agent (Microsoft Copilot Studio) | 00000000-0000-0000-0000-000000000001 | Fail | Single active sponsor 'Avery Sample' has no manager. | Add a co-sponsor or a group sponsor, or set the sponsor's manager. Configure the Lifecycle Workflows sponsor tasks. |
| agentIdentity | Policy Review Agent (Microsoft Copilot Studio) | 00000000-0000-0000-0000-000000000003 | Fail | Single active sponsor 'Avery Sample' has no manager. | Add a co-sponsor or a group sponsor, or set the sponsor's manager. Configure the Lifecycle Workflows sponsor tasks. |
| agentIdentity | Data Classification Advisor (Microsoft Copilot Studio) | 00000000-0000-0000-0000-000000000004 | Fail | Single active sponsor 'Avery Sample' has no manager. | Add a co-sponsor or a group sponsor, or set the sponsor's manager. Configure the Lifecycle Workflows sponsor tasks. |
| agentIdentity | Config Drift Monitor Identity | 00000000-0000-0000-0000-000000000005 | Fail | Single active sponsor 'Avery Sample' has no manager. | Add a co-sponsor or a group sponsor, or set the sponsor's manager. Configure the Lifecycle Workflows sponsor tasks. |
| agentIdentityBlueprint | Config Drift Monitor Blueprint | 00000000-0000-0000-0000-000000000006 | Fail | Single active sponsor 'Avery Sample' has no manager. | Add a co-sponsor or a group sponsor, or set the sponsor's manager. Configure the Lifecycle Workflows sponsor tasks. |

## Control detail

### EIG-AG001: Every agent has a sponsor

**Status:** Pass. **Evidence question:** Does every agent identity and agent identity blueprint have at least one sponsor?

| Object type | Display name | Object ID | Status | Reason | Evidence |
|---|---|---|---|---|---|
| agentIdentity | Helpdesk Triage Agent (Microsoft Copilot Studio) | 00000000-0000-0000-0000-000000000001 | Pass | 1 sponsor(s). | user Avery Sample (enabled, supported, no manager) |
| agentIdentity | Policy Review Agent (Microsoft Copilot Studio) | 00000000-0000-0000-0000-000000000003 | Pass | 1 sponsor(s). | user Avery Sample (enabled, supported, no manager) |
| agentIdentity | Data Classification Advisor (Microsoft Copilot Studio) | 00000000-0000-0000-0000-000000000004 | Pass | 1 sponsor(s). | user Avery Sample (enabled, supported, no manager) |
| agentIdentity | Config Drift Monitor Identity | 00000000-0000-0000-0000-000000000005 | Pass | 1 sponsor(s). | user Avery Sample (enabled, supported, no manager) |
| agentIdentityBlueprint | Config Drift Monitor Blueprint | 00000000-0000-0000-0000-000000000006 | Pass | 1 sponsor(s). | user Avery Sample (enabled, supported, no manager) |
| agentIdentityBlueprintPrincipal | Microsoft Copilot Studio agent identity blueprint | 00000000-0000-0000-0000-000000000007 | Not applicable | Blueprint principals are exempt from the sponsor requirement. |  |
| agentIdentityBlueprintPrincipal | Config Drift Monitor Blueprint | 00000000-0000-0000-0000-000000000008 | Not applicable | Blueprint principals are exempt from the sponsor requirement. |  |
| agentIdentityBlueprintPrincipal | Operations Agent Blueprint | 00000000-0000-0000-0000-000000000009 | Not applicable | Blueprint principals are exempt from the sponsor requirement. |  |

### EIG-AG002: Every sponsor is active and supported

**Status:** Pass. **Evidence question:** Is every sponsor of an agent identity, blueprint or agent user an enabled user, or a non-empty group of a type Microsoft supports for that object?

| Object type | Display name | Object ID | Status | Reason | Evidence |
|---|---|---|---|---|---|
| agentIdentity | Helpdesk Triage Agent (Microsoft Copilot Studio) | 00000000-0000-0000-0000-000000000001 | Pass | All 1 sponsor(s) active and supported. | user Avery Sample (enabled, supported, no manager) |
| agentIdentity | Policy Review Agent (Microsoft Copilot Studio) | 00000000-0000-0000-0000-000000000003 | Pass | All 1 sponsor(s) active and supported. | user Avery Sample (enabled, supported, no manager) |
| agentIdentity | Data Classification Advisor (Microsoft Copilot Studio) | 00000000-0000-0000-0000-000000000004 | Pass | All 1 sponsor(s) active and supported. | user Avery Sample (enabled, supported, no manager) |
| agentIdentity | Config Drift Monitor Identity | 00000000-0000-0000-0000-000000000005 | Pass | All 1 sponsor(s) active and supported. | user Avery Sample (enabled, supported, no manager) |
| agentIdentityBlueprint | Config Drift Monitor Blueprint | 00000000-0000-0000-0000-000000000006 | Pass | All 1 sponsor(s) active and supported. | user Avery Sample (enabled, supported, no manager) |

### EIG-AG003: Sponsorship has a succession path

**Status:** Fail. **Evidence question:** If a sponsor leaves, will the agent still have an accountable sponsor?

Transfer of sponsorship to a manager isn't assumed: Microsoft's pages disagree on whether it is automatic ([manage agent identities](https://learn.microsoft.com/en-us/entra/agent-id/manage-agent-identities-admin)) or a Lifecycle Workflows task ([sponsor tasks](https://learn.microsoft.com/en-us/entra/id-governance/agent-sponsor-tasks)).

| Object type | Display name | Object ID | Status | Reason | Evidence |
|---|---|---|---|---|---|
| agentIdentity | Helpdesk Triage Agent (Microsoft Copilot Studio) | 00000000-0000-0000-0000-000000000001 | Fail | Single active sponsor 'Avery Sample' has no manager. | user Avery Sample (enabled, supported, no manager) |
| agentIdentity | Policy Review Agent (Microsoft Copilot Studio) | 00000000-0000-0000-0000-000000000003 | Fail | Single active sponsor 'Avery Sample' has no manager. | user Avery Sample (enabled, supported, no manager) |
| agentIdentity | Data Classification Advisor (Microsoft Copilot Studio) | 00000000-0000-0000-0000-000000000004 | Fail | Single active sponsor 'Avery Sample' has no manager. | user Avery Sample (enabled, supported, no manager) |
| agentIdentity | Config Drift Monitor Identity | 00000000-0000-0000-0000-000000000005 | Fail | Single active sponsor 'Avery Sample' has no manager. | user Avery Sample (enabled, supported, no manager) |
| agentIdentityBlueprint | Config Drift Monitor Blueprint | 00000000-0000-0000-0000-000000000006 | Fail | Single active sponsor 'Avery Sample' has no manager. | user Avery Sample (enabled, supported, no manager) |

### EIG-AG004: Conditional Access covers agents

**Status:** Pass. **Evidence question:** Is every agent identity covered by at least one enabled Conditional Access policy that targets agent identities?

| Object type | Display name | Object ID | Status | Reason | Evidence |
|---|---|---|---|---|---|
| agentIdentity | Helpdesk Triage Agent (Microsoft Copilot Studio) | 00000000-0000-0000-0000-000000000001 | Pass | Covered by 1 enabled policy(ies): CA-COV011-Agents-BlockMediumAndHighRisk. | CA-COV012-Agents-AllowOnlyApprovedAgents (enabled, Filter); CA-COV011-Agents-BlockMediumAndHighRisk (enabled, IncludedAll) |
| agentIdentity | Policy Review Agent (Microsoft Copilot Studio) | 00000000-0000-0000-0000-000000000003 | Pass | Covered by 1 enabled policy(ies): CA-COV011-Agents-BlockMediumAndHighRisk. | CA-COV012-Agents-AllowOnlyApprovedAgents (enabled, Filter); CA-COV011-Agents-BlockMediumAndHighRisk (enabled, IncludedAll) |
| agentIdentity | Data Classification Advisor (Microsoft Copilot Studio) | 00000000-0000-0000-0000-000000000004 | Pass | Covered by 1 enabled policy(ies): CA-COV011-Agents-BlockMediumAndHighRisk. | CA-COV012-Agents-AllowOnlyApprovedAgents (enabled, Filter); CA-COV011-Agents-BlockMediumAndHighRisk (enabled, IncludedAll) |
| agentIdentity | Config Drift Monitor Identity | 00000000-0000-0000-0000-000000000005 | Pass | Covered by 1 enabled policy(ies): CA-COV011-Agents-BlockMediumAndHighRisk. | CA-COV012-Agents-AllowOnlyApprovedAgents (enabled, Filter); CA-COV011-Agents-BlockMediumAndHighRisk (enabled, IncludedAll) |

### EIG-AG005: Risky agents have a response

**Status:** Pass. **Evidence question:** Has every agent that Microsoft Entra ID Protection flags as risky been dealt with?

| Object type | Display name | Object ID | Status | Reason | Evidence |
|---|---|---|---|---|---|
| riskyAgent | Config Drift Monitor Agent | 00000000-0000-0000-0000-000000000010 | Pass | Risk state is dismissed. | level none, state dismissed, detail adminDismissedRiskForAgent, updated , agent enabled: unknown |
| riskyAgent | Config Drift Monitor Identity | 00000000-0000-0000-0000-000000000005 | Pass | Risk state is dismissed. | level none, state dismissed, detail adminDismissedAllRiskForServicePrincipal, updated , agent enabled: unknown |

## Errors and limits

No read failed.

Known limits that applied to this run:

- **Agent-identity sponsors permission.** Microsoft documents this read as application-only with AgentIdentity.ReadWrite.All. It works in testing with delegated read permissions; least privilege is not yet proven.
- **Beta.** EIG-AG004 reads Conditional Access from beta, and EIG-AG005 depends on a beta, preview API. Beta APIs can change without notice.
- **Custom security attribute filters** are listed as conditional coverage and not evaluated (EIG-AG004).
- **Point in time.** The evidence describes the tenant when the script ran.

## Run details

- Collector version: 0.2.0-preview
- Schema version: 1.0
- Data source: Sample
- Graph scopes used: AgentIdentity.Read.All, AgentIdentityBlueprint.Read.All, AgentIdentityBlueprintPrincipal.Read.All, Application.Read.All, User.Read.All, GroupMember.Read.All, Policy.Read.All, IdentityRiskyAgent.Read.All
- Exceptions file: none

**SAMPLE DATA. Sanitized example output, not a tenant result.**
