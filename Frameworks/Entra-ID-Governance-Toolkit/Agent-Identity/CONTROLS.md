# Agent Identity Governance controls (EIG-AG001 to EIG-AG005)

**Status:** preview (`eig-v0.2.0-preview`). Read-only evidence controls for Microsoft Entra Agent ID. Every control reads; none changes the tenant.

These five controls answer one question for each agent in a tenant: **is someone accountable for it, will that accountability survive people leaving, is it covered by Conditional Access, and has its risk been dealt with?** The evidence script is [`Get-EIGAgentEvidence.ps1`](./Scripts/Get-EIGAgentEvidence.ps1). It writes the findings as JSON ([schema](./Schemas/EIG-AgentEvidence.schema.json)) and as a Markdown administrator report ([format](./REPORT-FORMAT.md)).

## 1. Terms

Microsoft defines three relationships for an agent ([Administrative relationships](https://learn.microsoft.com/en-us/entra/agent-id/agent-owners-sponsors-managers), updated 2026-12-08):

| Role | Who it is | Allowed types | Required |
|---|---|---|---|
| **Sponsor** | Accountable for the agent's business purpose and lifecycle | Agent identities, blueprints and blueprint principals: users (including guests), dynamic-membership security or Microsoft 365 groups, assigned-membership Microsoft 365 groups. Not role-assignable groups and not assigned-membership security groups. Up to 100 sponsors, at most 5 groups. | Yes, at creation, for agent identities and blueprints. Blueprint principals are exempt. Agent users: not required. |
| **Owner** | The technical administrator | Users (including guests) and service principals. No groups. | No |
| **Manager** | The person an agent user reports to | Users | No |

**Objects in scope:**

| Object | Graph type | Read with |
|---|---|---|
| Agent identity | `agentIdentity` (a service principal) | v1.0 |
| Agent identity blueprint | `agentIdentityBlueprint` (an application) | v1.0 |
| Agent identity blueprint principal | `agentIdentityBlueprintPrincipal` | v1.0 |
| Agent user | `agentUser` | v1.0 |
| Risky agent | `riskyAgent` | **beta, preview** |

## 2. Statuses

Each control reports one status per object it evaluates (a **finding**), and an overall status.

| Status | Meaning |
|---|---|
| `Pass` | The object meets the control. |
| `Fail` | The object doesn't meet the control, and no current exception covers it. |
| `Exception` | The object would fail, but an exception in the exceptions file covers it and its review date hasn't passed. |
| `NotApplicable` | The control doesn't apply to this object (for example, sponsors on a blueprint principal). Listed, not counted. |
| `NotAssessable` | The script couldn't read what it needed (permission, licence, API error). Never counted as a pass. |

**Overall status:** `Fail` if any finding is `Fail`; otherwise `NotAssessable` if any is `NotAssessable`; otherwise `Pass`. A control with no objects to evaluate is `Pass` with zero findings, and the report says so.

**Exceptions** come from an optional JSON file passed with `-ExceptionsPath`. Each entry names the control, the object ID, the reason, the approver and a review date. Only a `Fail` can become an `Exception`. An entry is valid through its review date; once that date has passed, the entry is ignored and the finding stays `Fail`, with its reason prefixed "Exception expired (review date …)". The script never writes exceptions anywhere. The file format is in the [README](./README.md#exceptions-file).

## 3. Controls

### EIG-AG001: Every agent has a sponsor

| | |
|---|---|
| **Evidence question** | Does every agent identity and agent identity blueprint have at least one sponsor? |
| **Applies to** | Agent identities and blueprints. Blueprint principals: `NotApplicable` (exempt at creation). Agent users: `NotApplicable`, with their sponsor count shown (not required by Microsoft). |
| **Source** | v1.0 `GET /servicePrincipals/{id}/microsoft.graph.agentIdentity/sponsors`; v1.0 `GET /applications/{id}/microsoft.graph.agentIdentityBlueprint/sponsors`; v1.0 `GET /users/{id}/sponsors` (agent users). |
| **Expected** | One or more sponsors. |
| **Fail when** | The sponsor list is empty. |
| **Exception** | A recorded, dated exception (for example, an agent being retired). |
| **Response** | Assign a sponsor: a user or a supported group (section 1). |
| **Permission note** | Microsoft's page for the agent-identity sponsors read lists AgentIdentity.ReadWrite.All. AgentIdentity.Read.All is enough: tested 2026-12-16, both delegated and app-only (section 5). |

### EIG-AG002: Every sponsor is active and supported

| | |
|---|---|
| **Evidence question** | Is every sponsor of an agent identity, blueprint or agent user an enabled user, or a non-empty group of a type Microsoft supports for that object? |
| **Applies to** | Each sponsor of each agent identity, blueprint and agent user. One finding per agent, listing every sponsor that fails. An agent with no sponsors is `NotApplicable` here (EIG-AG001 reports it). |
| **Source** | The sponsors from EIG-AG001; v1.0 `GET /users/{id}?$select=id,displayName,accountEnabled` (v1.0 sponsor objects don't include `accountEnabled`); v1.0 `GET /groups/{id}?$select=id,displayName,groupTypes,securityEnabled,isAssignableToRole,membershipRule` and `GET /groups/{id}/members/$count`. |
| **Expected** | Users: `accountEnabled` is true. Groups: at least one member, and for agent identities and blueprints a supported type: not role-assignable, and either a Microsoft 365 group (`groupTypes` contains `Unified`) or a dynamic-membership group (`groupTypes` contains `DynamicMembership`). |
| **Fail when** | A user or group sponsor is disabled or no longer exists; a group sponsor is empty or of an unsupported type; a sponsor is a service principal or of an unknown type. Group sponsors of agent users aren't checked for type, because Microsoft allows any group there. |
| **Exception** | A recorded hand-over in progress. |
| **Response** | Replace the sponsor. |

### EIG-AG003: Sponsorship has a succession path

| | |
|---|---|
| **Evidence question** | If a sponsor leaves, will the agent still have an accountable sponsor? |
| **Applies to** | Agent identities and blueprints with at least one sponsor (agents with none fail EIG-AG001; they are `NotApplicable` here). |
| **Source** | The active sponsors from EIG-AG002; v1.0 `GET /users/{id}/manager` for user sponsors. |
| **Expected** | At least one of: two or more active sponsors; an active, supported group sponsor; a user sponsor whose manager is an enabled user. A manager that isn't a user (for example, a contact) doesn't count. The evidence shows every active user sponsor's manager state. |
| **Fail when** | None of the three holds: for example, a single user sponsor with no manager. |
| **Exception** | A recorded owner-of-record decision for a single-sponsor agent. |
| **Response** | Add a co-sponsor or a group sponsor, or set the sponsor's manager. Configure the Lifecycle Workflows sponsor tasks. |
| **Why not rely on automatic transfer** | Microsoft's pages disagree, as of 2026-12-09. One says Microsoft Entra ID "automatically reassigns sponsorship to the sponsor's manager" ([manage agent identities](https://learn.microsoft.com/en-us/entra/agent-id/manage-agent-identities-admin)); another makes the transfer a Lifecycle Workflows task that needs Microsoft 365 E7, or Microsoft Agent 365 with Microsoft Entra ID P1 or Microsoft 365 E3 ([sponsor tasks](https://learn.microsoft.com/en-us/entra/id-governance/agent-sponsor-tasks)). Neither says what happens when the last sponsor is deleted. The control checks for a path the evidence can show, and the report links both pages. |

### EIG-AG004: Conditional Access covers agents

| | |
|---|---|
| **Evidence question** | Is every agent identity covered by at least one enabled Conditional Access policy that targets agent identities? |
| **Applies to** | Agent identities. |
| **Source** | Conditional Access policies: `conditions.clientApplications.includeAgentIdServicePrincipals`, `excludeAgentIdServicePrincipals` and `agentIdServicePrincipalFilter`. Read from **beta**: these three properties exist only in beta ([conditionalAccessClientApplications](https://learn.microsoft.com/graph/api/resources/conditionalaccessclientapplications?view=graph-rest-beta)); the v1.0 resource has none of them. |
| **Expected** | At least one policy in state `enabled` includes the agent (`All`, or its ID) and doesn't exclude it. |
| **Fail when** | No enabled policy includes the agent, or every one that does excludes it. |
| **Report-only** | A policy in `enabledForReportingButNotEnforced` is listed but doesn't count as coverage. Disabled policies aren't listed. |
| **Filters** | A policy that uses `agentIdServicePrincipalFilter` (custom security attributes) is listed as **conditional coverage**. The script doesn't read custom security attributes, so it can't tell which agents the filter matches. If that is an agent's only policy, the finding is `NotAssessable`, not `Pass`. |
| **Exception** | A recorded pilot or rollout window. |
| **Response** | Deploy and enforce the Conditional Access Baseline's agent policies, [CA-COV011](../../Conditional-Access-Baseline/Policies/CA-COV011-Agents-BlockMediumAndHighRisk.json) and [CA-COV012](../../Conditional-Access-Baseline/Policies/CA-COV012-Agents-AllowOnlyApprovedAgents.md). Agent users are covered by CA-COV013 to COV015, which target users, not agent identities. |

### EIG-AG005: Risky agents have a response

| | |
|---|---|
| **Evidence question** | Has every agent that Microsoft Entra ID Protection flags as risky been dealt with? |
| **Applies to** | Each risky agent record. |
| **Source** | **beta, preview:** `GET /identityProtection/riskyAgents`; the agent identity's `accountEnabled` (v1.0). Not available in v1.0. |
| **Expected** | `riskState` is `none`, `remediated`, `dismissed` or `confirmedSafe`; or `confirmedCompromised` **and** the agent identity is disabled or no longer exists. The agent identity is matched by the risky agent's ID, which is the agent identity's object ID (confirmed in a tenant on 2026-12-16). |
| **Fail when** | `riskState` is `atRisk` (any level); or `confirmedCompromised` while the agent identity is still enabled ("confirmed compromised but still enabled"). |
| **NotAssessable when** | The read is refused, or `riskState` has a value the script doesn't recognise. Delegated access needs Global Reader, Security Reader, Security Operator or Security Administrator, plus IdentityRiskyAgent.Read.All. ID Protection for agents needs Microsoft Entra ID P2 during preview. |
| **Exception** | A recorded investigation in progress, with a review date. |
| **Response** | Investigate, then confirm compromised, confirm safe or dismiss; disable an agent confirmed compromised. |

## 4. Permissions

The script requests these 8 read-only permissions: as delegated scopes when an administrator signs in, or as application permissions (with admin consent) for an app-only run with `-ClientId` and `-CertificateThumbprint`. On 2026-12-16 an app holding only these 8 application permissions produced the same results as a delegated run, with no failed reads.

| Scope | Used by |
|---|---|
| AgentIdentity.Read.All | Agent identities, their sponsors and owners |
| AgentIdentityBlueprint.Read.All | Blueprints and their owners |
| AgentIdentityBlueprintPrincipal.Read.All | Blueprint principals |
| Application.Read.All | Blueprint sponsors |
| User.Read.All | Agent users, user sponsors, managers |
| GroupMember.Read.All | Group sponsors and member counts |
| Policy.Read.All | Conditional Access policies |
| IdentityRiskyAgent.Read.All | Risky agents (beta) |

## 5. Known limits

- **Agent-identity sponsors permission.** Microsoft's page for this read documents no delegated permission and lists AgentIdentity.ReadWrite.All (application). In testing on 2026-12-16, AgentIdentity.Read.All was enough, both delegated and app-only. If Microsoft enforces its documented permission later, the read is refused and EIG-AG001 to AG003 report those agents as `NotAssessable`, never as `Pass`.
- **Beta.** EIG-AG004 needs beta because the agent conditions in Conditional Access exist only there; EIG-AG005 depends on a beta, preview API. Beta APIs can change without notice.
- **Custom security attribute filters** aren't evaluated (EIG-AG004).
- **Point in time.** The evidence describes the tenant when the script ran.
