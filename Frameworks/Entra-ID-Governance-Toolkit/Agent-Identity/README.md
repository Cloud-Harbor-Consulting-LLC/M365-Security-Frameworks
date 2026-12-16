# Agent Identity Governance Delta Pack

> **Status: Preview (`eig-v0.2.0-preview`).** Read-only. Two of the five controls depend on beta Microsoft Graph APIs.

Five evidence controls for **Microsoft Entra Agent ID**, and a read-only script that collects the evidence. For each agent in a tenant, they answer:

- Is someone accountable for it?
- Will that accountability survive people leaving?
- Is it covered by Conditional Access?
- Has its risk been dealt with?

| Control | Question | Graph |
|---|---|---|
| **EIG-AG001** Every agent has a sponsor | Does every agent identity and blueprint have at least one sponsor? | v1.0 |
| **EIG-AG002** Every sponsor is active and supported | Is every sponsor an enabled user, or a non-empty group of a type Microsoft supports? | v1.0 |
| **EIG-AG003** Sponsorship has a succession path | If a sponsor leaves, will the agent still have one? | v1.0 |
| **EIG-AG004** Conditional Access covers agents | Is every agent identity covered by an enabled policy that targets agents? | **beta** |
| **EIG-AG005** Risky agents have a response | Has every agent flagged by ID Protection been dealt with? | **beta, preview** |

Each control's evidence question, source, pass and fail rules, exceptions and response are in [CONTROLS.md](./CONTROLS.md).

## What's here

| Path | What it is |
|---|---|
| [CONTROLS.md](./CONTROLS.md) | The five control contracts, statuses, permissions and known limits |
| [Scripts/Get-EIGAgentEvidence.ps1](./Scripts/Get-EIGAgentEvidence.ps1) | The read-only evidence script |
| [Schemas/EIG-AgentEvidence.schema.json](./Schemas/EIG-AgentEvidence.schema.json) | JSON Schema (2020-12) for the JSON output |
| [REPORT-FORMAT.md](./REPORT-FORMAT.md) | Layout of the Markdown administrator report |
| [Examples/](./Examples/) | A sanitized sample of both outputs, labelled as sample data |

## What it doesn't do

- **No changes to the tenant.** Every request is a GET. It doesn't assign sponsors, fix policies or disable agents; each failing finding names the response.
- **Not complete agent governance.** Technical owners and access-package expiration are planned for EIG v1.0.
- **Point in time.** The evidence describes the tenant when the script ran.

## Prerequisites

- PowerShell 7 or later, and the `Microsoft.Graph.Authentication` module.
- A tenant using Microsoft Entra Agent ID. ID Protection for agents (EIG-AG005) needs Microsoft Entra ID P2 during preview.
- These 8 read-only Microsoft Graph permissions:

  | Permission | Used for |
  |---|---|
  | AgentIdentity.Read.All | Agent identities and their sponsors |
  | AgentIdentityBlueprint.Read.All | Blueprints |
  | AgentIdentityBlueprintPrincipal.Read.All | Blueprint principals |
  | Application.Read.All | Blueprint sponsors |
  | User.Read.All | Agent users, user sponsors, managers |
  | GroupMember.Read.All | Group sponsors and member counts |
  | Policy.Read.All | Conditional Access policies |
  | IdentityRiskyAgent.Read.All | Risky agents |

  Microsoft's page for reading an agent identity's sponsors lists AgentIdentity.ReadWrite.All. AgentIdentity.Read.All was enough in testing on 2026-12-16, both delegated and app-only; see [CONTROLS.md section 5](./CONTROLS.md#5-known-limits).

- **Delegated runs:** EIG-AG005 also needs one of Global Reader, Security Reader, Security Operator or Security Administrator.

## Run it

**Delegated** (an administrator signs in):

```powershell
./Scripts/Get-EIGAgentEvidence.ps1 -TenantId 'contoso.onmicrosoft.com' -TenantName 'Contoso' -OutputPath ./evidence
```

**App-only** (unattended or scheduled runs):

1. Register a single-tenant app in Microsoft Entra ID.
2. Add a certificate to it. Keep the private key in the certificate store of the account that runs the script.
3. Add the 8 permissions above as Microsoft Graph **application** permissions, and grant admin consent. Grant nothing else.
4. Run:

   ```powershell
   ./Scripts/Get-EIGAgentEvidence.ps1 -TenantId 'contoso.onmicrosoft.com' -TenantName 'Contoso' -OutputPath ./evidence `
       -ClientId '<application (client) ID>' -CertificateThumbprint '<certificate thumbprint>'
   ```

**Other parameters:**

- `-ExceptionsPath`: an exceptions file (below).
- `-MaxPages`: the paging ceiling per collection, default 50. Reaching it makes that read fail rather than silently cut the inventory short.

## Output

Each run writes two files to `-OutputPath`:

- `EIGAgentEvidence-<yyyyMMdd-HHmmss>.json`, valid against the [schema](./Schemas/EIG-AgentEvidence.schema.json).
- `EIGAgentEvidence-<yyyyMMdd-HHmmss>.md`, the administrator report, generated from that JSON, so both show the same findings.

Each finding is `Pass`, `Fail`, `Exception`, `NotApplicable` or `NotAssessable`. A read Graph refuses becomes `NotAssessable` and an entry in `Errors`, never a pass. A control fails if any finding fails.

Live output names agents, sponsors and policies. Handle it like any other directory export.

**Sample:** [SAMPLE-EIGAgentEvidence.md](./Examples/SAMPLE-EIGAgentEvidence.md) and [.json](./Examples/SAMPLE-EIGAgentEvidence.json). They come from a real test-tenant run on 2026-12-16, with names, IDs and the tenant replaced. In that tenant every agent had a single sponsor with no manager, so EIG-AG003 fails.

## Exceptions file

An optional JSON file of accepted exceptions, passed with `-ExceptionsPath`. The script only reads it, and checks it before signing in. Use either a bare array of entries, or an object with an `Exceptions` array:

```json
{
  "Exceptions": [
    {
      "ControlId": "EIG-AG003",
      "ObjectId": "00000000-0000-0000-0000-000000000001",
      "Reason": "Single-sponsor pilot agent; owner-of-record decision CHG-1234.",
      "Approver": "Identity governance lead",
      "ReviewDate": "2027-03-31"
    }
  ]
}
```

- Every field is required. `ControlId` must be EIG-AG001 to EIG-AG005, and `ReviewDate` must be `yyyy-MM-dd`.
- Only a `Fail` finding can become an `Exception`.
- An entry is valid through its review date. After that, the finding is `Fail` again, and its reason says the exception expired.

## Tests

`Tests/Entra-ID-Governance-Toolkit/Get-EIGAgentEvidence.Harness.ps1` runs the script's functions against a simulated Microsoft Graph. It covers every status path of every control, refused reads, paging, throttling, exceptions, schema validity, and the Markdown report matching the JSON. It also checks that the sample is labelled as sample data and matches what the script would generate. Run all tests with `./Tests/Invoke-Tests.ps1` from the repository root.
