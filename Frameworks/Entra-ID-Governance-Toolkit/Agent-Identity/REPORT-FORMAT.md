# Agent Identity Governance report format

`Get-EIGAgentEvidence.ps1` writes two files from one run: `EIGAgentEvidence-<yyyyMMdd-HHmmss>.json` ([schema](./Schemas/EIG-AgentEvidence.schema.json)) and `EIGAgentEvidence-<yyyyMMdd-HHmmss>.md`. The Markdown report is generated from the JSON object, so both describe the same findings. Every count, status and object in the report comes from the JSON; the report adds no finding of its own.

## Layout

The report has these sections, in this order.

### 1. Banner

The first line states the data source, so it can't be mistaken:

- `Live`: **"Live tenant evidence, read-only, collected {AssessmentDate} from {TenantName} ({TenantId})."**
- `Sample`: **"SAMPLE DATA. Sanitized example output, not a tenant result."** The banner repeats at the end of the report.

### 2. Summary table

| Column | From |
|---|---|
| Control | `Controls[].ControlId` and `Title` |
| Status | `Controls[].Status` |
| Pass / Fail / Exception / Not assessable | `Controls[].Summary` |
| Preview | "Yes" when `Controls[].Preview` is true |

Below it: the inventory counts (`Inventory`), and one line per entry in `PreviewDependencies`.

### 3. Findings needing action

Every finding with status `Fail` or `NotAssessable`, grouped by control. One row each: object type, display name, object ID, status, reason, response (the control's response from [CONTROLS.md](./CONTROLS.md)). This is the section an administrator works from.

### 4. Per-control detail

One subsection per control: its evidence question, then every finding (including `Pass`, `Exception` and `NotApplicable`) with its evidence:

- EIG-AG001 to AG003: each sponsor's type, name, enabled state, group kind and member count, support, and manager state.
- EIG-AG004: each matching policy, its state and match type (`IncludedAll`, `IncludedById`, `Excluded`, `Filter`).
- EIG-AG005: risk level, state, detail, last update, and whether the agent identity is enabled.

Exceptions show their reason, approver and review date.

### 5. Errors and limits

Every entry in `Errors` (request, status code, message, affected controls), then the known limits from CONTROLS.md section 5 that applied to this run.

### 6. Run details

Collector version, schema version, the Graph scopes used, and the exceptions file name if one was passed.

## Rules

- **Status words** are the JSON values, written as Pass, Fail, Exception, Not applicable and Not assessable.
- **Not assessable is never shown as passing.** A control whose findings are all `NotAssessable` shows Not assessable, not Pass.
- **Object names are tenant data.** A live report names agents, sponsors and policies. Treat it like any other directory export.
- **Dates** are UTC in ISO 8601.
