#Requires -Version 7.0
# Regression harness for Agent-Identity/Scripts/Get-EIGAgentEvidence.ps1 (EIG-AG001 to EIG-AG005).
#
# Self-contained: extracts the shipped functions and constants via the AST and replaces
# Invoke-MgGraphRequest with a URI-routed fake, so it needs no tenant and no network. The baseline
# tenant has the shapes the demo tenant returned on 2026-12-09 (Phase A probe): v1.0 sponsor objects
# without accountEnabled, 3 agent identities, 1 blueprint, 3 blueprint principals, no agent users,
# CA-COV011 (All) and CA-COV012 (All plus a custom security attribute filter) in beta, and two risky
# agents (one dismissed, one confirmed compromised).
#
# Prints PASS/FAIL per assertion and a closing 'passed: N   failed: M' line; exits 1 on any failure.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..' '..')).Path
$PackRoot = Join-Path $RepoRoot 'Frameworks' 'Entra-ID-Governance-Toolkit' 'Agent-Identity'
$src = Join-Path $PackRoot 'Scripts' 'Get-EIGAgentEvidence.ps1'
$schemaPath = Join-Path $PackRoot 'Schemas' 'EIG-AgentEvidence.schema.json'
$controlsPath = Join-Path $PackRoot 'CONTROLS.md'

$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($src, [ref]$null, [ref]$parseErrors)
if ($parseErrors.Count -gt 0) { throw "Parse errors in $src" }

# Constants: the top-level assignments the functions read.
foreach ($name in 'COLLECTOR_VERSION', 'SCHEMA_VERSION', 'REQUIRED_SCOPES') {
    $assign = $ast.EndBlock.Statements | Where-Object {
        $_ -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($_.Left)" -eq "`$$name" }
    if (-not $assign) { throw "missing `$$name" }
    . ([scriptblock]::Create($assign.Extent.Text))
}
# Every function the script defines.
$functions = $ast.FindAll({ param($x) $x -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)
foreach ($fn in $functions) { . ([scriptblock]::Create($fn.Extent.Text)) }

$pass = 0; $fail = 0
$script:labels = @{}
function Assert($label, $actual, $expected) {
    if ($script:labels.ContainsKey($label)) { throw "duplicate assertion label: $label" }
    $script:labels[$label] = $true
    $ok = ("$actual" -eq "$expected"); if ($ok) { $script:pass++ } else { $script:fail++ }
    "{0}  {1,-72} got={2,-16} want={3}" -f $(if ($ok) { 'PASS' } else { 'FAIL' }), $label, $actual, $expected
}

# Quiet console, no real sleeping.
function Write-Status { param($Message, $Level) }
$script:slept = @()
function Start-Sleep { param([int]$Seconds) $script:slept += $Seconds }

# ── Fake Graph ────────────────────────────────────────────────────────────────

$v1 = 'https://graph.microsoft.com/v1.0'
$beta = 'https://graph.microsoft.com/beta'
$U = @{
    Identities = "$v1/servicePrincipals/microsoft.graph.agentIdentity?`$select=id,displayName,accountEnabled"
    Blueprints = "$v1/applications/microsoft.graph.agentIdentityBlueprint?`$select=id,displayName"
    Principals = "$v1/servicePrincipals/microsoft.graph.agentIdentityBlueprintPrincipal?`$select=id,displayName"
    AgentUsers = "$v1/users/microsoft.graph.agentUser?`$select=id,displayName,accountEnabled"
    CA         = "$beta/identity/conditionalAccess/policies"
    Risky      = "$beta/identityProtection/riskyAgents"
}
function UIdSponsors($id) { "$v1/servicePrincipals/$id/microsoft.graph.agentIdentity/sponsors" }
function UBpSponsors($id) { "$v1/applications/$id/microsoft.graph.agentIdentityBlueprint/sponsors" }
function UAuSponsors($id) { "$v1/users/$id/sponsors" }
function UUser($id) { "$v1/users/$id`?`$select=id,displayName,accountEnabled" }
function UManager($id) { "$v1/users/$id/manager?`$select=id,displayName,accountEnabled" }
function UGroup($id) { "$v1/groups/$id`?`$select=id,displayName,groupTypes,securityEnabled,isAssignableToRole,membershipRule" }
function UGroupCount($id) { "$v1/groups/$id/members/`$count" }
function USp($id) { "$v1/servicePrincipals/$id`?`$select=id,accountEnabled" }

function ErrBody($code, $message) { [pscustomobject]@{ error = [pscustomobject]@{ code = $code; message = $message } } }
$E403 = ErrBody 'Authorization_RequestDenied' 'Insufficient privileges to complete the operation.'
$E404 = ErrBody 'Request_ResourceNotFound' "Resource 'x' does not exist or one of its queried reference-property objects are not present."
$EMgr404 = ErrBody 'Request_ResourceNotFound' "Resource 'manager' does not exist or one of its queried reference-property objects are not present."
$E429 = ErrBody 'TooManyRequests' 'Too many requests. Please try again later.'

function List($items, $next) {
    $o = [ordered]@{ '@odata.context' = 'https://graph.microsoft.com/v1.0/$metadata#directoryObjects'; value = @($items) }
    if ($next) { $o['@odata.nextLink'] = $next }
    [pscustomobject]$o
}
function SpUser($id, $name) { [pscustomobject]@{ '@odata.type' = '#microsoft.graph.user'; id = $id; displayName = $name } }
function SpGroup($id, $name) { [pscustomobject]@{ '@odata.type' = '#microsoft.graph.group'; id = $id; displayName = $name } }
function SpSp($id, $name) { [pscustomobject]@{ '@odata.type' = '#microsoft.graph.servicePrincipal'; id = $id; displayName = $name } }
function Agent($id, $name, $enabled = $true) { [pscustomobject]@{ id = $id; displayName = $name; accountEnabled = $enabled } }
function Policy($name, $state, $apps) {
    [pscustomobject]@{ id = [guid]::NewGuid().Guid; displayName = $name; state = $state
        conditions = [pscustomobject]@{ clientApplications = $apps } }
}
function Apps($include, $exclude, $filterRule) {
    $o = [ordered]@{ includeServicePrincipals = @(); includeAgentIdServicePrincipals = @($include); excludeServicePrincipals = @() }
    if ($null -ne $exclude) { $o.excludeAgentIdServicePrincipals = @($exclude) }
    if ($filterRule) { $o.agentIdServicePrincipalFilter = [pscustomobject]@{ mode = 'exclude'; rule = $filterRule } }
    [pscustomobject]$o
}
function Risky($id, $name, $level, $state, $detail) {
    [pscustomobject]@{ id = $id; agentDisplayName = $name; riskLevel = $level; riskState = $state; riskDetail = $detail
        riskLastUpdatedDateTime = '2026-12-09T19:40:12.0561234Z'; isDeleted = $false }
}

$script:routes = @{}
$script:calls = [System.Collections.Generic.List[object]]::new()
$script:unmocked = [System.Collections.Generic.List[string]]::new()

function Route($uri, $status, $body, $headers) {
    $script:routes[$uri] = [System.Collections.Generic.Queue[object]]::new()
    $script:routes[$uri].Enqueue(@{ Status = $status; Body = $body; Headers = $(if ($headers) { $headers } else { @{} }) })
}
function RouteSeq($uri, [object[]]$steps) {
    $q = [System.Collections.Generic.Queue[object]]::new()
    foreach ($s in $steps) { if (-not $s.ContainsKey('Headers')) { $s.Headers = @{} }; $q.Enqueue($s) }
    $script:routes[$uri] = $q
}

function Invoke-MgGraphRequest {
    param($Method, $Uri, $OutputType, [switch]$SkipHttpErrorCheck, $StatusCodeVariable, $ResponseHeadersVariable, $Headers)
    $script:calls.Add([pscustomobject]@{ Method = $Method; Uri = $Uri; Headers = $Headers })
    if ($script:routes.ContainsKey($Uri)) {
        $q = $script:routes[$Uri]
        $step = if ($q.Count -gt 1) { $q.Dequeue() } else { $q.Peek() }
    }
    else {
        $script:unmocked.Add($Uri)
        $step = @{ Status = 404; Body = $E404; Headers = @{} }
    }
    Set-Variable -Name $StatusCodeVariable -Value $step.Status -Scope 1
    Set-Variable -Name $ResponseHeadersVariable -Value $step.Headers -Scope 1
    return $step.Body
}

# Demo-shaped baseline. ai3 is the confirmed-compromised agent; u1 is the only sponsor, with no manager.
function Set-DemoTenant {
    $script:routes = @{}
    Route $U.Identities 200 (List @((Agent 'ai1' 'IR Triage Coordinator (Microsoft Copilot Studio)'),
            (Agent 'ai2' 'Data Security & Purview Advisor (Microsoft Copilot Studio)'),
            (Agent 'ai3' 'CA Drift Sentinel Identity')))
    Route $U.Blueprints 200 (List @([pscustomobject]@{ id = 'bp1'; displayName = 'CA Drift Sentinel Blueprint' }))
    Route $U.Principals 200 (List @([pscustomobject]@{ id = 'bpp1'; displayName = 'CA Drift Sentinel Blueprint' },
            [pscustomobject]@{ id = 'bpp2'; displayName = 'Azure SRE Agent Id Application' },
            [pscustomobject]@{ id = 'bpp3'; displayName = 'Microsoft Copilot Studio agent identity blueprint' }))
    Route $U.AgentUsers 200 (List @())
    foreach ($id in 'ai1', 'ai2', 'ai3') { Route (UIdSponsors $id) 200 (List @(SpUser 'u1' 'CHC Demo User')) }
    Route (UBpSponsors 'bp1') 200 (List @(SpUser 'u1' 'CHC Demo User'))
    Route (UUser 'u1') 200 ([pscustomobject]@{ id = 'u1'; displayName = 'CHC Demo User'; accountEnabled = $true })
    Route (UManager 'u1') 404 $EMgr404
    $none = $null
    Route $U.CA 200 (List @(
            (Policy 'CA-COV001-AllUsers-BlockLegacyAuth' 'enabled' $none),
            (Policy 'CA-COV011-Agents-BlockMediumAndHighRisk' 'enabled' (Apps 'All' $null $null)),
            (Policy 'CA-COV012-Agents-AllowOnlyApprovedAgents' 'enabled' (Apps 'All' $null 'CustomSecurityAttribute.AgentIdAttributes_AgentIdApprovedForUse -eq "yes"')),
            (Policy 'CA-SIG007-Internal-TokenProtection' 'disabled' $none),
            (Policy 'CA-SIG011-Internal-BlockO365FromElevatedInsiderRisk' 'enabledForReportingButNotEnforced' $none)))
    Route $U.Risky 200 (List @((Risky 'ra1' 'CA Drift Sentinel Agent' 'none' 'dismissed' 'adminDismissedRiskForAgent'),
            (Risky 'ai3' 'CA Drift Sentinel Identity' 'high' 'confirmedCompromised' 'adminConfirmedAgentCompromised')))
}

$AsOf = [datetime]::new(2026, 12, 10, 15, 0, 0, [DateTimeKind]::Utc)
function Run([scriptblock]$Setup, [object[]]$Exceptions = @(), [int]$MaxPages = 50) {
    Set-DemoTenant
    if ($Setup) { & $Setup }
    $script:calls.Clear(); $script:unmocked.Clear(); $script:slept = @()
    Invoke-EIGAssessment -TenantId '00000000-0000-0000-0000-000000000000' -TenantName 'Harness' -Exceptions $Exceptions -AsOf $AsOf -MaxPages $MaxPages
}
function Ctl($r, $id) { @($r.Controls | Where-Object { $_.ControlId -eq $id })[0] }
function Fnd($r, $id, $obj) {
    # A missing finding returns a placeholder, so an assertion fails cleanly instead of crashing the harness.
    $hit = @((Ctl $r $id).Findings | Where-Object { $_.ObjectId -eq $obj }) | Select-Object -First 1
    if ($null -ne $hit) { return $hit }
    [ordered]@{ ObjectId = $obj; Status = '(missing)'; Reason = '(missing)'; Evidence = [ordered]@{ Sponsors = @([ordered]@{}); Policies = @() }; Exception = $null }
}
function First($items) { @($items) | Select-Object -First 1 }
function P($o, $name) { $v = Get-EIGProp $o $name; if ($null -ne $v) { $v } }  # nothing, not $null, when missing, so pipelines stay empty
function St($r, $id, $obj) { (Fnd $r $id $obj).Status }
function Sum($r, $id) { $s = (Ctl $r $id).Summary; "P$($s.Pass) F$($s.Fail) E$($s.Exception) NA$($s.NotApplicable) NS$($s.NotAssessable)" }
function Exc($control, $obj, $review) { [pscustomobject]@{ ControlId = $control; ObjectId = $obj; Reason = 'Retiring'; Approver = 'Security lead'; ReviewDate = [datetime]::ParseExact($review, 'yyyy-MM-dd', $null) } }
function ToJson($r) { $r | ConvertTo-Json -Depth 20 }
function SchemaOk($json) { [bool]($json | Test-Json -SchemaFile $schemaPath -ErrorAction SilentlyContinue) }

# ── Contract: read-only, scopes, version ─────────────────────────────────────

$methods = @($ast.FindAll({ param($x) $x -is [System.Management.Automation.Language.HashtableAst] }, $true) |
        ForEach-Object { $_.KeyValuePairs } | Where-Object { "$($_.Item1)" -eq 'Method' } | ForEach-Object { "$($_.Item2)" -replace "[`"' ]", '' })
Assert 'script: every Graph request Method is GET' (($methods | Sort-Object -Unique) -join ',') 'GET'
$writes = @($ast.FindAll({ param($x) $x -is [System.Management.Automation.Language.CommandAst] -and
            $x.GetCommandName() -match '^(New|Update|Remove|Set)-Mg|^Invoke-MgGraphRequest$' }, $true) |
        Where-Object { "$_" -notmatch '^Invoke-MgGraphRequest @request$' })
Assert 'script: no other Graph command or write cmdlet' $writes.Count 0
$docScopes = @((Get-Content -LiteralPath $controlsPath) | Where-Object { $_ -match '^\| ([A-Za-z]+\.[A-Za-z.]+) \|' } | ForEach-Object { $Matches[1] })
Assert 'scopes: exactly the CONTROLS.md section 4 list' (($REQUIRED_SCOPES | Sort-Object) -join ',') (($docScopes | Sort-Object) -join ',')
Assert 'scopes: none is a write scope' @($REQUIRED_SCOPES | Where-Object { $_ -match 'Write' }).Count 0
Assert 'collector version constant' $COLLECTOR_VERSION '0.2.0-preview'

# ── Overall status rule ──────────────────────────────────────────────────────

function F($s) { [ordered]@{ Status = $s } }
Assert 'overall: Fail beats NotAssessable' (Get-EIGOverallStatus @((F 'Pass'), (F 'NotAssessable'), (F 'Fail'))) 'Fail'
Assert 'overall: NotAssessable beats Pass' (Get-EIGOverallStatus @((F 'Pass'), (F 'NotAssessable'), (F 'NotApplicable'))) 'NotAssessable'
Assert 'overall: Pass, Exception, NotApplicable -> Pass' (Get-EIGOverallStatus @((F 'Pass'), (F 'Exception'), (F 'NotApplicable'))) 'Pass'
Assert 'overall: no findings -> Pass' (Get-EIGOverallStatus @()) 'Pass'

# ── Scenario A: the demo tenant ──────────────────────────────────────────────

$r = Run
Assert 'demo: every request was a GET' (@($script:calls | Where-Object { $_.Method -ne 'GET' }).Count) 0
Assert 'demo: no unmocked request' $script:unmocked.Count 0
Assert 'demo: inventory counts' ("{0}/{1}/{2}/{3}/{4}" -f $r.Inventory.AgentIdentities, $r.Inventory.Blueprints, $r.Inventory.BlueprintPrincipals, $r.Inventory.AgentUsers, $r.Inventory.RiskyAgents) '3/1/3/0/2'
Assert 'demo: no errors' @($r.Errors).Count 0
Assert 'demo: AG001 Pass' (Ctl $r 'EIG-AG001').Status 'Pass'
Assert 'demo: AG001 summary' (Sum $r 'EIG-AG001') 'P4 F0 E0 NA3 NS0'
Assert 'demo: AG001 blueprint principal NotApplicable' (St $r 'EIG-AG001' 'bpp2') 'NotApplicable'
Assert 'demo: AG002 Pass, 4 agents' (Sum $r 'EIG-AG002') 'P4 F0 E0 NA0 NS0'
Assert 'demo: AG002 sponsor Enabled from the user read' ((P (@(P $((Fnd $r 'EIG-AG002' 'ai1')).Evidence 'Sponsors') + @($null, $null))[0] 'Enabled')) $true
Assert 'demo: AG003 Fail for every agent' (Sum $r 'EIG-AG003') 'P0 F4 E0 NA0 NS0'
Assert 'demo: AG003 reason names the missing manager' ((Fnd $r 'EIG-AG003' 'bp1').Reason -like "*'CHC Demo User' has no manager*") $true
Assert 'demo: AG004 Pass for 3 identities' (Sum $r 'EIG-AG004') 'P3 F0 E0 NA0 NS0'
Assert 'demo: AG004 evidence lists COV011 and COV012' ((@(P (Fnd $r 'EIG-AG004' 'ai1').Evidence 'Policies') | Where-Object { $_ } | ForEach-Object { "$($_.DisplayName.Substring(0,9)):$($_.Match)" }) -join ',') 'CA-COV011:IncludedAll,CA-COV012:Filter'
Assert 'demo: AG005 Fail' (Ctl $r 'EIG-AG005').Status 'Fail'
Assert 'demo: AG005 compromised and enabled -> Fail' (Fnd $r 'EIG-AG005' 'ai3').Reason 'Confirmed compromised but still enabled.'
Assert 'demo: AG005 dismissed -> Pass' (St $r 'EIG-AG005' 'ra1') 'Pass'
Assert 'demo: AG005 RiskLastUpdated normalised to UTC' (P (Fnd $r 'EIG-AG005' 'ai3').Evidence 'RiskLastUpdated') '2026-12-09T19:40:12Z'
Assert 'demo: user sponsor read once (cache)' @($script:calls | Where-Object { $_.Uri -eq (UUser 'u1') }).Count 1
Assert 'demo: CA read from beta' @($script:calls | Where-Object { $_.Uri -eq $U.CA }).Count 1
Assert 'demo: riskyAgents read from beta' @($script:calls | Where-Object { $_.Uri -eq $U.Risky }).Count 1
Assert 'demo: every other read is v1.0' @($script:calls | Where-Object { $_.Uri -notlike "$v1/*" -and $_.Uri -ne $U.CA -and $_.Uri -ne $U.Risky }).Count 0
Assert 'demo: DataSource Live and SchemaVersion' "$($r.DataSource) $($r.SchemaVersion)" 'Live 1.0'
$demoJson = ToJson $r
Assert 'schema: demo JSON validates' (SchemaOk $demoJson) $true
$bad = $demoJson | ConvertFrom-Json -AsHashtable; $bad.DataSource = 'Test'
Assert 'schema: a bad DataSource is rejected (validator works)' (SchemaOk ($bad | ConvertTo-Json -Depth 20)) $false

# ── EIG-AG001 ────────────────────────────────────────────────────────────────

$r = Run { Route (UIdSponsors 'ai2') 200 (List @()) }
Assert 'AG001: empty sponsor list -> Fail' (St $r 'EIG-AG001' 'ai2') 'Fail'
Assert 'AG001: Fail reason' (Fnd $r 'EIG-AG001' 'ai2').Reason 'No sponsor.'
Assert 'AG001: control Fail' (Ctl $r 'EIG-AG001').Status 'Fail'
Assert 'AG002: no sponsors -> NotApplicable' (St $r 'EIG-AG002' 'ai2') 'NotApplicable'
Assert 'AG003: no sponsors -> NotApplicable' (St $r 'EIG-AG003' 'ai2') 'NotApplicable'

$r = Run { Route (UBpSponsors 'bp1') 403 $E403 }
Assert 'AG001: sponsor read refused -> NotAssessable' (St $r 'EIG-AG001' 'bp1') 'NotAssessable'
Assert 'AG001: refused read -> control NotAssessable, not Pass' (Ctl $r 'EIG-AG001').Status 'NotAssessable'
Assert 'AG002: sponsor read refused -> NotAssessable' (St $r 'EIG-AG002' 'bp1') 'NotAssessable'
Assert 'AG003: sponsor read refused -> NotAssessable' (St $r 'EIG-AG003' 'bp1') 'NotAssessable'
$err = @($r.Errors | Where-Object { $_.Request -eq 'GET v1.0 /applications/bp1/microsoft.graph.agentIdentityBlueprint/sponsors' })
Assert 'errors: refused sponsor read recorded with 403' "$($err.Count) $(if ($err) { $err[0].StatusCode })" '1 403'
Assert 'errors: entry names AG001-AG003' ($(if ($err) { @($err[0].ControlIds) -join ',' })) 'EIG-AG001,EIG-AG002,EIG-AG003'

$r = Run { Route $U.Identities 403 $E403 }
Assert 'inventory refused: AG001 NotAssessable' (Ctl $r 'EIG-AG001').Status 'NotAssessable'
Assert 'inventory refused: AG004 NotAssessable (not Pass with 0)' (Ctl $r 'EIG-AG004').Status 'NotAssessable'
Assert 'inventory refused: placeholder finding' (St $r 'EIG-AG004' '(not read)') 'NotAssessable'
Assert 'inventory refused: AgentIdentities count 0 and error' "$($r.Inventory.AgentIdentities) $(@($r.Errors | Where-Object { $_.Request -like 'GET v1.0 /servicePrincipals/microsoft.graph.agentIdentity*' }).Count)" '0 1'
Assert 'schema: inventory-refused JSON validates' (SchemaOk (ToJson $r)) $true

$r = Run {
    Route $U.AgentUsers 200 (List @(Agent 'au1' 'Agent User One'))
    Route (UAuSponsors 'au1') 200 (List @((SpUser 'u9' 'Agent User Sponsor'), (SpGroup 'g9' 'Any Assigned SG')))
    Route (UUser 'u9') 200 ([pscustomobject]@{ id = 'u9'; displayName = 'Agent User Sponsor'; accountEnabled = $true })
    Route (UGroup 'g9') 200 ([pscustomobject]@{ id = 'g9'; displayName = 'Any Assigned SG'; groupTypes = @(); securityEnabled = $true; isAssignableToRole = $false; membershipRule = $null })
    Route (UGroupCount 'g9') 200 '2'
}
Assert 'AG001: agent user -> NotApplicable with count' "$(St $r 'EIG-AG001' 'au1') | $((Fnd $r 'EIG-AG001' 'au1').Reason)" 'NotApplicable | Sponsor not required for agent users; 2 sponsor(s).'
Assert 'AG002: agent user with assigned SG -> Pass (any group type)' (St $r 'EIG-AG002' 'au1') 'Pass'
Assert 'AG002: agent user group Supported is null' ((P (@(P $((Fnd $r 'EIG-AG002' 'au1')).Evidence 'Sponsors') + @($null, $null))[1] 'Supported')) ''
Assert 'AG003: agent users are not evaluated' @((Ctl $r 'EIG-AG003').Findings | Where-Object { $_.ObjectId -eq 'au1' }).Count 0
Assert 'AG001: agent user sponsors not read for managers' @($script:calls | Where-Object { $_.Uri -eq (UManager 'u9') }).Count 0
Assert 'demo+agent user: no unmocked request' $script:unmocked.Count 0

# ── EIG-AG002 ────────────────────────────────────────────────────────────────

$r = Run {
    Route (UIdSponsors 'ai1') 200 (List @(SpUser 'u2' 'Disabled Person'))
    Route (UUser 'u2') 200 ([pscustomobject]@{ id = 'u2'; displayName = 'Disabled Person'; accountEnabled = $false })
    Route (UIdSponsors 'ai2') 200 (List @(SpUser 'u3' 'Gone Person'))
    Route (UUser 'u3') 404 $E404
    Route (UIdSponsors 'ai3') 200 (List @(SpUser 'u4' 'Unreadable Person'))
    Route (UUser 'u4') 403 $E403
}
Assert 'AG002: disabled user -> Fail' "$(St $r 'EIG-AG002' 'ai1') | $((Fnd $r 'EIG-AG002' 'ai1').Reason)" "Fail | user 'Disabled Person' is disabled."
Assert 'AG002: deleted user (404) -> Fail' "$(St $r 'EIG-AG002' 'ai2') | $((Fnd $r 'EIG-AG002' 'ai2').Reason)" "Fail | user 'Gone Person' no longer exists."
Assert 'AG002: user read refused -> NotAssessable' (St $r 'EIG-AG002' 'ai3') 'NotAssessable'
Assert 'AG002: deleted user recorded as Enabled false' ((P (@(P $((Fnd $r 'EIG-AG002' 'ai2')).Evidence 'Sponsors') + @($null, $null))[0] 'Enabled')) $false
Assert 'AG003: disabled-only sponsor -> Fail, manager not read' "$(St $r 'EIG-AG003' 'ai1') $(@($script:calls | Where-Object { $_.Uri -eq (UManager 'u2') }).Count)" 'Fail 0'
Assert 'AG003: unreadable sponsor -> NotAssessable' (St $r 'EIG-AG003' 'ai3') 'NotAssessable'
Assert 'errors: refused user read recorded' @($r.Errors | Where-Object { $_.Request -eq 'GET v1.0 /users/u4?$select=id,displayName,accountEnabled' -and $_.StatusCode -eq 403 }).Count 1
Assert 'errors: deleted user is not an error' @($r.Errors | Where-Object { $_.Request -like '*/users/u3*' }).Count 0

function GroupRoutes($id, $name, $types, $security, $roleAssignable, $count) {
    Route (UGroup $id) 200 ([pscustomobject]@{ id = $id; displayName = $name; groupTypes = @($types); securityEnabled = $security; isAssignableToRole = $roleAssignable; membershipRule = $(if ($types -contains 'DynamicMembership') { 'user.department -eq "IT"' } else { $null }) })
    Route (UGroupCount $id) 200 $count
}
$r = Run {
    Route (UIdSponsors 'ai1') 200 (List @(SpGroup 'g1' 'M365 Owners'))
    GroupRoutes 'g1' 'M365 Owners' @('Unified') $false $false '4'
    Route (UIdSponsors 'ai2') 200 (List @(SpGroup 'g2' 'Assigned SG'))
    GroupRoutes 'g2' 'Assigned SG' @() $true $false '3'
    Route (UIdSponsors 'ai3') 200 (List @(SpGroup 'g3' 'Dynamic SG Empty'))
    GroupRoutes 'g3' 'Dynamic SG Empty' @('DynamicMembership') $true $false 0
    Route (UBpSponsors 'bp1') 200 (List @(SpGroup 'g4' 'Role Assignable M365'))
    GroupRoutes 'g4' 'Role Assignable M365' @('Unified') $true $true '5'
}
Assert 'AG002: Microsoft 365 group with members -> Pass' (St $r 'EIG-AG002' 'ai1') 'Pass'
Assert 'AG002: M365 group kind and count recorded' "$((P (@(P $((Fnd $r 'EIG-AG002' 'ai1')).Evidence 'Sponsors') + @($null, $null))[0] 'GroupKind')) $((P (@(P $((Fnd $r 'EIG-AG002' 'ai1')).Evidence 'Sponsors') + @($null, $null))[0] 'MemberCount'))" 'Microsoft365 4'
Assert 'AG002: assigned security group -> Fail' "$(St $r 'EIG-AG002' 'ai2') | $((Fnd $r 'EIG-AG002' 'ai2').Reason)" "Fail | group 'Assigned SG' is a AssignedSecurity group, which isn't a supported sponsor type."
Assert 'AG002: empty dynamic group (numeric count) -> Fail' "$(St $r 'EIG-AG002' 'ai3') | $((Fnd $r 'EIG-AG002' 'ai3').Reason)" "Fail | group 'Dynamic SG Empty' has no members."
Assert 'AG002: role-assignable group -> Fail' "$(St $r 'EIG-AG002' 'bp1') $((P (@(P $((Fnd $r 'EIG-AG002' 'bp1')).Evidence 'Sponsors') + @($null, $null))[0] 'GroupKind'))" 'Fail RoleAssignable'
Assert 'AG002: member count read with ConsistencyLevel eventual' (P (P (First ($script:calls | Where-Object { $_.Uri -eq (UGroupCount 'g1') })) 'Headers') 'ConsistencyLevel') 'eventual'
Assert 'AG003: active supported group -> Pass' "$(St $r 'EIG-AG003' 'ai1') | $((Fnd $r 'EIG-AG003' 'ai1').Reason)" "Pass | Active group sponsor 'M365 Owners'."
Assert 'AG003: unsupported group only -> Fail' (St $r 'EIG-AG003' 'ai2') 'Fail'

$r = Run {
    Route (UIdSponsors 'ai1') 200 (List @(SpSp 'sp1' 'Some App'))
    Route (UIdSponsors 'ai2') 200 (List @(SpGroup 'g5' 'Count Refused'))
    GroupRoutes 'g5' 'Count Refused' @('Unified') $false $false '1'
    Route (UGroupCount 'g5') 403 $E403
    Route (UIdSponsors 'ai3') 200 (List @(SpGroup 'g6' 'Deleted Group'))
    Route (UGroup 'g6') 404 $E404
}
Assert 'AG002: service principal sponsor -> Fail' "$(St $r 'EIG-AG002' 'ai1') $((P (@(P $((Fnd $r 'EIG-AG002' 'ai1')).Evidence 'Sponsors') + @($null, $null))[0] 'Type'))" 'Fail servicePrincipal'
Assert 'AG002: member count refused -> NotAssessable' (St $r 'EIG-AG002' 'ai2') 'NotAssessable'
Assert 'AG002: deleted group -> Fail' "$(St $r 'EIG-AG002' 'ai3') | $((Fnd $r 'EIG-AG002' 'ai3').Reason)" "Fail | group 'Deleted Group' no longer exists."
Assert 'schema: AG002 failure JSON validates' (SchemaOk (ToJson $r)) $true

$r = Run {
    Route (UIdSponsors 'ai1') 200 (List @((SpUser 'u1' 'CHC Demo User'), (SpUser 'u2' 'Disabled Person')))
    Route (UUser 'u2') 200 ([pscustomobject]@{ id = 'u2'; displayName = 'Disabled Person'; accountEnabled = $false })
}
Assert 'AG002: one bad sponsor among good -> Fail' (St $r 'EIG-AG002' 'ai1') 'Fail'
Assert 'AG003: one active of two -> not the 2-sponsor path' (St $r 'EIG-AG003' 'ai1') 'Fail'

$r = Run {
    Route (UIdSponsors 'ai1') 200 (List @((SpUser 'u2' 'Disabled Person'), (SpUser 'u4' 'Unreadable Person')))
    Route (UUser 'u2') 200 ([pscustomobject]@{ id = 'u2'; displayName = 'Disabled Person'; accountEnabled = $false })
    Route (UUser 'u4') 403 $E403
}
Assert 'AG002: a failing sponsor beats an unreadable one -> Fail' (St $r 'EIG-AG002' 'ai1') 'Fail'

# ── EIG-AG003 ────────────────────────────────────────────────────────────────

$r = Run {
    Route (UIdSponsors 'ai1') 200 (List @((SpUser 'u1' 'CHC Demo User'), (SpUser 'u5' 'Second Sponsor')))
    Route (UUser 'u5') 200 ([pscustomobject]@{ id = 'u5'; displayName = 'Second Sponsor'; accountEnabled = $true })
    Route (UManager 'u5') 404 $EMgr404
    Route (UIdSponsors 'ai2') 200 (List @(SpUser 'u6' 'Managed Sponsor'))
    Route (UUser 'u6') 200 ([pscustomobject]@{ id = 'u6'; displayName = 'Managed Sponsor'; accountEnabled = $true })
    Route (UManager 'u6') 200 ([pscustomobject]@{ '@odata.type' = '#microsoft.graph.user'; id = 'm1'; displayName = 'Manager One'; accountEnabled = $true })
    Route (UIdSponsors 'ai3') 200 (List @(SpUser 'u7' 'Sponsor With Disabled Manager'))
    Route (UUser 'u7') 200 ([pscustomobject]@{ id = 'u7'; displayName = 'Sponsor With Disabled Manager'; accountEnabled = $true })
    Route (UManager 'u7') 200 ([pscustomobject]@{ '@odata.type' = '#microsoft.graph.user'; id = 'm2'; displayName = 'Manager Two'; accountEnabled = $false })
    Route (UBpSponsors 'bp1') 200 (List @(SpUser 'u8' 'Manager Unreadable'))
    Route (UUser 'u8') 200 ([pscustomobject]@{ id = 'u8'; displayName = 'Manager Unreadable'; accountEnabled = $true })
    Route (UManager 'u8') 403 $E403
}
Assert 'AG003: two active sponsors -> Pass' "$(St $r 'EIG-AG003' 'ai1') | $((Fnd $r 'EIG-AG003' 'ai1').Reason)" 'Pass | 2 active sponsors.'
Assert 'AG003: sponsor with enabled manager -> Pass' (St $r 'EIG-AG003' 'ai2') 'Pass'
Assert 'AG003: manager state in evidence' (P (First (P (Fnd $r 'EIG-AG003' 'ai2').Evidence 'Sponsors')) 'ManagerEnabled') $true
Assert 'AG003: disabled manager -> Fail' "$(St $r 'EIG-AG003' 'ai3') | $((Fnd $r 'EIG-AG003' 'ai3').Reason)" "Fail | Single active sponsor 'Sponsor With Disabled Manager' has a disabled manager."
Assert 'AG003: manager read refused -> NotAssessable' (St $r 'EIG-AG003' 'bp1') 'NotAssessable'
Assert 'AG003: control Fail beats NotAssessable' (Ctl $r 'EIG-AG003').Status 'Fail'
Assert 'errors: refused manager read names AG003 only' (@($r.Errors | Where-Object { $_.Request -like '*/users/u8/manager*' } | ForEach-Object { $_.ControlIds -join ',' }) -join ';') 'EIG-AG003'

$r = Run {
    Route (UManager 'u1') 200 ([pscustomobject]@{ '@odata.type' = '#microsoft.graph.user'; id = 'm3'; displayName = 'Manager Three' })
    Route (UUser 'm3') 200 ([pscustomobject]@{ id = 'm3'; displayName = 'Manager Three'; accountEnabled = $true })
}
Assert 'AG003: manager without accountEnabled is read separately -> Pass' (Sum $r 'EIG-AG003') 'P4 F0 E0 NA0 NS0'
Assert 'AG003: manager read once per sponsor (cache)' @($script:calls | Where-Object { $_.Uri -eq (UManager 'u1') }).Count 1

# ── EIG-AG004 ────────────────────────────────────────────────────────────────

$r = Run {
    Route $U.CA 200 (List @(
            (Policy 'P-ById' 'enabled' (Apps 'ai1' $null $null)),
            (Policy 'P-All-ExclAi1Ai2' 'enabled' (Apps 'All' @('ai1', 'ai2') $null)),
            (Policy 'P-ReportOnly-Ai3' 'enabledForReportingButNotEnforced' (Apps 'ai3' $null $null)),
            (Policy 'P-Disabled-All' 'disabled' (Apps 'All' $null $null))))
}
Assert 'AG004: included by ID -> Pass' (St $r 'EIG-AG004' 'ai1') 'Pass'
Assert 'AG004: included by ID match recorded' (P (First ((P (Fnd $r 'EIG-AG004' 'ai1').Evidence 'Policies') | Where-Object { $_.DisplayName -eq 'P-ById' })) 'Match') 'IncludedById'
Assert 'AG004: excluded from every enabled policy -> Fail' "$(St $r 'EIG-AG004' 'ai2') | $((Fnd $r 'EIG-AG004' 'ai2').Reason)" 'Fail | Excluded from every enabled policy that targets agent identities.'
Assert 'AG004: ai3 covered by All (excl. ai1, ai2) -> Pass' (St $r 'EIG-AG004' 'ai3') 'Pass'
Assert 'AG004: report-only listed in evidence' (@((P (Fnd $r 'EIG-AG004' 'ai3').Evidence 'Policies') | Where-Object { $_.State -eq 'enabledForReportingButNotEnforced' }).Count) 1
Assert 'AG004: disabled policy not listed' (@((P (Fnd $r 'EIG-AG004' 'ai1').Evidence 'Policies') | Where-Object { $_.DisplayName -eq 'P-Disabled-All' }).Count) 0

$r = Run {
    Route $U.CA 200 (List @(
            (Policy 'P-ReportOnly-All' 'enabledForReportingButNotEnforced' (Apps 'All' $null $null)),
            (Policy 'P-Filter-Ai1' 'enabled' (Apps 'ai1' $null 'CustomSecurityAttribute.X -eq "y"'))))
}
Assert 'AG004: report-only only -> Fail, not coverage' (St $r 'EIG-AG004' 'ai2') 'Fail'
Assert 'AG004: Fail reason lists the report-only policy' ((Fnd $r 'EIG-AG004' 'ai2').Reason) 'No enabled Conditional Access policy includes this agent. Report-only policies listed but not counted: P-ReportOnly-All.'
Assert 'AG004: filter-only coverage -> NotAssessable' (St $r 'EIG-AG004' 'ai1') 'NotAssessable'
Assert 'AG004: control Fail' (Ctl $r 'EIG-AG004').Status 'Fail'

$r = Run { Route $U.CA 200 (List @((Policy 'P-Filter-All' 'enabled' (Apps 'All' $null 'CustomSecurityAttribute.X -eq "y"')))) }
Assert 'AG004: filter-only for all -> control NotAssessable' "$((Ctl $r 'EIG-AG004').Status) $(Sum $r 'EIG-AG004')" 'NotAssessable P0 F0 E0 NA0 NS3'

$r = Run { Route $U.CA 403 $E403 }
Assert 'AG004: CA read refused -> NotAssessable' "$((Ctl $r 'EIG-AG004').Status) $(Sum $r 'EIG-AG004')" 'NotAssessable P0 F0 E0 NA0 NS3'
Assert 'errors: refused CA read recorded against AG004' (@($r.Errors | Where-Object { $_.Request -eq 'GET beta /identity/conditionalAccess/policies' } | ForEach-Object { "$($_.StatusCode) $($_.ControlIds -join ',')" }) -join ';') '403 EIG-AG004'

$r = Run { Route $U.CA 200 (List @((Policy 'CA-COV001-AllUsers-BlockLegacyAuth' 'enabled' $null))) }
Assert 'AG004: no agent policy at all -> Fail' "$(St $r 'EIG-AG004' 'ai1') | $((Fnd $r 'EIG-AG004' 'ai1').Reason)" 'Fail | No enabled Conditional Access policy includes this agent.'

# ── EIG-AG005 ────────────────────────────────────────────────────────────────

$r = Run {
    Route $U.Identities 200 (List @((Agent 'ai1' 'One'), (Agent 'ai2' 'Two'), (Agent 'ai3' 'Three' $false)))
    Route $U.Risky 200 (List @(
            (Risky 'ai1' 'One' 'medium' 'atRisk' 'none'),
            (Risky 'ai3' 'Three' 'high' 'confirmedCompromised' 'adminConfirmedAgentCompromised'),
            (Risky 'r4' 'Remediated' 'none' 'remediated' 'adminRemediated'),
            (Risky 'r5' 'Safe' 'none' 'confirmedSafe' 'adminConfirmedAgentSafe'),
            (Risky 'gone' 'Deleted Agent' 'high' 'confirmedCompromised' 'adminConfirmedAgentCompromised'),
            (Risky 'ext' 'Outside Inventory' 'high' 'confirmedCompromised' 'adminConfirmedAgentCompromised'),
            (Risky 'r7' 'Odd' 'low' 'unknownFutureValue' 'none')))
    Route (USp 'gone') 404 $E404
    Route (USp 'ext') 200 ([pscustomobject]@{ id = 'ext'; accountEnabled = $false })
}
Assert 'AG005: atRisk -> Fail' "$(St $r 'EIG-AG005' 'ai1') | $((Fnd $r 'EIG-AG005' 'ai1').Reason)" 'Fail | At risk (medium) with no response.'
Assert 'AG005: compromised and disabled -> Pass' "$(St $r 'EIG-AG005' 'ai3') $((P (Fnd $r 'EIG-AG005' 'ai3').Evidence 'AgentEnabled'))" 'Pass False'
Assert 'AG005: remediated -> Pass' (St $r 'EIG-AG005' 'r4') 'Pass'
Assert 'AG005: confirmedSafe -> Pass' (St $r 'EIG-AG005' 'r5') 'Pass'
Assert 'AG005: compromised, agent deleted -> Pass' "$(St $r 'EIG-AG005' 'gone') | $((Fnd $r 'EIG-AG005' 'gone').Reason)" 'Pass | Confirmed compromised; the agent identity no longer exists.'
Assert 'AG005: compromised outside inventory read by ID -> Pass' "$(St $r 'EIG-AG005' 'ext') $(@($script:calls | Where-Object { $_.Uri -eq (USp 'ext') }).Count)" 'Pass 1'
Assert 'AG005: unknown risk state -> NotAssessable' (St $r 'EIG-AG005' 'r7') 'NotAssessable'
Assert 'AG005: inventory agent not re-read' @($script:calls | Where-Object { $_.Uri -eq (USp 'ai3') }).Count 0
Assert 'schema: AG005 mix validates' (SchemaOk (ToJson $r)) $true

$r = Run {
    Route $U.Risky 200 (List @((Risky 'ext' 'Outside' 'high' 'confirmedCompromised' 'adminConfirmedAgentCompromised')))
    Route (USp 'ext') 403 $E403
}
Assert 'AG005: compromised, enabled state refused -> NotAssessable' "$((Ctl $r 'EIG-AG005').Status) $(St $r 'EIG-AG005' 'ext')" 'NotAssessable NotAssessable'

$r = Run { Route $U.Risky 403 $E403 }
Assert 'AG005: riskyAgents refused -> NotAssessable' "$((Ctl $r 'EIG-AG005').Status) $(Sum $r 'EIG-AG005')" 'NotAssessable P0 F0 E0 NA0 NS1'
Assert 'AG005: refused -> Inventory.RiskyAgents null' ($null -eq $r.Inventory.RiskyAgents) $true
Assert 'errors: refused riskyAgents recorded' (@($r.Errors | Where-Object { $_.Request -eq 'GET beta /identityProtection/riskyAgents' } | ForEach-Object { "$($_.StatusCode) $($_.ControlIds -join ',')" }) -join ';') '403 EIG-AG005'
Assert 'schema: riskyAgents-refused JSON validates' (SchemaOk (ToJson $r)) $true

$r = Run { Route $U.Risky 200 (List @()) }
Assert 'AG005: no risky agents -> Pass with zero findings' "$((Ctl $r 'EIG-AG005').Status) $(@((Ctl $r 'EIG-AG005').Findings).Count)" 'Pass 0'

# ── Paging ───────────────────────────────────────────────────────────────────

$page2 = "$v1/servicePrincipals/microsoft.graph.agentIdentity?`$select=id,displayName,accountEnabled&`$skiptoken=P2"
$r = Run {
    Route $U.Identities 200 (List @((Agent 'ai1' 'One'), (Agent 'ai2' 'Two')) $page2)
    Route $page2 200 (List @(Agent 'ai3' 'Three'))
}
Assert 'paging: follows @odata.nextLink' $r.Inventory.AgentIdentities 3
Assert 'paging: page-2 agent evaluated' (St $r 'EIG-AG004' 'ai3') 'Pass'
$r = Run -MaxPages 1 -Setup {
    Route $U.Identities 200 (List @((Agent 'ai1' 'One'), (Agent 'ai2' 'Two')) $page2)
    Route $page2 200 (List @(Agent 'ai3' 'Three'))
}
Assert 'paging: ceiling fails the read (no silent truncation)' "$($r.Inventory.AgentIdentities) $((Ctl $r 'EIG-AG004').Status)" '0 NotAssessable'
Assert 'paging: ceiling recorded in Errors' (@($r.Errors | Where-Object { $_.Message -like 'Paging ceiling of 1 pages*' }).Count) 1
$r = Run { Route $page2 403 $E403; Route $U.Identities 200 (List @((Agent 'ai1' 'One')) $page2) }
Assert 'paging: refused page 2 fails the whole read' "$($r.Inventory.AgentIdentities) $((Ctl $r 'EIG-AG001').Status)" '0 NotAssessable'

# ── Throttling ───────────────────────────────────────────────────────────────

$r = Run { RouteSeq $U.CA @(@{ Status = 429; Body = $E429; Headers = @{ 'Retry-After' = @('7') } }, @{ Status = 200; Body = (List @((Policy 'P' 'enabled' (Apps 'All' $null $null)))) }) }
Assert '429: retried once after Retry-After' "$(@($script:calls | Where-Object { $_.Uri -eq $U.CA }).Count) $($script:slept -join ',')" '2 7'
Assert '429: then succeeds' (Ctl $r 'EIG-AG004').Status 'Pass'
$r = Run { RouteSeq $U.Risky @(@{ Status = 429; Body = $E429; Headers = @{ 'Retry-After' = @('3') } }, @{ Status = 429; Body = $E429; Headers = @{ 'Retry-After' = @('3') } }, @{ Status = 200; Body = (List @()) }) }
Assert '429 twice: only one retry' @($script:calls | Where-Object { $_.Uri -eq $U.Risky }).Count 2
Assert '429 twice: NotAssessable, not Pass' (Ctl $r 'EIG-AG005').Status 'NotAssessable'
Assert '429 twice: error code 429' (P (First ($r.Errors | Where-Object { $_.Request -like '*riskyAgents' })) 'StatusCode') 429
Assert 'retry delay: no header -> 2s' (Get-EIGRetryDelay -Headers @{}) 2
Assert 'retry delay: capped at 60s' (Get-EIGRetryDelay -Headers @{ 'Retry-After' = '9999' }) 60
$r = Run { RouteSeq $U.CA @(@{ Status = 403; Body = $E403 }, @{ Status = 200; Body = (List @()) }) }
Assert '403: not retried' @($script:calls | Where-Object { $_.Uri -eq $U.CA }).Count 1

# ── Exceptions ───────────────────────────────────────────────────────────────

$r = Run -Setup { Route (UIdSponsors 'ai2') 200 (List @()) } -Exceptions @(Exc 'EIG-AG001' 'ai2' '2027-01-31')
Assert 'exception: valid -> Exception' (St $r 'EIG-AG001' 'ai2') 'Exception'
Assert 'exception: control Pass when only exceptions remain' "$((Ctl $r 'EIG-AG001').Status) $(Sum $r 'EIG-AG001')" 'Pass P3 F0 E1 NA3 NS0'
Assert 'exception: details carried' "$((P (Fnd $r 'EIG-AG001' 'ai2').Exception 'Approver')) $((P (Fnd $r 'EIG-AG001' 'ai2').Exception 'ReviewDate'))" 'Security lead 2027-01-31'
Assert 'schema: exception JSON validates' (SchemaOk (ToJson $r)) $true
$r = Run -Setup { Route (UIdSponsors 'ai2') 200 (List @()) } -Exceptions @(Exc 'EIG-AG001' 'ai2' '2026-12-09')
Assert 'exception: expired -> Fail' (St $r 'EIG-AG001' 'ai2') 'Fail'
Assert 'exception: expired reason' (Fnd $r 'EIG-AG001' 'ai2').Reason 'Exception expired (review date 2026-12-09). No sponsor.'
Assert 'exception: expired leaves Exception null' ($null -eq (Fnd $r 'EIG-AG001' 'ai2').Exception) $true
$r = Run -Setup { Route (UIdSponsors 'ai2') 200 (List @()) } -Exceptions @(Exc 'EIG-AG001' 'ai2' '2026-12-10')
Assert 'exception: review date today still valid' (St $r 'EIG-AG001' 'ai2') 'Exception'
$r = Run -Exceptions @((Exc 'EIG-AG001' 'ai1' '2027-01-31'), (Exc 'EIG-AG002' 'ai3' '2027-01-31'))
Assert 'exception: ignored on a Pass finding' (St $r 'EIG-AG001' 'ai1') 'Pass'
Assert 'exception: other control does not apply' (St $r 'EIG-AG003' 'ai3') 'Fail'
$r = Run -Exceptions @(Exc 'EIG-AG005' 'ai3' '2027-01-31')
Assert 'exception: AG005 compromised-enabled -> Exception' "$(St $r 'EIG-AG005' 'ai3') $((Ctl $r 'EIG-AG005').Status)" 'Exception Pass'

$tmp = Join-Path ([IO.Path]::GetTempPath()) ("eig-harness-" + [guid]::NewGuid().Guid)
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    $good = Join-Path $tmp 'good.json'
    '{ "Exceptions": [ { "ControlId": "EIG-AG003", "ObjectId": "bp1", "Reason": "Owner of record", "Approver": "CISO", "ReviewDate": "2027-03-31" } ] }' | Set-Content $good
    $loaded = try { $list = Import-EIGExceptionList -Path $good; $one = First $list; "$($list.Count) $(P $one 'ControlId') $(if ($one) { $one.ReviewDate.ToString('yyyy-MM-dd') })" } catch { 'threw' }
    Assert 'exceptions file: object form loads' $loaded '1 EIG-AG003 2027-03-31'
    $arr = Join-Path $tmp 'array.json'
    '[ { "ControlId": "EIG-AG001", "ObjectId": "a", "Reason": "r", "Approver": "p", "ReviewDate": "2027-01-01" }, { "ControlId": "EIG-AG002", "ObjectId": "b", "Reason": "r", "Approver": "p", "ReviewDate": "2027-01-02" } ]' | Set-Content $arr
    Assert 'exceptions file: array form loads' $(try { (Import-EIGExceptionList -Path $arr).Count } catch { 'threw' }) 2
    function Throws($json) { $p = Join-Path $tmp 'bad.json'; $json | Set-Content $p; try { Import-EIGExceptionList -Path $p | Out-Null; 'no throw' } catch { 'threw' } }
    Assert 'exceptions file: empty Approver throws' (Throws '[ { "ControlId": "EIG-AG001", "ObjectId": "a", "Reason": "r", "Approver": "", "ReviewDate": "2027-01-01" } ]') 'threw'
    Assert 'exceptions file: bad date throws' (Throws '[ { "ControlId": "EIG-AG001", "ObjectId": "a", "Reason": "r", "Approver": "p", "ReviewDate": "31/01/2027" } ]') 'threw'
    Assert 'exceptions file: unknown control throws' (Throws '[ { "ControlId": "EIG-AG009", "ObjectId": "a", "Reason": "r", "Approver": "p", "ReviewDate": "2027-01-01" } ]') 'threw'
    Assert 'exceptions file: none -> empty list' $(try { (Import-EIGExceptionList -Path '').Count } catch { 'threw' }) 0
}
finally { Remove-Item -LiteralPath $tmp -Recurse -Force }

# ── Markdown matches JSON ────────────────────────────────────────────────────

function Test-ReportMatchesJson($label, $result) {
    $json = ToJson $result
    $parsed = $json | ConvertFrom-Json
    $md = ConvertTo-EIGMarkdown -Result $parsed
    $lines = $md -split "`r?`n"
    $mismatch = 0
    foreach ($c in $parsed.Controls) {
        $row = @($lines | Where-Object { $_ -like "| $($c.ControlId): *" })
        if ($row.Count -ne 1) { $mismatch++; continue }
        $cells = @($row[0].Trim('|').Split('|') | ForEach-Object { $_.Trim() })
        $want = @((Get-EIGStatusWord $c.Status), $c.Summary.Pass, $c.Summary.Fail, $c.Summary.Exception, $c.Summary.NotAssessable)
        if (($cells[1..5] -join ',') -ne ($want -join ',')) { $mismatch++ }
    }
    Assert "md=json: $label summary rows match" $mismatch 0 | Out-Host
    $actionWant = @($parsed.Controls | ForEach-Object { @($_.Findings) } | Where-Object { $_.Status -in 'Fail', 'NotAssessable' }).Count
    $actionSection = ($md -split '## Findings needing action')[1] -split '## Control detail' | Select-Object -First 1
    $actionGot = @(($actionSection -split "`r?`n") | Where-Object { $_ -match '^\| (agentIdentity|agentIdentityBlueprint|agentIdentityBlueprintPrincipal|agentUser|riskyAgent) \|' }).Count
    Assert "md=json: $label action rows = Fail+NotAssessable" "$actionGot" "$actionWant" | Out-Host
    $detailWant = @($parsed.Controls | ForEach-Object { @($_.Findings) }).Count
    $detailSection = ($md -split '## Control detail')[1] -split '## Errors and limits' | Select-Object -First 1
    $detailGot = @(($detailSection -split "`r?`n") | Where-Object { $_ -match '^\| (agentIdentity|agentIdentityBlueprint|agentIdentityBlueprintPrincipal|agentUser|riskyAgent) \|' }).Count
    Assert "md=json: $label detail rows = findings" "$detailGot" "$detailWant" | Out-Host
    $errSection = ($md -split '## Errors and limits')[1] -split '## Run details' | Select-Object -First 1
    $errGot = @(($errSection -split "`r?`n") | Where-Object { $_ -match '^\| GET ' }).Count
    Assert "md=json: $label error rows = Errors" "$errGot" "$(@($parsed.Errors).Count)" | Out-Host
    return $md
}
$md = Test-ReportMatchesJson 'demo' (Run)
Assert 'md: Live banner is the first line' (($md -split "`r?`n")[0]) '**Live tenant evidence, read-only, collected 2026-12-10T15:00:00Z from Harness (00000000-0000-0000-0000-000000000000).**'
Assert 'md: filter limit listed when a Filter match exists' ($md -like '*Custom security attribute filters*') $true
Assert 'md: AG003 links both Microsoft pages' (($md -like '*manage-agent-identities-admin*') -and ($md -like '*agent-sponsor-tasks*')) $true
Assert 'md: status words' (($md -like '*| Not applicable |*') -and ($md -notlike '*NotApplicable |*')) $true
$null = Test-ReportMatchesJson 'errors' (Run { Route $U.CA 403 $E403; Route $U.Risky 403 $E403; Route (UBpSponsors 'bp1') 403 $E403 })
$null = Test-ReportMatchesJson 'exceptions' (Run -Setup { Route (UIdSponsors 'ai2') 200 (List @()) } -Exceptions @(Exc 'EIG-AG001' 'ai2' '2027-01-31'))
$sample = (ToJson (Run)) | ConvertFrom-Json; $sample.DataSource = 'Sample'
$sampleLines = @((ConvertTo-EIGMarkdown -Result $sample).TrimEnd() -split "`r?`n")
Assert 'md: Sample banner first and last' "$($sampleLines[0] -eq $sampleLines[-1]) $($sampleLines[0])" 'True **SAMPLE DATA. Sanitized example output, not a tenant result.**'
$empty = Run { Route $U.Risky 200 (List @()) }
$emptyMd = ConvertTo-EIGMarkdown -Result ((ToJson $empty) | ConvertFrom-Json)
Assert 'md: zero-finding control says so' ($emptyMd -like '*No objects to evaluate. The control passes with zero findings.*') $true
Assert 'md: pipe in a name is escaped' (Format-EIGCell 'a|b') 'a\|b'

# ── Shipped sample (Examples/) ──────────────────────────────────

# The sample must be labelled Sample, valid against the schema, and its report must be exactly what
# the shipped generator produces from it (so the two can't drift apart).
$sampleJsonPath = Join-Path $PackRoot 'Examples' 'SAMPLE-EIGAgentEvidence.json'
$sampleMdPath = Join-Path $PackRoot 'Examples' 'SAMPLE-EIGAgentEvidence.md'
$sampleJson = Get-Content -LiteralPath $sampleJsonPath -Raw
$shipped = $sampleJson | ConvertFrom-Json
Assert 'sample: DataSource is Sample' $shipped.DataSource 'Sample'
Assert 'sample: tenant ID is the all-zero placeholder' $shipped.TenantId '00000000-0000-0000-0000-000000000000'
Assert 'sample: JSON validates against the schema' (SchemaOk $sampleJson) $true
$regenerated = ConvertTo-EIGMarkdown -Result $shipped
# Line endings depend on the platform and git's checkout settings, so compare with them normalised.
$nl = { param($t) $t -replace "`r`n", "`n" }
Assert 'sample: Markdown matches the generator' ((& $nl $regenerated) -ceq (& $nl (Get-Content -LiteralPath $sampleMdPath -Raw))) $true

"passed: $pass   failed: $fail"
if ($fail -gt 0) { exit 1 }
