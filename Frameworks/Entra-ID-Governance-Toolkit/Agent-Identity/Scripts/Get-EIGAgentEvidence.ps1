#Requires -Version 7.0
#Requires -Modules Microsoft.Graph.Authentication
<#
.SYNOPSIS
    EIG Agent Identity Governance evidence collector (EIG-AG001 to EIG-AG005). Read-only.
.DESCRIPTION
    Reads Microsoft Entra Agent ID objects through Microsoft Graph and evaluates the five
    controls in ../CONTROLS.md:

      EIG-AG001  Every agent has a sponsor
      EIG-AG002  Every sponsor is active and supported
      EIG-AG003  Sponsorship has a succession path
      EIG-AG004  Conditional Access covers agents
      EIG-AG005  Risky agents have a response

    Every request is a GET. The script never writes to the tenant and never writes
    exceptions anywhere; the exceptions file is only read.

    API versions: v1.0 for agent inventory, sponsors, users, groups and managers. beta for
    Conditional Access (the agent conditions includeAgentIdServicePrincipals,
    excludeAgentIdServicePrincipals and agentIdServicePrincipalFilter exist only in beta) and
    for identityProtection/riskyAgents (beta, preview).

    A read that Graph refuses makes the affected findings NotAssessable and adds an entry to
    Errors. It is never counted as a pass.

    Writes two files to -OutputPath:
      EIGAgentEvidence-<yyyyMMdd-HHmmss>.json  (Schemas/EIG-AgentEvidence.schema.json)
      EIGAgentEvidence-<yyyyMMdd-HHmmss>.md    (generated from the JSON, see ../REPORT-FORMAT.md)
.PARAMETER TenantId
    Tenant ID (GUID) or verified domain to sign in to. The JSON records the tenant GUID from
    the Graph context.
.PARAMETER TenantName
    Optional display name for the report banner.
.PARAMETER OutputPath
    Folder for the JSON and Markdown files. Default: current directory.
.PARAMETER ExceptionsPath
    Optional JSON file of exceptions: an array (or an object with an Exceptions array) of
    { ControlId, ObjectId, Reason, Approver, ReviewDate (yyyy-MM-dd) }. An entry whose review
    date has passed is ignored and the finding stays Fail with "exception expired".
.PARAMETER ClientId
    Optional. Application (client) ID of an app registration, for an app-only (unattended)
    sign-in with -CertificateThumbprint. Grant the app only the 8 read application permissions
    listed in CONTROLS.md section 4; they are enough for every read (tested 2026-12-16).
    Without it, the script signs in delegated with the same 8 scopes.
.PARAMETER CertificateThumbprint
    Thumbprint of the app registration's certificate in the current user's certificate store.
    Required with -ClientId.
.PARAMETER MaxPages
    Paging ceiling per collection. Reaching it makes the read fail (NotAssessable) rather
    than silently truncate the inventory.
.EXAMPLE
    ./Get-EIGAgentEvidence.ps1 -TenantId 'contoso.onmicrosoft.com' -TenantName 'Contoso' -OutputPath ./out
.EXAMPLE
    ./Get-EIGAgentEvidence.ps1 -TenantId 'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx' -ExceptionsPath ./eig-exceptions.json
.NOTES
    Version:  0.2.0-preview
    Author:   Cloud Harbor Consulting LLC
    Requires: PowerShell 7+, Microsoft.Graph.Authentication module
    Scopes:   AgentIdentity.Read.All, AgentIdentityBlueprint.Read.All,
              AgentIdentityBlueprintPrincipal.Read.All, Application.Read.All, User.Read.All,
              GroupMember.Read.All, Policy.Read.All, IdentityRiskyAgent.Read.All
              (delegated, or the same names as application permissions for app-only)
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '',
    Justification = 'Interactive operator tool. Progress lines go to the host; the evidence goes to the JSON and Markdown files.')]
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$TenantId,
    [string]$TenantName = '',
    [string]$OutputPath = '.',
    [string]$ExceptionsPath = '',
    [string]$ClientId = '',
    [string]$CertificateThumbprint = '',
    [ValidateRange(1, 1000)][int]$MaxPages = 50
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$COLLECTOR_VERSION = '0.2.0-preview'
$SCHEMA_VERSION = '1.0'
$REQUIRED_SCOPES = @(
    'AgentIdentity.Read.All',
    'AgentIdentityBlueprint.Read.All',
    'AgentIdentityBlueprintPrincipal.Read.All',
    'Application.Read.All',
    'User.Read.All',
    'GroupMember.Read.All',
    'Policy.Read.All',
    'IdentityRiskyAgent.Read.All'
)

# ── Helper functions ──────────────────────────────────────────────────────────

function Write-Status {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Message,
        [ValidateSet('Info', 'OK', 'Warn', 'Skip')][string]$Level = 'Info'
    )
    $prefix = switch ($Level) {
        'Info' { '  ->' }
        'OK' { '  [ok]' }
        'Warn' { '  [!]' }
        'Skip' { '  [-]' }
    }
    Write-Host "$prefix $Message"
}

function Get-EIGControlCatalog {
    # Title, evidence question, response, API version and preview flag per control, as in
    # CONTROLS.md section 3. The Markdown report reads the response text from here.
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    [CmdletBinding()]
    param()
    [ordered]@{
        'EIG-AG001' = [ordered]@{ Title = 'Every agent has a sponsor'; ApiVersion = 'v1.0'; Preview = $false
            Question = 'Does every agent identity and agent identity blueprint have at least one sponsor?'
            Response = 'Assign a sponsor: a user or a supported group.' }
        'EIG-AG002' = [ordered]@{ Title = 'Every sponsor is active and supported'; ApiVersion = 'v1.0'; Preview = $false
            Question = 'Is every sponsor of an agent identity, blueprint or agent user an enabled user, or a non-empty group of a type Microsoft supports for that object?'
            Response = 'Replace the sponsor.' }
        'EIG-AG003' = [ordered]@{ Title = 'Sponsorship has a succession path'; ApiVersion = 'v1.0'; Preview = $false
            Question = 'If a sponsor leaves, will the agent still have an accountable sponsor?'
            Response = "Add a co-sponsor or a group sponsor, or set the sponsor's manager. Configure the Lifecycle Workflows sponsor tasks." }
        'EIG-AG004' = [ordered]@{ Title = 'Conditional Access covers agents'; ApiVersion = 'v1.0+beta'; Preview = $true
            Question = 'Is every agent identity covered by at least one enabled Conditional Access policy that targets agent identities?'
            Response = "Deploy and enforce the Conditional Access Baseline's agent policies, CA-COV011 and CA-COV012." }
        'EIG-AG005' = [ordered]@{ Title = 'Risky agents have a response'; ApiVersion = 'v1.0+beta'; Preview = $true
            Question = 'Has every agent that Microsoft Entra ID Protection flags as risky been dealt with?'
            Response = 'Investigate, then confirm compromised, confirm safe or dismiss; disable an agent confirmed compromised.' }
    }
}

function Initialize-EIGContext {
    # Run state: the Errors list and the per-object caches. Held at script scope so the
    # collection helpers can share it; Invoke-EIGAssessment calls this first.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Resets in-memory run state only.')]
    [CmdletBinding()]
    param([int]$MaxPages = 50)
    $script:EIG = @{
        Errors        = [System.Collections.Generic.List[object]]::new()
        UserCache     = @{}
        GroupCache    = @{}
        ManagerCache  = @{}
        MaxPages      = $MaxPages
    }
}

function Get-EIGProp {
    # Returns a property of a PSObject or dictionary, or $Default when it's missing.
    [CmdletBinding()]
    param([object]$Object, [string]$Name, [object]$Default = $null)
    if ($null -eq $Object) { return $Default }
    if ($Object -is [System.Collections.IDictionary]) {
        if ($Object.Contains($Name)) { return $Object[$Name] }
        return $Default
    }
    $p = $Object.PSObject.Properties[$Name]
    if ($null -eq $p) { return $Default }
    return $p.Value
}

function ConvertTo-EIGUtcString {
    # ISO 8601 UTC. Graph dates may arrive as strings or, after JSON parsing, as DateTime.
    [OutputType([string])]
    [CmdletBinding()]
    param([object]$Value)
    if ($null -eq $Value -or "$Value" -eq '') { return $null }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
    if ($Value -is [datetimeoffset]) { return $Value.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ') }
    $parsed = [datetimeoffset]::MinValue
    if ([datetimeoffset]::TryParse([string]$Value, [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$parsed)) {
        return $parsed.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ')
    }
    return [string]$Value
}

function Get-EIGRetryDelay {
    # Seconds to wait before the single retry of a throttled request: Retry-After when Graph
    # sends it, otherwise 2. Capped at 60 so a pathological header can't stall a run.
    [OutputType([int])]
    [CmdletBinding()]
    param([object]$Headers, [int]$CapSeconds = 60)
    $retryAfter = 0
    if ($null -ne $Headers) {
        $raw = $null
        try { if ($Headers.ContainsKey('Retry-After')) { $raw = @($Headers['Retry-After'])[0] } }
        catch { $raw = $null }
        if ($null -ne $raw) { [void][int]::TryParse([string]$raw, [ref]$retryAfter) }
    }
    if ($retryAfter -le 0) { $retryAfter = 2 }
    return [Math]::Max(1, [Math]::Min($retryAfter, $CapSeconds))
}

function Invoke-EIGGraphGet {
    # One Graph GET. Never throws for an HTTP error: returns @{ Ok; StatusCode; Body; Message }.
    # A 429 is retried once, after Retry-After. Every other failure is returned as is, so the
    # caller can mark the affected findings NotAssessable.
    [OutputType([hashtable])]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Uri,
        [hashtable]$Headers
    )
    $attempt = 0
    while ($true) {
        $statusCode = 0
        $responseHeaders = $null
        $request = @{
            Method                  = 'GET'
            Uri                     = $Uri
            OutputType              = 'PSObject'
            SkipHttpErrorCheck      = $true
            StatusCodeVariable      = 'statusCode'
            ResponseHeadersVariable = 'responseHeaders'
        }
        if ($Headers) { $request.Headers = $Headers }
        try {
            $body = Invoke-MgGraphRequest @request
        }
        catch {
            return @{ Ok = $false; StatusCode = 0; Body = $null; Message = "Request failed: $($_.Exception.Message)" }
        }
        if ($statusCode -ge 200 -and $statusCode -lt 300) {
            return @{ Ok = $true; StatusCode = [int]$statusCode; Body = $body; Message = '' }
        }
        if ($statusCode -eq 429 -and $attempt -lt 1) {
            $attempt++
            $wait = Get-EIGRetryDelay -Headers $responseHeaders
            Write-Status "Graph returned 429 (throttled). Waiting ${wait}s, then one retry." -Level Warn
            Start-Sleep -Seconds $wait
            continue
        }
        $message = ''
        $err = Get-EIGProp $body 'error'
        if ($null -ne $err) { $message = [string](Get-EIGProp $err 'message' '') }
        if (-not $message) { $message = "HTTP $statusCode" }
        if ($attempt -gt 0) { $message = "$message (after one retry)" }
        return @{ Ok = $false; StatusCode = [int]$statusCode; Body = $body; Message = $message }
    }
}

function Invoke-EIGGraphCollection {
    # Pages a Graph collection by @odata.nextLink. Returns @{ Ok; StatusCode; Items; Message }.
    # A failed page fails the whole read: a partial inventory would let unseen agents pass.
    # Reaching the paging ceiling also fails the read, for the same reason.
    [OutputType([hashtable])]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Uri,
        [int]$MaxPages = 0
    )
    if ($MaxPages -le 0) { $MaxPages = $script:EIG.MaxPages }
    $items = [System.Collections.Generic.List[object]]::new()
    $next = $Uri
    $page = 0
    while ($next) {
        if ($page -ge $MaxPages) {
            return @{ Ok = $false; StatusCode = 0; Items = @(); Message = "Paging ceiling of $MaxPages pages reached; the collection was not read completely." }
        }
        $r = Invoke-EIGGraphGet -Uri $next
        $page++
        if (-not $r.Ok) { return @{ Ok = $false; StatusCode = $r.StatusCode; Items = @(); Message = $r.Message } }
        $value = Get-EIGProp $r.Body 'value'
        if ($null -ne $value) { foreach ($v in @($value)) { $items.Add($v) } }
        $next = Get-EIGProp $r.Body '@odata.nextLink'
    }
    return @{ Ok = $true; StatusCode = 200; Items = $items.ToArray(); Message = '' }
}

function Add-EIGError {
    # Records a failed read once per request in the run's Errors list.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Request,
        [int]$StatusCode,
        [string]$Message,
        [string[]]$ControlIds
    )
    $existing = @($script:EIG.Errors | Where-Object { $_.Request -eq $Request })
    if ($existing.Count -gt 0) {
        foreach ($c in $ControlIds) { if ($existing[0].ControlIds -notcontains $c) { $existing[0].ControlIds += $c } }
        return
    }
    $script:EIG.Errors.Add([ordered]@{
            Request    = $Request
            StatusCode = $StatusCode
            Message    = $Message
            ControlIds = @($ControlIds)
        })
}

function Get-EIGRequestLabel {
    # "GET v1.0 /path" for the Errors list, from a full Graph URI.
    [OutputType([string])]
    [CmdletBinding()]
    param([string]$Uri)
    return 'GET ' + ($Uri -replace '^https://graph\.microsoft\.com/', '' -replace '^(v1\.0|beta)/', '$1 /')
}

function Import-EIGExceptionList {
    # Reads and validates the exceptions file. Throws on a malformed file, before any Graph call.
    [OutputType([object[]])]
    [CmdletBinding()]
    param([string]$Path)
    if (-not $Path) { return , @() }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "Exceptions file not found: $Path" }
    $raw = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json -NoEnumerate
    $entries = if ($raw -is [array]) { @($raw) } else { @(Get-EIGProp $raw 'Exceptions' @()) }
    $catalog = Get-EIGControlCatalog
    $list = [System.Collections.Generic.List[object]]::new()
    $i = 0
    foreach ($e in $entries) {
        $i++
        foreach ($field in 'ControlId', 'ObjectId', 'Reason', 'Approver', 'ReviewDate') {
            if ([string]::IsNullOrWhiteSpace([string](Get-EIGProp $e $field))) { throw "Exceptions file entry $i has no $field." }
        }
        $controlId = [string]$e.ControlId
        if (-not $catalog.Contains($controlId)) { throw "Exceptions file entry $i names an unknown control '$controlId'." }
        $reviewRaw = $e.ReviewDate
        $review = if ($reviewRaw -is [datetime]) { $reviewRaw.Date } else {
            $d = [datetime]::MinValue
            if (-not [datetime]::TryParseExact([string]$reviewRaw, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture,
                    [Globalization.DateTimeStyles]::None, [ref]$d)) { throw "Exceptions file entry $i has ReviewDate '$reviewRaw'; use yyyy-MM-dd." }
            $d
        }
        $list.Add([pscustomobject]@{
                ControlId  = $controlId
                ObjectId   = [string]$e.ObjectId
                Reason     = [string]$e.Reason
                Approver   = [string]$e.Approver
                ReviewDate = $review
            })
    }
    return , $list.ToArray()
}

function New-EIGFinding {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Builds an in-memory object and changes no system state.')]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ObjectType,
        [string]$ObjectId = '',
        [string]$DisplayName = '',
        [Parameter(Mandatory)][ValidateSet('Pass', 'Fail', 'Exception', 'NotApplicable', 'NotAssessable')][string]$Status,
        [Parameter(Mandatory)][string]$Reason,
        [System.Collections.IDictionary]$Evidence
    )
    if ($null -eq $Evidence) { $Evidence = [ordered]@{} }
    return [ordered]@{
        ObjectType  = $ObjectType
        ObjectId    = $ObjectId
        DisplayName = $DisplayName
        Status      = $Status
        Reason      = $Reason
        Evidence    = $Evidence
        Exception   = $null
    }
}

function Set-EIGFindingException {
    # Applies the exceptions file to one control's findings. Only a Fail can become an
    # Exception. A matching entry whose review date has passed is ignored, and the finding
    # stays Fail with "Exception expired" in its reason.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Updates in-memory findings only.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ControlId,
        [object[]]$Findings,
        [object[]]$Exceptions,
        [Parameter(Mandatory)][datetime]$AsOf
    )
    if (-not $Exceptions -or -not $Findings) { return }
    $today = $AsOf.ToUniversalTime().Date
    foreach ($f in $Findings) {
        if ($f.Status -ne 'Fail') { continue }
        $match = @($Exceptions | Where-Object { $_.ControlId -eq $ControlId -and $_.ObjectId -eq $f.ObjectId }) |
            Sort-Object ReviewDate -Descending | Select-Object -First 1
        if ($null -eq $match) { continue }
        $reviewText = $match.ReviewDate.ToString('yyyy-MM-dd')
        if ($match.ReviewDate -lt $today) {
            $f.Reason = "Exception expired (review date $reviewText). $($f.Reason)"
            continue
        }
        $f.Status = 'Exception'
        $f.Exception = [ordered]@{ Reason = $match.Reason; Approver = $match.Approver; ReviewDate = $reviewText }
    }
}

function Get-EIGOverallStatus {
    # Fail if any finding is Fail; otherwise NotAssessable if any is NotAssessable; otherwise Pass.
    [OutputType([string])]
    [CmdletBinding()]
    param([object[]]$Findings)
    $statuses = @($Findings | ForEach-Object { $_.Status })
    if ($statuses -contains 'Fail') { return 'Fail' }
    if ($statuses -contains 'NotAssessable') { return 'NotAssessable' }
    return 'Pass'
}

function New-EIGControl {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Builds an in-memory object and changes no system state.')]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ControlId,
        [object[]]$Findings
    )
    $meta = (Get-EIGControlCatalog)[$ControlId]
    $all = @($Findings | Where-Object { $null -ne $_ })
    $summary = [ordered]@{}
    foreach ($s in 'Pass', 'Fail', 'Exception', 'NotApplicable', 'NotAssessable') {
        $summary[$s] = @($all | Where-Object { $_.Status -eq $s }).Count
    }
    return [ordered]@{
        ControlId  = $ControlId
        Title      = $meta.Title
        Status     = Get-EIGOverallStatus -Findings $all
        Summary    = $summary
        ApiVersion = $meta.ApiVersion
        Preview    = $meta.Preview
        Findings   = $all
    }
}

function Get-EIGGroupKind {
    # Microsoft365, DynamicSecurity, AssignedSecurity, RoleAssignable or Distribution.
    [OutputType([string])]
    [CmdletBinding()]
    param([object]$Group)
    $types = @(Get-EIGProp $Group 'groupTypes' @())
    if ([bool](Get-EIGProp $Group 'isAssignableToRole' $false)) { return 'RoleAssignable' }
    if ($types -contains 'Unified') { return 'Microsoft365' }
    if ([bool](Get-EIGProp $Group 'securityEnabled' $false)) {
        if ($types -contains 'DynamicMembership') { return 'DynamicSecurity' }
        return 'AssignedSecurity'
    }
    return 'Distribution'
}

function Test-EIGGroupSupported {
    # Sponsor group types Microsoft supports for agent identities and blueprints: not
    # role-assignable, and a Microsoft 365 group or a dynamic-membership group.
    [OutputType([bool])]
    [CmdletBinding()]
    param([object]$Group)
    if ([bool](Get-EIGProp $Group 'isAssignableToRole' $false)) { return $false }
    $types = @(Get-EIGProp $Group 'groupTypes' @())
    return ($types -contains 'Unified') -or ($types -contains 'DynamicMembership')
}

function ConvertTo-EIGCount {
    # Parses a /$count response, which may arrive as a number or as text.
    [CmdletBinding()]
    param([object]$Body)
    if ($null -eq $Body) { return $null }
    if ($Body -is [byte[]]) { $Body = [Text.Encoding]::UTF8.GetString($Body) }
    $n = 0
    if ([int]::TryParse(([string]$Body).Trim([char]0xFEFF, ' ', "`r", "`n"), [ref]$n) -and $n -ge 0) { return $n }
    return $null
}

function Resolve-EIGUserSponsor {
    # v1.0 sponsor objects omit accountEnabled, so each user is read on its own. Cached.
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Id, [string]$DisplayName, [string[]]$ControlIds)
    if ($script:EIG.UserCache.ContainsKey($Id)) { return $script:EIG.UserCache[$Id] }
    $uri = "https://graph.microsoft.com/v1.0/users/$Id`?`$select=id,displayName,accountEnabled"
    $r = Invoke-EIGGraphGet -Uri $uri
    $s = [ordered]@{ Type = 'user'; Id = $Id; DisplayName = $DisplayName; Enabled = $null; GroupKind = $null
        MemberCount = $null; Supported = $true; ManagerEnabled = $null; State = ''; ManagerRead = $true }
    if ($r.Ok) {
        $name = [string](Get-EIGProp $r.Body 'displayName' $DisplayName)
        if ($name) { $s.DisplayName = $name }
        $enabled = Get-EIGProp $r.Body 'accountEnabled'
        if ($null -eq $enabled) {
            $s.State = 'NotAssessable'
            Add-EIGError -Request (Get-EIGRequestLabel $uri) -StatusCode $r.StatusCode -Message 'accountEnabled not returned.' -ControlIds $ControlIds
        }
        else {
            $s.Enabled = [bool]$enabled
            $s.State = if ($s.Enabled) { 'Active' } else { 'Disabled' }
        }
    }
    elseif ($r.StatusCode -eq 404) {
        $s.Enabled = $false
        $s.State = 'Deleted'
    }
    else {
        $s.State = 'NotAssessable'
        Add-EIGError -Request (Get-EIGRequestLabel $uri) -StatusCode $r.StatusCode -Message $r.Message -ControlIds $ControlIds
    }
    $script:EIG.UserCache[$Id] = $s
    return $s
}

function Resolve-EIGGroupSponsor {
    # Reads a group sponsor's type and member count. Cached; Supported is decided per object.
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Id, [string]$DisplayName, [string[]]$ControlIds)
    if ($script:EIG.GroupCache.ContainsKey($Id)) { return $script:EIG.GroupCache[$Id] }
    $s = [ordered]@{ Type = 'group'; Id = $Id; DisplayName = $DisplayName; Enabled = $null; GroupKind = $null
        MemberCount = $null; Supported = $null; ManagerEnabled = $null; State = ''; ManagerRead = $true; Group = $null }
    $uri = "https://graph.microsoft.com/v1.0/groups/$Id`?`$select=id,displayName,groupTypes,securityEnabled,isAssignableToRole,membershipRule"
    $r = Invoke-EIGGraphGet -Uri $uri
    if ($r.Ok) {
        $name = [string](Get-EIGProp $r.Body 'displayName' $DisplayName)
        if ($name) { $s.DisplayName = $name }
        $s.Group = $r.Body
        $s.GroupKind = Get-EIGGroupKind -Group $r.Body
        $countUri = "https://graph.microsoft.com/v1.0/groups/$Id/members/`$count"
        $c = Invoke-EIGGraphGet -Uri $countUri -Headers @{ ConsistencyLevel = 'eventual' }
        $count = if ($c.Ok) { ConvertTo-EIGCount -Body $c.Body } else { $null }
        if ($null -ne $count) {
            $s.MemberCount = [int]$count
            $s.State = if ($count -gt 0) { 'Active' } else { 'Empty' }
        }
        else {
            $s.State = 'NotAssessable'
            $msg = if ($c.Ok) { 'Member count was not a number.' } else { $c.Message }
            Add-EIGError -Request (Get-EIGRequestLabel $countUri) -StatusCode $c.StatusCode -Message $msg -ControlIds $ControlIds
        }
    }
    elseif ($r.StatusCode -eq 404) {
        $s.State = 'Deleted'
    }
    else {
        $s.State = 'NotAssessable'
        Add-EIGError -Request (Get-EIGRequestLabel $uri) -StatusCode $r.StatusCode -Message $r.Message -ControlIds $ControlIds
    }
    $script:EIG.GroupCache[$Id] = $s
    return $s
}

function Resolve-EIGManager {
    # Whether a user sponsor's manager is an enabled user. Returns @{ Read; Enabled } where
    # Enabled is $null when the sponsor has no manager. Cached per sponsor.
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$UserId)
    if ($script:EIG.ManagerCache.ContainsKey($UserId)) { return $script:EIG.ManagerCache[$UserId] }
    $uri = "https://graph.microsoft.com/v1.0/users/$UserId/manager?`$select=id,displayName,accountEnabled"
    $r = Invoke-EIGGraphGet -Uri $uri
    $result = @{ Read = $true; Enabled = $null }
    if ($r.Ok) {
        $type = [string](Get-EIGProp $r.Body '@odata.type' '#microsoft.graph.user')
        if ($type -ne '#microsoft.graph.user') {
            $result.Enabled = $false
        }
        else {
            $enabled = Get-EIGProp $r.Body 'accountEnabled'
            if ($null -eq $enabled) {
                $mgrId = [string](Get-EIGProp $r.Body 'id' '')
                $m = if ($mgrId) { Resolve-EIGUserSponsor -Id $mgrId -DisplayName '' -ControlIds @('EIG-AG003') } else { $null }
                if ($null -eq $m -or $m.State -eq 'NotAssessable') { $result.Read = $false } else { $result.Enabled = [bool]$m.Enabled }
            }
            else { $result.Enabled = [bool]$enabled }
        }
    }
    elseif ($r.StatusCode -ne 404) {
        $result.Read = $false
        Add-EIGError -Request (Get-EIGRequestLabel $uri) -StatusCode $r.StatusCode -Message $r.Message -ControlIds @('EIG-AG003')
    }
    $script:EIG.ManagerCache[$UserId] = $result
    return $result
}

function Resolve-EIGSponsorList {
    # Turns the raw sponsor objects of one agent into resolved sponsors with a State of Active,
    # Disabled, Deleted, Empty, Unsupported or NotAssessable.
    [CmdletBinding()]
    param(
        [object[]]$Sponsors,
        [Parameter(Mandatory)][string]$AgentType,
        [switch]$ReadManagers
    )
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($raw in @($Sponsors | Where-Object { $null -ne $_ })) {
        $id = [string](Get-EIGProp $raw 'id' '')
        $name = [string](Get-EIGProp $raw 'displayName' '')
        $type = ([string](Get-EIGProp $raw '@odata.type' '')) -replace '^#microsoft\.graph\.', ''
        switch ($type) {
            'user' {
                $u = Resolve-EIGUserSponsor -Id $id -DisplayName $name -ControlIds @('EIG-AG002', 'EIG-AG003')
                $s = [ordered]@{}; foreach ($k in $u.Keys) { $s[$k] = $u[$k] }
                if ($ReadManagers -and $s.State -eq 'Active') {
                    $m = Resolve-EIGManager -UserId $id
                    $s.ManagerEnabled = $m.Enabled
                    $s.ManagerRead = $m.Read
                }
                $out.Add($s)
            }
            'group' {
                $g = Resolve-EIGGroupSponsor -Id $id -DisplayName $name -ControlIds @('EIG-AG002', 'EIG-AG003')
                $s = [ordered]@{}; foreach ($k in $g.Keys) { $s[$k] = $g[$k] }
                if ($s.State -eq 'Active' -or $s.State -eq 'Empty') {
                    if ($AgentType -eq 'agentUser') {
                        # Agent users accept "groups (any)" per Microsoft; the type rule isn't applied.
                        $s.Supported = $null
                    }
                    else {
                        $s.Supported = Test-EIGGroupSupported -Group $s.Group
                        if ($s.State -eq 'Active' -and -not $s.Supported) { $s.State = 'Unsupported' }
                    }
                }
                $out.Add($s)
            }
            default {
                $t = if ($type -eq 'servicePrincipal') { 'servicePrincipal' } else { 'unknown' }
                $out.Add([ordered]@{ Type = $t; Id = $id; DisplayName = $name; Enabled = $null; GroupKind = $null
                        MemberCount = $null; Supported = $false; ManagerEnabled = $null; State = 'Unsupported'; ManagerRead = $true })
            }
        }
    }
    return , $out.ToArray()
}

function ConvertTo-EIGPrincipal {
    # The schema's Principal shape: drops the internal State, ManagerRead and Group fields.
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    [CmdletBinding()]
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Sponsor)
    $p = [ordered]@{ Type = $Sponsor.Type; Id = $Sponsor.Id; DisplayName = $Sponsor.DisplayName }
    foreach ($k in 'Enabled', 'GroupKind', 'MemberCount', 'Supported', 'ManagerEnabled') { $p[$k] = $Sponsor[$k] }
    return $p
}

function Get-EIGSponsorProblem {
    # Why a resolved sponsor isn't active, in words; $null when it is.
    [OutputType([string])]
    [CmdletBinding()]
    param([System.Collections.IDictionary]$Sponsor)
    $label = "$($Sponsor.Type) '$($Sponsor.DisplayName)'"
    switch ($Sponsor.State) {
        'Active' { return $null }
        'Disabled' { return "$label is disabled" }
        'Deleted' { return "$label no longer exists" }
        'Empty' { return "$label has no members" }
        'Unsupported' {
            if ($Sponsor.Type -eq 'group') { return "$label is a $($Sponsor.GroupKind) group, which isn't a supported sponsor type" }
            return "$label isn't a supported sponsor type"
        }
        default { return $null }
    }
}

function Get-EIGAG001Finding {
    # EIG-AG001: one finding per agent identity, blueprint, blueprint principal and agent user.
    [CmdletBinding()]
    param([object[]]$Agents)
    foreach ($a in $Agents) {
        switch ($a.ObjectType) {
            'agentIdentityBlueprintPrincipal' {
                New-EIGFinding -ObjectType $a.ObjectType -ObjectId $a.Id -DisplayName $a.DisplayName -Status NotApplicable `
                    -Reason 'Blueprint principals are exempt from the sponsor requirement.'
            }
            'agentUser' {
                $reason = if ($a.SponsorRead.Ok) { "Sponsor not required for agent users; $(@($a.SponsorRead.Items).Count) sponsor(s)." }
                else { 'Sponsor not required for agent users; sponsors could not be read.' }
                New-EIGFinding -ObjectType $a.ObjectType -ObjectId $a.Id -DisplayName $a.DisplayName -Status NotApplicable -Reason $reason `
                    -Evidence ([ordered]@{ Sponsors = @($a.Sponsors | ForEach-Object { ConvertTo-EIGPrincipal $_ }) })
            }
            default {
                if (-not $a.SponsorRead.Ok) {
                    New-EIGFinding -ObjectType $a.ObjectType -ObjectId $a.Id -DisplayName $a.DisplayName -Status NotAssessable `
                        -Reason "Sponsors could not be read ($($a.SponsorRead.StatusCode): $($a.SponsorRead.Message))."
                    continue
                }
                $n = @($a.SponsorRead.Items).Count
                $ev = [ordered]@{ Sponsors = @($a.Sponsors | ForEach-Object { ConvertTo-EIGPrincipal $_ }) }
                if ($n -eq 0) {
                    New-EIGFinding -ObjectType $a.ObjectType -ObjectId $a.Id -DisplayName $a.DisplayName -Status Fail -Reason 'No sponsor.' -Evidence $ev
                }
                else {
                    New-EIGFinding -ObjectType $a.ObjectType -ObjectId $a.Id -DisplayName $a.DisplayName -Status Pass -Reason "$n sponsor(s)." -Evidence $ev
                }
            }
        }
    }
}

function Get-EIGAG002Finding {
    # EIG-AG002: one finding per agent identity, blueprint and agent user, listing every
    # sponsor that isn't active and supported.
    [CmdletBinding()]
    param([object[]]$Agents)
    foreach ($a in @($Agents | Where-Object { $_.ObjectType -in 'agentIdentity', 'agentIdentityBlueprint', 'agentUser' })) {
        if (-not $a.SponsorRead.Ok) {
            New-EIGFinding -ObjectType $a.ObjectType -ObjectId $a.Id -DisplayName $a.DisplayName -Status NotAssessable `
                -Reason "Sponsors could not be read ($($a.SponsorRead.StatusCode): $($a.SponsorRead.Message))."
            continue
        }
        $sponsors = @($a.Sponsors)
        $ev = [ordered]@{ Sponsors = @($sponsors | ForEach-Object { ConvertTo-EIGPrincipal $_ }) }
        if ($sponsors.Count -eq 0) {
            New-EIGFinding -ObjectType $a.ObjectType -ObjectId $a.Id -DisplayName $a.DisplayName -Status NotApplicable `
                -Reason 'No sponsor; EIG-AG001 reports it.' -Evidence $ev
            continue
        }
        $problems = @($sponsors | ForEach-Object { Get-EIGSponsorProblem $_ } | Where-Object { $_ })
        $unread = @($sponsors | Where-Object { $_.State -eq 'NotAssessable' })
        if ($problems.Count -gt 0) {
            New-EIGFinding -ObjectType $a.ObjectType -ObjectId $a.Id -DisplayName $a.DisplayName -Status Fail `
                -Reason (($problems -join '; ') + '.') -Evidence $ev
        }
        elseif ($unread.Count -gt 0) {
            New-EIGFinding -ObjectType $a.ObjectType -ObjectId $a.Id -DisplayName $a.DisplayName -Status NotAssessable `
                -Reason "$($unread.Count) sponsor(s) could not be read." -Evidence $ev
        }
        else {
            New-EIGFinding -ObjectType $a.ObjectType -ObjectId $a.Id -DisplayName $a.DisplayName -Status Pass `
                -Reason "All $($sponsors.Count) sponsor(s) active and supported." -Evidence $ev
        }
    }
}

function Get-EIGAG003Finding {
    # EIG-AG003: agent identities and blueprints with at least one sponsor need a succession
    # path: two or more active sponsors, an active supported group, or a user sponsor whose
    # manager is an enabled user.
    [CmdletBinding()]
    param([object[]]$Agents)
    foreach ($a in @($Agents | Where-Object { $_.ObjectType -in 'agentIdentity', 'agentIdentityBlueprint' })) {
        if (-not $a.SponsorRead.Ok) {
            New-EIGFinding -ObjectType $a.ObjectType -ObjectId $a.Id -DisplayName $a.DisplayName -Status NotAssessable `
                -Reason "Sponsors could not be read ($($a.SponsorRead.StatusCode): $($a.SponsorRead.Message))."
            continue
        }
        $sponsors = @($a.Sponsors)
        $ev = [ordered]@{ Sponsors = @($sponsors | ForEach-Object { ConvertTo-EIGPrincipal $_ }) }
        if ($sponsors.Count -eq 0) {
            New-EIGFinding -ObjectType $a.ObjectType -ObjectId $a.Id -DisplayName $a.DisplayName -Status NotApplicable `
                -Reason 'No sponsor; EIG-AG001 reports it.' -Evidence $ev
            continue
        }
        $active = @($sponsors | Where-Object { $_.State -eq 'Active' })
        $activeGroups = @($active | Where-Object { $_.Type -eq 'group' -and $_.Supported -eq $true })
        $managed = @($active | Where-Object { $_.Type -eq 'user' -and $_.ManagerEnabled -eq $true })
        if ($active.Count -ge 2) {
            New-EIGFinding -ObjectType $a.ObjectType -ObjectId $a.Id -DisplayName $a.DisplayName -Status Pass `
                -Reason "$($active.Count) active sponsors." -Evidence $ev
        }
        elseif ($activeGroups.Count -gt 0) {
            New-EIGFinding -ObjectType $a.ObjectType -ObjectId $a.Id -DisplayName $a.DisplayName -Status Pass `
                -Reason "Active group sponsor '$($activeGroups[0].DisplayName)'." -Evidence $ev
        }
        elseif ($managed.Count -gt 0) {
            New-EIGFinding -ObjectType $a.ObjectType -ObjectId $a.Id -DisplayName $a.DisplayName -Status Pass `
                -Reason "Sponsor '$($managed[0].DisplayName)' has an enabled manager; transfer depends on the Lifecycle Workflows sponsor tasks." -Evidence $ev
        }
        elseif (@($sponsors | Where-Object { $_.State -eq 'NotAssessable' -or ($_.State -eq 'Active' -and -not $_.ManagerRead) }).Count -gt 0) {
            New-EIGFinding -ObjectType $a.ObjectType -ObjectId $a.Id -DisplayName $a.DisplayName -Status NotAssessable `
                -Reason 'A sponsor or a sponsor''s manager could not be read.' -Evidence $ev
        }
        else {
            $why = if ($active.Count -eq 1 -and $active[0].Type -eq 'user') {
                if ($null -eq $active[0].ManagerEnabled) { "Single active sponsor '$($active[0].DisplayName)' has no manager." }
                else { "Single active sponsor '$($active[0].DisplayName)' has a disabled manager." }
            }
            else { "No succession path: $($active.Count) active sponsor(s), no active supported group, no sponsor with an enabled manager." }
            New-EIGFinding -ObjectType $a.ObjectType -ObjectId $a.Id -DisplayName $a.DisplayName -Status Fail -Reason $why -Evidence $ev
        }
    }
}

function Get-EIGPolicyMatch {
    # How one Conditional Access policy relates to one agent identity: IncludedAll,
    # IncludedById, Excluded, Filter, or $null when the policy doesn't target it.
    [OutputType([string])]
    [CmdletBinding()]
    param([object]$Policy, [string]$AgentId)
    $apps = Get-EIGProp (Get-EIGProp $Policy 'conditions') 'clientApplications'
    if ($null -eq $apps) { return $null }
    $include = @(Get-EIGProp $apps 'includeAgentIdServicePrincipals' @() | Where-Object { $_ })
    $exclude = @(Get-EIGProp $apps 'excludeAgentIdServicePrincipals' @() | Where-Object { $_ })
    $filter = Get-EIGProp $apps 'agentIdServicePrincipalFilter'
    $hasFilter = ($null -ne $filter) -and -not [string]::IsNullOrWhiteSpace([string](Get-EIGProp $filter 'rule' ''))
    if ($exclude -contains $AgentId -or $exclude -contains 'All') { return 'Excluded' }
    $included = if ($include -contains 'All') { 'IncludedAll' } elseif ($include -contains $AgentId) { 'IncludedById' } else { $null }
    if ($null -eq $included) { return $null }
    if ($hasFilter) { return 'Filter' }
    return $included
}

function Get-EIGAG004Finding {
    # EIG-AG004: one finding per agent identity. Only enabled policies count as coverage;
    # report-only policies are listed. Filter-only coverage is NotAssessable.
    [CmdletBinding()]
    param([object[]]$Agents, [hashtable]$PolicyRead)
    foreach ($a in @($Agents | Where-Object { $_.ObjectType -eq 'agentIdentity' })) {
        if (-not $PolicyRead.Ok) {
            New-EIGFinding -ObjectType $a.ObjectType -ObjectId $a.Id -DisplayName $a.DisplayName -Status NotAssessable `
                -Reason "Conditional Access policies could not be read ($($PolicyRead.StatusCode): $($PolicyRead.Message))."
            continue
        }
        $rows = [System.Collections.Generic.List[object]]::new()
        foreach ($p in @($PolicyRead.Items)) {
            $state = [string](Get-EIGProp $p 'state' '')
            if ($state -notin 'enabled', 'enabledForReportingButNotEnforced') { continue }
            $match = Get-EIGPolicyMatch -Policy $p -AgentId $a.Id
            if ($null -eq $match) { continue }
            $rows.Add([ordered]@{ DisplayName = [string](Get-EIGProp $p 'displayName' ''); State = $state; Match = $match })
        }
        $ev = [ordered]@{ Policies = @($rows) }
        $enabled = @($rows | Where-Object { $_.State -eq 'enabled' })
        $covering = @($enabled | Where-Object { $_.Match -in 'IncludedAll', 'IncludedById' })
        $filtered = @($enabled | Where-Object { $_.Match -eq 'Filter' })
        $reportOnly = @($rows | Where-Object { $_.State -eq 'enabledForReportingButNotEnforced' -and $_.Match -ne 'Excluded' })
        if ($covering.Count -gt 0) {
            New-EIGFinding -ObjectType $a.ObjectType -ObjectId $a.Id -DisplayName $a.DisplayName -Status Pass `
                -Reason "Covered by $($covering.Count) enabled policy(ies): $(($covering | ForEach-Object { $_.DisplayName }) -join ', ')." -Evidence $ev
        }
        elseif ($filtered.Count -gt 0) {
            New-EIGFinding -ObjectType $a.ObjectType -ObjectId $a.Id -DisplayName $a.DisplayName -Status NotAssessable `
                -Reason 'Only conditional coverage: every enabled policy that includes this agent uses a custom security attribute filter, which the script does not evaluate.' -Evidence $ev
        }
        else {
            $why = if (@($enabled | Where-Object { $_.Match -eq 'Excluded' }).Count -gt 0) { 'Excluded from every enabled policy that targets agent identities.' }
            else { 'No enabled Conditional Access policy includes this agent.' }
            if ($reportOnly.Count -gt 0) { $why += " Report-only policies listed but not counted: $(($reportOnly | ForEach-Object { $_.DisplayName }) -join ', ')." }
            New-EIGFinding -ObjectType $a.ObjectType -ObjectId $a.Id -DisplayName $a.DisplayName -Status Fail -Reason $why -Evidence $ev
        }
    }
}

function Get-EIGAG005Finding {
    # EIG-AG005: one finding per risky agent record. confirmedCompromised passes only when the
    # agent identity is disabled; atRisk fails.
    [CmdletBinding()]
    param([hashtable]$RiskRead, [object[]]$Agents)
    if (-not $RiskRead.Ok) {
        New-EIGFinding -ObjectType riskyAgent -ObjectId '(not read)' -DisplayName 'Risky agents' -Status NotAssessable `
            -Reason "Risky agents could not be read ($($RiskRead.StatusCode): $($RiskRead.Message)). Needs IdentityRiskyAgent.Read.All, a Global Reader or Security Reader role, and Microsoft Entra ID P2."
        return
    }
    foreach ($r in @($RiskRead.Items)) {
        $agentId = [string](Get-EIGProp $r 'agentId' (Get-EIGProp $r 'id' ''))
        $name = [string](Get-EIGProp $r 'agentDisplayName' (Get-EIGProp $r 'displayName' $agentId))
        $state = [string](Get-EIGProp $r 'riskState' '')
        $ev = [ordered]@{
            RiskLevel       = Get-EIGProp $r 'riskLevel'
            RiskState       = if ($state) { $state } else { $null }
            RiskDetail      = Get-EIGProp $r 'riskDetail'
            RiskLastUpdated = ConvertTo-EIGUtcString (Get-EIGProp $r 'riskLastUpdatedDateTime')
            AgentEnabled    = $null
        }
        switch ($state) {
            { $_ -in 'remediated', 'dismissed', 'confirmedSafe', 'none' } {
                New-EIGFinding -ObjectType riskyAgent -ObjectId $agentId -DisplayName $name -Status Pass -Reason "Risk state is $state." -Evidence $ev
            }
            'atRisk' {
                New-EIGFinding -ObjectType riskyAgent -ObjectId $agentId -DisplayName $name -Status Fail `
                    -Reason "At risk ($($ev.RiskLevel)) with no response." -Evidence $ev
            }
            'confirmedCompromised' {
                $known = @($Agents | Where-Object { $_.Id -eq $agentId -and $_.ObjectType -in 'agentIdentity', 'agentUser' } | Select-Object -First 1)
                $enabled = $null; $exists = $true; $readOk = $true
                if ($known.Count -gt 0 -and $null -ne $known[0].AccountEnabled) { $enabled = [bool]$known[0].AccountEnabled }
                elseif ($agentId) {
                    $uri = "https://graph.microsoft.com/v1.0/servicePrincipals/$agentId`?`$select=id,accountEnabled"
                    $sp = Invoke-EIGGraphGet -Uri $uri
                    if ($sp.Ok -and $null -ne (Get-EIGProp $sp.Body 'accountEnabled')) { $enabled = [bool](Get-EIGProp $sp.Body 'accountEnabled') }
                    elseif ($sp.StatusCode -eq 404) { $exists = $false }
                    else {
                        $readOk = $false
                        Add-EIGError -Request (Get-EIGRequestLabel $uri) -StatusCode $sp.StatusCode -Message $sp.Message -ControlIds @('EIG-AG005')
                    }
                }
                else { $readOk = $false }
                $ev.AgentEnabled = $enabled
                if (-not $exists) {
                    New-EIGFinding -ObjectType riskyAgent -ObjectId $agentId -DisplayName $name -Status Pass `
                        -Reason 'Confirmed compromised; the agent identity no longer exists.' -Evidence $ev
                }
                elseif (-not $readOk -or $null -eq $enabled) {
                    New-EIGFinding -ObjectType riskyAgent -ObjectId $agentId -DisplayName $name -Status NotAssessable `
                        -Reason 'Confirmed compromised; whether the agent identity is disabled could not be read.' -Evidence $ev
                }
                elseif ($enabled) {
                    New-EIGFinding -ObjectType riskyAgent -ObjectId $agentId -DisplayName $name -Status Fail `
                        -Reason 'Confirmed compromised but still enabled.' -Evidence $ev
                }
                else {
                    New-EIGFinding -ObjectType riskyAgent -ObjectId $agentId -DisplayName $name -Status Pass `
                        -Reason 'Confirmed compromised and the agent identity is disabled.' -Evidence $ev
                }
            }
            default {
                New-EIGFinding -ObjectType riskyAgent -ObjectId $agentId -DisplayName $name -Status NotAssessable `
                    -Reason "Unrecognised risk state '$state'." -Evidence $ev
            }
        }
    }
}

function New-EIGInventoryGapFinding {
    # When an inventory read is refused there are no objects to report on, which would make
    # the control Pass with zero findings. This placeholder keeps it NotAssessable instead.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Builds an in-memory object and changes no system state.')]
    [CmdletBinding()]
    param([string]$ObjectType, [string]$Label, [hashtable]$Read)
    New-EIGFinding -ObjectType $ObjectType -ObjectId '(not read)' -DisplayName $Label -Status NotAssessable `
        -Reason "The $Label inventory could not be read ($($Read.StatusCode): $($Read.Message))."
}

function Invoke-EIGAssessment {
    # Collects and evaluates everything. Returns the result object that becomes the JSON.
    # Requires a connected Graph session (or, in tests, a mocked Invoke-MgGraphRequest).
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$TenantId,
        [string]$TenantName,
        [object[]]$Exceptions = @(),
        [string]$ExceptionsFile,
        [datetime]$AsOf = [datetime]::UtcNow,
        [int]$MaxPages = 50
    )
    Initialize-EIGContext -MaxPages $MaxPages
    $v1 = 'https://graph.microsoft.com/v1.0'
    $beta = 'https://graph.microsoft.com/beta'

    # Inventory (v1.0)
    Write-Status 'Reading agent inventory (v1.0)...'
    $sources = @(
        @{ Type = 'agentIdentity'; Label = 'agent identity'; Uri = "$v1/servicePrincipals/microsoft.graph.agentIdentity?`$select=id,displayName,accountEnabled"
            Controls = @('EIG-AG001', 'EIG-AG002', 'EIG-AG003', 'EIG-AG004'); SponsorUri = "$v1/servicePrincipals/{id}/microsoft.graph.agentIdentity/sponsors" }
        @{ Type = 'agentIdentityBlueprint'; Label = 'agent identity blueprint'; Uri = "$v1/applications/microsoft.graph.agentIdentityBlueprint?`$select=id,displayName"
            Controls = @('EIG-AG001', 'EIG-AG002', 'EIG-AG003'); SponsorUri = "$v1/applications/{id}/microsoft.graph.agentIdentityBlueprint/sponsors" }
        @{ Type = 'agentIdentityBlueprintPrincipal'; Label = 'blueprint principal'; Uri = "$v1/servicePrincipals/microsoft.graph.agentIdentityBlueprintPrincipal?`$select=id,displayName"
            Controls = @('EIG-AG001'); SponsorUri = $null }
        @{ Type = 'agentUser'; Label = 'agent user'; Uri = "$v1/users/microsoft.graph.agentUser?`$select=id,displayName,accountEnabled"
            Controls = @('EIG-AG001', 'EIG-AG002'); SponsorUri = "$v1/users/{id}/sponsors" }
    )
    $agents = [System.Collections.Generic.List[object]]::new()
    $reads = @{}
    foreach ($src in $sources) {
        $read = Invoke-EIGGraphCollection -Uri $src.Uri
        $reads[$src.Type] = $read
        if (-not $read.Ok) {
            Write-Status "The $($src.Label) inventory could not be read ($($read.StatusCode))." -Level Warn
            Add-EIGError -Request (Get-EIGRequestLabel $src.Uri) -StatusCode $read.StatusCode -Message $read.Message -ControlIds $src.Controls
            continue
        }
        foreach ($o in @($read.Items)) {
            $agents.Add([ordered]@{
                    ObjectType     = $src.Type
                    Id             = [string](Get-EIGProp $o 'id' '')
                    DisplayName    = [string](Get-EIGProp $o 'displayName' '')
                    AccountEnabled = Get-EIGProp $o 'accountEnabled'
                    SponsorRead    = @{ Ok = $true; StatusCode = 200; Items = @(); Message = '' }
                    Sponsors       = @()
                })
        }
    }

    # Sponsors (v1.0), resolved against users, groups and managers
    Write-Status 'Reading sponsors, sponsor accounts and managers (v1.0)...'
    foreach ($a in $agents) {
        $src = $sources | Where-Object { $_.Type -eq $a.ObjectType }
        if (-not $src.SponsorUri) { continue }
        $uri = $src.SponsorUri -replace '\{id\}', $a.Id
        $read = Invoke-EIGGraphCollection -Uri $uri
        $a.SponsorRead = $read
        if (-not $read.Ok) {
            $ids = if ($a.ObjectType -eq 'agentUser') { @('EIG-AG001', 'EIG-AG002') } else { @('EIG-AG001', 'EIG-AG002', 'EIG-AG003') }
            Add-EIGError -Request (Get-EIGRequestLabel $uri) -StatusCode $read.StatusCode -Message $read.Message -ControlIds $ids
            continue
        }
        $a.Sponsors = Resolve-EIGSponsorList -Sponsors $read.Items -AgentType $a.ObjectType -ReadManagers:($a.ObjectType -ne 'agentUser')
    }

    # Conditional Access (beta: the agent conditions exist only there)
    Write-Status 'Reading Conditional Access policies (beta)...'
    $caUri = "$beta/identity/conditionalAccess/policies"
    $policyRead = Invoke-EIGGraphCollection -Uri $caUri
    if (-not $policyRead.Ok) {
        Add-EIGError -Request (Get-EIGRequestLabel $caUri) -StatusCode $policyRead.StatusCode -Message $policyRead.Message -ControlIds @('EIG-AG004')
    }

    # Risky agents (beta, preview)
    Write-Status 'Reading risky agents (beta, preview)...'
    $riskUri = "$beta/identityProtection/riskyAgents"
    $riskRead = Invoke-EIGGraphCollection -Uri $riskUri
    if (-not $riskRead.Ok) {
        Add-EIGError -Request (Get-EIGRequestLabel $riskUri) -StatusCode $riskRead.StatusCode -Message $riskRead.Message -ControlIds @('EIG-AG005')
    }

    # Evaluate
    Write-Status 'Evaluating controls...'
    $gap = {
        param([string[]]$Types)
        foreach ($t in $Types) {
            if (-not $reads[$t].Ok) { New-EIGInventoryGapFinding -ObjectType $t -Label ($sources | Where-Object { $_.Type -eq $t }).Label -Read $reads[$t] }
        }
    }
    $findings = [ordered]@{
        'EIG-AG001' = @(& $gap @('agentIdentity', 'agentIdentityBlueprint', 'agentIdentityBlueprintPrincipal', 'agentUser')) + @(Get-EIGAG001Finding -Agents $agents)
        'EIG-AG002' = @(& $gap @('agentIdentity', 'agentIdentityBlueprint', 'agentUser')) + @(Get-EIGAG002Finding -Agents $agents)
        'EIG-AG003' = @(& $gap @('agentIdentity', 'agentIdentityBlueprint')) + @(Get-EIGAG003Finding -Agents $agents)
        'EIG-AG004' = @(& $gap @('agentIdentity')) + @(Get-EIGAG004Finding -Agents $agents -PolicyRead $policyRead)
        'EIG-AG005' = @(Get-EIGAG005Finding -RiskRead $riskRead -Agents $agents)
    }
    $controls = foreach ($id in $findings.Keys) {
        $f = @($findings[$id] | Where-Object { $null -ne $_ })
        Set-EIGFindingException -ControlId $id -Findings $f -Exceptions $Exceptions -AsOf $AsOf
        New-EIGControl -ControlId $id -Findings $f
    }

    $count = { param($t) if ($reads[$t].Ok) { @($reads[$t].Items).Count } else { 0 } }
    return [ordered]@{
        SchemaVersion       = $SCHEMA_VERSION
        CollectorVersion    = $COLLECTOR_VERSION
        DataSource          = 'Live'
        TenantId            = $TenantId
        TenantName          = if ($TenantName) { $TenantName } else { $null }
        AssessmentDate      = $AsOf.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        GraphScopesUsed     = @($REQUIRED_SCOPES)
        ExceptionsFile      = if ($ExceptionsFile) { $ExceptionsFile } else { $null }
        PreviewDependencies = @(
            [ordered]@{ Api = 'beta /identity/conditionalAccess/policies'; ControlIds = @('EIG-AG004')
                Note = 'The agent conditions includeAgentIdServicePrincipals, excludeAgentIdServicePrincipals and agentIdServicePrincipalFilter exist only in beta.' }
            [ordered]@{ Api = 'beta /identityProtection/riskyAgents'; ControlIds = @('EIG-AG005')
                Note = 'Microsoft Entra ID Protection for agents is in preview and not available in v1.0.' }
        )
        Inventory           = [ordered]@{
            AgentIdentities     = & $count 'agentIdentity'
            Blueprints          = & $count 'agentIdentityBlueprint'
            BlueprintPrincipals = & $count 'agentIdentityBlueprintPrincipal'
            AgentUsers          = & $count 'agentUser'
            RiskyAgents         = if ($riskRead.Ok) { @($riskRead.Items).Count } else { $null }
        }
        Controls            = @($controls)
        Errors              = @($script:EIG.Errors)
    }
}

function Format-EIGCell {
    # Makes a value safe inside a Markdown table cell.
    [OutputType([string])]
    [CmdletBinding()]
    param([object]$Value)
    if ($null -eq $Value) { return '' }
    return (([string]$Value) -replace '\r?\n', ' ' -replace '\|', '\|').Trim()
}

function Get-EIGStatusWord {
    [OutputType([string])]
    [CmdletBinding()]
    param([string]$Status)
    switch ($Status) {
        'NotApplicable' { 'Not applicable' }
        'NotAssessable' { 'Not assessable' }
        default { $Status }
    }
}

function Get-EIGEvidenceText {
    # One-line evidence for the per-control detail table.
    [OutputType([string])]
    [CmdletBinding()]
    param([object]$Finding)
    $ev = Get-EIGProp $Finding 'Evidence'
    $parts = [System.Collections.Generic.List[string]]::new()
    foreach ($s in @(Get-EIGProp $ev 'Sponsors' @())) {
        $bits = [System.Collections.Generic.List[string]]::new()
        $enabled = Get-EIGProp $s 'Enabled'
        if ($null -ne $enabled) { $bits.Add($(if ($enabled) { 'enabled' } else { 'disabled' })) }
        $kind = Get-EIGProp $s 'GroupKind'
        if ($kind) { $bits.Add("$kind") }
        $members = Get-EIGProp $s 'MemberCount'
        if ($null -ne $members) { $bits.Add("$members member(s)") }
        $supported = Get-EIGProp $s 'Supported'
        if ($null -ne $supported) { $bits.Add($(if ($supported) { 'supported' } else { 'not supported' })) }
        $mgr = Get-EIGProp $s 'ManagerEnabled'
        if ((Get-EIGProp $s 'Type') -eq 'user') { $bits.Add($(if ($null -eq $mgr) { 'no manager' } elseif ($mgr) { 'manager enabled' } else { 'manager disabled' })) }
        $parts.Add("$(Get-EIGProp $s 'Type') $(Get-EIGProp $s 'DisplayName') ($($bits -join ', '))")
    }
    foreach ($p in @(Get-EIGProp $ev 'Policies' @())) {
        $parts.Add("$(Get-EIGProp $p 'DisplayName') ($(Get-EIGProp $p 'State'), $(Get-EIGProp $p 'Match'))")
    }
    $riskState = Get-EIGProp $ev 'RiskState'
    if ($null -ne $riskState) {
        $enabled = Get-EIGProp $ev 'AgentEnabled'
        $enabledText = if ($null -eq $enabled) { 'unknown' } elseif ($enabled) { 'yes' } else { 'no' }
        $parts.Add("level $(Get-EIGProp $ev 'RiskLevel'), state $riskState, detail $(Get-EIGProp $ev 'RiskDetail'), updated $(ConvertTo-EIGUtcString (Get-EIGProp $ev 'RiskLastUpdated')), agent enabled: $enabledText")
    }
    $exc = Get-EIGProp $Finding 'Exception'
    if ($null -ne $exc) {
        $parts.Add("Exception: $(Get-EIGProp $exc 'Reason') (approved by $(Get-EIGProp $exc 'Approver'), review $(Get-EIGProp $exc 'ReviewDate'))")
    }
    if ($parts.Count -eq 0) { return '' }
    return ($parts -join '; ')
}

function ConvertTo-EIGMarkdown {
    # Builds the administrator report from the evidence object (parsed from the JSON), per
    # REPORT-FORMAT.md. Every count, status and object comes from that object.
    [OutputType([string])]
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Result)
    $catalog = Get-EIGControlCatalog
    $sb = [System.Text.StringBuilder]::new()
    $line = { param($t = '') [void]$sb.AppendLine($t) }

    $tenantName = Get-EIGProp $Result 'TenantName'
    $tenantId = Get-EIGProp $Result 'TenantId'
    $who = if ($tenantName) { "$tenantName ($tenantId)" } else { "$tenantId" }
    $date = ConvertTo-EIGUtcString (Get-EIGProp $Result 'AssessmentDate')
    $isSample = (Get-EIGProp $Result 'DataSource') -eq 'Sample'
    $banner = if ($isSample) { '**SAMPLE DATA. Sanitized example output, not a tenant result.**' }
    else { "**Live tenant evidence, read-only, collected $date from $who.**" }

    & $line $banner
    & $line
    & $line '# Agent Identity Governance evidence'
    & $line
    & $line '## Summary'
    & $line
    & $line '| Control | Status | Pass | Fail | Exception | Not assessable | Preview |'
    & $line '|---|---|---|---|---|---|---|'
    foreach ($c in @(Get-EIGProp $Result 'Controls' @())) {
        $s = $c.Summary
        $preview = if ($c.Preview) { 'Yes' } else { 'No' }
        & $line "| $($c.ControlId): $(Format-EIGCell $c.Title) | $(Get-EIGStatusWord $c.Status) | $($s.Pass) | $($s.Fail) | $($s.Exception) | $($s.NotAssessable) | $preview |"
    }
    & $line
    $inv = Get-EIGProp $Result 'Inventory'
    $risky = if ($null -eq $inv.RiskyAgents) { 'not read' } else { $inv.RiskyAgents }
    & $line "**Inventory:** agent identities: $($inv.AgentIdentities), blueprints: $($inv.Blueprints), blueprint principals: $($inv.BlueprintPrincipals), agent users: $($inv.AgentUsers), risky agents: $risky."
    & $line
    & $line '**Preview dependencies:**'
    & $line
    foreach ($d in @(Get-EIGProp $Result 'PreviewDependencies' @())) {
        & $line "- ``$($d.Api)`` ($(@($d.ControlIds) -join ', ')): $($d.Note)"
    }
    & $line

    & $line '## Findings needing action'
    & $line
    $anyAction = $false
    foreach ($c in @(Get-EIGProp $Result 'Controls' @())) {
        $action = @(@($c.Findings) | Where-Object { $_.Status -in 'Fail', 'NotAssessable' })
        if ($action.Count -eq 0) { continue }
        $anyAction = $true
        & $line "### $($c.ControlId): $($c.Title)"
        & $line
        & $line '| Object type | Display name | Object ID | Status | Reason | Response |'
        & $line '|---|---|---|---|---|---|'
        $response = Format-EIGCell $catalog[[string]$c.ControlId].Response
        foreach ($f in $action) {
            & $line "| $($f.ObjectType) | $(Format-EIGCell $f.DisplayName) | $(Format-EIGCell $f.ObjectId) | $(Get-EIGStatusWord $f.Status) | $(Format-EIGCell $f.Reason) | $response |"
        }
        & $line
    }
    if (-not $anyAction) {
        & $line 'None. No finding is Fail or Not assessable.'
        & $line
    }

    & $line '## Control detail'
    & $line
    foreach ($c in @(Get-EIGProp $Result 'Controls' @())) {
        & $line "### $($c.ControlId): $($c.Title)"
        & $line
        & $line "**Status:** $(Get-EIGStatusWord $c.Status). **Evidence question:** $($catalog[[string]$c.ControlId].Question)"
        & $line
        if ($c.ControlId -eq 'EIG-AG003') {
            & $line ('Transfer of sponsorship to a manager isn''t assumed: Microsoft''s pages disagree on whether it is automatic ' +
                '([manage agent identities](https://learn.microsoft.com/en-us/entra/agent-id/manage-agent-identities-admin)) or a ' +
                'Lifecycle Workflows task ([sponsor tasks](https://learn.microsoft.com/en-us/entra/id-governance/agent-sponsor-tasks)).')
            & $line
        }
        $all = @($c.Findings)
        if ($all.Count -eq 0) {
            & $line 'No objects to evaluate. The control passes with zero findings.'
            & $line
            continue
        }
        & $line '| Object type | Display name | Object ID | Status | Reason | Evidence |'
        & $line '|---|---|---|---|---|---|'
        foreach ($f in $all) {
            & $line "| $($f.ObjectType) | $(Format-EIGCell $f.DisplayName) | $(Format-EIGCell $f.ObjectId) | $(Get-EIGStatusWord $f.Status) | $(Format-EIGCell $f.Reason) | $(Format-EIGCell (Get-EIGEvidenceText $f)) |"
        }
        & $line
    }

    & $line '## Errors and limits'
    & $line
    $errors = @(Get-EIGProp $Result 'Errors' @())
    if ($errors.Count -eq 0) {
        & $line 'No read failed.'
    }
    else {
        & $line '| Request | Status code | Message | Controls |'
        & $line '|---|---|---|---|'
        foreach ($e in $errors) {
            & $line "| $(Format-EIGCell $e.Request) | $($e.StatusCode) | $(Format-EIGCell $e.Message) | $(@(Get-EIGProp $e 'ControlIds' @()) -join ', ') |"
        }
    }
    & $line
    & $line 'Known limits that applied to this run:'
    & $line
    $identityCount = [int]$inv.AgentIdentities
    if ($identityCount -gt 0) {
        & $line '- **Agent-identity sponsors permission.** Microsoft documents this read as application-only with AgentIdentity.ReadWrite.All. It works in testing with delegated read permissions; least privilege is not yet proven.'
    }
    & $line '- **Beta.** EIG-AG004 reads Conditional Access from beta, and EIG-AG005 depends on a beta, preview API. Beta APIs can change without notice.'
    $filterUsed = @(@(Get-EIGProp $Result 'Controls' @()) | ForEach-Object { @($_.Findings) } |
            ForEach-Object { @(Get-EIGProp (Get-EIGProp $_ 'Evidence') 'Policies' @()) } | Where-Object { $_.Match -eq 'Filter' }).Count -gt 0
    if ($filterUsed) {
        & $line '- **Custom security attribute filters** are listed as conditional coverage and not evaluated (EIG-AG004).'
    }
    & $line '- **Point in time.** The evidence describes the tenant when the script ran.'
    & $line

    & $line '## Run details'
    & $line
    & $line "- Collector version: $(Get-EIGProp $Result 'CollectorVersion')"
    & $line "- Schema version: $(Get-EIGProp $Result 'SchemaVersion')"
    & $line "- Data source: $(Get-EIGProp $Result 'DataSource')"
    & $line "- Graph scopes used: $(@(Get-EIGProp $Result 'GraphScopesUsed' @()) -join ', ')"
    $exFile = Get-EIGProp $Result 'ExceptionsFile'
    & $line "- Exceptions file: $(if ($exFile) { $exFile } else { 'none' })"
    if ($isSample) {
        & $line
        & $line $banner
    }
    return $sb.ToString().TrimEnd() + [Environment]::NewLine
}

# ── Main ──────────────────────────────────────────────────────────────────────

# Validate the exceptions file before touching the tenant.
$exceptionList = Import-EIGExceptionList -Path $ExceptionsPath
$exceptionsFile = if ($ExceptionsPath) { Split-Path -Leaf $ExceptionsPath } else { '' }
if ($exceptionList.Count -gt 0) { Write-Status "$($exceptionList.Count) exception(s) loaded from $exceptionsFile." -Level OK }

if (-not (Test-Path -LiteralPath $OutputPath -PathType Container)) { throw "Output folder not found: $OutputPath" }

if ([bool]$ClientId -ne [bool]$CertificateThumbprint) { throw 'Use -ClientId and -CertificateThumbprint together, or neither.' }
if ($ClientId) {
    # App-only: the token carries only the application permissions granted to the app.
    Write-Status "Connecting to Microsoft Graph (tenant: $TenantId) as app $ClientId, app-only..."
    Connect-MgGraph -TenantId $TenantId -ClientId $ClientId -CertificateThumbprint $CertificateThumbprint -NoWelcome
}
else {
    Write-Status "Connecting to Microsoft Graph (tenant: $TenantId), delegated read-only scopes..."
    Connect-MgGraph -TenantId $TenantId -Scopes $REQUIRED_SCOPES -NoWelcome
}
$context = Get-MgContext
$tenantGuid = if ($context -and $context.TenantId) { [string]$context.TenantId } else { $TenantId }
$granted = if ($context -and $context.Scopes) { @($context.Scopes) } else { @() }
if ($granted.Count -gt 0) { Write-Status "Granted: $($granted -join ', ')" }
$missing = @($REQUIRED_SCOPES | Where-Object { $granted.Count -gt 0 -and ($granted -notcontains $_) })
if ($missing.Count -gt 0) { Write-Status "Not granted: $($missing -join ', '). The reads that need them will be Not assessable." -Level Warn }
Write-Status 'Connected.' -Level OK

try {
    $result = Invoke-EIGAssessment -TenantId $tenantGuid -TenantName $TenantName -Exceptions $exceptionList `
        -ExceptionsFile $exceptionsFile -AsOf ([datetime]::UtcNow) -MaxPages $MaxPages
}
finally {
    # -WarningAction: the SDK can warn that it failed to clear its token cache; harmless here.
    Disconnect-MgGraph -ErrorAction SilentlyContinue -WarningAction SilentlyContinue | Out-Null
}

$stamp = [datetime]::UtcNow.ToString('yyyyMMdd-HHmmss')
$jsonPath = Join-Path $OutputPath "EIGAgentEvidence-$stamp.json"
$mdPath = Join-Path $OutputPath "EIGAgentEvidence-$stamp.md"
$json = $result | ConvertTo-Json -Depth 20
Set-Content -LiteralPath $jsonPath -Value $json -Encoding utf8NoBOM
# The report is generated from the JSON as written, so both describe the same findings.
$markdown = ConvertTo-EIGMarkdown -Result ($json | ConvertFrom-Json)
Set-Content -LiteralPath $mdPath -Value $markdown -Encoding utf8NoBOM -NoNewline

Write-Host ''
Write-Host '=============================================================='
Write-Host "  EIG Agent Identity Governance evidence   $($result.AssessmentDate)"
Write-Host "  Tenant:     $(if ($TenantName) { "$TenantName ($tenantGuid)" } else { $tenantGuid })"
Write-Host "  Collector:  $COLLECTOR_VERSION   Data source: Live"
Write-Host '=============================================================='
foreach ($c in $result.Controls) {
    Write-Host ("  {0}  {1,-14} pass {2}, fail {3}, exception {4}, not assessable {5}" -f $c.ControlId, (Get-EIGStatusWord $c.Status),
        $c.Summary.Pass, $c.Summary.Fail, $c.Summary.Exception, $c.Summary.NotAssessable)
}
Write-Host '=============================================================='
if ($result.Errors.Count -gt 0) { Write-Status "$($result.Errors.Count) read(s) failed; see Errors in the report." -Level Warn }
Write-Status "JSON:     $jsonPath" -Level OK
Write-Status "Markdown: $mdPath" -Level OK
