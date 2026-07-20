<#
.SYNOPSIS
    Pull the Dynacop Threat Feed (plaintext IP list) and block those IPs in Windows Firewall.

.DESCRIPTION
    Creates the new block rule FIRST, then removes the previous one, so the machine is
    never left without a block rule if a step fails. Intended to propagate the feed to a
    host other than the ones Dynacop already protects. Schedule with Task Scheduler.
    Requires an elevated (Administrator) session.

.PARAMETER EmptyFeedPolicy
    What to do when the feed returns no IPs:
      KeepExisting (default) - leave the current rule in place
      Clear                  - remove the rule (unblock everyone)
      Fail                   - exit with an error and change nothing

.EXAMPLE
    $env:DYNACOP_API_KEY = "dyn_live_XXXXXXXX"
    ./Update-DynacopFirewall.ps1
#>
param(
    [ValidateSet('KeepExisting', 'Clear', 'Fail')]
    [string]$EmptyFeedPolicy = 'KeepExisting'
)
$ErrorActionPreference = "Stop"

$Api = "https://api.dynacop.com/api/v1/attacks?format=text&blocked=true"
$Key = $env:DYNACOP_API_KEY
if (-not $Key) { throw "Set DYNACOP_API_KEY to your dyn_live_ key" }
$RuleName = "Dynacop Threat Feed"

$resp = Invoke-WebRequest -Uri $Api -Headers @{ Authorization = "Bearer $Key" } -UseBasicParsing
if ($resp.StatusCode -ne 200) { throw "Feed request failed: HTTP $($resp.StatusCode)" }

# Keep only valid IP literals (rejects any error body that slipped through).
$parsed = [ref]([System.Net.IPAddress]::Any)
$ips = $resp.Content -split "`n" |
    ForEach-Object { $_.Trim() } |
    Where-Object { $_ -and [System.Net.IPAddress]::TryParse($_, $parsed) }

if (-not $ips) {
    switch ($EmptyFeedPolicy) {
        'Fail'  { throw "Feed is empty; failing per -EmptyFeedPolicy Fail." }
        'Clear' {
            Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue | Remove-NetFirewallRule
            Write-Host "Feed empty; removed rule '$RuleName' per -EmptyFeedPolicy Clear."
            return
        }
        default {
            Write-Host "Feed empty; left '$RuleName' unchanged per -EmptyFeedPolicy KeepExisting."
            return
        }
    }
}

# Create the NEW rule first (a brief overlap of two block rules is safe), then remove
# the previous one identified by its rule Name.
$new = New-NetFirewallRule -DisplayName $RuleName -Direction Inbound -Action Block -RemoteAddress $ips
Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -ne $new.Name } |
    Remove-NetFirewallRule

Write-Host "Blocked $($ips.Count) IP(s) via firewall rule '$RuleName' (new rule created, old removed)."
