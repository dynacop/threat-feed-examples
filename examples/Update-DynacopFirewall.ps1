<#
.SYNOPSIS
    Pull the Dynacop Threat Feed (plaintext IP list) and block those IPs in Windows Firewall.

.DESCRIPTION
    Creates or refreshes a single inbound block rule "Dynacop Threat Feed" with the current
    attacker IP list. Intended to propagate the feed to a machine or perimeter host other than
    the ones Dynacop already protects. Run on a schedule (Task Scheduler) to keep it fresh.
    Requires an elevated (Administrator) PowerShell session.

.EXAMPLE
    $env:DYNACOP_API_KEY = "dyn_live_XXXXXXXX"
    ./Update-DynacopFirewall.ps1
#>
$ErrorActionPreference = "Stop"

$Api = "https://api.dynacop.com/api/v1/attacks?format=text&blocked=true"
$Key = $env:DYNACOP_API_KEY
if (-not $Key) { throw "Set DYNACOP_API_KEY to your dyn_live_ key" }
$RuleName = "Dynacop Threat Feed"

$resp = Invoke-WebRequest -Uri $Api -Headers @{ Authorization = "Bearer $Key" } -UseBasicParsing
$ips = $resp.Content -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ }

if (-not $ips) {
    Write-Host "Feed is empty; leaving the firewall unchanged."
    return
}

# Replace the rule so removed IPs are unblocked too.
Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName $RuleName -Direction Inbound -Action Block -RemoteAddress $ips | Out-Null

Write-Host "Blocked $($ips.Count) IP(s) via firewall rule '$RuleName'."
