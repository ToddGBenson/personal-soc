<#
.SYNOPSIS
  Unattended weekly network scan for the local Scheduled Task. Collects inventory,
  mechanically checks the NAS + Wi-Fi, diffs hosts vs the previous run, and writes a
  network-status.md fragment for the weekly digest. Read-only. No Claude required.
#>
[CmdletBinding()]
param(
  [string]$Cidr,
  [string]$Root = (Join-Path $env:USERPROFILE 'netassess'),
  # The signed rules of engagement (TheHub #62304). No valid file, no packets.
  [string]$RoePath = (Join-Path (Join-Path $env:USERPROFILE 'netassess') 'roe.md'),
  [string]$NmapPath = "C:\Program Files (x86)\Nmap\nmap.exe",
  # The Weekly Threat Monitor's output folder (TheHub #60988).
  [string]$MonitorRoot = (Join-Path $env:USERPROFILE 'personal-soc\personal-monitor')
)
$ErrorActionPreference = 'Continue'
$today = Get-Date -Format 'yyyy-MM-dd'

# RULES-OF-ENGAGEMENT GATE (TheHub #62304). This scan runs nmap, so it runs only
# when a signed, in-date RoE covers the target. Fails closed: anything short of
# a clear yes (missing file, unsigned, expired, target not listed, no network
# found, the local adapter not on the checked network) logs the reason and
# exits 2 before a folder is made or a packet sent.
# Every run, allowed or refused, appends the RoE file's SHA-256 and modified
# time to roe-audit.log beside the verdict, so an edited RoE shows up.
. "$PSScriptRoot/NetAssess.Verdicts.ps1"
function Get-LocalAdapter {
  # Local read only; nothing is sent. $null when there is no usable adapter
  # (or no Get-NetIPConfiguration, as on a Linux test runner).
  try {
    Get-NetIPConfiguration -ErrorAction Stop | Where-Object { $_.IPv4DefaultGateway -and $_.NetAdapter.Status -eq 'Up' } | Select-Object -First 1
  } catch { $null }
}
$roeText = $null; $roeSha = 'none'; $roeMtime = 'none'
if(Test-Path -LiteralPath $RoePath){
  $roeText = Get-Content -LiteralPath $RoePath -Raw -ErrorAction SilentlyContinue
  try {
    $roeSha = (Get-FileHash -LiteralPath $RoePath -Algorithm SHA256 -ErrorAction Stop).Hash
    $roeMtime = (Get-Item -LiteralPath $RoePath).LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
  } catch { $roeSha = 'unreadable' }
}
function Write-RoeAudit([string]$Verdict, [string]$Why) {
  New-Item -ItemType Directory -Force -Path $Root | Out-Null
  $line = "{0}  {1}  cidr={2}  roe_sha256={3}  roe_mtime_utc={4}  {5}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm'), $Verdict, $Cidr, $roeSha, $roeMtime, $Why
  Add-Content -LiteralPath (Join-Path $Root 'roe-audit.log') -Value $line
  return $line
}
function Stop-Refused([string]$Why) {
  $msg = "REFUSED: no scan ($Why). RoE file: $RoePath"
  $line = Write-RoeAudit 'REFUSED' $Why
  Add-Content -LiteralPath (Join-Path $Root 'roe-refusals.log') -Value $line
  Write-Error $msg
  exit 2
}

$cfg = $null; $ip = $null
if(-not $Cidr){
  $cfg = Get-LocalAdapter
  $ip  = $cfg.IPv4Address.IPAddress
  if($ip){ $Cidr = ($ip -replace '\.\d+$','.0') + '/24' }
}
$roe = Get-RoeVerdict -RoeText $roeText -Cidr $Cidr -Today (Get-Date)
if(-not $roe -or -not $roe.Ok){ Stop-Refused $(if($roe){ $roe.Reason } else { 'the RoE check did not return a verdict' }) }

# The NAS probes, net view and SSDP below go to the local adapter's network,
# not to $Cidr. So the adapter must be inside the target the RoE was checked
# against, or an explicit -Cidr could aim the checked range at one LAN while
# the probes hit another.
if(-not $cfg){
  $cfg = Get-LocalAdapter
  $ip  = $cfg.IPv4Address.IPAddress
}
if(-not $ip -or -not (Test-IpInCidr -Ip $ip -Cidr $Cidr)){
  Stop-Refused "the local adapter ($(if($ip){ $ip } else { 'none found' })) is not inside the checked target $Cidr, and the probes follow the adapter"
}
$null = Write-RoeAudit 'ALLOWED' $roe.Reason
Write-Host "RoE ok: $($roe.Reason)"

$out = Join-Path $Root $today
New-Item -ItemType Directory -Force -Path $out, "$out\raw" | Out-Null
$nasGuess = ($ip -replace '\.\d+$','.5')   # NAS default; adjust if moved

# discovery via the skill's inventory builder
& (Join-Path $PSScriptRoot 'Invoke-NetDiscovery.ps1') -Cidr $Cidr -LocalIp $ip -OutDir $out -NmapPath $NmapPath *> "$out\raw\discovery-run.txt"
$curCount = (Import-Csv "$out\inventory.csv").Count

# find previous engagement folder (most recent dated dir before today)
$prev = Get-ChildItem $Root -Directory | Where-Object { $_.Name -match '^\d{4}-\d{2}-\d{2}' -and $_.Name -lt $today } |
        Sort-Object Name | Select-Object -Last 1
$hostDelta = "n/a (no prior run)"
if($prev -and (Test-Path "$($prev.FullName)\inventory.csv")){
  # By MAC, or by address for a host with none (Get-InventoryHostKey).
  $bMac = @(Import-Csv "$($prev.FullName)\inventory.csv" | ForEach-Object { Get-InventoryHostKey $_ })
  $cMac = @(Import-Csv "$out\inventory.csv" | ForEach-Object { Get-InventoryHostKey $_ })
  $added = @($cMac | Where-Object { $bMac -notcontains $_ }).Count
  $removed = @($bMac | Where-Object { $cMac -notcontains $_ }).Count
  $hostDelta = "+$added / -$removed vs $($prev.Name)"
}

# mechanical NAS checks
# The ladder that reads this lives in NetAssess.Verdicts.ps1 with fixtures in
# tests/Test-NfsVerdict.ps1. It is out of here because the only way anybody has
# ever checked it is by scanning the live LAN -- #8 was validated that way, and
# #9 could not be, for a good reason.
#
# #9: two states that ARE definite answers were reported as unknown, so the
# gate stayed shut on questions that had been answered. Port 111 CLOSED was
# lumped in with "no output at all" as 'unknown (scan failed)', so a correctly
# hardened NAS could never pass. And rpcinfo already enumerates the registered
# programs -- if neither mountd nor nfs is among them, nothing serves exports.
#
# What stays unknown stays unknown: filtered, and "NFS registered but showmount
# returned no list", which is the case #9 says is worth knowing about quickly.
#
# #9 again: 09-07 and 09-14 were 'unknown' while the runs either side got a
# definite answer from the same NAS -- one probe that went unanswered shut the
# gate for a week, and its output was never kept. Retry (only a definite
# answer stops it, so a non-answer cannot become a pass) and keep every
# attempt in raw\nas-nfs.txt.
$nfsRun = Get-NfsExportVerdictWithRetry -Attempts 3 -Probe {
  & $NmapPath -sT -Pn -p111 --script nfs-showmount,rpcinfo $nasGuess 2>&1
}
$i = 0
$nfsRun.Texts | ForEach-Object { $i++; "===== attempt $i of $($nfsRun.Attempts)"; $_ } |
  Set-Content "$out\raw\nas-nfs.txt"
$nfsOpen = $nfsRun.Verdict

$smb = (& $NmapPath -sT -Pn '-p139,445' --script smb-protocols $nasGuess 2>$null | Out-String)
$smbv1 = if($smb -match 'NT LM 0\.12'){'SMBv1 ENABLED'} elseif($smb -match '2\.0\.2|3\.1\.1'){'SMB2/3 only'} else{'unknown'}
# WAS: `(net view ... | Select-String 'Disk').Count`. Two faults (TheHub #60852):
# only a count reached network-status.md, so nobody could see WHICH shares were
# listed; and a net view that failed outright (NAS off, "System error 53")
# counted 0 - the same as a NAS that lists nothing. Get-NetViewShareVerdict
# (fixtures in tests/Test-NetViewShareVerdict.ps1) names the shares and says
# 'unknown' when net view did not answer. netassess-ingest gates on both.
# Note: net view runs as the Scheduled Task's account, so "anonymous" here
# means "listed without credentials being supplied to this command".
$netView = net view "\\$nasGuess" 2>&1 | Out-String
$netView | Set-Content "$out\raw\nas-netview.txt"
$anon = (Get-NetViewShareVerdict -NetViewText $netView).Status

# mechanical Wi-Fi checks
# WAS: `if($wifi -match 'SmartLife-6A82')`. It matched ONE SSID by NAME and
# never read the Authentication field, so it had two blind spots that both
# fail toward "all clear": it would still call that network OPEN after it was
# secured, and it reported "no known open AP" for every rogue or misconfigured
# AP it had not been told about. A control that can only find the problem it
# already knows is not a control.
#
# Then: ANY network whose authentication was Open failed the gate - including
# a neighbour's ISP hotspot through the wall, which nobody here can fix.
#
# Now: Get-OpenApVerdict (NetAssess.Verdicts.ps1, fixtures in
# tests/Test-OpenApVerdict.ps1) flags an open network when the gateway serves
# it OR it is strong enough to be inside the house, and names weak unrelated
# ones as neighbours without failing on them.
$gwIp  = $cfg.IPv4DefaultGateway.NextHop
$gwMac = (Get-NetNeighbor -IPAddress $gwIp -InterfaceIndex $cfg.InterfaceIndex -ErrorAction SilentlyContinue |
          Where-Object { $_.LinkLayerAddress -and $_.LinkLayerAddress -ne '00-00-00-00-00-00' } |
          Select-Object -First 1).LinkLayerAddress
$wifiTxt = netsh wlan show networks mode=bssid 2>&1 | Out-String
$wifiTxt | Set-Content "$out\raw\wifi-airscan.txt"
$openAP = Get-OpenApVerdict -NetshText $wifiTxt -GatewayMac $gwMac

# external (WAN) exposure — what the internet sees (needs the home public IP, so it runs locally)
& (Join-Path $PSScriptRoot 'Get-ExternalExposure.ps1') -OutDir $out *> "$out\raw\external-run.txt"
# WAS: the WAN value defaulted to 'n/a' and kept it for a missing
# external-exposure.json and for one that would not parse. netassess-ingest fails only on 'unknown', so from
# 2026-08-24 to 2026-10-19 every weekly run passed a WAN check that had not
# answered (TheHub #60987). Get-WanPortsVerdict (NetAssess.Verdicts.ps1,
# fixtures in tests/Test-WanPortsVerdict.ps1) says 'unknown' for both, and
# keeps the old wording for a definite answer.
$extPorts = Get-WanPortsVerdict -ExposureJsonPath "$out\external-exposure.json"
if($extPorts -like 'unknown*'){ Write-Warning "WAN ports: $extPorts" }

# Threat monitor freshness (TheHub #60988). The monitor ran nothing for four
# Sundays while its Scheduled Task reported result 0; its output is only on
# local disk. It rides on this report: a complete run more than 7 days old is
# 'unknown', which netassess-ingest fails on. Folder names and dates only -
# nothing inside a run is read (Get-MonitorFreshnessVerdict, fixtures in
# tests/Test-MonitorFreshness.ps1).
$monitorFresh = (Get-MonitorFreshnessVerdict -Root $MonitorRoot -Today (Get-Date)).Status

# findings.json + posture score (TheHub #60989). Compare-Assessment.ps1 needs
# findings.json, and until now only a full engagement wrote one, so the score
# and the finding-level diff never ran on schedule. Every run now writes the
# five checks above under stable ids ('unknown' / 'n/a' -> untested, never
# resolved; an untested one keeps the last state a run observed, and when),
# compares them with the newest earlier WEEKLY findings.json (a full
# engagement's is never the baseline), and adds the last bullet below. The
# six lines above it keep their wording: netassess-ingest matches substrings
# of them. Fixtures: tests/Test-WeeklyFindings.ps1.
$findings = @(ConvertTo-WeeklyFindings -NfsVerdict $nfsOpen -SmbVerdict $smbv1 -SharesVerdict $anon `
                -OpenApVerdict $openAP -WanVerdict $extPorts)
$posture = Write-WeeklyFindings -Findings $findings -OutDir $out -Root $Root -Today $today `
             -ComparePath (Join-Path $PSScriptRoot 'Compare-Assessment.ps1')
$postureScore = if ($posture.Value) { $posture.Value } else { 'not scored (the posture score did not run)' }

@"
## Network status — $today (local scheduled scan)

- **Hosts:** $curCount live ($hostDelta)
- **NAS NFS exports:** $nfsOpen
- **NAS SMB:** $smbv1
- **NAS anonymous shares listed:** $anon
- **Open Wi-Fi AP:** $openAP
- **WAN (external) ports visible:** $extPorts
- **Threat monitor last run:** $monitorFresh
- **Posture score:** $postureScore

_Raw data + inventory.csv in $out. Full CIS findings + digest: run the network-assessment skill or fold into the weekly digest._
"@ | Set-Content "$out\network-status.md"

Write-Host "Wrote $out\network-status.md"
Get-Content "$out\network-status.md"
