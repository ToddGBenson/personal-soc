<#
.SYNOPSIS
    Get-NmapUpHost and Get-DiscoveryInventory against constructed input. No network.

.DESCRIPTION
    inventory.csv used to be the neighbour (ARP) table alone. Two things fell
    out of it without anybody noticing:

      * a host on the local segment that answered the nmap sweep but whose
        neighbour entry was not in a confirmed state when the table was read;
      * every host on a routed segment, because a host behind a router never
        has a neighbour entry here. A routed zone always wrote 0 hosts.

    These fixtures pin the rule that replaced it: the inventory is the union
    of the confirmed neighbour entries and the hosts nmap saw answer.

    ALL FIXTURES ARE CONSTRUCTED. The repository is public, so the addresses
    are documentation ranges (RFC 5737) and the MACs are invented.

.NOTES
    Usage: pwsh -NoProfile -File skills/network-assessment/tests/Test-DiscoveryInventory.ps1
    Also runs under Windows PowerShell 5.1, which is what the Scheduled Task uses.
    ASCII only.
#>

$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../scripts/NetAssess.Verdicts.ps1"

$pass = 0; $fail = 0
function Check([string]$Name, [scriptblock]$Test, [string]$Shown) {
    if (& $Test) { Write-Host ("  [ok]   {0,-58} {1}" -f $Name, $Shown); $script:pass++ }
    else { Write-Host ("  [FAIL] {0,-58} got '{1}'" -f $Name, $Shown); $script:fail++ }
}
function Nbr([string]$Ip, [string]$Mac, [string]$State) {
    [pscustomobject]@{ IPAddress = $Ip; LinkLayerAddress = $Mac; State = $State }
}

# ---- nmap -sn text ---------------------------------------------------------

$sweep = @'
Starting Nmap 7.98 ( https://nmap.org ) at 2026-01-01 00:00 +0000
Nmap scan report for 192.0.2.1
Host is up (0.0010s latency).
Nmap scan report for storage.example (192.0.2.5)
Host is up (0.0020s latency).
Nmap scan report for 192.0.2.14
Host is up.
Nmap scan report for 192.0.2.77 [host down]
Nmap scan report for 192.0.2.5
Host is up (0.0020s latency).
Nmap done: 256 IP addresses (3 hosts up) scanned in 9.10 seconds
'@

$up = @(Get-NmapUpHost -NmapText $sweep)
Check 'a bare address is read'            { $up -contains '192.0.2.1' }  ($up -join ',')
Check 'a named host gives its address'    { $up -contains '192.0.2.5' }  ($up -join ',')
Check 'a host reported down is not up'    { $up -notcontains '192.0.2.77' } ($up -join ',')
Check 'an address listed twice counts once' { $up.Count -eq 3 }          ([string]$up.Count)
Check 'empty text is no hosts'            { @(Get-NmapUpHost -NmapText '').Count -eq 0 } ([string]@(Get-NmapUpHost -NmapText '').Count)
Check 'a CRLF capture reads the same'     { @(Get-NmapUpHost -NmapText ($sweep -replace "`r?`n", "`r`n")).Count -eq 3 } ([string]@(Get-NmapUpHost -NmapText ($sweep -replace "`r?`n", "`r`n")).Count)

# ---- the union -------------------------------------------------------------

$neighbours = @(
    (Nbr '192.0.2.1'  'AA-00-00-00-00-01' 'Reachable'),
    (Nbr '192.0.2.5'  'AA-00-00-00-00-05' 'Stale'),       # answered nmap, entry aged out
    (Nbr '192.0.2.30' 'AA-00-00-00-00-30' 'Reachable'),   # drops TCP probes, answers ARP
    (Nbr '192.0.2.99' 'AA-00-00-00-00-99' 'Stale')        # answered nothing this run
)
$inv = @(Get-DiscoveryInventory -NmapUp $up -Neighbor $neighbours -ExcludeIp '192.0.2.14')
$ips = ($inv | ForEach-Object { $_.IP }) -join ','

Check 'a confirmed neighbour is a host'            { $ips -match '192\.0\.2\.30' } $ips
Check 'a host only nmap saw is a host'             { $ips -match '192\.0\.2\.5(,|$)' } $ips
Check 'its MAC comes from the aged-out entry'      { ($inv | Where-Object IP -eq '192.0.2.5').MAC -eq 'AA-00-00-00-00-05' } ([string]($inv | Where-Object IP -eq '192.0.2.5').MAC)
Check 'and it is marked as found by nmap'          { ($inv | Where-Object IP -eq '192.0.2.5').Source -eq 'nmap' } ([string]($inv | Where-Object IP -eq '192.0.2.5').Source)
Check 'a stale entry nothing confirmed is left out' { $ips -notmatch '192\.0\.2\.99' } $ips
Check 'the scanning host is left out'              { $ips -notmatch '192\.0\.2\.14' } $ips
Check 'seen both ways is one row'                  { @($inv | Where-Object IP -eq '192.0.2.1').Count -eq 1 } ([string]@($inv | Where-Object IP -eq '192.0.2.1').Count)
Check 'and says so'                                { ($inv | Where-Object IP -eq '192.0.2.1').Source -eq 'arp+nmap' } ([string]($inv | Where-Object IP -eq '192.0.2.1').Source)
Check 'ARP alone says arp'                         { ($inv | Where-Object IP -eq '192.0.2.30').Source -eq 'arp' } ([string]($inv | Where-Object IP -eq '192.0.2.30').Source)
Check 'three hosts in all'                         { $inv.Count -eq 3 } ([string]$inv.Count)
Check 'in address order'                           { $ips -eq '192.0.2.1,192.0.2.5,192.0.2.30' } $ips

# ---- a routed segment: no neighbour entries at all -------------------------

$routed = @(Get-DiscoveryInventory -NmapUp @('198.51.100.20', '198.51.100.3') -Neighbor @() -ExcludeIp '192.0.2.14')
Check 'a routed zone is not empty'                 { $routed.Count -eq 2 } ([string]$routed.Count)
Check 'its hosts have no MAC'                      { -not ($routed | Where-Object { $_.MAC }) } (($routed | ForEach-Object { $_.MAC }) -join ',')
Check 'and state Answered'                         { @($routed | Where-Object State -eq 'Answered').Count -eq 2 } (($routed | ForEach-Object { $_.State }) -join ',')
Check 'sorted by the whole address'                { $routed[0].IP -eq '198.51.100.3' } ([string]$routed[0].IP)

# ---- nothing at all --------------------------------------------------------

Check 'no input is no hosts, not an error'         { @(Get-DiscoveryInventory -NmapUp @() -Neighbor @()).Count -eq 0 } ([string]@(Get-DiscoveryInventory -NmapUp @() -Neighbor @()).Count)

# ---- the key a host is compared by -----------------------------------------

Check 'a host with a MAC is keyed by it, upper case' { (Get-InventoryHostKey ([pscustomobject]@{ IP = '192.0.2.5'; MAC = 'aa-00-00-00-00-05' })) -eq 'AA-00-00-00-00-05' } (Get-InventoryHostKey ([pscustomobject]@{ IP = '192.0.2.5'; MAC = 'aa-00-00-00-00-05' }))
Check 'a host without one is keyed by its address'   { (Get-InventoryHostKey ([pscustomobject]@{ IP = '198.51.100.3'; MAC = '' })) -eq 'ip:198.51.100.3' } (Get-InventoryHostKey ([pscustomobject]@{ IP = '198.51.100.3'; MAC = '' }))

Write-Host ""
if ($fail -eq 0) {
    Write-Host "  $pass passed, 0 failed"
    exit 0
} else {
    Write-Host "  $pass passed, $fail FAILED"
    exit 1
}
