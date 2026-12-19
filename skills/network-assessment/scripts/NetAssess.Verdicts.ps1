<#
.SYNOPSIS
    Classifiers for the weekly network scan, separated so they can be tested
    without a network.

.DESCRIPTION
    These were inline in Invoke-WeeklyNetworkScan.ps1. They are here because
    the only way anybody has ever checked them is by scanning the live LAN --
    #8 was validated that way, and #9 could not be, because answering "is the
    NAS exporting NFS?" by scanning the NAS ad hoc from an agent session is
    the wrong way to answer a question about somebody's own storage.

    A classifier that takes text and returns a verdict can be tested against
    recorded output instead. tests/Test-NfsVerdict.ps1 does that.

.NOTES
    ASCII only.
#>

function Get-NfsExportVerdict {
    <#
    .SYNOPSIS
        What the NFS scan actually established, from nmap's output text.

    .DESCRIPTION
        Everything that is not a definite answer returns a string beginning
        'unknown', and the pipeline treats 'unknown' as "did not run, so not a
        pass". That is the right default and it is preserved: the unrecognised
        case below is unknown, not a pass.

        The defect this fixes is the opposite one. Two states that ARE definite
        answers were being reported as unknown, so the gate stayed shut on a
        question that had in fact been answered:

          1. Port 111 CLOSED. nmap ran, connected, and was refused. There is no
             rpcbind, so there is no NFS export service. The old code called
             this 'unknown (scan failed)' -- it had lumped closed in with "no
             output at all" -- so a correctly-hardened NAS could never pass.

          2. Port 111 open, rpcinfo enumerated the registered programs, and
             neither mountd nor nfs is among them. rpcbind is listening for
             something else. Nothing serves exports, which is a definite pass.

        Genuinely-unknown states stay unknown, and they are the ones worth
        seeing named separately rather than as one word:

          - FILTERED. Something dropped the packet. Nothing was learned.
          - Open, NFS registered, and showmount returned no list. This is the
            case #9 says is worth knowing about quickly -- it is either good
            posture (enumeration restricted to known clients) or exports that
            something incidental is hiding, and the two are not separable from
            here.
          - nmap did not run at all.

    .PARAMETER NmapText
        Combined stdout/stderr of
        `nmap -sT -Pn -p111 --script nfs-showmount,rpcinfo <target>`.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$NmapText)

    $text = if ($null -eq $NmapText) { '' } else { $NmapText }

    # An export is any path nfs-showmount actually lists, under any prefix.
    # (#8: the previous version matched '/mnt/', a Synology shape, against a
    # Western Digital NAS.)
    $exports = [regex]::Matches($text, '(?m)^\|[_ ]*\s*(/\S+)') |
        ForEach-Object { $_.Groups[1].Value }

    if ($exports.Count) {
        return 'EXPORTS PRESENT (' + ($exports -join ', ') + ')'
    }
    if ($text -match 'No NFS mounts available') {
        return 'service reachable, no exports'
    }

    # `Nmap done:` is nmap's own statement that it completed. Without it the
    # binary was missing, killed, or died -- and no port state below can be
    # trusted, including a missing one.
    if ($text -notmatch '(?m)^Nmap done:') {
        return 'unknown (nmap did not complete)'
    }

    if ($text -match '(?m)^111/(tcp|udp)\s+closed') {
        return 'no NFS service (port 111 closed)'
    }
    if ($text -match '(?m)^111/(tcp|udp)\s+filtered') {
        return 'unknown (port 111 filtered - nothing was learned)'
    }

    if ($text -match '(?m)^111/(tcp|udp)\s+open') {
        # rpcinfo's NSE output is a table of the programs registered with
        # rpcbind. Its presence is required before drawing a NEGATIVE
        # conclusion from it: "rpcinfo listed no mountd" only means anything
        # if rpcinfo produced a listing at all.
        $rpcinfoRan = $text -match '(?m)^\|[_ ]?\s*rpcinfo:'
        $nfsRegistered = $text -match '(?im)^\|.*\b(mountd|nfs(_acl)?)\b'

        if ($rpcinfoRan -and -not $nfsRegistered) {
            return 'rpcbind reachable, no NFS service registered'
        }
        if ($nfsRegistered) {
            return 'unknown (NFS registered, exports not enumerable)'
        }
        return 'unknown (service reachable, rpcinfo produced no listing)'
    }

    # nmap completed and said nothing about port 111. Not a pass.
    return 'unknown (nmap completed but reported no state for port 111)'
}

function Get-NfsExportVerdictWithRetry {
    <#
    .SYNOPSIS
        Run the NFS probe up to -Attempts times and keep the first definite
        answer, with every raw output kept as evidence.

    .DESCRIPTION
        #9: the scheduled scans of 2026-09-07 and 2026-09-14 reported
        'unknown (service reachable, exports not enumerable)', which shut the
        weekly gate for two weeks. The runs either side of them (09-05, and
        every run from 09-21 on) got a definite 'No NFS mounts available' from
        the same NAS with the same command, and three probes on 2026-10-17
        answered identically. The non-answer was not the NAS's state; it was
        one probe that did not get a reply. A single attempt let it stand for
        a week, and because the nmap text was never written to disk nobody
        could see why.

        So: ask again, and stop at the first verdict that does not begin
        'unknown'. This cannot turn a non-answer into a pass -- only a probe
        that actually returned a definite answer ends the loop, and if every
        attempt is unknown the result is still unknown. Every attempt's raw
        text is returned so the caller can keep it.

    .PARAMETER Probe
        Scriptblock returning the nmap text for one attempt.
    .PARAMETER Attempts
        Maximum number of probes.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][scriptblock]$Probe,
        [ValidateRange(1, 10)][int]$Attempts = 3
    )

    $texts = @()
    $verdict = 'unknown (no probe ran)'
    for ($i = 1; $i -le $Attempts; $i++) {
        $text = (& $Probe | Out-String)
        $texts += $text
        $verdict = Get-NfsExportVerdict -NmapText $text
        if ($verdict -notlike 'unknown*') { break }
    }
    $n = $texts.Count
    if ($n -gt 1) {
        if ($verdict -like 'unknown*') {
            $verdict += " (all $n attempts)"
        } else {
            $verdict += " (answered on attempt $n of $Attempts)"
        }
    }
    [pscustomobject]@{ Verdict = $verdict; Attempts = $n; Texts = $texts }
}

function Test-GatewayServedBssid {
    <#
    .SYNOPSIS
        True when a BSSID is one the home gateway's own radio derives from its
        LAN MAC.

    .DESCRIPTION
        Consumer gateways number their BSSIDs off the LAN MAC: octets 2-5 are
        kept, the last octet moves a few steps, and the first octet often gets
        the locally-administered bit set for the extra SSIDs (a guest network
        on 70:..:f0's gateway shows up as 8a:..:f5 or 92:..:f0). So the first
        octet is ignored, octets 2-5 must match exactly, and the last may
        differ by up to 16.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([string]$Bssid, [string]$GatewayMac)

    $b = @($Bssid -split '[:-]' | Where-Object { $_ })
    $g = @($GatewayMac -split '[:-]' | Where-Object { $_ })
    if ($b.Count -ne 6 -or $g.Count -ne 6) { return $false }
    for ($i = 1; $i -le 4; $i++) {
        if ($b[$i].ToLower() -ne $g[$i].ToLower()) { return $false }
    }
    $delta = [Convert]::ToInt32($b[5], 16) - [Convert]::ToInt32($g[5], 16)
    return ([Math]::Abs($delta) -le 16)
}

function Get-OpenApVerdict {
    <#
    .SYNOPSIS
        Which open Wi-Fi networks are this household's problem, from
        `netsh wlan show networks mode=bssid` text.

    .DESCRIPTION
        The previous check reported ANY open network in the air. That made the
        weekly gate fail on a neighbour's ISP hotspot (an open "CoxWiFi" from
        the next house, 30% signal) - a result nobody here can act on, and a
        red gate that is red for good is one people learn to ignore.

        The obvious fix - only count networks the home gateway serves - is
        wrong the other way. August's real Critical was a smart plug stuck in
        setup mode broadcasting its own open SSID from its own MAC; the
        gateway had nothing to do with it. So an open network is treated as
        in-home when EITHER:

          - one of its BSSIDs is derived from the gateway's MAC, or
          - its strongest BSSID is at or above -InHomeSignal percent, which is
            what a device inside the house looks like.

        Only weak open networks unrelated to the gateway are set aside as
        neighbours, and they are still named, without the word the pipeline
        gates on. If the gateway MAC is unknown, everything open is in-home:
        not being able to tell must fail toward the alert.

        A neighbour's open AP close enough to cross the threshold will still
        be flagged. That is the safe direction to be wrong in.

    .PARAMETER NetshText
        Output of `netsh wlan show networks mode=bssid`.
    .PARAMETER GatewayMac
        The default gateway's MAC from the neighbour table. Empty if unknown.
    .PARAMETER InHomeSignal
        Signal percent at or above which an open AP counts as in-home.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$NetshText,
        [string]$GatewayMac = '',
        [int]$InHomeSignal = 60
    )

    $text = if ($null -eq $NetshText) { '' } else { $NetshText }
    if ($text -match 'not running|is not enabled|no wireless interface|There is no wireless') {
        # A missing adapter or a stopped WLAN service must NOT read as an
        # all-clear. The pipeline treats 'unknown' as "did not run".
        return 'unknown (no usable wireless interface)'
    }

    $nets = @()
    $cur = $null
    foreach ($line in ($text -split "`r?`n")) {
        if ($line -match '^\s*SSID\s+\d+\s*:\s*(.*)$') {
            $name = $Matches[1].Trim()
            $cur = [pscustomobject]@{
                Name = $(if ($name) { $name } else { '<hidden SSID>' })
                Auth = ''; Bssids = @(); MaxSignal = 0
            }
            $nets += $cur
        } elseif ($cur -and $line -match '^\s*Authentication\s*:\s*(.*)$') {
            $cur.Auth = $Matches[1].Trim()
        } elseif ($cur -and $line -match '^\s*BSSID\s+\d+\s*:\s*([0-9A-Fa-f:-]{17})') {
            $cur.Bssids += $Matches[1]
        } elseif ($cur -and $line -match '^\s*Signal\s*:\s*(\d+)%') {
            $cur.MaxSignal = [Math]::Max($cur.MaxSignal, [int]$Matches[1])
        }
    }

    $inHome = @()
    $neighbours = @()
    foreach ($n in ($nets | Where-Object { $_.Auth -eq 'Open' })) {
        $served = $false
        if ($GatewayMac) {
            foreach ($b in $n.Bssids) {
                if (Test-GatewayServedBssid -Bssid $b -GatewayMac $GatewayMac) { $served = $true }
            }
        }
        if (-not $GatewayMac) {
            $inHome += "$($n.Name) (gateway MAC unknown)"
        } elseif ($served) {
            $inHome += "$($n.Name) (served by the gateway)"
        } elseif ($n.MaxSignal -ge $InHomeSignal) {
            $inHome += "$($n.Name) ($($n.MaxSignal)% signal)"
        } else {
            $neighbours += "$($n.Name) $($n.MaxSignal)%"
        }
    }

    $aside = if ($neighbours.Count) { "neighbouring, not ours: " + ($neighbours -join ', ') } else { '' }
    if ($inHome.Count) {
        $v = ($inHome -join ', ') + ' OPEN - broadcasting'
        if ($aside) { $v += "; $aside" }
        return $v
    }
    if ($aside) { return "no open AP of ours ($aside)" }
    return 'no open AP'
}

# ---------------------------------------------------------------------------
# External (WAN) exposure against an allowlist  (TheHub #60852)
#
# external-exposure used to print "Ports are visible from the internet" and
# exit 0, so a port Shodan could see on the household IP was a green build
# (2026-10: 7547 open, job succeeded). The rule now: every public port must be
# named in config/exposure-allowlist.yml, or the check fails.
# ---------------------------------------------------------------------------

function Read-ExposureAllowlist {
    <#
    .SYNOPSIS
        The ports config/exposure-allowlist.yml accepts as intentional.

    .DESCRIPTION
        No YAML module is assumed: the task image is stock PowerShell and the
        Scheduled Task is Windows PowerShell 5.1. So this reads one key,
        `allowed_ports`, in exactly three shapes, and THROWS on anything else.
        A file that cannot be read is a check that cannot run, and that must
        not become "nothing is allowlisted, so..." or "everything is":

            allowed_ports: []
            allowed_ports: [443, 8443]
            allowed_ports:
              - port: 443          # further keys (reason:) are ignored
                reason: ...
              - 8443

    .PARAMETER Path
        The allowlist file.

    .OUTPUTS
        [int[]] - possibly empty. Never $null on success.
    #>
    # object[] is how the analyser reads `return , $array`; the elements are
    # int and the array arrives whole (an empty list stays an empty array).
    [CmdletBinding()]
    [OutputType([object[]])]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "exposure allowlist not found: $Path"
    }
    # Comments go first, so a '#' inside a reason cannot be read as data.
    $lines = @(Get-Content -LiteralPath $Path | ForEach-Object { ($_ -replace '\s+#.*$', '') -replace '^\s*#.*$', '' })

    function ConvertTo-Port([string]$Text) {
        $n = 0
        if (-not [int]::TryParse($Text.Trim(), [ref]$n) -or $n -lt 1 -or $n -gt 65535) {
            throw "exposure allowlist ${Path}: '$Text' is not a port number (1-65535)"
        }
        return $n
    }

    $keyAt = -1
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match '^allowed_ports\s*:(.*)$') { $keyAt = $i; break }
    }
    if ($keyAt -lt 0) { throw "exposure allowlist ${Path}: no 'allowed_ports:' key" }

    $ports = New-Object System.Collections.Generic.List[int]
    $rest = $Matches[1].Trim()
    if ($rest) {
        if ($rest -notmatch '^\[(.*)\]$') { throw "exposure allowlist ${Path}: 'allowed_ports: $rest' is neither [] nor a list" }
        foreach ($p in ($Matches[1] -split ',')) { if ($p.Trim()) { $ports.Add((ConvertTo-Port $p)) } }
        return , $ports.ToArray()
    }

    for ($i = $keyAt + 1; $i -lt $lines.Count; $i++) {
        $l = $lines[$i]
        if (-not $l.Trim()) { continue }
        if ($l -match '^\S') { break }                                   # next top-level key
        if ($l -match '^\s*-\s*port\s*:\s*(.+)$') { $ports.Add((ConvertTo-Port $Matches[1])); continue }
        if ($l -match '^\s*-\s*[A-Za-z_]+\s*:')   { continue }               # item opens with reason:, port: follows
        if ($l -match '^\s*-\s*(.+)$')            { $ports.Add((ConvertTo-Port $Matches[1])); continue }
        if ($l -match '^\s+port\s*:\s*(.+)$')     { $ports.Add((ConvertTo-Port $Matches[1])); continue }
        if ($l -match '^\s+[A-Za-z_]+\s*:')       { continue }               # reason: etc. under an item
        throw "exposure allowlist ${Path}: cannot read line '$($l.Trim())'"
    }
    return , $ports.ToArray()
}

function Get-ExposureVerdict {
    <#
    .SYNOPSIS
        Which of the publicly visible ports are not on the allowlist.

    .PARAMETER Ports
        Ports InternetDB reports open on the public IP. Empty or $null means
        none visible.

    .PARAMETER Allowed
        Read-ExposureAllowlist's result.

    .OUTPUTS
        Pass (bool), Unexpected (int[]), Allowlisted (int[]), Summary (string).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([int[]]$Ports, [int[]]$Allowed)

    $seen = @($Ports | Where-Object { $null -ne $_ } | Sort-Object -Unique)
    $ok = @($Allowed)
    $unexpected = @($seen | Where-Object { $ok -notcontains $_ })
    $listed = @($seen | Where-Object { $ok -contains $_ })

    $summary = if (-not $seen.Count) { 'no public ports visible' }
    elseif ($unexpected.Count) { "NOT ALLOWLISTED: $($unexpected -join ', ')" + $(if ($listed.Count) { " (allowlisted: $($listed -join ', '))" } else { '' }) }
    else { "all visible ports allowlisted: $($listed -join ', ')" }

    return [pscustomobject]@{
        Pass        = ($unexpected.Count -eq 0)
        Unexpected  = [int[]]$unexpected
        Allowlisted = [int[]]$listed
        Summary     = $summary
    }
}

function Get-WanPortsVerdict {
    <#
    .SYNOPSIS
        The value of network-status.md's WAN line, from external-exposure.json.

    .DESCRIPTION
        TheHub #60987: the WAN line read 'n/a' when external-exposure.json was
        missing and when it would not parse, and netassess-ingest fails only
        on 'unknown'. So every weekly run from 2026-08-24 to 2026-10-19 passed
        a WAN check that never answered. A check that did not answer now says
        'unknown', the word the gate fails on; a definite answer keeps the
        wording the line has always had.

          missing file             unknown (no external-exposure.json; see raw/external-run.txt)
          empty / not JSON         unknown (external-exposure.json unreadable: <why>)
          no ports field           unknown (external-exposure.json has no ports list)
          ports: [] or null        none visible (ConvertTo-Json can write an
                                   empty list as null; mykronos reads it so too)
          ports: [443, 7547]       443, 7547   + ' (NOT allowlisted: 7547)' when
                                               unexpected_ports is non-empty

        Get-ExternalExposure.ps1 writes the file, including on an InternetDB
        404 (ports: [], indexed: false), so a clean edge is 'none visible',
        not unknown.

    .PARAMETER ExposureJsonPath
        Path to the run's external-exposure.json.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$ExposureJsonPath)

    if (-not (Test-Path -LiteralPath $ExposureJsonPath -PathType Leaf)) {
        return 'unknown (no external-exposure.json; see raw/external-run.txt)'
    }
    try {
        $raw = Get-Content -LiteralPath $ExposureJsonPath -Raw -ErrorAction Stop
        if ($null -eq $raw -or -not "$raw".Trim()) { throw 'the file is empty' }
        $ext = $raw | ConvertFrom-Json -ErrorAction Stop
        if ($null -eq $ext) { throw 'the file parsed to nothing' }
    } catch {
        # Windows PowerShell 5.1 appends "(<offset>): <the JSON>" to the parse
        # error, and the file holds the household's public IP; this line is
        # uploaded. Keep the reason, drop the quoted content.
        $why = "$($_.Exception.Message -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -First 1)"
        $why = ($why -replace '\s*\(\d+\):.*$', '') -replace '\b\d{1,3}(\.\d{1,3}){3}\b', '<ip>'
        $why = $why.Trim()
        if ($why.Length -gt 100) { $why = $why.Substring(0, 100) + '...' }
        return "unknown (external-exposure.json unreadable: $why)"
    }

    $names = @($ext.PSObject.Properties | ForEach-Object { $_.Name })
    if ($names -notcontains 'ports') {
        return 'unknown (external-exposure.json has no ports list)'
    }

    $ports = @($ext.ports | Where-Object { $null -ne $_ })
    if (-not $ports.Count) { return 'none visible' }

    $value = $ports -join ', '
    $unexpected = @($ext.unexpected_ports | Where-Object { $null -ne $_ })
    if ($unexpected.Count) { $value += " (NOT allowlisted: $($unexpected -join ', '))" }
    return $value
}

# ---------------------------------------------------------------------------
# NAS shares listed by `net view`  (TheHub #60852)
#
# The weekly scan reported only a count ("NAS anonymous shares listed: 5") and
# nothing gated on it, so five listed shares passed netassess-ingest. It also
# counted 'Disk' lines in whatever net view printed, so a net view that FAILED
# (NAS off, path not found) counted 0 - the same as a NAS that lists nothing.
# ---------------------------------------------------------------------------

function Get-NetViewShareVerdict {
    <#
    .SYNOPSIS
        The share names `net view \\host` listed, or unknown when it did not
        answer.

    .DESCRIPTION
        net view prints a dashed rule, then one row per share: name, two or
        more spaces, type. A name too long for its column is printed on a line
        of its own with the type on the next line, indented; both are handled.
        Only Disk shares are counted, as before.

        The run counts as answered only on one of net view's two success
        lines ("The command completed successfully." / "There are no entries
        in the list."). Anything else - "System error 53", access denied, a
        non-English Windows - is unknown, which netassess-ingest treats as
        "did not run, so not a pass".

    .PARAMETER NetViewText
        Combined output of `net view \\<host> 2>&1`.

    .OUTPUTS
        Count ([int], -1 when unknown), Names (string[]), Status (string, the
        text for network-status.md: '0', '2 (media, public)' or 'unknown (...)').
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([AllowEmptyString()][string]$NetViewText)

    $text = "$NetViewText"
    if ($text -notmatch 'The command completed successfully|There are no entries in the list') {
        $first = @($text -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -First 1)
        $why = if ($first.Count) { $first[0].Trim() } else { 'no output' }
        return [pscustomobject]@{ Count = -1; Names = @(); Status = "unknown (net view did not answer: $why)" }
    }

    $names = New-Object System.Collections.Generic.List[string]
    $rows = @($text -split "`r?`n")
    $start = 0
    for ($i = 0; $i -lt $rows.Count; $i++) { if ($rows[$i] -match '^-{10,}') { $start = $i + 1; break } }
    for ($i = $start; $i -lt $rows.Count; $i++) {
        $r = $rows[$i]
        if ($r -match '^(?<n>\S.*?)\s{2,}Disk(\s|$)') { $names.Add($Matches['n'].Trim()); continue }
        if ($r -match '^\s+Disk(\s|$)' -and $i -gt $start -and $rows[$i - 1].Trim()) { $names.Add($rows[$i - 1].Trim()) }
    }

    $status = if ($names.Count) { "$($names.Count) ($($names -join ', '))" } else { '0' }
    return [pscustomobject]@{ Count = $names.Count; Names = [string[]]$names.ToArray(); Status = $status }
}

# ---------------------------------------------------------------------------
# The weekly scan's findings.json and posture score  (TheHub #60989)
#
# Compare-Assessment.ps1 (posture score 0-100; resolved / new / not
# re-assessed) reads findings.json, and only a full manual engagement wrote
# one. The weekly scan wrote network-status.md and inventory.csv, so neither
# the score nor a finding-level diff ran on schedule after 2026-08-10. The
# scan now writes the five checks it makes as findings under ids that never
# change, compares them with the previous weekly run, and adds one line to
# network-status.md.
# ---------------------------------------------------------------------------

# Severity and CIS control follow the full engagement's own findings for the
# same weakness (netassess/2026-08-10), so the weekly score and an engagement
# score weigh a finding alike. These weights decide the trend once the score
# runs every week: change one and every later delta moves.
$script:WeeklyFindingDefs = @(
    @{ id = 'netassess.nas.nfs-exports';         title = 'NAS exports NFS shares';                 severity = 'critical'; cis = '03' },
    @{ id = 'netassess.nas.smbv1';               title = 'NAS has SMBv1 enabled';                  severity = 'critical'; cis = '04' },
    @{ id = 'netassess.nas.anon-shares';         title = 'NAS lists shares without credentials';   severity = 'high';     cis = '05' },
    @{ id = 'netassess.wifi.open-ap';            title = 'Open Wi-Fi AP broadcasting in the home'; severity = 'critical'; cis = '04' },
    @{ id = 'netassess.wan.unallowlisted-ports'; title = 'Public ports not on the allowlist';      severity = 'high';     cis = '12' }
)

function Get-WeeklyCheckStatus {
    <#
    .SYNOPSIS
        open | resolved | untested for one check, from the verdict string the
        scan prints for it.

    .DESCRIPTION
        'resolved' is returned only for a verdict this function recognises as
        a definite negative. A check that did not answer ('unknown ...', the
        WAN line's legacy 'n/a', an empty string) and any wording it does not
        recognise are 'untested'. Compare-Assessment carries an untested
        finding at its last known severity; a 'resolved' it had not earned
        would raise the score for a NAS that was simply switched off.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][ValidateSet('nfs', 'smb', 'shares', 'wifi', 'wan')][string]$Check,
        [AllowEmptyString()][string]$Verdict
    )

    $v = "$Verdict".Trim()
    if (-not $v -or $v -like 'unknown*' -or $v -like 'n/a*') { return 'untested' }

    switch ($Check) {
        'nfs' {
            if ($v -like 'EXPORTS PRESENT*') { return 'open' }
            if ($v -match '^(no NFS service \(port 111 closed\)|service reachable, no exports|rpcbind reachable, no NFS service registered)') { return 'resolved' }
        }
        'smb' {
            if ($v -eq 'SMBv1 ENABLED') { return 'open' }
            if ($v -eq 'SMB2/3 only') { return 'resolved' }
        }
        'shares' {
            # Get-NetViewShareVerdict: '0', or 'N (name, name)'. A bare count
            # is the pre-#60852 wording.
            if ($v -match '^0$') { return 'resolved' }
            if ($v -match '^[1-9]\d*( \(.*\))?$') { return 'open' }
        }
        'wifi' {
            # 'no open AP of ours (neighbouring, ...)' names neighbours, whose
            # SSIDs could say anything, so the all-clear prefix is read first.
            if ($v -match '^no open AP( of ours \(.*\))?$') { return 'resolved' }
            if ($v -match ' OPEN - broadcasting') { return 'open' }
        }
        'wan' {
            if ($v -match '\(NOT allowlisted: ') { return 'open' }
            if ($v -eq 'none visible' -or $v -match '^\d+(, \d+)*$') { return 'resolved' }
        }
    }
    return 'untested'
}

function ConvertTo-WeeklyFindings {
    <#
    .SYNOPSIS
        The weekly scan's five checks as findings.json entries.

    .DESCRIPTION
        Always the same five ids, in the same order, whatever the verdicts
        say - a check that did not answer is present with status 'untested',
        never dropped, so Compare-Assessment reports it as not re-assessed
        rather than resolved.

    .OUTPUTS
        {id, title, severity, cis, status} objects.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'The name is the contract in TheHub #60989; it returns a list of findings.')]
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowEmptyString()][string]$NfsVerdict = '',
        [AllowEmptyString()][string]$SmbVerdict = '',
        [AllowEmptyString()][string]$SharesVerdict = '',
        [AllowEmptyString()][string]$OpenApVerdict = '',
        [AllowEmptyString()][string]$WanVerdict = ''
    )

    $verdicts = @(
        @('nfs', $NfsVerdict), @('smb', $SmbVerdict), @('shares', $SharesVerdict),
        @('wifi', $OpenApVerdict), @('wan', $WanVerdict)
    )
    $out = @()
    for ($i = 0; $i -lt $script:WeeklyFindingDefs.Count; $i++) {
        $d = $script:WeeklyFindingDefs[$i]
        $out += [pscustomobject][ordered]@{
            id       = $d.id
            title    = $d.title
            severity = $d.severity
            cis      = $d.cis
            status   = (Get-WeeklyCheckStatus -Check $verdicts[$i][0] -Verdict $verdicts[$i][1])
        }
    }
    # Unrolled: callers collect with @(...).
    return $out
}

function Get-WeeklyPostureScore {
    <#
    .SYNOPSIS
        Compare-Assessment's score and band for one set of findings, for a
        weekly run that has nothing to compare with.
    .DESCRIPTION
        The weights are Compare-Assessment.ps1's (critical 15, high 6,
        medium 2, low 1, open findings only); tests/Test-WeeklyFindings.ps1
        checks the two agree.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([object[]]$Findings)

    $w = @{ critical = 15; high = 6; medium = 2; low = 1 }
    $s = 100
    foreach ($f in @($Findings)) { if ($f.status -eq 'open') { $s -= [int]$w["$($f.severity)".ToLower()] } }
    $s = [Math]::Max(0, $s)
    $band = if ($s -ge 85) { 'Strong' } elseif ($s -ge 70) { 'Good' } elseif ($s -ge 50) { 'Fair' } elseif ($s -ge 25) { 'Poor' } else { 'Critical' }
    return [pscustomobject]@{ Score = $s; Band = $band }
}

function Get-WeeklyFindingsBaseline {
    <#
    .SYNOPSIS
        The newest dated run folder before -Today whose findings.json is a
        weekly one.

    .DESCRIPTION
        A weekly findings.json holds only ids starting 'netassess.'. A full
        engagement's (2026-08-10: thirteen findings under ids such as
        'nfs-export') is never a baseline: against it every weekly id reads as
        new and the delta measures the change of format, not of the network.
        Folders with no findings.json, an empty one, or one that does not
        parse are skipped, and the search goes on to older folders.

    .OUTPUTS
        [IO.DirectoryInfo], or $null when there is none.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'Finds the findings.json baseline.')]
    [CmdletBinding()]
    [OutputType([IO.DirectoryInfo])]
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][string]$Today
    )

    if (-not (Test-Path -LiteralPath $Root -PathType Container)) { return $null }
    $dirs = @(Get-ChildItem -LiteralPath $Root -Directory |
            Where-Object { $_.Name -match '^\d{4}-\d{2}-\d{2}' -and $_.Name.Substring(0, 10) -lt $Today } |
            Sort-Object Name -Descending)
    foreach ($d in $dirs) {
        $p = Join-Path $d.FullName 'findings.json'
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { continue }
        try {
            $f = @(Get-Content -LiteralPath $p -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop | ForEach-Object { $_ })
        } catch { continue }
        if (-not $f.Count) { continue }
        $other = @($f | Where-Object { -not ("$($_.id)".StartsWith('netassess.')) })
        if ($other.Count) { continue }
        return $d
    }
    return $null
}

function Write-WeeklyFindings {
    <#
    .SYNOPSIS
        Write findings.json to the run folder, compare it with the previous
        weekly run, and return network-status.md's posture-score value.

    .DESCRIPTION
        findings.json is written on every run. Each finding also carries
        last_known_status and last_observed: the state the newest run that
        answered saw, and that run's date. A finding this run observed has
        its own status and -Today. An untested one takes them from the
        baseline, which took them from its own baseline, so an open finding
        stays open for as many weeks as the check goes unanswered, and only
        a run that answers changes it. WAS (TheHub #60989 review): plain
        'untested', so Compare-Assessment carried an open critical for one
        week, then dropped it (85, 85, 100 '+0'), and the fix that came later
        never showed as resolved. A check that has never answered has neither
        field (null).

        With a baseline, Compare-Assessment.ps1 runs (it honours
        last_known_status) and writes change-summary.json into -OutDir. The
        value is one of

            <N>/100 (<Band>, <+/-d> vs <yyyy-MM-dd>)
            <N>/100 (<Band>, <+/-d> vs <date>; <k> check(s) carried, last observed <oldest date>)
            <N>/100 (<Band>, no prior weekly findings.json)
            <N>/100 (<Band>, <date> was not scored)
            <N>/100 (<Band>, comparison with <date> failed)
            not scored (<k> of 5 checks have never answered)

        'not scored' is given whenever any check has no known state: a score
        that counts a never-answered check as fine is a guess, and the review
        found the first all-unknown run reading 100/100 (Strong). The value
        never contains 'unknown': netassess-ingest fails a run on any line
        that does, and each unanswered check's own line already says so.

    .OUTPUTS
        Value (the text after the bullet label), Line (the whole bullet),
        Score and Band ($null when not scored), Delta ($null without a scored
        baseline), Baseline (folder name or $null), Carried (count),
        NeverAnswered (count).
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'Writes findings.json, a list of findings.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][object[]]$Findings,
        [Parameter(Mandatory)][string]$OutDir,
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][string]$Today,
        [Parameter(Mandatory)][string]$ComparePath
    )

    $observed = @('open', 'resolved')
    $baseline = Get-WeeklyFindingsBaseline -Root $Root -Today $Today
    $when = if ($baseline) { $baseline.Name.Substring(0, 10) } else { $null }

    # The baseline's known state per id: what it observed, or what it carried.
    $known = @{}
    $baselineScored = $false
    if ($baseline) {
        $base = @(Get-Content -LiteralPath (Join-Path $baseline.FullName 'findings.json') -Raw | ConvertFrom-Json | ForEach-Object { $_ })
        foreach ($b in $base) {
            if ($observed -contains "$($b.status)") {
                $known["$($b.id)"] = @{ Status = "$($b.status)"; Date = $when }
            } elseif ($observed -contains "$($b.last_known_status)") {
                $known["$($b.id)"] = @{ Status = "$($b.last_known_status)"; Date = "$($b.last_observed)" }
            }
        }
        $baselineScored = (@($base | Where-Object { -not $known.ContainsKey("$($_.id)") }).Count -eq 0)
    }

    $written = @()
    $effective = @()
    $carried = @()
    $never = 0
    foreach ($f in @($Findings)) {
        $lastStatus = $null; $lastDate = $null
        if ($observed -contains "$($f.status)") {
            $lastStatus = "$($f.status)"; $lastDate = $Today
        } elseif ($known.ContainsKey("$($f.id)")) {
            $lastStatus = $known["$($f.id)"].Status; $lastDate = $known["$($f.id)"].Date
            $carried += $lastDate
        } else {
            $never++
        }
        $written += [pscustomobject][ordered]@{
            id                = $f.id
            title             = $f.title
            severity          = $f.severity
            cis               = $f.cis
            status            = $f.status
            last_known_status = $lastStatus
            last_observed     = $lastDate
        }
        $effective += [pscustomobject]@{ severity = $f.severity; status = $(if ($lastStatus) { $lastStatus } else { $f.status }) }
    }

    # -InputObject keeps a one-element list a JSON array.
    ConvertTo-Json -InputObject @($written) -Depth 4 | Set-Content -LiteralPath (Join-Path $OutDir 'findings.json')

    $compared = $null
    $failed = $false
    if ($baseline) {
        try {
            & $ComparePath -Baseline $baseline.FullName -Current $OutDir *> $null
            $compared = Get-Content -LiteralPath (Join-Path $OutDir 'change-summary.json') -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        } catch {
            # The comparison is what failed, not a check: say so without the
            # word the ingest gate reads as "a check did not run".
            Write-Warning "Compare-Assessment against $when failed: $($_.Exception.Message)"
            $failed = $true
        }
    }

    $result = [ordered]@{
        Value = $null; Line = $null; Score = $null; Band = $null; Delta = $null
        Baseline = $(if ($baseline) { $baseline.Name } else { $null })
        Carried = $carried.Count; NeverAnswered = $never
    }
    if ($never) {
        $result.Value = "not scored ($never of $(@($Findings).Count) checks have never answered)"
    } else {
        $mine = Get-WeeklyPostureScore -Findings $effective
        $result.Score = $mine.Score; $result.Band = $mine.Band
        if (-not $baseline) {
            $context = 'no prior weekly findings.json'
        } elseif ($failed) {
            $context = "comparison with $when failed"
        } elseif (-not $baselineScored) {
            $context = "$when was not scored"
        } else {
            $result.Score = [int]$compared.score_current
            $result.Band = "$($compared.band_current)"
            $result.Delta = [int]$compared.score_delta
            $sign = if ($result.Delta -ge 0) { '+' } else { '-' }
            $context = "$sign$([Math]::Abs($result.Delta)) vs $when"
        }
        if ($carried.Count) {
            $oldest = @($carried | Sort-Object)[0]
            $noun = if ($carried.Count -eq 1) { 'check' } else { 'checks' }
            $context += "; $($carried.Count) $noun carried, last observed $oldest"
        }
        $result.Value = "$($result.Score)/100 ($($result.Band), $context)"
    }
    $result.Line = "- **Posture score:** $($result.Value)"
    return [pscustomobject]$result
}

# ---------------------------------------------------------------------------
# Threat-monitor freshness  (TheHub #60988)
#
# The Weekly Threat Monitor wrote nothing for four Sundays running (2026-09-13
# to 10-04) while its Scheduled Task reported result 0, and nothing alerted:
# its output exists only on local disk, where Concourse cannot see it. The
# weekly network scan runs the next morning and its network-status.md does
# reach Concourse, so the monitor's freshness rides on it as one more bullet.
# A stale monitor reads 'unknown', which netassess-ingest fails on. That
# couples the two controls on purpose (see the story's risk flags).
# ---------------------------------------------------------------------------

function Get-MonitorFreshnessVerdict {
    <#
    .SYNOPSIS
        How old the newest complete threat-monitor run is, as one status line.

    .DESCRIPTION
        A run is a subfolder of Root named yyyy-MM-dd that contains all three
        of threat-brief.md, security-digest.md and footprint.json. A folder
        missing any of them is a run that did not finish, and is skipped in
        favour of an older complete one. Folders dated after Today are not
        counted (a clock that ran ahead must not hide a stale monitor).

        Only folder names, dates and day counts reach Status. Nothing inside
        a run folder is read - the files are tested for existence only - so
        nothing personal from the brief can reach network-status.md.

    .PARAMETER Root
        The personal-monitor folder.

    .PARAMETER Today
        The date to measure from (the time of day is ignored).

    .PARAMETER MaxAgeDays
        The oldest a complete run may be and still count as fresh. 7 means one
        missed Sunday shows on the Monday after it (8 days old).

    .OUTPUTS
        Status (string, the text for network-status.md: '2026-11-08 (1 days)'
        or 'unknown (...)'), LastRun ([datetime] or $null), AgeDays ([int],
        -1 when there is no complete run) and Fresh ([bool]).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][datetime]$Today,
        [int]$MaxAgeDays = 7
    )

    $required = @('threat-brief.md', 'security-digest.md', 'footprint.json')
    $day = $Today.Date

    if (-not (Test-Path -LiteralPath $Root -PathType Container)) {
        return [pscustomobject]@{ Status = "unknown ($Root not found)"; LastRun = $null; AgeDays = -1; Fresh = $false }
    }

    $newest = $null
    foreach ($d in @(Get-ChildItem -LiteralPath $Root -Directory -ErrorAction SilentlyContinue)) {
        if ($d.Name -notmatch '^\d{4}-\d{2}-\d{2}$') { continue }
        $date = [datetime]::MinValue
        if (-not [datetime]::TryParseExact($d.Name, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$date)) { continue }
        if ($date -gt $day) { continue }
        if ($null -ne $newest -and $date -le $newest) { continue }
        $complete = $true
        foreach ($f in $required) {
            if (-not (Test-Path -LiteralPath (Join-Path $d.FullName $f) -PathType Leaf)) { $complete = $false; break }
        }
        if ($complete) { $newest = $date }
    }

    if ($null -eq $newest) {
        return [pscustomobject]@{ Status = "unknown (no completed run under $Root)"; LastRun = $null; AgeDays = -1; Fresh = $false }
    }

    $age = [int]($day - $newest).TotalDays
    $stamp = $newest.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
    if ($age -le $MaxAgeDays) {
        return [pscustomobject]@{ Status = "$stamp ($age days)"; LastRun = $newest; AgeDays = $age; Fresh = $true }
    }
    return [pscustomobject]@{
        Status  = "unknown (last complete run $stamp, $age days ago), older than the $MaxAgeDays-day limit"
        LastRun = $newest; AgeDays = $age; Fresh = $false
    }
}

function ConvertTo-Ipv4Range {
    # 'a.b.c.d/n' -> [uint64] first and last address, or $null when it is not one.
    param([string]$Cidr)
    if ($Cidr -notmatch '^\s*(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})/(\d{1,2})\s*$') { return $null }
    $o = @($Matches[1], $Matches[2], $Matches[3], $Matches[4]) | ForEach-Object { [int]$_ }
    $len = [int]$Matches[5]
    if ($len -gt 32 -or ($o | Where-Object { $_ -gt 255 })) { return $null }
    [uint64]$addr = ([uint64]$o[0] * 16777216) + ([uint64]$o[1] * 65536) + ([uint64]$o[2] * 256) + [uint64]$o[3]
    [uint64]$size = [math]::Pow(2, 32 - $len)
    [uint64]$first = $addr - ($addr % $size)
    return [pscustomobject]@{ First = $first; Last = $first + $size - 1 }
}

function Get-RoeVerdict {
    <#
    .SYNOPSIS
        May the weekly scan send packets to this CIDR? From the RoE file's text.

    .DESCRIPTION
        TheHub #62304. Fails closed: Ok is $true only when every check passes,
        and every other path returns Ok = $false with a Reason. The RoE has no
        cryptographic signature, so "signed" means an 'Owner and authoriser:'
        line with a name, a parseable 'Signed:' date not in the future, and an
        'expires:' date after it by no more than 90 days and not yet passed.
        The target must sit inside a CIDR listed under the '## In scope'
        heading; a CIDR named only under 'Out of scope' does not count.
    #>
    param(
        [AllowNull()][string]$RoeText,
        [string]$Cidr,
        [datetime]$Today = (Get-Date)
    )
    $no = { param($why) [pscustomobject]@{ Ok = $false; Reason = $why } }
    if ([string]::IsNullOrWhiteSpace($RoeText)) { return (& $no 'the rules of engagement file is missing or empty') }

    if ($RoeText -notmatch '(?im)^\s*Owner and authoriser:[ \t]*\S') {
        return (& $no 'no authoriser is named ("Owner and authoriser:" line is absent or empty)')
    }
    $signed = $null; $expires = $null
    if ($RoeText -match '(?im)^\s*Signed:[ \t]*(\d{4}-\d{2}-\d{2})\b') {
        try { $signed = [datetime]::ParseExact($Matches[1], 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) } catch { $signed = $null }
    }
    if (-not $signed) { return (& $no 'not signed (no "Signed: yyyy-MM-dd" line with a date)') }
    if ($RoeText -match '(?im)^\s*expires:[ \t]*(\d{4}-\d{2}-\d{2})\b') {
        try { $expires = [datetime]::ParseExact($Matches[1], 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) } catch { $expires = $null }
    }
    if (-not $expires) { return (& $no 'no usable "expires: yyyy-MM-dd" line') }
    if ($signed.Date -gt $Today.Date) { return (& $no "signed date $($signed.ToString('yyyy-MM-dd')) is in the future") }
    if ($expires.Date -le $signed.Date) { return (& $no 'expires is not after the signed date') }
    if (($expires.Date - $signed.Date).TotalDays -gt 90) { return (& $no 'expires is more than 90 days after the signed date') }
    if ($Today.Date -gt $expires.Date) { return (& $no "expired on $($expires.ToString('yyyy-MM-dd'))") }

    $target = ConvertTo-Ipv4Range $Cidr
    if (-not $target) { return (& $no "the target network '$Cidr' is not a valid IPv4 CIDR") }

    # Only the In scope section counts.
    $scope = ''
    if ($RoeText -match '(?ims)^##[ \t]+In scope[^\r\n]*\r?\n(.*?)(?=^##[ \t]|\z)') { $scope = $Matches[1] }
    $covered = $false
    foreach ($m in [regex]::Matches($scope, '\b\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}\b')) {
        $r = ConvertTo-Ipv4Range $m.Value
        if ($r -and $target.First -ge $r.First -and $target.Last -le $r.Last) { $covered = $true; break }
    }
    if (-not $covered) { return (& $no "target network $Cidr is not covered by the In scope list") }

    return [pscustomobject]@{ Ok = $true; Reason = "signed $($signed.ToString('yyyy-MM-dd')), expires $($expires.ToString('yyyy-MM-dd')), covers $Cidr" }
}

function Test-IpInCidr {
    # $true only when the IPv4 address lies inside the CIDR. Anything that does not parse is $false.
    param([string]$Ip, [string]$Cidr)
    if ($Ip -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { return $false }
    $r = ConvertTo-Ipv4Range $Cidr
    $a = ConvertTo-Ipv4Range "$Ip/32"
    if (-not $r -or -not $a) { return $false }
    return ($a.First -ge $r.First -and $a.Last -le $r.Last)
}

function Get-NmapUpHost {
    <#
    .SYNOPSIS
        The addresses an `nmap -sn` run reported as up, from its output text.

    .DESCRIPTION
        `-sn` lists a host only when it answered, as
        "Nmap scan report for <address>" or "... for <name> (<address>)".
        With -v it also lists the ones that did not, ending "[host down]";
        those are not returned. Each address is returned once.
    #>
    param([AllowNull()][AllowEmptyString()][string]$NmapText)
    $found = New-Object System.Collections.Generic.List[string]
    if ($NmapText) {
        foreach ($line in ($NmapText -split "`r?`n")) {
            if ($line -match '^Nmap scan report for (?:.*\()?(\d{1,3}(?:\.\d{1,3}){3})\)?\s*$') {
                if (-not $found.Contains($Matches[1])) { $found.Add($Matches[1]) }
            }
        }
    }
    return $found.ToArray()
}

function Get-DiscoveryInventory {
    <#
    .SYNOPSIS
        The host list for inventory.csv: confirmed neighbour entries plus
        every host nmap saw answer.

    .DESCRIPTION
        The inventory used to be the neighbour (ARP) table alone, which loses
        two kinds of host:

          * one on the local segment that answered the nmap sweep while its
            neighbour entry was not in a confirmed state when the table was
            read. Its MAC is still in the table, so it is taken from there;
          * every host on a routed segment. A host behind a router never has
            a neighbour entry here, so a routed zone always came out empty.
            Those rows have no MAC and the state 'Answered'.

        A neighbour entry that nothing confirmed this run (Stale, and nmap did
        not see the host) is still left out: it is a host that did not answer.

        -Neighbor takes objects with IPAddress, LinkLayerAddress and State
        (what Get-NetNeighbor returns), in any state. -ExcludeIp is the
        scanning host, which nmap reports as up and which has never been a
        row in its own inventory.

        Returns objects with IP, MAC, State and Source ('arp', 'nmap' or
        'arp+nmap'), in address order.
    #>
    param(
        [AllowNull()][string[]]$NmapUp = @(),
        [AllowNull()][object[]]$Neighbor = @(),
        [string]$ExcludeIp = ''
    )
    $confirmed = 'Reachable', 'Delay', 'Probe'
    $up = @($NmapUp | Where-Object { $_ })

    # One entry per address; a confirmed one wins over an unconfirmed one.
    $byIp = @{}
    foreach ($n in @($Neighbor | Where-Object { $_ -and $_.IPAddress })) {
        $ip = [string]$n.IPAddress
        if (-not $byIp.ContainsKey($ip) -or ($confirmed -contains [string]$n.State)) { $byIp[$ip] = $n }
    }

    $rows = @{}
    foreach ($ip in $byIp.Keys) {
        $n = $byIp[$ip]
        if ($confirmed -contains [string]$n.State) {
            $src = 'arp'; if ($up -contains $ip) { $src = 'arp+nmap' }
            $rows[$ip] = [pscustomobject]@{ IP = $ip; MAC = [string]$n.LinkLayerAddress; State = [string]$n.State; Source = $src }
        }
    }
    foreach ($ip in $up) {
        if ($ip -eq $ExcludeIp -or $rows.ContainsKey($ip)) { continue }
        $mac = ''; $state = 'Answered'
        if ($byIp.ContainsKey($ip)) { $mac = [string]$byIp[$ip].LinkLayerAddress; $state = [string]$byIp[$ip].State }
        $rows[$ip] = [pscustomobject]@{ IP = $ip; MAC = $mac; State = $state; Source = 'nmap' }
    }
    return @($rows.Values | Sort-Object { [version]$_.IP })
}

function Get-InventoryHostKey {
    # What a row of inventory.csv is compared by between two runs: its MAC,
    # upper case, or "ip:<address>" for a host on a routed segment, which has
    # no MAC here. Without this every MAC-less host compared equal to every
    # other one.
    param($Row)
    if ($Row.MAC) { return ([string]$Row.MAC).ToUpper() }
    return "ip:$($Row.IP)"
}
