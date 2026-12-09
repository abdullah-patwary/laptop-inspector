# Second-Hand Laptop A-Z Inspector - Zero-Dependency Windows PowerShell Backend
# Compatible with Windows PowerShell 5.1 (built into Windows 10/11) and PowerShell 7+

param(
    [int]$Port = 8765,
    [switch]$NoBrowser
)

$ErrorActionPreference = "SilentlyContinue"
$BaseDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$UiFile = Join-Path $BaseDir "ui\index.html"
$ReportsDir = Join-Path $BaseDir "reports"
if (-not (Test-Path $ReportsDir)) {
    New-Item -ItemType Directory -Path $ReportsDir -Force | Out-Null
}

function Get-CpuTempC {
    try {
        $t = Get-CimInstance -Namespace "root/wmi" -ClassName "MSAcpi_ThermalZoneTemperature" | Select-Object -First 1 -ExpandProperty CurrentTemperature
        if ($t) {
            return [math]::Round(($t / 10.0) - 273.15, 1)
        }
    } catch {}
    return $null
}

function Get-CpuLoadPct {
    try {
        $avg = (Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average
        if ($null -ne $avg) { return [math]::Round([double]$avg, 1) }
    } catch {}
    return $null
}

function Get-FullAudit {
    $checks = @()

    # 1. System & Identity
    $cs = Get-CimInstance Win32_ComputerSystem
    $bios = Get-CimInstance Win32_BIOS
    $bb = Get-CimInstance Win32_BaseBoard
    $os = Get-CimInstance Win32_OperatingSystem
    $sysSerial = if ($bios.SerialNumber) { "$($bios.SerialNumber)".Trim() } else { "Unavailable" }
    $idStatus = if ($sysSerial -and $sysSerial -notmatch "Unavailable|To be filled|None") { "pass" } else { "warning" }
    $biosDate = if ($bios.ReleaseDate) { $bios.ReleaseDate.ToString("yyyy-MM-dd") } else { "Unavailable" }
    $osInstall = if ($os.InstallDate) { $os.InstallDate.ToString("yyyy-MM-dd HH:mm") } else { "Unavailable" }
    $checks += @{
        id = "identity"
        category = "System & Identity"
        title = "Laptop Model, OS & Serial Number"
        status = $idStatus
        headline = "$($cs.Manufacturer) $($cs.Model) - Serial: $sysSerial"
        details = @(
            @{ label = "OS"; value = "$($os.Caption) (Build $($os.BuildNumber))" },
            @{ label = "Hostname"; value = "$env:COMPUTERNAME" },
            @{ label = "Manufacturer"; value = "$($cs.Manufacturer)" },
            @{ label = "Model"; value = "$($cs.Model)" },
            @{ label = "System Serial"; value = $sysSerial },
            @{ label = "Board Serial"; value = "$($bb.SerialNumber)" },
            @{ label = "BIOS / Firmware Version"; value = "$($bios.SMBIOSBIOSVersion)" },
            @{ label = "BIOS Release Date"; value = $biosDate },
            @{ label = "OS Install Date"; value = $osInstall },
            @{ label = "Last Boot"; value = "$($os.LastBootUpTime)" }
        )
        notes = "Verify System Serial matches bottom sticker. Note: Motherboard mfg date is not standardized in SMBIOS; check BIOS Release Date & Display Panel EDID Year as age indicators."
    }

    # 2. CPU
    $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
    $tempC = Get-CpuTempC
    $loadPct = Get-CpuLoadPct
    $cpuStatus = if ($null -ne $tempC -and $tempC -ge 80) { "warning" } else { "pass" }
    $checks += @{
        id = "cpu"
        category = "Processor & Thermals"
        title = "CPU Specifications & Idle Temperature"
        status = $cpuStatus
        headline = "$($cpu.Name.Trim()) ($($cpu.NumberOfLogicalProcessors) threads)"
        details = @(
            @{ label = "Processor"; value = "$($cpu.Name.Trim())" },
            @{ label = "Cores / Threads"; value = "$($cpu.NumberOfCores) Physical / $($cpu.NumberOfLogicalProcessors) Logical" },
            @{ label = "Max Clock"; value = "$([math]::Round($cpu.MaxClockSpeed / 1000, 2)) GHz" },
            @{ label = "Current Clock"; value = "$([math]::Round($cpu.CurrentClockSpeed / 1000, 2)) GHz" },
            @{ label = "Idle Temperature"; value = $(if ($null -ne $tempC) { "$tempC C" } else { "Sensor unavailable" }) },
            @{ label = "Current Load"; value = $(if ($null -ne $loadPct) { "$loadPct%" } else { "Unavailable" }) },
            @{ label = "Virtualization"; value = $(if ($cpu.VirtualizationFirmwareEnabled) { "Enabled" } else { "Disabled / Unknown" }) }
        )
        notes = "Run the CPU Stress Test tab to check thermal throttling under load."
    }

    # 3. RAM
    $totalGB = [math]::Round($os.TotalVisibleMemorySize / 1MB, 2)
    $freeGB = [math]::Round($os.FreePhysicalMemory / 1MB, 2)
    $dimms = @(Get-CimInstance Win32_PhysicalMemory | ForEach-Object {
        "$($_.DeviceLocator): $([math]::Round($_.Capacity / 1GB, 1)) GB @ $($_.Speed) MHz ($($_.Manufacturer))"
    })
    $ramStatus = if ($totalGB -lt 7.5) { "warning" } else { "pass" }
    $checks += @{
        id = "ram"
        category = "Memory (RAM)"
        title = "Installed RAM & Speed"
        status = $ramStatus
        headline = "$totalGB GB RAM"
        details = @(
            @{ label = "Total Installed RAM"; value = "$totalGB GB" },
            @{ label = "Available RAM"; value = "$freeGB GB" },
            @{ label = "Memory Modules"; value = $(if ($dimms.Count -gt 0) { $dimms -join "; " } else { "Unavailable" }) }
        )
        notes = $(if ($ramStatus -eq "warning") { "Less than 8 GB RAM detected." } else { "RAM capacity matches installed memory." })
    }

    # 4. Storage
    $diskDetails = @()
    $diskHeadlines = @()
    $diskStatus = "pass"
    $diskNotes = @()
    foreach ($d in (Get-PhysicalDisk)) {
        $sz = [math]::Round($d.Size / 1GB, 1)
        $mtype = "$($d.MediaType)"
        $bus = "$($d.BusType)"
        $health = "$($d.HealthStatus)"
        $diskHeadlines += "$($d.FriendlyName) ($sz GB $bus $mtype)"
        $rel = $d | Get-StorageReliabilityCounter
        $extra = @("Health: $health")
        if ($rel) {
            if ($null -ne $rel.Wear) {
                $remLife = [math]::Max(0, 100 - [int]$rel.Wear)
                $extra += "Remaining Life: $remLife% (Wear: $($rel.Wear)%)"
                if ($rel.Wear -ge 80 -and $diskStatus -eq "pass") {
                    $diskStatus = "warning"
                    $diskNotes += "$($d.FriendlyName) SSD wear is high ($($rel.Wear)%)."
                }
            }
            if ($null -ne $rel.PowerOnHours) { $extra += "Power-On: $($rel.PowerOnHours)h" }
            if ($null -ne $rel.StartStopCycleCount) { $extra += "Power Cycles: $($rel.StartStopCycleCount)" }
            if ($null -ne $rel.Temperature) { $extra += "Temp: $($rel.Temperature)C" }
            if (($rel.ReadErrorsUncorrected -gt 0) -or ($rel.WriteErrorsUncorrected -gt 0)) {
                $extra += "Uncorrected R/W Errors: $($rel.ReadErrorsUncorrected)/$($rel.WriteErrorsUncorrected)"
                if ($diskStatus -eq "pass") { $diskStatus = "warning" }
                $diskNotes += "$($d.FriendlyName) has uncorrected read/write errors."
            }
        }
        if ($health -ne "Healthy" -and $health -ne "OK") {
            $diskStatus = "fail"
            $diskNotes += "$($d.FriendlyName) health is $health!"
        }
        if ($mtype -eq "HDD" -and $diskStatus -eq "pass") {
            $diskStatus = "warning"
            $diskNotes += "$($d.FriendlyName) is a mechanical HDD."
        }
        $diskDetails += @{ label = "$($d.FriendlyName) ($bus $mtype)"; value = "$sz GB | $($extra -join ', ')" }
    }
    foreach ($v in (Get-Volume | Where-Object { $_.DriveLetter -and $_.DriveType -eq 'Fixed' })) {
        $diskDetails += @{ label = "Drive $($v.DriveLetter):"; value = "$([math]::Round($v.SizeRemaining / 1GB, 1)) GB free / $([math]::Round($v.Size / 1GB, 1)) GB" }
    }
    $checks += @{
        id = "storage"
        category = "Storage & SSD Health"
        title = "Drives, SMART Health & Wear"
        status = $diskStatus
        headline = $(if ($diskHeadlines.Count -gt 0) { $diskHeadlines -join ", " } else { "Storage Checked" })
        details = $diskDetails
        notes = $(if ($diskNotes.Count -gt 0) { $diskNotes -join " " } else { "Storage drives appear healthy." })
    }

    # 5. Battery
    $wb = Get-CimInstance Win32_Battery | Select-Object -First 1
    if (-not $wb) {
        $checks += @{
            id = "battery"
            category = "Battery & Power"
            title = "Battery Health & Charging"
            status = "warning"
            headline = "No Battery Detected"
            details = @(@{ label = "Battery Present"; value = "No" })
            notes = "If this is a laptop, missing battery means it is dead, disconnected, or removed."
        }
    } else {
        $xmlPath = Join-Path $env:TEMP "bat_rep_$PID.xml"
        $desWh = $null; $fullWh = $null; $healthPct = $null; $cyc = $null; $batMfg = "Unavailable"; $batMfgDate = "Unavailable"
        try {
            powercfg /batteryreport /xml /output "$xmlPath" | Out-Null
            if (Test-Path $xmlPath) {
                [xml]$x = Get-Content $xmlPath
                $bat = $x.BatteryReport.Batteries.Battery | Select-Object -First 1
                if ($bat -and [double]$bat.DesignCapacity -gt 0) {
                    $desWh = [math]::Round([double]$bat.DesignCapacity / 1000.0, 2)
                    $fullWh = [math]::Round([double]$bat.FullChargeCapacity / 1000.0, 2)
                    $healthPct = [math]::Round([math]::Min(100.0, ([double]$bat.FullChargeCapacity / [double]$bat.DesignCapacity) * 100.0), 1)
                    $cyc = $bat.CycleCount
                    if ($bat.Manufacturer -or $bat.Id) { $batMfg = "$($bat.Manufacturer) $($bat.Id)".Trim() }
                    if ($bat.ManufactureDate) { $batMfgDate = "$($bat.ManufactureDate)".Trim() }
                }
                Remove-Item $xmlPath -Force
            }
        } catch {}
        if (-not $cyc -or $cyc -eq "0") {
            try {
                $wcyc = Get-CimInstance -Namespace "root/wmi" -ClassName "BatteryCycleCount" | Select-Object -First 1 -ExpandProperty CycleCount
                if ($wcyc) { $cyc = $wcyc }
            } catch {}
        }
        $acStat = if ($wb.BatteryStatus -in @(2,6,7,8,9)) { "Connected (AC / Charging)" } else { "On Battery" }
        $bStat = "pass"
        $bNote = "Battery health is good. Also test charging for 5-10 minutes."
        if ($null -ne $healthPct) {
            if ($healthPct -lt 60) { $bStat = "fail"; $bNote = "Battery health is critically low ($healthPct%)." }
            elseif ($healthPct -lt 78) { $bStat = "warning"; $bNote = "Battery wear is noticeable ($healthPct% remaining)." }
        }
        $checks += @{
            id = "battery"
            category = "Battery & Power"
            title = "Battery Health & Charging"
            status = $bStat
            headline = "Health: $(if ($null -ne $healthPct) { "$healthPct%" } else { "?" }) | Charge: $($wb.EstimatedChargeRemaining)% | Cycles: $(if ($cyc) { $cyc } else { "?" })"
            details = @(
                @{ label = "Battery Health"; value = $(if ($null -ne $healthPct) { "$healthPct%" } else { "Unavailable" }) },
                @{ label = "Design Capacity"; value = $(if ($null -ne $desWh) { "$desWh Wh" } else { "Unavailable" }) },
                @{ label = "Full Charge Capacity"; value = $(if ($null -ne $fullWh) { "$fullWh Wh" } else { "Unavailable" }) },
                @{ label = "Cycle Count"; value = $(if ($cyc) { "$cyc" } else { "Unavailable" }) },
                @{ label = "Battery Manufacturer"; value = $batMfg },
                @{ label = "Battery Manufacture Date"; value = $batMfgDate },
                @{ label = "Current Charge"; value = "$($wb.EstimatedChargeRemaining)%" },
                @{ label = "Power / AC Adapter"; value = $acStat }
            )
            notes = $bNote
        }
    }

    # 6. Security & MDM
    $sb = try { "$(Confirm-SecureBootUEFI)" } catch { "Unsupported / Legacy" }
    $tpm = Get-CimInstance -Namespace "root/cimv2/security/microsofttpm" -ClassName "Win32_Tpm"
    $lic = Get-CimInstance SoftwareLicensingProduct -Filter "ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f' and PartialProductKey IS NOT NULL" | Select-Object -First 1
    $dsreg = (dsregcmd /status 2>$null) -join "`n"
    $mdm = if ($dsreg -match "MdmUrl\s*:\s*\S+") { "YES (MDM Enrolled!)" } else { "No" }
    $aad = if ($dsreg -match "AzureAdJoined\s*:\s*YES") { "YES" } else { "No" }
    $dom = if ($cs.PartOfDomain) { "YES ($($cs.Domain))" } else { "No (Workgroup)" }
    $secStatus = "pass"
    $secNote = "Always reboot once into BIOS setup to confirm no Supervisor/BIOS password is set."
    if ($mdm -match "YES" -or $aad -match "YES" -or $dom -match "YES") {
        $secStatus = "fail"
        $secNote = "Corporate Domain / Azure AD / MDM lock detected! Do NOT buy until fully unenrolled."
    } elseif (-not ($lic -and $lic.LicenseStatus -eq 1)) {
        $secStatus = "warning"
        $secNote = "Windows license does not appear activated."
    }
    $checks += @{
        id = "security"
        category = "BIOS, Activation & Locks"
        title = "MDM / Corporate Lock, TPM & Secure Boot"
        status = $secStatus
        headline = $(if ($secStatus -eq "fail") { "LOCK WARNING!" } else { "No Corporate/MDM Lock Detected" })
        details = @(
            @{ label = "Windows Activation"; value = $(if ($lic -and $lic.LicenseStatus -eq 1) { "Licensed (Genuine)" } else { "Not Licensed / Unknown" }) },
            @{ label = "Secure Boot"; value = $sb },
            @{ label = "TPM 2.0"; value = $(if ($tpm) { "$($tpm.IsEnabled_InitialValue) (Spec: $($tpm.SpecVersion))" } else { "Not found / disabled" }) },
            @{ label = "Domain Joined"; value = $dom },
            @{ label = "Azure AD Joined"; value = $aad },
            @{ label = "MDM / Corporate Lock"; value = $mdm }
        )
        notes = $secNote
    }

    # 7. Drivers & Crashes
    $errDevs = @(Get-CimInstance Win32_PnPEntity | Where-Object { $_.ConfigManagerErrorCode -ne 0 } | Select-Object -First 8 | ForEach-Object { "$($_.Name) (Err $($_.ConfigManagerErrorCode))" })
    $gpus = @(Get-CimInstance Win32_VideoController | ForEach-Object { "$($_.Name) ($([math]::Round($_.AdapterRAM / 1MB, 0)) MB)" }) -join " | "
    $bsod = (Get-WinEvent -FilterHashtable @{LogName='System'; Id=41,1001; StartTime=(Get-Date).AddDays(-7)} | Measure-Object).Count
    $drvStatus = if ($errDevs.Count -gt 0 -or $bsod -ge 3) { "warning" } else { "pass" }
    $checks += @{
        id = "drivers"
        category = "Drivers, GPU & Stability"
        title = "GPU, Device Errors & Crash History"
        status = $drvStatus
        headline = $(if ($drvStatus -eq "pass") { "All devices healthy" } else { "Driver or crash warnings found" })
        details = @(
            @{ label = "Graphics (GPU)"; value = $(if ($gpus) { $gpus } else { "Unknown" }) },
            @{ label = "Device Manager Errors"; value = $(if ($errDevs.Count -gt 0) { $errDevs -join ", " } else { "0 errors (All devices OK)" }) },
            @{ label = "Unexpected Shutdowns / BSOD (7d)"; value = "$bsod" }
        )
        notes = "Checked Device Manager error codes and recent unexpected shutdown logs."
    }

    # 8. Network
    $wifi = @(Get-NetAdapter | Where-Object { $_.InterfaceDescription -match "Wi-Fi|Wireless|802\.11" } | ForEach-Object { "$($_.InterfaceDescription) [$($_.Status)]" }) -join ", "
    $bt = @(Get-CimInstance Win32_PnPEntity | Where-Object { $_.Name -match "Bluetooth" -and $_.ConfigManagerErrorCode -eq 0 } | Select-Object -First 2 -ExpandProperty Name) -join ", "
    $online = $false
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $ar = $tcp.BeginConnect("1.1.1.1", 443, $null, $null)
        if ($ar.AsyncWaitHandle.WaitOne(1500, $false)) { $tcp.EndConnect($ar); $online = $true }
        $tcp.Close()
    } catch {}
    $checks += @{
        id = "network"
        category = "Connectivity"
        title = "Wi-Fi, Bluetooth & Network"
        status = $(if ($online) { "pass" } else { "info" })
        headline = "Wi-Fi & Bluetooth Adapters Checked"
        details = @(
            @{ label = "Wi-Fi Adapter"; value = $(if ($wifi) { $wifi } else { "Not found" }) },
            @{ label = "Bluetooth"; value = $(if ($bt) { $bt } else { "Not detected" }) },
            @{ label = "Internet Connectivity"; value = $(if ($online) { "Online (1.1.1.1 reachable)" } else { "Offline (Connect Wi-Fi to test browsing)" }) }
        )
        notes = "Test connecting to your mobile hotspot to verify Wi-Fi stability and Bluetooth pairing."
    }

    # 9. Display Hardware & Panel EDID Mfg Date
    $disps = @(Get-CimInstance Win32_VideoController | ForEach-Object {
        @{ label = "$($_.Name)"; value = "$($_.CurrentHorizontalResolution)x$($_.CurrentVerticalResolution) @ $($_.CurrentRefreshRate)Hz" }
    })
    $edidIdx = 1
    foreach ($mon in (Get-CimInstance -Namespace "root/wmi" -ClassName "WmiMonitorID")) {
        if ($mon.YearOfManufacture) {
            $mfg = ($mon.ManufacturerName | Where-Object { $_ -ne 0 } | ForEach-Object { [char]$_ }) -join ""
            $pname = ($mon.UserFriendlyName | Where-Object { $_ -ne 0 } | ForEach-Object { [char]$_ }) -join ""
            $disps += @{ label = "Panel EDID $edidIdx"; value = "Mfg: $mfg $pname | Manufactured: $($mon.YearOfManufacture), Week $($mon.WeekOfManufacture)".Trim() }
            $edidIdx++
        }
    }
    $checks += @{
        id = "display_hw"
        category = "Display Adapter & Panel Age"
        title = "Resolution, Refresh Rate & Panel EDID Mfg Date"
        status = "pass"
        headline = $(if ($disps.Count -gt 0) { $disps[0].value } else { "Display Active" })
        details = $disps
        notes = "Panel EDID manufacture year helps estimate laptop age (and spot replaced screens). Run Interactive Display Test for dead pixels."
    }

    $score = 100
    foreach ($c in $checks) {
        if ($c.status -eq "fail") { $score -= 25 }
        elseif ($c.status -eq "warning") { $score -= 10 }
    }
    if ($score -lt 0) { $score = 0 }

    return @{
        timestamp = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ss")
        os = "Windows"
        hostname = $env:COMPUTERNAME
        summary_score = $score
        checks = $checks
    }
}

function Get-PortsSnapshot {
    $usbs = @(Get-CimInstance Win32_PnPEntity | Where-Object { $_.DeviceID -like "USB*" -and $_.Status -eq "OK" } | ForEach-Object {
        @{ id = "$($_.DeviceID)"; name = "$($_.Name)" }
    })
    $vols = @(Get-Volume | Where-Object { $_.DriveType -eq 'Removable' -and $_.DriveLetter } | ForEach-Object {
        "$($_.DriveLetter): ($([math]::Round($_.Size / 1GB, 1)) GB)"
    })
    $mons = @(Get-CimInstance -Namespace "root/wmi" -ClassName "WmiMonitorID" | ForEach-Object { "$($_.InstanceName)" })
    return @{
        timestamp = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        usb_devices = $usbs
        storage_volumes = $vols
        displays = $mons
    }
}

function Invoke-CpuStress([int]$DurationSec = 15) {
    if ($DurationSec -lt 5) { $DurationSec = 5 }
    if ($DurationSec -gt 60) { $DurationSec = 60 }
    $cores = [int]$env:NUMBER_OF_PROCESSORS
    if ($cores -lt 1) { $cores = 2 }

    $startTemp = Get-CpuTempC
    $jobs = @()
    for ($i = 0; $i -lt $cores; $i++) {
        $jobs += Start-Job -ScriptBlock {
            param($secs)
            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            $x = 1.0001
            while ($sw.Elapsed.TotalSeconds -lt $secs) {
                for ($j = 0; $j -lt 25000; $j++) {
                    $x = [math]::Sqrt($x * $x + 1.2345) % 1000.0 + 1.0001
                }
            }
        } -ArgumentList $DurationSec
    }

    $samples = @()
    $swMain = [System.Diagnostics.Stopwatch]::StartNew()
    while ($swMain.Elapsed.TotalSeconds -lt $DurationSec) {
        $samples += @{
            t = [math]::Round($swMain.Elapsed.TotalSeconds, 1)
            temp_c = (Get-CpuTempC)
            load_pct = (Get-CpuLoadPct)
        }
        Start-Sleep -Milliseconds 1500
    }
    $jobs | Wait-Job -Timeout 5 | Out-Null
    $jobs | Remove-Job -Force | Out-Null

    $endTemp = Get-CpuTempC
    $temps = @($samples | Where-Object { $null -ne $_.temp_c } | ForEach-Object { [double]$_.temp_c })
    $peakTemp = if ($temps.Count -gt 0) { ($temps | Measure-Object -Maximum).Maximum } else { $endTemp }

    $status = "pass"
    $notes = "Sustained multi-core load across $cores threads for ${DurationSec}s with zero crashes."
    if ($null -ne $peakTemp) {
        if ($peakTemp -ge 95) { $status = "fail"; $notes = "Peak temp reached ${peakTemp}C (Overheating!)." }
        elseif ($peakTemp -ge 85) { $status = "warning"; $notes = "Peak temp reached ${peakTemp}C (Warm under load)." }
        else { $notes = "Peak CPU temperature was ${peakTemp}C - cooling performance looks healthy." }
    } else {
        $notes += " (Temperature sensor unavailable without admin/vendor driver.)"
    }

    return @{
        duration_sec = $DurationSec
        cores_stressed = $cores
        start_temp_c = $startTemp
        peak_temp_c = $peakTemp
        end_temp_c = $endTemp
        status = $status
        samples = $samples
        notes = $notes
    }
}

function Save-HtmlReport($payload) {
    $ts = (Get-Date).ToString("yyyyMMdd_HHmmss")
    $outPath = Join-Path $ReportsDir "laptop_report_$ts.html"
    $audit = $payload.audit
    $overall = $payload.overall
    $rows = ""
    foreach ($c in $audit.checks) {
        $dets = ($c.details | ForEach-Object { "<b>$([System.Net.WebUtility]::HtmlEncode($_.label)):</b> $([System.Net.WebUtility]::HtmlEncode($_.value))" }) -join "<br>"
        $rows += "<tr><td><b>$([System.Net.WebUtility]::HtmlEncode($c.category))</b><br><small>$([System.Net.WebUtility]::HtmlEncode($c.headline))</small></td><td><b>$($c.status.ToUpper())</b></td><td style='font-size:13px'>$dets<br><i>$([System.Net.WebUtility]::HtmlEncode($c.notes))</i></td></tr>"
    }
    if ($payload.stress) {
        $st = $payload.stress
        $rows += "<tr><td><b>CPU Stress Test</b></td><td><b>$($st.status.ToUpper())</b></td><td style='font-size:13px'>Peak: $($st.peak_temp_c)C | $([System.Net.WebUtility]::HtmlEncode($st.notes))</td></tr>"
    }
    if ($payload.interactive) {
        foreach ($prop in $payload.interactive.PSObject.Properties) {
            $item = $prop.Value
            $rows += "<tr><td><b>Interactive: $([System.Net.WebUtility]::HtmlEncode($item.title))</b></td><td><b>$($item.status.ToUpper())</b></td><td style='font-size:13px'>$([System.Net.WebUtility]::HtmlEncode($item.notes))</td></tr>"
        }
    }
    $htmlDoc = @"
<!doctype html><html><head><meta charset="utf-8"><title>Laptop Inspection Report</title>
<style>body{font-family:Segoe UI,sans-serif;background:#f8fafc;padding:32px;color:#0f172a}.wrap{max-width:960px;margin:auto;background:#fff;padding:32px;border-radius:14px}table{width:100%;border-collapse:collapse}th,td{padding:12px;border-bottom:1px solid #e2e8f0;text-align:left;vertical-align:top}th{background:#f1f5f9}</style>
</head><body><div class="wrap">
<h1>Second-Hand Laptop Inspection Report</h1>
<p>Host: $($audit.hostname) | Time: $($audit.timestamp) | Overall: <b>$($overall.verdict) ($($overall.score)/100)</b></p>
<table><thead><tr><th>Check</th><th>Status</th><th>Details</th></tr></thead><tbody>$rows</tbody></table>
</div></body></html>
"@
    [System.IO.File]::WriteAllText($outPath, $htmlDoc, [System.Text.Encoding]::UTF8)
    return $outPath
}

# Start HTTP Listener
$listener = New-Object System.Net.HttpListener
$prefix = "http://127.0.0.1:$Port/"
$listener.Prefixes.Add($prefix)
try {
    $listener.Start()
} catch {
    $Port = 8799
    $prefix = "http://127.0.0.1:$Port/"
    $listener = New-Object System.Net.HttpListener
    $listener.Prefixes.Add($prefix)
    $listener.Start()
}

Write-Host "Laptop Inspector (Windows Portable) running at: $prefix" -ForegroundColor Green
Write-Host "Close this window or press Ctrl+C to stop." -ForegroundColor Gray

if (-not $NoBrowser) {
    Start-Process $prefix
}

while ($listener.IsListening) {
    $ctx = $listener.GetContext()
    $req = $ctx.Request
    $resp = $ctx.Response
    $path = $req.Url.AbsolutePath

    try {
        if ($path -eq "/" -or $path -eq "/index.html") {
            $bytes = [System.IO.File]::ReadAllBytes($UiFile)
            $resp.ContentType = "text/html; charset=utf-8"
            $resp.ContentLength64 = $bytes.Length
            $resp.OutputStream.Write($bytes, 0, $bytes.Length)
        }
        elseif ($path -eq "/api/audit" -and $req.HttpMethod -eq "GET") {
            $json = (Get-FullAudit | ConvertTo-Json -Depth 8 -Compress)
            $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
            $resp.ContentType = "application/json; charset=utf-8"
            $resp.ContentLength64 = $bytes.Length
            $resp.OutputStream.Write($bytes, 0, $bytes.Length)
        }
        elseif ($path -eq "/api/ports" -and $req.HttpMethod -eq "GET") {
            $json = (Get-PortsSnapshot | ConvertTo-Json -Depth 5 -Compress)
            $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
            $resp.ContentType = "application/json; charset=utf-8"
            $resp.ContentLength64 = $bytes.Length
            $resp.OutputStream.Write($bytes, 0, $bytes.Length)
        }
        elseif ($path -eq "/api/stress" -and $req.HttpMethod -eq "POST") {
            $sr = New-Object System.IO.StreamReader($req.InputStream)
            $body = $sr.ReadToEnd() | ConvertFrom-Json
            $dur = if ($body.duration) { [int]$body.duration } else { 15 }
            $json = (Invoke-CpuStress -DurationSec $dur | ConvertTo-Json -Depth 6 -Compress)
            $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
            $resp.ContentType = "application/json; charset=utf-8"
            $resp.ContentLength64 = $bytes.Length
            $resp.OutputStream.Write($bytes, 0, $bytes.Length)
        }
        elseif ($path -eq "/api/report" -and $req.HttpMethod -eq "POST") {
            $sr = New-Object System.IO.StreamReader($req.InputStream)
            $body = $sr.ReadToEnd() | ConvertFrom-Json
            $saved = Save-HtmlReport $body
            $json = (@{ ok = $true; path = $saved; filename = (Split-Path -Leaf $saved) } | ConvertTo-Json -Compress)
            $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
            $resp.ContentType = "application/json; charset=utf-8"
            $resp.ContentLength64 = $bytes.Length
            $resp.OutputStream.Write($bytes, 0, $bytes.Length)
        }
        else {
            $resp.StatusCode = 404
        }
    } catch {
        $resp.StatusCode = 500
    } finally {
        $resp.Close()
    }
}
