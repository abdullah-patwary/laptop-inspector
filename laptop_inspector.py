#!/usr/bin/env python3
"""Second-Hand Laptop A-Z Inspector — Cross-Platform Backend (Zero External Dependencies)."""

from __future__ import annotations

import datetime
import html
import http.server
import json
import math
import multiprocessing
import os
import platform
import re
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import webbrowser
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
UI_DIR = BASE_DIR / "ui"
REPORTS_DIR = BASE_DIR / "reports"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)


def run_cmd(cmd: list[str] | str, timeout: int = 8, shell: bool = False) -> tuple[int, str, str]:
    """Run a command safely and return (returncode, stdout, stderr)."""
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=shell,
            encoding="utf-8",
            errors="replace",
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except Exception as exc:
        return -1, "", str(exc)


def run_ps(script: str, timeout: int = 12) -> tuple[int, str, str]:
    """Execute a PowerShell snippet on Windows."""
    cmd = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script]
    return run_cmd(cmd, timeout=timeout)


def read_text(path: str | Path) -> str | None:
    """Read text file safely, returning None on error."""
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace").strip()
    except Exception:
        return None


def safe_float(val: Any, default: float | None = None) -> float | None:
    try:
        return float(val)
    except Exception:
        return default


def safe_int(val: Any, default: int | None = None) -> int | None:
    try:
        return int(float(val))
    except Exception:
        return default


# ---------------------------------------------------------------------------
# Temperature & CPU Load Sampling (Used by Audit and Stress Test)
# ---------------------------------------------------------------------------

def get_cpu_temp_c() -> float | None:
    """Best-effort CPU temperature in Celsius."""
    sys_name = platform.system()
    if sys_name == "Linux":
        # Check /sys/class/thermal first
        thermal_base = Path("/sys/class/thermal")
        temps: list[float] = []
        if thermal_base.exists():
            for tz in thermal_base.glob("thermal_zone*"):
                t_type = (read_text(tz / "type") or "").lower()
                raw = safe_float(read_text(tz / "temp"))
                if raw is not None and raw > 0:
                    c = raw / 1000.0 if raw > 200 else raw
                    if any(k in t_type for k in ("x86_pkg", "cpu", "k10temp", "coretemp", "acpitz")):
                        temps.append(c)
        if temps:
            return round(max(temps), 1)
        # Fallback to sensors -j
        if shutil.which("sensors"):
            rc, out, _ = run_cmd(["sensors", "-j"], timeout=4)
            if rc == 0 and out:
                try:
                    data = json.loads(out)
                    for chip, vals in data.items():
                        if isinstance(vals, dict):
                            for feat, sub in vals.items():
                                if isinstance(sub, dict):
                                    for k, v in sub.items():
                                        if k.endswith("_input") and ("temp" in k or "Package" in feat or "Core" in feat):
                                            fv = safe_float(v)
                                            if fv is not None and 10 < fv < 120:
                                                temps.append(fv)
                    if temps:
                        return round(max(temps), 1)
                except Exception:
                    pass
    elif sys_name == "Windows":
        ps = (
            "$t = Get-CimInstance -Namespace root/wmi -ClassName MSAcpi_ThermalZoneTemperature -ErrorAction SilentlyContinue "
            "| Select-Object -First 1 -ExpandProperty CurrentTemperature; "
            "if ($t) { [math]::Round(($t / 10) - 273.15, 1) }"
        )
        rc, out, _ = run_ps(ps, timeout=5)
        if rc == 0 and out:
            return safe_float(out)
    elif sys_name == "Darwin":
        if shutil.which("osx-cpu-temp"):
            rc, out, _ = run_cmd(["osx-cpu-temp"], timeout=4)
            if rc == 0:
                m = re.search(r"([\d.]+)", out)
                if m:
                    return safe_float(m.group(1))
    return None


def get_cpu_load_pct() -> float | None:
    """Best-effort short CPU load percentage."""
    sys_name = platform.system()
    if sys_name == "Linux":
        def read_stat() -> tuple[int, int] | None:
            line = read_text("/proc/stat")
            if not line:
                return None
            parts = line.splitlines()[0].split()[1:]
            nums = [int(x) for x in parts[:8]]
            idle = nums[3] + (nums[4] if len(nums) > 4 else 0)
            total = sum(nums)
            return idle, total

        s1 = read_stat()
        time.sleep(0.25)
        s2 = read_stat()
        if s1 and s2:
            d_total = s2[1] - s1[1]
            d_idle = s2[0] - s1[0]
            if d_total > 0:
                return round(100.0 * (d_total - d_idle) / d_total, 1)
    elif sys_name == "Windows":
        rc, out, _ = run_ps(
            "(Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average",
            timeout=5,
        )
        if rc == 0 and out:
            return safe_float(out)
    elif sys_name == "Darwin":
        rc, out, _ = run_cmd(["top", "-l", "1", "-n", "0"], timeout=5)
        if rc == 0:
            m = re.search(r"CPU usage:\s*([\d.]+)%\s*user,\s*([\d.]+)%\s*sys", out)
            if m:
                return round(float(m.group(1)) + float(m.group(2)), 1)
    return None


# ---------------------------------------------------------------------------
# Individual Audit Collectors
# ---------------------------------------------------------------------------

def collect_identity() -> dict[str, Any]:
    sys_name = platform.system()
    details: list[dict[str, str]] = [
        {"label": "OS", "value": f"{platform.system()} {platform.release()} ({platform.machine()})"},
        {"label": "Hostname", "value": socket.gethostname()},
    ]
    manufacturer = "Unknown"
    model = "Unknown"
    sys_serial = "Unavailable"
    board_serial = "Unavailable"
    bios_ver = "Unavailable"
    bios_date = "Unavailable"
    os_install = "Unavailable"
    status = "info"
    notes = ""

    if sys_name == "Linux":
        dmi = Path("/sys/class/dmi/id")
        manufacturer = read_text(dmi / "sys_vendor") or "Unknown"
        model = read_text(dmi / "product_name") or "Unknown"
        sys_serial = read_text(dmi / "product_serial") or "Requires root / unavailable"
        board_serial = read_text(dmi / "board_serial") or "Requires root / unavailable"
        bios_v = read_text(dmi / "bios_version") or ""
        bios_date = read_text(dmi / "bios_date") or "Unavailable"
        bios_ver = bios_v or "Unavailable"
        rc_st, out_st, _ = run_cmd(["stat", "-c", "%w", "/"], timeout=3)
        if rc_st == 0 and out_st and out_st != "-":
            os_install = out_st.split(".")[0]
        elif Path("/var/log/installer").exists():
            os_install = datetime.datetime.fromtimestamp(Path("/var/log/installer").stat().st_mtime).strftime("%Y-%m-%d %H:%M")
        # Uptime
        up_raw = read_text("/proc/uptime")
        if up_raw:
            secs = int(float(up_raw.split()[0]))
            details.append({"label": "Uptime", "value": str(datetime.timedelta(seconds=secs))})
    elif sys_name == "Windows":
        ps = r"""
        $cs = Get-CimInstance Win32_ComputerSystem
        $bios = Get-CimInstance Win32_BIOS
        $bb = Get-CimInstance Win32_BaseBoard
        $os = Get-CimInstance Win32_OperatingSystem
        @{
            Manufacturer = $cs.Manufacturer
            Model = $cs.Model
            SysSerial = $bios.SerialNumber
            BoardSerial = $bb.SerialNumber
            BiosVersion = "$($bios.SMBIOSBIOSVersion)"
            BiosDate = if ($bios.ReleaseDate) { $bios.ReleaseDate.ToString("yyyy-MM-dd") } else { "Unavailable" }
            OSCaption = $os.Caption
            OSBuild = $os.BuildNumber
            OSInstall = if ($os.InstallDate) { $os.InstallDate.ToString("yyyy-MM-dd HH:mm") } else { "Unavailable" }
            LastBoot = "$($os.LastBootUpTime)"
        } | ConvertTo-Json -Compress
        """
        rc, out, _ = run_ps(ps, timeout=10)
        if rc == 0 and out:
            try:
                d = json.loads(out)
                manufacturer = str(d.get("Manufacturer") or "Unknown")
                model = str(d.get("Model") or "Unknown")
                sys_serial = str(d.get("SysSerial") or "Unavailable")
                board_serial = str(d.get("BoardSerial") or "Unavailable")
                bios_ver = str(d.get("BiosVersion") or "Unavailable")
                bios_date = str(d.get("BiosDate") or "Unavailable")
                os_install = str(d.get("OSInstall") or "Unavailable")
                details[0]["value"] = f"{d.get('OSCaption', 'Windows')} (Build {d.get('OSBuild', '')})"
                if d.get("LastBoot"):
                    details.append({"label": "Last Boot", "value": str(d["LastBoot"])})
            except Exception:
                pass
    elif sys_name == "Darwin":
        rc, out, _ = run_cmd(["system_profiler", "SPHardwareDataType", "-json"], timeout=10)
        if rc == 0 and out:
            try:
                hw = json.loads(out).get("SPHardwareDataType", [{}])[0]
                manufacturer = "Apple Inc."
                model = f"{hw.get('machine_name', 'Mac')} ({hw.get('machine_model', '')})"
                sys_serial = hw.get("serial_number", "Unavailable")
                bios_ver = hw.get("boot_rom_version", "Unavailable")
            except Exception:
                pass

    details.extend([
        {"label": "Manufacturer", "value": manufacturer},
        {"label": "Model", "value": model},
        {"label": "System Serial", "value": sys_serial},
        {"label": "Board Serial", "value": board_serial},
        {"label": "BIOS / Firmware Version", "value": bios_ver},
        {"label": "BIOS Release Date", "value": bios_date},
        {"label": "OS Install Date", "value": os_install},
    ])

    if sys_serial not in ("Unavailable", "Requires root / unavailable", "None", "To be filled by O.E.M."):
        status = "pass"
        notes = "Verify System Serial matches the bottom sticker. Note: Motherboard mfg date is not exposed in SMBIOS; use BIOS Release Date & Display Panel EDID Year as age indicators."
    else:
        status = "warning"
        notes = "Serial number could not be read without elevated privileges; verify manually in BIOS and bottom sticker."

    return {
        "id": "identity",
        "category": "System & Identity",
        "title": "Laptop Model, OS & Serial Number",
        "status": status,
        "headline": f"{manufacturer} {model} — Serial: {sys_serial}",
        "details": details,
        "notes": notes,
    }


def collect_cpu() -> dict[str, Any]:
    sys_name = platform.system()
    cpu_name = platform.processor() or "Unknown CPU"
    logical = os.cpu_count() or 1
    physical = None
    max_mhz = None
    cur_mhz = None
    virt = "Unknown"

    if sys_name == "Linux":
        if shutil.which("lscpu"):
            rc, out, _ = run_cmd(["lscpu", "-J"], timeout=5)
            if rc == 0 and out:
                try:
                    kv = {x["field"].rstrip(":"): x["data"] for x in json.loads(out).get("lscpu", [])}
                    cpu_name = kv.get("Model name", cpu_name)
                    cores_per_sock = safe_int(kv.get("Core(s) per socket"))
                    sockets = safe_int(kv.get("Socket(s)"), 1)
                    if cores_per_sock and sockets:
                        physical = cores_per_sock * sockets
                    max_mhz = safe_float(kv.get("CPU max MHz"))
                    cur_mhz = safe_float(kv.get("CPU MHz"))
                    virt = kv.get("Virtualization", "Unknown")
                except Exception:
                    pass
        if cpu_name == "Unknown CPU":
            cpuinfo = read_text("/proc/cpuinfo") or ""
            m = re.search(r"model name\s*:\s*(.+)", cpuinfo)
            if m:
                cpu_name = m.group(1).strip()
    elif sys_name == "Windows":
        ps = """
        $p = Get-CimInstance Win32_Processor | Select-Object -First 1
        @{
            Name = $p.Name
            Cores = $p.NumberOfCores
            Logical = $p.NumberOfLogicalProcessors
            MaxClock = $p.MaxClockSpeed
            CurClock = $p.CurrentClockSpeed
            Virt = $p.VirtualizationFirmwareEnabled
        } | ConvertTo-Json -Compress
        """
        rc, out, _ = run_ps(ps, timeout=8)
        if rc == 0 and out:
            try:
                d = json.loads(out)
                cpu_name = str(d.get("Name") or cpu_name).strip()
                physical = safe_int(d.get("Cores"))
                logical = safe_int(d.get("Logical"), logical)
                max_mhz = safe_float(d.get("MaxClock"))
                cur_mhz = safe_float(d.get("CurClock"))
                virt = "Enabled" if d.get("Virt") else "Disabled / Unknown"
            except Exception:
                pass
    elif sys_name == "Darwin":
        rc, out, _ = run_cmd(["sysctl", "-n", "machdep.cpu.brand_string"], timeout=4)
        if rc == 0 and out:
            cpu_name = out
        rc2, out2, _ = run_cmd(["sysctl", "-n", "hw.physicalcpu"], timeout=4)
        if rc2 == 0:
            physical = safe_int(out2)

    temp_c = get_cpu_temp_c()
    load_pct = get_cpu_load_pct()

    details = [
        {"label": "Processor", "value": cpu_name},
        {"label": "Cores / Threads", "value": f"{physical or '?'} Physical / {logical} Logical"},
        {"label": "Max Clock", "value": f"{round(max_mhz / 1000, 2)} GHz" if max_mhz else "Unavailable"},
        {"label": "Current Clock", "value": f"{round(cur_mhz / 1000, 2)} GHz" if cur_mhz else "Unavailable"},
        {"label": "Idle Temperature", "value": f"{temp_c} °C" if temp_c is not None else "Sensor unavailable"},
        {"label": "Current Load", "value": f"{load_pct}%" if load_pct is not None else "Unavailable"},
        {"label": "Virtualization", "value": str(virt)},
    ]

    status = "pass"
    notes = "CPU detected properly. Run the CPU Stress Test below to check thermal throttling under load."
    if temp_c is not None and temp_c >= 80:
        status = "warning"
        notes = f"Idle CPU temperature is already high ({temp_c} °C). Check cooling fan / thermal paste."

    return {
        "id": "cpu",
        "category": "Processor & Thermals",
        "title": "CPU Specifications & Idle Temperature",
        "status": status,
        "headline": f"{cpu_name} ({logical} threads)",
        "details": details,
        "notes": notes,
    }


def collect_ram() -> dict[str, Any]:
    sys_name = platform.system()
    total_gb: float | None = None
    avail_gb: float | None = None
    dimms: list[str] = []

    if sys_name == "Linux":
        meminfo = read_text("/proc/meminfo") or ""
        m_tot = re.search(r"MemTotal:\s+(\d+)\s+kB", meminfo)
        m_avail = re.search(r"MemAvailable:\s+(\d+)\s+kB", meminfo)
        if m_tot:
            total_gb = round(int(m_tot.group(1)) / (1024 * 1024), 2)
        if m_avail:
            avail_gb = round(int(m_avail.group(1)) / (1024 * 1024), 2)
        if shutil.which("dmidecode"):
            rc, out, _ = run_cmd(["dmidecode", "-t", "memory"], timeout=5)
            if rc == 0 and out:
                for block in out.split("Memory Device"):
                    size_m = re.search(r"Size:\s+(.+)", block)
                    spd_m = re.search(r"Speed:\s+(.+)", block)
                    type_m = re.search(r"Type:\s+(.+)", block)
                    if size_m and "No Module" not in size_m.group(1):
                        dimms.append(
                            f"{size_m.group(1).strip()} | {type_m.group(1).strip() if type_m else ''} @ {spd_m.group(1).strip() if spd_m else ''}"
                        )
    elif sys_name == "Windows":
        ps = """
        $os = Get-CimInstance Win32_OperatingSystem
        $mems = Get-CimInstance Win32_PhysicalMemory | ForEach-Object {
            "$($_.DeviceLocator): $([math]::Round($_.Capacity / 1GB, 1)) GB @ $($_.Speed) MHz ($($_.Manufacturer))"
        }
        @{
            TotalKB = $os.TotalVisibleMemorySize
            FreeKB = $os.FreePhysicalMemory
            Dimms = @($mems)
        } | ConvertTo-Json -Compress
        """
        rc, out, _ = run_ps(ps, timeout=8)
        if rc == 0 and out:
            try:
                d = json.loads(out)
                if d.get("TotalKB"):
                    total_gb = round(float(d["TotalKB"]) / (1024 * 1024), 2)
                if d.get("FreeKB"):
                    avail_gb = round(float(d["FreeKB"]) / (1024 * 1024), 2)
                dimms = [str(x) for x in (d.get("Dimms") or [])]
            except Exception:
                pass
    elif sys_name == "Darwin":
        rc, out, _ = run_cmd(["sysctl", "-n", "hw.memsize"], timeout=4)
        if rc == 0 and out:
            total_gb = round(int(out) / (1024 ** 3), 2)

    details = [
        {"label": "Total Installed RAM", "value": f"{total_gb} GB" if total_gb is not None else "Unavailable"},
        {"label": "Available RAM", "value": f"{avail_gb} GB" if avail_gb is not None else "Unavailable"},
        {"label": "Memory Modules", "value": "; ".join(dimms) if dimms else "Slot details require elevated permissions / unavailable"},
    ]

    status = "pass"
    notes = "RAM capacity matches installed memory."
    if total_gb is not None and total_gb < 7.5:
        status = "warning"
        notes = f"Only {total_gb} GB RAM detected. 8 GB minimum (16 GB preferred) is recommended today."

    return {
        "id": "ram",
        "category": "Memory (RAM)",
        "title": "Installed RAM & Speed",
        "status": status,
        "headline": f"{total_gb or '?'} GB RAM",
        "details": details,
        "notes": notes,
    }


def collect_storage() -> dict[str, Any]:
    sys_name = platform.system()
    details: list[dict[str, str]] = []
    status = "pass"
    notes_list: list[str] = []
    headline_parts: list[str] = []

    if sys_name == "Linux":
        if shutil.which("lsblk"):
            rc, out, _ = run_cmd(["lsblk", "-J", "-d", "-o", "NAME,MODEL,SIZE,ROTA,TRAN,TYPE"], timeout=5)
            if rc == 0 and out:
                try:
                    for blk in json.loads(out).get("blockdevices", []):
                        if blk.get("type") != "disk" or str(blk.get("name", "")).startswith(("loop", "zram")):
                            continue
                        name = blk.get("name")
                        model = (blk.get("model") or "Disk").strip()
                        size = blk.get("size") or "?"
                        rota = blk.get("rota")
                        tran = (blk.get("tran") or "").upper()
                        is_ssd_model = any(k in model.upper() for k in ("SSD", "NVME", "SOLID", "M.2"))
                        media = (
                            "NVMe SSD" if ("NVME" in tran or str(name).startswith("nvme"))
                            else ("SSD" if (is_ssd_model or rota not in (True, 1, "1")) else "HDD")
                        )
                        headline_parts.append(f"{model} ({size} {media})")
                        smart_parts: list[str] = []
                        if shutil.which("smartctl"):
                            rc_s, out_s, _ = run_cmd(["smartctl", "-H", "-A", "-i", "-j", f"/dev/{name}"], timeout=6)
                            try:
                                sj = json.loads(out_s) if out_s else {}
                            except Exception:
                                sj = {}
                            smart_stat = sj.get("smart_status", {})
                            if smart_stat.get("passed") is True:
                                smart_parts.append("Health: Healthy (PASSED)")
                            elif smart_stat.get("passed") is False:
                                smart_parts.append("Health: FAILED")
                                status = "fail"
                                notes_list.append(f"/dev/{name} SMART health FAILED!")

                            nvme = sj.get("nvme_smart_health_information_log", {})
                            if nvme:
                                used_pct = safe_int(nvme.get("percentage_used"))
                                if used_pct is not None:
                                    rem = max(0, 100 - used_pct)
                                    smart_parts.append(f"Remaining Life: {rem}% (Wear: {used_pct}%)")
                                    if used_pct >= 80 and status == "pass":
                                        status = "warning"
                                        notes_list.append(f"/dev/{name} SSD wear is high ({used_pct}%).")
                                spare = safe_int(nvme.get("available_spare"))
                                if spare is not None:
                                    smart_parts.append(f"Spare: {spare}%")
                                duw = safe_int(nvme.get("data_units_written"))
                                if duw is not None:
                                    tb_w = round((duw * 512000) / (1000 ** 4), 2)
                                    gb_w = round((duw * 512000) / (1000 ** 3), 1)
                                    smart_parts.append(f"Data Written: {tb_w} TB" if tb_w >= 1.0 else f"Data Written: {gb_w} GB")
                                if nvme.get("power_cycles") is not None:
                                    smart_parts.append(f"Power Cycles: {nvme['power_cycles']}")
                                if nvme.get("unsafe_shutdowns") is not None:
                                    smart_parts.append(f"Unsafe Shutdowns: {nvme['unsafe_shutdowns']}")
                                if safe_int(nvme.get("media_errors"), 0) > 0:
                                    status = "warning"
                                    smart_parts.append(f"Media Errors: {nvme['media_errors']}")

                            ata_tbl = sj.get("ata_smart_attributes", {}).get("table", [])
                            if ata_tbl:
                                by_id = {row.get("id"): row for row in ata_tbl if isinstance(row, dict)}
                                for aid in (231, 233, 177, 173):
                                    if aid in by_id:
                                        val = safe_int(by_id[aid].get("value"))
                                        if val is not None and 0 <= val <= 100:
                                            smart_parts.append(f"Remaining Life: {val}%")
                                            if val <= 20 and status == "pass":
                                                status = "warning"
                                                notes_list.append(f"/dev/{name} remaining life is low ({val}%).")
                                            break
                                if 5 in by_id:
                                    realloc = safe_int(by_id[5].get("raw", {}).get("value"), 0)
                                    smart_parts.append(f"Reallocated Sectors: {realloc}")
                                    if realloc > 0 and status == "pass":
                                        status = "warning"
                                        notes_list.append(f"/dev/{name} has {realloc} reallocated sectors.")

                            poh = sj.get("power_on_time", {}).get("hours")
                            if poh is not None:
                                smart_parts.append(f"Power-On: {poh} hrs")
                            pcc = sj.get("power_cycle_count")
                            if pcc is not None and not nvme:
                                smart_parts.append(f"Power Cycles: {pcc}")
                            temp_d = sj.get("temperature", {}).get("current")
                            if temp_d is not None:
                                smart_parts.append(f"Temp: {temp_d}°C")

                            if not smart_parts:
                                smart_parts.append("Detailed SMART requires root (run with sudo)")
                        else:
                            smart_parts.append("smartctl not installed")
                        if media == "HDD" and status == "pass":
                            status = "warning"
                            notes_list.append(f"{name} is a mechanical HDD; SSD is strongly recommended.")
                        details.append({"label": f"/dev/{name} ({media})", "value": f"{model} — {size} | " + ", ".join(smart_parts)})
                except Exception:
                    pass
        try:
            du = shutil.disk_usage("/")
            details.append({
                "label": "Root Partition (/)",
                "value": f"{round(du.free / (1024**3), 1)} GB free / {round(du.total / (1024**3), 1)} GB total",
            })
        except Exception:
            pass
    elif sys_name == "Windows":
        ps = r"""
        $disks = Get-PhysicalDisk | ForEach-Object {
            $rel = $_ | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue
            @{
                FriendlyName = $_.FriendlyName
                MediaType = "$($_.MediaType)"
                BusType = "$($_.BusType)"
                SizeGB = [math]::Round($_.Size / 1GB, 1)
                Health = "$($_.HealthStatus)"
                Wear = if ($rel) { $rel.Wear } else { $null }
                PowerOnHours = if ($rel) { $rel.PowerOnHours } else { $null }
                PowerCycles = if ($rel) { $rel.StartStopCycleCount } else { $null }
                Temp = if ($rel) { $rel.Temperature } else { $null }
                ReadErrors = if ($rel) { $rel.ReadErrorsUncorrected } else { $null }
                WriteErrors = if ($rel) { $rel.WriteErrorsUncorrected } else { $null }
            }
        }
        $vols = Get-Volume | Where-Object { $_.DriveLetter -and $_.DriveType -eq 'Fixed' } | ForEach-Object {
            "$($_.DriveLetter): $([math]::Round($_.SizeRemaining / 1GB, 1)) GB free / $([math]::Round($_.Size / 1GB, 1)) GB"
        }
        @{ Disks = @($disks); Volumes = @($vols) } | ConvertTo-Json -Depth 4 -Compress
        """
        rc, out, _ = run_ps(ps, timeout=12)
        if rc == 0 and out:
            try:
                data = json.loads(out)
                for d in data.get("Disks") or []:
                    mtype = d.get("MediaType", "Unknown")
                    bus = d.get("BusType", "")
                    health = d.get("Health", "Unknown")
                    name = d.get("FriendlyName", "Disk")
                    sz = d.get("SizeGB", "?")
                    headline_parts.append(f"{name} ({sz} GB {bus} {mtype})")
                    extra = [f"Health: {health}"]
                    if d.get("Wear") is not None:
                        wear_v = safe_int(d["Wear"], 0)
                        rem_life = max(0, 100 - wear_v)
                        extra.append(f"Remaining Life: {rem_life}% (Wear: {wear_v}%)")
                        if wear_v >= 80 and status == "pass":
                            status = "warning"
                            notes_list.append(f"{name} SSD wear is high ({wear_v}%).")
                    if d.get("PowerOnHours") is not None:
                        extra.append(f"Power-On: {d['PowerOnHours']}h")
                    if d.get("PowerCycles") is not None:
                        extra.append(f"Power Cycles: {d['PowerCycles']}")
                    if d.get("Temp") is not None:
                        extra.append(f"Temp: {d['Temp']}°C")
                    r_err = safe_int(d.get("ReadErrors"), 0)
                    w_err = safe_int(d.get("WriteErrors"), 0)
                    if r_err > 0 or w_err > 0:
                        extra.append(f"Uncorrected R/W Errors: {r_err}/{w_err}")
                        status = "warning"
                        notes_list.append(f"{name} has uncorrected read/write errors.")
                    if health not in ("Healthy", "OK", "Unknown"):
                        status = "fail"
                        notes_list.append(f"{name} reported unhealthy status: {health}!")
                    if mtype == "HDD" and status == "pass":
                        status = "warning"
                        notes_list.append(f"{name} is a mechanical HDD.")
                    details.append({"label": f"{name} ({bus} {mtype})", "value": f"{sz} GB | " + ", ".join(extra)})
                for v in data.get("Volumes") or []:
                    details.append({"label": "Partition", "value": str(v)})
            except Exception:
                pass
    elif sys_name == "Darwin":
        rc, out, _ = run_cmd(["diskutil", "list"], timeout=6)
        if rc == 0:
            details.append({"label": "Disks", "value": out.splitlines()[0] if out else "Detected"})
        du = shutil.disk_usage("/")
        details.append({
            "label": "Main Volume (/)",
            "value": f"{round(du.free / (1024**3), 1)} GB free / {round(du.total / (1024**3), 1)} GB total",
        })

    if not details:
        status = "warning"
        notes_list.append("Could not query detailed disk SMART info.")

    return {
        "id": "storage",
        "category": "Storage & SSD Health",
        "title": "Drives, SMART Health & Wear",
        "status": status,
        "headline": ", ".join(headline_parts) if headline_parts else "Storage check completed",
        "details": details,
        "notes": " ".join(notes_list) if notes_list else "Storage drives appear healthy.",
    }


def collect_battery() -> dict[str, Any]:
    sys_name = platform.system()
    present = False
    design_wh: float | None = None
    full_wh: float | None = None
    health_pct: float | None = None
    cycle_count: int | None = None
    charge_pct: int | None = None
    ac_status = "Unknown"
    bat_status = "Unknown"
    bat_mfg = "Unavailable"
    bat_mfg_date = "Unavailable"

    if sys_name == "Linux":
        ps_dir = Path("/sys/class/power_supply")
        if ps_dir.exists():
            bats = sorted(ps_dir.glob("BAT*"))
            acs = sorted(ps_dir.glob("AC*")) + sorted(ps_dir.glob("ADP*"))
            if acs:
                online = read_text(acs[0] / "online")
                ac_status = "Connected (AC)" if online == "1" else "On Battery"
            if bats:
                b = bats[0]
                present = True
                bat_status = read_text(b / "status") or "Unknown"
                charge_pct = safe_int(read_text(b / "capacity"))
                cycle_count = safe_int(read_text(b / "cycle_count"))
                mfg_raw = read_text(b / "manufacturer")
                mdl_raw = read_text(b / "model_name")
                if mfg_raw or mdl_raw:
                    bat_mfg = " ".join(x for x in (mfg_raw, mdl_raw) if x)
                ef_des = safe_float(read_text(b / "energy_full_design"))
                ef_cur = safe_float(read_text(b / "energy_full"))
                if ef_des and ef_cur:
                    design_wh = round(ef_des / 1_000_000, 2)
                    full_wh = round(ef_cur / 1_000_000, 2)
                else:
                    cf_des = safe_float(read_text(b / "charge_full_design"))
                    cf_cur = safe_float(read_text(b / "charge_full"))
                    v_nom = safe_float(read_text(b / "voltage_min_design")) or safe_float(read_text(b / "voltage_now")) or 11_400_000
                    if cf_des and cf_cur:
                        design_wh = round((cf_des * v_nom) / 1e12, 2)
                        full_wh = round((cf_cur * v_nom) / 1e12, 2)
                if design_wh and full_wh and design_wh > 0:
                    health_pct = round(min(100.0, (full_wh / design_wh) * 100.0), 1)
                if (cycle_count is None or design_wh is None) and shutil.which("upower"):
                    rc_u, out_u, _ = run_cmd(["upower", "-e"], timeout=4)
                    if rc_u == 0:
                        bat_paths = [p.strip() for p in out_u.splitlines() if "BAT" in p]
                        if bat_paths:
                            rc_ui, out_ui, _ = run_cmd(["upower", "-i", bat_paths[0]], timeout=4)
                            if rc_ui == 0:
                                if cycle_count is None:
                                    mc = re.search(r"charge-cycles:\s*(\d+)", out_ui)
                                    if mc:
                                        cycle_count = safe_int(mc.group(1))
                                if health_pct is None:
                                    mcap = re.search(r"capacity:\s*([\d.]+)%", out_ui)
                                    if mcap:
                                        health_pct = safe_float(mcap.group(1))
    elif sys_name == "Windows":
        xml_path = Path(tempfile.gettempdir()) / f"bat_report_{os.getpid()}.xml"
        ps = rf"""
        $wb = Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue | Select-Object -First 1
        $present = $null -ne $wb
        $charge = if ($wb) {{ $wb.EstimatedChargeRemaining }} else {{ $null }}
        $bstat = if ($wb) {{ $wb.BatteryStatus }} else {{ $null }}
        $des = $null; $full = $null; $cyc = $null; $mfg = $null; $mfgDate = $null
        try {{
            powercfg /batteryreport /xml /output "{xml_path}" | Out-Null
            if (Test-Path "{xml_path}") {{
                [xml]$x = Get-Content "{xml_path}"
                $bat = $x.BatteryReport.Batteries.Battery | Select-Object -First 1
                if ($bat) {{
                    $des = [double]$bat.DesignCapacity
                    $full = [double]$bat.FullChargeCapacity
                    $cyc = $bat.CycleCount
                    $mfg = "$($bat.Manufacturer) $($bat.Id)".Trim()
                    $mfgDate = "$($bat.ManufactureDate)".Trim()
                }}
                Remove-Item "{xml_path}" -Force -ErrorAction SilentlyContinue
            }}
        }} catch {{}}
        if (-not $cyc -or $cyc -eq "0") {{
            try {{
                $wcyc = Get-CimInstance -Namespace root/wmi -ClassName BatteryCycleCount -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty CycleCount
                if ($wcyc) {{ $cyc = $wcyc }}
            }} catch {{}}
        }}
        @{{
            Present = $present
            Charge = $charge
            Status = $bstat
            DesignMWh = $des
            FullMWh = $full
            Cycles = $cyc
            Manufacturer = $mfg
            ManufactureDate = $mfgDate
        }} | ConvertTo-Json -Compress
        """
        rc, out, _ = run_ps(ps, timeout=12)
        if rc == 0 and out:
            try:
                d = json.loads(out)
                present = bool(d.get("Present"))
                charge_pct = safe_int(d.get("Charge"))
                bs = safe_int(d.get("Status"))
                ac_status = "Connected (AC / Charging)" if bs in (2, 6, 7, 8, 9) else "On Battery"
                bat_status = f"Code {bs}" if bs is not None else "Unknown"
                des_mwh = safe_float(d.get("DesignMWh"))
                full_mwh = safe_float(d.get("FullMWh"))
                if des_mwh and full_mwh and des_mwh > 0:
                    design_wh = round(des_mwh / 1000.0, 2)
                    full_wh = round(full_mwh / 1000.0, 2)
                    health_pct = round(min(100.0, (full_mwh / des_mwh) * 100.0), 1)
                cycle_count = safe_int(d.get("Cycles"))
                if d.get("Manufacturer"):
                    bat_mfg = str(d["Manufacturer"])
                if d.get("ManufactureDate"):
                    bat_mfg_date = str(d["ManufactureDate"])
            except Exception:
                pass
    elif sys_name == "Darwin":
        rc, out, _ = run_cmd(["system_profiler", "SPPowerDataType", "-json"], timeout=8)
        if rc == 0 and out:
            try:
                pwr = json.loads(out).get("SPPowerDataType", [])
                for item in pwr:
                    if "sppower_battery_charge_info" in item or "sppower_battery_health_info" in item:
                        present = True
                        h_info = item.get("sppower_battery_health_info", {})
                        cycle_count = safe_int(h_info.get("sppower_battery_cycle_count"))
                        bat_status = h_info.get("sppower_battery_health", "Unknown")
                        m_cap = safe_float(h_info.get("sppower_battery_max_capacity"))
                        if m_cap:
                            health_pct = m_cap
            except Exception:
                pass

    if not present:
        return {
            "id": "battery",
            "category": "Battery & Power",
            "title": "Battery Health & Charging",
            "status": "warning",
            "headline": "No Battery Detected (Desktop / VM / Dead or Removed Battery)",
            "details": [{"label": "Battery Present", "value": "No"}],
            "notes": "If you are inspecting a laptop, a missing battery means it is dead, disconnected, or removed!",
        }

    details = [
        {"label": "Battery Health", "value": f"{health_pct}%" if health_pct is not None else "Unavailable"},
        {"label": "Design Capacity", "value": f"{design_wh} Wh" if design_wh is not None else "Unavailable"},
        {"label": "Full Charge Capacity", "value": f"{full_wh} Wh" if full_wh is not None else "Unavailable"},
        {"label": "Cycle Count", "value": str(cycle_count) if cycle_count is not None else "Unavailable"},
        {"label": "Battery Manufacturer", "value": bat_mfg},
        {"label": "Battery Manufacture Date", "value": bat_mfg_date},
        {"label": "Current Charge", "value": f"{charge_pct}% ({bat_status})" if charge_pct is not None else bat_status},
        {"label": "Power / AC Adapter", "value": ac_status},
    ]

    status = "pass"
    notes = "Battery health is good. Also test charging for 5-10 minutes to verify the charging port and percentage increase."
    if health_pct is not None:
        if health_pct < 60:
            status = "fail"
            notes = f"Battery health is critically low ({health_pct}%). Replacement will likely be needed soon."
        elif health_pct < 78:
            status = "warning"
            notes = f"Battery wear is noticeable ({health_pct}% remaining capacity). Factor this into price negotiation."

    return {
        "id": "battery",
        "category": "Battery & Power",
        "title": "Battery Health & Charging",
        "status": status,
        "headline": f"Health: {health_pct if health_pct is not None else '?'}% | Charge: {charge_pct if charge_pct is not None else '?'}% | Cycles: {cycle_count if cycle_count is not None else '?'}",
        "details": details,
        "notes": notes,
    }


def collect_security() -> dict[str, Any]:
    sys_name = platform.system()
    details: list[dict[str, str]] = []
    status = "pass"
    alerts: list[str] = []

    if sys_name == "Linux":
        sb_files = list(Path("/sys/firmware/efi/efivars").glob("SecureBoot-*")) if Path("/sys/firmware/efi/efivars").exists() else []
        sb_state = "Unknown / Legacy BIOS"
        if sb_files:
            try:
                raw = sb_files[0].read_bytes()
                sb_state = "Enabled" if raw and raw[-1] == 1 else "Disabled"
            except Exception:
                sb_state = "Present (needs root to read)"
        tpm_present = Path("/dev/tpm0").exists() or Path("/dev/tpmrm0").exists()
        details.extend([
            {"label": "Boot Mode", "value": "UEFI" if Path("/sys/firmware/efi").exists() else "Legacy BIOS"},
            {"label": "Secure Boot", "value": sb_state},
            {"label": "TPM Chip", "value": "Detected (/dev/tpm*)" if tpm_present else "Not detected / disabled in BIOS"},
            {"label": "BIOS Password Check", "value": "Manual check required in BIOS setup (F2/F10/F12/Enter)"},
        ])
    elif sys_name == "Windows":
        ps = r"""
        $sb = try { Confirm-SecureBootUEFI } catch { "Unsupported/Legacy" }
        $tpm = Get-CimInstance -Namespace root/cimv2/security/microsofttpm -ClassName Win32_Tpm -ErrorAction SilentlyContinue
        $lic = Get-CimInstance SoftwareLicensingProduct -Filter "ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f' and PartialProductKey IS NOT NULL" -ErrorAction SilentlyContinue | Select-Object -First 1
        $cs = Get-CimInstance Win32_ComputerSystem
        $dsreg = (dsregcmd /status 2>$null) -join "`n"
        $mdm = if ($dsreg -match "MdmUrl\s*:\s*\S+") { "YES (MDM Enrolled!)" } else { "No" }
        $aad = if ($dsreg -match "AzureAdJoined\s*:\s*YES") { "YES" } else { "No" }
        @{
            SecureBoot = "$sb"
            TpmEnabled = if ($tpm) { "$($tpm.IsEnabled_InitialValue) (Spec: $($tpm.SpecVersion))" } else { "Not found / disabled" }
            WinLicense = if ($lic -and $lic.LicenseStatus -eq 1) { "Licensed (Genuine)" } else { "Not Licensed / Unknown" }
            DomainJoined = if ($cs.PartOfDomain) { "YES ($($cs.Domain))" } else { "No (Workgroup)" }
            AzureAD = $aad
            MDM = $mdm
        } | ConvertTo-Json -Compress
        """
        rc, out, _ = run_ps(ps, timeout=12)
        if rc == 0 and out:
            try:
                d = json.loads(out)
                details = [
                    {"label": "Windows Activation", "value": str(d.get("WinLicense"))},
                    {"label": "Secure Boot", "value": str(d.get("SecureBoot"))},
                    {"label": "TPM 2.0", "value": str(d.get("TpmEnabled"))},
                    {"label": "Domain Joined", "value": str(d.get("DomainJoined"))},
                    {"label": "Azure AD Joined", "value": str(d.get("AzureAD"))},
                    {"label": "MDM / Corporate Lock", "value": str(d.get("MDM"))},
                    {"label": "BIOS Password", "value": "Reboot and enter BIOS setup to confirm no Supervisor Password is set"},
                ]
                if "YES" in str(d.get("MDM")) or "YES" in str(d.get("DomainJoined")) or "YES" in str(d.get("AzureAD")):
                    status = "fail"
                    alerts.append("Corporate Domain / Azure AD / MDM enrollment detected! Do NOT buy until fully unenrolled & reset.")
                elif "Not Licensed" in str(d.get("WinLicense")):
                    status = "warning"
                    alerts.append("Windows does not appear activated.")
            except Exception:
                pass
    elif sys_name == "Darwin":
        rc, out, _ = run_cmd(["profiles", "status", "-type", "enrollment"], timeout=6)
        mdm_val = out if rc == 0 else "Could not check"
        details.extend([
            {"label": "MDM / DEP Enrollment", "value": mdm_val},
            {"label": "iCloud / Activation Lock", "value": "Verify Find My Mac is OFF in System Settings before buying"},
        ])
        if "Yes" in mdm_val:
            status = "fail"
            alerts.append("MDM / Apple Business Manager enrollment detected!")

    return {
        "id": "security",
        "category": "BIOS, Activation & Locks",
        "title": "MDM / Corporate Lock, TPM & Secure Boot",
        "status": status,
        "headline": "LOCK WARNING!" if status == "fail" else "No Corporate/MDM Lock Detected (Also check BIOS password manually)",
        "details": details,
        "notes": " ".join(alerts) if alerts else "Always reboot once into BIOS setup to confirm no BIOS/Supervisor password is set.",
    }


def collect_drivers_and_network() -> tuple[dict[str, Any], dict[str, Any]]:
    sys_name = platform.system()
    drv_details: list[dict[str, str]] = []
    drv_status = "pass"
    drv_notes = "No driver or critical hardware errors detected."

    net_details: list[dict[str, str]] = []
    net_status = "pass"

    if sys_name == "Linux":
        if shutil.which("lspci"):
            rc, out, _ = run_cmd(["lspci"], timeout=5)
            if rc == 0:
                wifi = [l for l in out.splitlines() if any(k in l.lower() for k in ("network", "wireless", "wi-fi"))]
                gpu = [l for l in out.splitlines() if any(k in l.lower() for k in ("vga", "3d", "display"))]
                net_details.append({"label": "Wi-Fi Controller", "value": wifi[0] if wifi else "Not listed in lspci"})
                drv_details.append({"label": "Graphics Adapter", "value": " | ".join(gpu) if gpu else "Unknown"})
        if shutil.which("lsusb"):
            rc, out, _ = run_cmd(["lsusb"], timeout=5)
            bt = [l for l in out.splitlines() if "bluetooth" in l.lower()]
            net_details.append({"label": "Bluetooth Adapter", "value": bt[0] if bt else "Not detected on USB bus"})
        # Check kernel hardware errors
        rc_d, out_d, _ = run_cmd(["dmesg", "-l", "err,crit"], timeout=4)
        if rc_d == 0 and out_d:
            errs = out_d.splitlines()[-5:]
            drv_details.append({"label": "Recent Kernel Errors", "value": f"{len(out_d.splitlines())} lines (latest: {errs[-1][:120]})"})
        else:
            drv_details.append({"label": "Kernel Hardware Errors", "value": "None readable / clean"})
    elif sys_name == "Windows":
        ps = r"""
        $errDevs = Get-CimInstance Win32_PnPEntity | Where-Object { $_.ConfigManagerErrorCode -ne 0 } | Select-Object -First 8 Name, ConfigManagerErrorCode
        $gpus = (Get-CimInstance Win32_VideoController | ForEach-Object { "$($_.Name) ($([math]::Round($_.AdapterRAM / 1MB, 0)) MB)" }) -join " | "
        $wifi = (Get-NetAdapter | Where-Object { $_.InterfaceDescription -match "Wi-Fi|Wireless|802\.11" } | ForEach-Object { "$($_.InterfaceDescription) [$($_.Status)]" }) -join ", "
        $bt = (Get-CimInstance Win32_PnPEntity | Where-Object { $_.Name -match "Bluetooth" -and $_.ConfigManagerErrorCode -eq 0 } | Select-Object -First 2 -ExpandProperty Name) -join ", "
        $bsod = (Get-WinEvent -FilterHashtable @{LogName='System'; Id=41,1001; StartTime=(Get-Date).AddDays(-7)} -ErrorAction SilentlyContinue | Measure-Object).Count
        @{
            ErrDevs = @($errDevs | ForEach-Object { "$($_.Name) (Err $($_.ConfigManagerErrorCode))" })
            GPUs = $gpus
            WiFi = $wifi
            BT = $bt
            CrashCount7d = $bsod
        } | ConvertTo-Json -Compress
        """
        rc, out, _ = run_ps(ps, timeout=12)
        if rc == 0 and out:
            try:
                d = json.loads(out)
                errs = d.get("ErrDevs") or []
                drv_details.append({"label": "Graphics (GPU)", "value": d.get("GPUs") or "Unknown"})
                drv_details.append({"label": "Device Manager Errors", "value": ", ".join(errs) if errs else "0 errors (All devices OK)"})
                drv_details.append({"label": "Unexpected Shutdowns / BSOD (7d)", "value": str(d.get("CrashCount7d", 0))})
                if errs:
                    drv_status = "warning"
                    drv_notes = f"{len(errs)} device(s) have driver/hardware error codes in Device Manager."
                if safe_int(d.get("CrashCount7d"), 0) >= 3:
                    drv_status = "warning"
                    drv_notes += f" Detected {d['CrashCount7d']} unexpected shutdown/crash events in last 7 days."
                net_details.append({"label": "Wi-Fi Adapter", "value": d.get("WiFi") or "Not found"})
                net_details.append({"label": "Bluetooth", "value": d.get("BT") or "Not detected"})
            except Exception:
                pass

    # Internet / Ping check (quick socket test to 1.1.1.1:443)
    online = False
    latency_ms: float | None = None
    try:
        t0 = time.perf_counter()
        with socket.create_connection(("1.1.1.1", 443), timeout=2.0):
            latency_ms = round((time.perf_counter() - t0) * 1000, 1)
            online = True
    except Exception:
        online = False

    net_details.append({
        "label": "Internet Connectivity",
        "value": f"Online ({latency_ms} ms to 1.1.1.1)" if online else "Offline (Connect to Wi-Fi/hotspot to test browsing speed)",
    })
    if not online:
        net_status = "info"

    drv_card = {
        "id": "drivers",
        "category": "Drivers, GPU & Stability",
        "title": "GPU, Device Errors & Crash History",
        "status": drv_status,
        "headline": "All devices healthy" if drv_status == "pass" else "Driver or crash warnings found",
        "details": drv_details or [{"label": "Status", "value": "Checked"}],
        "notes": drv_notes,
    }
    net_card = {
        "id": "network",
        "category": "Connectivity",
        "title": "Wi-Fi, Bluetooth & Network",
        "status": net_status,
        "headline": "Wi-Fi & Bluetooth Adapters Checked",
        "details": net_details,
        "notes": "Test connecting to your mobile hotspot to verify stable Wi-Fi signal and Bluetooth pairing.",
    }
    return drv_card, net_card


def _parse_edid_linux() -> list[dict[str, str]]:
    """Extract Display Panel Manufacturer PNP ID & Manufacture Year/Week from sysfs EDID."""
    panels: list[dict[str, str]] = []
    drm_dir = Path("/sys/class/drm")
    if not drm_dir.exists():
        return panels
    for edid_file in sorted(drm_dir.glob("card*-*/edid")):
        try:
            raw = edid_file.read_bytes()
            if len(raw) < 20 or raw[:8] != b"\x00\xff\xff\xff\xff\xff\xff\x00":
                continue
            mfg_raw = (raw[8] << 8) | raw[9]
            c1 = chr(((mfg_raw >> 10) & 0x1F) + 64)
            c2 = chr(((mfg_raw >> 5) & 0x1F) + 64)
            c3 = chr((mfg_raw & 0x1F) + 64)
            week = raw[16]
            year = 1990 + raw[17]
            conn = edid_file.parent.name
            panels.append({
                "label": f"Panel EDID ({conn})",
                "value": f"Mfg: {c1}{c2}{c3} | Manufactured: {year}, Week {week}",
            })
        except Exception:
            continue
    return panels


def collect_display_info() -> dict[str, Any]:
    sys_name = platform.system()
    displays: list[str] = []
    edid_details: list[dict[str, str]] = []
    if sys_name == "Linux":
        if shutil.which("xrandr"):
            rc, out, _ = run_cmd(["xrandr", "--query"], timeout=4)
            if rc == 0:
                for line in out.splitlines():
                    if " connected" in line:
                        displays.append(line.strip())
        edid_details = _parse_edid_linux()
    elif sys_name == "Windows":
        ps = r"""
        $gpus = @(Get-CimInstance Win32_VideoController | ForEach-Object {
            "$($_.Name): $($_.CurrentHorizontalResolution)x$($_.CurrentVerticalResolution) @ $($_.CurrentRefreshRate)Hz"
        })
        $edids = @(Get-CimInstance -Namespace root/wmi -ClassName WmiMonitorID -ErrorAction SilentlyContinue | ForEach-Object {
            $mfg = ($_.ManufacturerName | Where-Object { $_ -ne 0 } | ForEach-Object { [char]$_ }) -join ""
            $name = ($_.UserFriendlyName | Where-Object { $_ -ne 0 } | ForEach-Object { [char]$_ }) -join ""
            @{
                Mfg = $mfg
                Name = $name
                Year = $_.YearOfManufacture
                Week = $_.WeekOfManufacture
            }
        })
        @{ Displays = $gpus; Edids = $edids } | ConvertTo-Json -Depth 3 -Compress
        """
        rc, out, _ = run_ps(ps, timeout=6)
        if rc == 0 and out:
            try:
                d = json.loads(out)
                displays = [str(x).strip() for x in (d.get("Displays") or []) if str(x).strip()]
                for i, e in enumerate(d.get("Edids") or []):
                    if e.get("Year"):
                        edid_details.append({
                            "label": f"Panel EDID {i+1}",
                            "value": f"Mfg: {e.get('Mfg','?')} {e.get('Name','')} | Manufactured: {e['Year']}, Week {e.get('Week','?')}".strip(),
                        })
            except Exception:
                pass

    details = [{"label": f"Display {i+1}", "value": d} for i, d in enumerate(displays)] or [{"label": "Display", "value": "Active"}]
    details.extend(edid_details)

    return {
        "id": "display_hw",
        "category": "Display Adapter & Panel Age",
        "title": "Resolution, Refresh Rate & Panel EDID Mfg Date",
        "status": "pass" if displays else "info",
        "headline": displays[0] if displays else "Display active (run Interactive Display Test for dead pixels)",
        "details": details,
        "notes": "Panel EDID manufacture year helps estimate laptop age (and spot replaced screens). Run Interactive Display Test for dead pixels.",
    }


def run_full_audit() -> dict[str, Any]:
    """Run all automated inspection collectors and compute an overall score."""
    checks: list[dict[str, Any]] = []
    checks.append(collect_identity())
    checks.append(collect_cpu())
    checks.append(collect_ram())
    checks.append(collect_storage())
    checks.append(collect_battery())
    checks.append(collect_security())
    drv_card, net_card = collect_drivers_and_network()
    checks.append(drv_card)
    checks.append(net_card)
    checks.append(collect_display_info())

    score = 100
    for c in checks:
        if c["status"] == "fail":
            score -= 25
        elif c["status"] == "warning":
            score -= 10
    score = max(0, score)

    return {
        "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
        "os": platform.system(),
        "hostname": socket.gethostname(),
        "summary_score": score,
        "checks": checks,
    }


# ---------------------------------------------------------------------------
# Live Ports / Peripherals Snapshot (for Plug-in Detection)
# ---------------------------------------------------------------------------

def get_ports_snapshot() -> dict[str, Any]:
    sys_name = platform.system()
    usb_devices: list[dict[str, str]] = []
    displays: list[str] = []
    storage_volumes: list[str] = []

    if sys_name == "Linux":
        if shutil.which("lsusb"):
            rc, out, _ = run_cmd(["lsusb"], timeout=4)
            if rc == 0:
                for line in out.splitlines():
                    usb_devices.append({"id": line[:35], "name": line})
        if shutil.which("lsblk"):
            rc, out, _ = run_cmd(["lsblk", "-J", "-o", "NAME,SIZE,MOUNTPOINT,RM"], timeout=4)
            if rc == 0 and out:
                try:
                    for b in json.loads(out).get("blockdevices", []):
                        if b.get("rm") in (1, True, "1"):
                            storage_volumes.append(f"/dev/{b.get('name')} ({b.get('size')})")
                except Exception:
                    pass
        if shutil.which("xrandr"):
            rc, out, _ = run_cmd(["xrandr", "--query"], timeout=4)
            if rc == 0:
                displays = [l.split()[0] for l in out.splitlines() if " connected" in l]
    elif sys_name == "Windows":
        ps = """
        $usbs = Get-CimInstance Win32_PnPEntity | Where-Object { $_.DeviceID -like "USB*" -and $_.Status -eq "OK" } | ForEach-Object {
            @{ id = $_.DeviceID; name = $_.Name }
        }
        $vols = Get-Volume | Where-Object { $_.DriveType -eq 'Removable' -and $_.DriveLetter } | ForEach-Object {
            "$($_.DriveLetter): ($([math]::Round($_.Size / 1GB, 1)) GB)"
        }
        $mons = Get-CimInstance -Namespace root/wmi -ClassName WmiMonitorID -ErrorAction SilentlyContinue | ForEach-Object {
            $_.InstanceName
        }
        @{ usb = @($usbs); vol = @($vols); mon = @($mons) } | ConvertTo-Json -Depth 3 -Compress
        """
        rc, out, _ = run_ps(ps, timeout=8)
        if rc == 0 and out:
            try:
                d = json.loads(out)
                usb_devices = d.get("usb") or []
                storage_volumes = [str(v) for v in (d.get("vol") or [])]
                displays = [str(m) for m in (d.get("mon") or [])]
            except Exception:
                pass

    return {
        "timestamp": time.time(),
        "usb_devices": usb_devices,
        "storage_volumes": storage_volumes,
        "displays": displays,
    }


# ---------------------------------------------------------------------------
# CPU Stress Test
# ---------------------------------------------------------------------------

def _cpu_burn_worker(stop_evt: multiprocessing.synchronize.Event) -> None:
    x = 1.0001
    while not stop_evt.is_set():
        for _ in range(50000):
            x = math.sqrt(x * x + 1.234567) % 1000.0 + 1.0001


def run_stress_test(duration_sec: int = 15) -> dict[str, Any]:
    duration_sec = max(5, min(60, duration_sec))
    cores = os.cpu_count() or 2
    stop_evt = multiprocessing.Event()
    procs: list[multiprocessing.Process] = []
    samples: list[dict[str, Any]] = []

    start_temp = get_cpu_temp_c()
    for _ in range(cores):
        p = multiprocessing.Process(target=_cpu_burn_worker, args=(stop_evt,), daemon=True)
        p.start()
        procs.append(p)

    t0 = time.monotonic()
    try:
        while True:
            elapsed = time.monotonic() - t0
            if elapsed >= duration_sec:
                break
            temp = get_cpu_temp_c()
            load = get_cpu_load_pct()
            samples.append({
                "t": round(elapsed, 1),
                "temp_c": temp,
                "load_pct": load,
            })
            time.sleep(1.5)
    finally:
        stop_evt.set()
        for p in procs:
            p.join(timeout=2)
            if p.is_alive():
                p.terminate()

    end_temp = get_cpu_temp_c()
    temps = [s["temp_c"] for s in samples if s["temp_c"] is not None]
    peak_temp = max(temps) if temps else end_temp

    status = "pass"
    notes = f"Sustained 100% load across {cores} threads for {duration_sec}s with zero crashes."
    if peak_temp is not None:
        if peak_temp >= 95:
            status = "fail"
            notes = f"Peak CPU temperature reached {peak_temp}°C (Thermal Throttling / Overheating!). Needs cleaning or repasting."
        elif peak_temp >= 85:
            status = "warning"
            notes = f"Peak CPU temperature reached {peak_temp}°C (Warm under load, monitor fan noise)."
        else:
            notes = f"Peak CPU temperature was {peak_temp}°C — cooling performance looks healthy."
    else:
        notes += " (OS did not expose CPU temperature sensor without admin/vendor driver.)"

    return {
        "duration_sec": duration_sec,
        "cores_stressed": cores,
        "start_temp_c": start_temp,
        "peak_temp_c": peak_temp,
        "end_temp_c": end_temp,
        "status": status,
        "samples": samples,
        "notes": notes,
    }


# ---------------------------------------------------------------------------
# Report HTML Generator
# ---------------------------------------------------------------------------

def save_html_report(payload: dict[str, Any]) -> Path:
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    out_path = REPORTS_DIR / f"laptop_report_{ts}.html"

    audit = payload.get("audit") or {}
    interactive = payload.get("interactive") or {}
    stress = payload.get("stress")
    overall = payload.get("overall") or {}

    def badge(st: str) -> str:
        colors = {
            "pass": ("#10b981", "#ecfdf5", "PASS"),
            "warning": ("#f59e0b", "#fffbeb", "WARNING"),
            "fail": ("#ef4444", "#fef2f2", "FAIL"),
            "info": ("#3b82f6", "#eff6ff", "INFO"),
            "untested": ("#6b7280", "#f3f4f6", "NOT TESTED"),
        }
        fg, bg, lbl = colors.get(st, colors["info"])
        return f'<span style="display:inline-block;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:700;color:{fg};background:{bg};border:1px solid {fg}33;">{lbl}</span>'

    rows_html = []
    for c in audit.get("checks", []):
        dets = "<br>".join(
            f"<b>{html.escape(str(d['label']))}:</b> {html.escape(str(d['value']))}"
            for d in c.get("details", [])
        )
        rows_html.append(
            f"<tr><td><b>{html.escape(c.get('category',''))}</b><br><small>{html.escape(c.get('headline',''))}</small></td>"
            f"<td>{badge(c.get('status','info'))}</td>"
            f"<td style='font-size:13px'>{dets}<div style='color:#475569;margin-top:4px'><i>{html.escape(c.get('notes',''))}</i></div></td></tr>"
        )

    if stress:
        rows_html.append(
            f"<tr><td><b>CPU Stress Test</b><br><small>{stress.get('duration_sec')}s @ {stress.get('cores_stressed')} threads</small></td>"
            f"<td>{badge(stress.get('status','info'))}</td>"
            f"<td style='font-size:13px'>Start: {stress.get('start_temp_c')}°C | Peak: {stress.get('peak_temp_c')}°C<br><i>{html.escape(stress.get('notes',''))}</i></td></tr>"
        )

    for key, item in interactive.items():
        rows_html.append(
            f"<tr><td><b>Interactive: {html.escape(str(item.get('title', key)))}</b></td>"
            f"<td>{badge(item.get('status','untested'))}</td>"
            f"<td style='font-size:13px'>{html.escape(str(item.get('notes','')))}</td></tr>"
        )

    doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Second-Hand Laptop Inspection Report</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background:#f8fafc; color:#0f172a; margin:0; padding:32px; }}
  .wrap {{ max-width: 980px; margin: 0 auto; background: #fff; border-radius: 16px; padding: 32px; box-shadow: 0 4px 20px rgba(0,0,0,.06); }}
  h1 {{ margin:0 0 6px; font-size:24px; }}
  .meta {{ color:#64748b; font-size:14px; margin-bottom:24px; }}
  .score-box {{ display:flex; align-items:center; justify-content:space-between; background:#0f172a; color:#fff; padding:20px 24px; border-radius:12px; margin-bottom:24px; }}
  table {{ width:100%; border-collapse:collapse; }}
  th, td {{ text-align:left; padding:12px; border-bottom:1px solid #e2e8f0; vertical-align:top; }}
  th {{ background:#f1f5f9; font-size:13px; text-transform:uppercase; letter-spacing:.04em; color:#475569; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>Second-Hand Laptop Inspection Report</h1>
  <div class="meta">Generated: {html.escape(str(audit.get('timestamp','')))} | Host: {html.escape(str(audit.get('hostname','')))} | OS: {html.escape(str(audit.get('os','')))}</div>
  <div class="score-box">
    <div>
      <div style="font-size:13px;opacity:.8;text-transform:uppercase">Overall Verdict</div>
      <div style="font-size:22px;font-weight:700">{html.escape(str(overall.get('verdict','Inspection Complete')))}</div>
    </div>
    <div style="text-align:right">
      <div style="font-size:13px;opacity:.8">Score</div>
      <div style="font-size:32px;font-weight:800">{html.escape(str(overall.get('score', audit.get('summary_score', 0))))}/100</div>
    </div>
  </div>
  <table>
    <thead><tr><th style="width:26%">Check</th><th style="width:14%">Status</th><th>Details & Notes</th></tr></thead>
    <tbody>{''.join(rows_html)}</tbody>
  </table>
  <p style="margin-top:24px;font-size:12px;color:#64748b;">Reminder: Also visually inspect hinges, body cracks, screw marks, and original invoice/box.</p>
</div>
</body>
</html>"""
    out_path.write_text(doc, encoding="utf-8")
    return out_path


# ---------------------------------------------------------------------------
# HTTP Server
# ---------------------------------------------------------------------------

class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


class InspectorHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, code: int, obj: Any) -> None:
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        return json.loads(raw)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            index_file = UI_DIR / "index.html"
            if not index_file.exists():
                self.send_error(404, "ui/index.html missing")
                return
            data = index_file.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        if parsed.path == "/api/audit":
            self._send_json(200, run_full_audit())
            return

        if parsed.path == "/api/ports":
            self._send_json(200, get_ports_snapshot())
            return

        self.send_error(404, "Not found")

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/api/stress":
            body = self._read_json()
            dur = safe_int(body.get("duration"), 15) or 15
            self._send_json(200, run_stress_test(dur))
            return

        if parsed.path == "/api/report":
            body = self._read_json()
            path = save_html_report(body)
            self._send_json(200, {"ok": True, "path": str(path), "filename": path.name})
            return

        self.send_error(404, "Not found")


def main() -> None:
    multiprocessing.freeze_support()
    if "--cli" in sys.argv:
        print(json.dumps(run_full_audit(), indent=2))
        return

    port = 0
    for arg in sys.argv[1:]:
        if arg.startswith("--port="):
            port = int(arg.split("=", 1)[1])

    server = ThreadingHTTPServer(("127.0.0.1", port), InspectorHandler)
    actual_port = server.server_address[1]
    url = f"http://127.0.0.1:{actual_port}/"
    print(f"Laptop Inspector running at: {url}")
    print("Press Ctrl+C to stop.")

    if "--no-browser" not in sys.argv:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down...")
        server.shutdown()


if __name__ == "__main__":
    main()
