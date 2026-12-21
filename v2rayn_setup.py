"""v2rayN for «Настроить»: TUN on and kept, one quiet start with Windows, the same server after a restart.

What is changed in v2rayN's own settings (guiNConfig.json), and only this, with the old values kept for the way back:
* TunModeItem.EnableTun = true — every program goes through the VPN, also the ones that ignore the system proxy;
* UiItem.AutoHideStartup = true — v2rayN starts to the tray (its own option);
* GuiItem.AutoRun = false — v2rayN's own autostart is replaced by ours (two would start two copies).
Everything else in the file stays as it is, and the file is written only while v2rayN is stopped (v2rayN keeps its
settings in memory and writes them back).

The start with Windows is one scheduled task, "Yaytsegate VPN client", registered once with administrator rights
(the UAC prompt of «Настроить»). It runs at the person's logon with the highest rights, which TUN needs, so no
prompt after that. Its inline script (stored in the task, which only administrators can change):
* starts nothing when v2rayN with TUN already runs (one copy), restarts it when it runs without TUN;
* starts v2rayN only if v2rayN.exe still has the checksum confirmed at setup (a changed file asks again);
* starts it through WMI, so it gets no right to take the focus, and while it starts keeps its window off the
  taskbar and unable to activate (WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, put back once v2rayN hides the window
  itself): no window and no taskbar button even for a moment, and opened from the tray it is a normal window;
* writes how the start went to C:\\ProgramData\\Yaytsegate\\vpn-start.json.
Checked in Windows Sandbox with v2rayN 7.25.6 (docs/yaytsegate-rework.md).

The server: v2rayN keeps the selected profile (IndexId) itself. Yaytsegate also remembers the exact profile
(id and a digest of all its settings, catalog.Profile.approval) and after a start with Windows compares: a profile
that was deleted, changed or does not answer is reported with a way to pick another one.
"""
import hashlib
import json
import os
import time
from pathlib import Path

import gate
import product
from i18n import tr

TASK = product.APP_ID + " VPN client"
STATE = gate.ENV / "vpn-client.json"
RESULT = gate.ENV / "vpn-setup-result.txt"   # the elevated step's outcome: an exit code does not survive conhost
MARK = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / product.APP_ID / "vpn-start.json"
WANTED = (("TunModeItem", "EnableTun", True), ("UiItem", "AutoHideStartup", True), ("GuiItem", "AutoRun", False))
QUIET_SECONDS = 60
TUN_WAIT = QUIET_SECONDS + 5   # the launcher still waits for TUN until then; a restart before that is dropped
BOOT_WINDOW = 300      # seconds after the start with Windows when the server is compared, not remembered
TUN_MATCH = "^singbox_tun$"
# What setup saved before its first change, for the way back (also when the step was cut off: the firewall helper
# and the Start menu recovery finish it). Created by the elevated step, writable by administrators only.
ROLLBACK = MARK.parent / "vpn-rollback"
PENDING = ROLLBACK / "pending.json"
PENDING_AGE = 240      # a younger pending file belongs to a setup still running
BACK_NOW = gate.ENV / "vpn-rollback-now.txt"   # «Вернуть как было»: the person says the setup is over (helper reads it)
STAGES = ("saved", "task", "stop", "write", "start", "adapter")
STAGE_TEXT = {"saved": ("при сохранении исходного состояния", "while saving the original state"),
              "task": ("при создании задачи автозапуска", "while creating the autostart task"),
              "stop": ("после остановки v2rayN", "after stopping v2rayN"),
              "write": ("при записи настроек v2rayN", "while writing v2rayN's settings"),
              "start": ("при запуске задачи", "while starting the task"),
              "adapter": ("при ожидании адаптера TUN", "while waiting for the TUN adapter")}


# ------------------------------------------------------------------ reading


def settings_file(root):
    return gate.configs(Path(root)) / "guiNConfig.json"


def read_settings(root):
    data = json.loads(settings_file(root).read_bytes().decode("utf-8-sig"))
    if not isinstance(data, dict):
        raise ValueError(tr("Яйцегейт не понял настройки этой версии v2rayN.", "Yaytsegate didn't understand this v2rayN "
                                                                   "version's settings."))
    return data


def value(data, section, key):
    part = data.get(section)
    return part.get(key) if isinstance(part, dict) else None


def changes(data):
    """{"Section.Key": (old, new)} for the settings «Настроить» needs to change."""
    return {f"{section}.{key}": (value(data, section, key), wanted) for section, key, wanted in WANTED
            if value(data, section, key) is not wanted}


def with_changes(data):
    data = json.loads(json.dumps(data))
    for section, key, wanted in WANTED:
        part = data.setdefault(section, {})
        if not isinstance(part, dict):
            raise ValueError(tr("Яйцегейт не понял настройки этой версии v2rayN.", "Yaytsegate didn't understand this v2rayN "
                                                                       "version's settings."))
        part[key] = wanted
    return data


def file_version(path):
    """The product version of an .exe ("7.25.6"), "" when it can't be read."""
    import ctypes
    from ctypes import wintypes
    try:
        size = ctypes.windll.version.GetFileVersionInfoSizeW(str(path), None)
        if not size:
            return ""
        buffer = ctypes.create_string_buffer(size)
        if not ctypes.windll.version.GetFileVersionInfoW(str(path), 0, size, buffer):
            return ""
        pointer, length = ctypes.c_void_p(), wintypes.UINT()
        if not ctypes.windll.version.VerQueryValueW(buffer, "\\", ctypes.byref(pointer), ctypes.byref(length)):
            return ""
        words = ctypes.cast(pointer, ctypes.POINTER(wintypes.DWORD * 13)).contents
        major, minor, patch = words[4] >> 16, words[4] & 0xFFFF, words[5] >> 16
        return f"{major}.{minor}.{patch}"
    except (OSError, AttributeError):
        return ""


def sha256(path):
    with open(path, "rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest().upper()


def load():
    try:
        data = json.loads(STATE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save(**values):
    data = load()
    data.update(values)
    STATE.parent.mkdir(parents=True, exist_ok=True)
    temporary = STATE.with_suffix(".tmp")
    temporary.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    os.replace(temporary, STATE)
    return data


def start_mark():
    """What the task's script last wrote: {"state": started|tun|no-tun|running|changed|missing, "at": ...}."""
    try:
        data = json.loads(MARK.read_text(encoding="utf-8-sig"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


TUN_ALIAS = "singbox_tun"
_TUN_RESULT = None


def tun_up():
    import psutil
    try:
        return any(name.casefold() == TUN_ALIAS and item.isup for name, item in psutil.net_if_stats().items())
    except OSError:
        return False


def tun_identity(root, route):
    import psutil
    if not route or not tun_up():
        return None
    try:
        for proc in psutil.Process(route[1]).children():
            exe, started = gate.process_details(proc.pid)
            if (exe.name.casefold() in ("sing-box.exe", "sing-box-client.exe")
                    and exe.is_relative_to(Path(route[3]) / "bin") and started >= route[2]):
                return route, proc.pid, started
    except (gate.Closed, psutil.Error, OSError):
        pass
    return None


def tun_state(root, route):
    if not route:
        return tr("прокси не подтверждён", "proxy unverified")
    identity = tun_identity(root, route)
    if not identity:
        if tun_up():
            return tr("владелец не подтверждён", "owner unverified")
        if value(read_settings(root), "TunModeItem", "EnableTun"):
            return tr("нет адаптера", "no adapter")
        return tr("выкл.", "off")
    if _TUN_RESULT and _TUN_RESULT[0] == identity and 0 <= time.monotonic() - _TUN_RESULT[1] < 60:
        return tr("проверен", "verified")
    return tr("маршрут не проверен", "route unverified")


def check_tun(root, route):
    global _TUN_RESULT
    _TUN_RESULT = None
    before = tun_identity(root, route)
    if not before or gate.verified_route(root) != route:
        return "unchecked", tr("Нет подтверждённого TUN v2rayN.", "No verified v2rayN TUN."), {}
    result = route_check(route[-1])
    if before != tun_identity(root, gate.verified_route(root)):
        return "unchecked", tr("Маршрут изменился.", "Route changed."), {}
    if result[0] == "ok":
        _TUN_RESULT = before, time.monotonic()
    return result


def task_state(expected=None):
    """"missing", "ok" (ours, for this v2rayN, with the expected script) or "other" (another path or an older
    script). expected: the task arguments a setup would write now; by default the ones saved at setup."""
    import integration
    try:
        output = integration.ps(
            f"$t=Get-ScheduledTask -TaskPath '\\' -ErrorAction Stop | Where-Object {{ $_.TaskName -eq {integration.literal(TASK)} }}; "
            "if($t){ if(-not $t.Settings.Enabled -or @($t.Actions).Count -ne 1 -or "
            "-not ($t.Triggers | Where-Object { $_.Enabled -and $_.CimClass.CimClassName -eq 'MSFT_TaskLogonTrigger' }))"
            "{ 'disabled' } else { $t.Actions[0].Execute + '|' + $t.Actions[0].Arguments } }",
            tr("Проверка автозапуска VPN", "Checking the VPN autostart")).strip()
    except OSError:
        return "unknown"
    if not output:
        return "missing"
    if output == "disabled":
        return "other"
    _program, _sep, arguments = output.partition("|")
    if "-EncodedCommand" in arguments:
        return "other"   # up to 1.19.0: Defender stops the packed script and the task reports success
    wanted = expected if expected is not None else load().get("action")
    if wanted and output.split("|", 1)[-1].strip() != wanted.strip():
        return "other"
    return "ok"


def other_autostarts(exe):
    """Other ways this v2rayN starts with Windows: [("run", name)] for Run values of the current user and
    [("task", "\\path\\name")] for scheduled tasks that run it (v2rayN's own «Автозапуск» makes one of either)."""
    import client_autostart
    import integration
    found = [("run", name) for name in client_autostart.entries(exe)]
    try:
        output = integration.ps(
            "Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object { $t=$_; foreach($a in $t.Actions){ "
            "if($a.Execute){ $t.TaskPath + $t.TaskName + '|' + $a.Execute } } }",
            tr("Проверка автозапуска VPN", "Checking the VPN autostart"))
    except OSError:
        output = ""
    for line in output.splitlines():
        name, _sep, program = line.strip().partition("|")
        if name and name != "\\" + TASK and program and client_autostart.same(program.strip('"'), exe):
            found.append(("task", name))
    return found


def inspect(exe):
    """What «Настроить» would find for this v2rayN, for the setup step and the journal."""
    exe = Path(exe)
    root = exe.parent
    info = {"version": file_version(exe), "tun_on": None, "tun_up": tun_up(), "changes": {}, "task": task_state(),
            "running": False}
    try:
        data = read_settings(root)
        info["tun_on"] = bool(value(data, "TunModeItem", "EnableTun"))
        info["changes"] = changes(data)
    except (OSError, ValueError) as error:
        info["error"] = str(error)
    import client_autostart
    info["running"] = bool(client_autostart.pids_of(exe))
    return info


# ------------------------------------------------------------------ PowerShell pieces

QUIET_TYPE = r"""
using System; using System.Collections.Generic; using System.Runtime.InteropServices;
public static class YgQuiet {
  delegate void Hook(IntPtr h, uint ev, IntPtr hwnd, int obj, int child, uint thread, uint time);
  [DllImport("user32.dll")] static extern IntPtr SetWinEventHook(uint a, uint b, IntPtr m, Hook f, uint pid, uint tid, uint flags);
  [DllImport("user32.dll")] static extern bool UnhookWinEvent(IntPtr h);
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint p);
  [DllImport("user32.dll")] static extern IntPtr GetAncestor(IntPtr h, uint f);
  [DllImport("user32.dll", EntryPoint="GetWindowLongPtrW")] static extern IntPtr GetLong(IntPtr h, int i);
  [DllImport("user32.dll", EntryPoint="SetWindowLongPtrW")] static extern IntPtr SetLong(IntPtr h, int i, IntPtr v);
  [DllImport("user32.dll")] static extern bool PeekMessage(out MSG m, IntPtr h, uint a, uint b, uint r);
  [DllImport("user32.dll")] static extern bool TranslateMessage(ref MSG m);
  [DllImport("user32.dll")] static extern IntPtr DispatchMessage(ref MSG m);
  [DllImport("user32.dll")] static extern uint MsgWaitForMultipleObjects(uint n, IntPtr[] h, bool all, uint ms, uint mask);
  [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
  [StructLayout(LayoutKind.Sequential)] struct MSG { public IntPtr h; public uint m; public IntPtr w, l; public uint t; public int x, y; }
  const int EX = -20; const long QUIET = 0x80 | 0x08000000, APP = 0x40000;
  static uint target; static IntPtr hook; static Hook keep; static Dictionary<IntPtr, long> held = new Dictionary<IntPtr, long>();
  static void On(IntPtr h, uint ev, IntPtr hwnd, int obj, int child, uint thread, uint time) {
    if (obj != 0 || hwnd == IntPtr.Zero || target == 0) return;
    uint p; GetWindowThreadProcessId(hwnd, out p); if (p != target || GetAncestor(hwnd, 2) != hwnd) return;
    if (ev == 0x8000 && !held.ContainsKey(hwnd)) {
      long style = GetLong(hwnd, EX).ToInt64(); held[hwnd] = style; SetLong(hwnd, EX, new IntPtr((style | QUIET) & ~APP));
    } else if (ev == 0x8003 && held.ContainsKey(hwnd)) {
      SetLong(hwnd, EX, new IntPtr(held[hwnd])); held.Remove(hwnd);
    }
  }
  public static void Start() { keep = On; hook = SetWinEventHook(0x8000, 0x8003, IntPtr.Zero, keep, 0, 0, 0); }
  public static void Watch(uint pid, int seconds) {
    target = pid; var end = DateTime.UtcNow.AddSeconds(seconds); MSG m;
    // ends early when that v2rayN exits: a running launcher makes the task drop the next start (IgnoreNew)
    IntPtr process = OpenProcess(0x00100000, false, pid);
    IntPtr[] handles = process == IntPtr.Zero ? null : new IntPtr[] { process };
    while (DateTime.UtcNow < end) {
      uint woke = MsgWaitForMultipleObjects(handles == null ? 0u : 1u, handles, false, 200, 0x04FF);
      if (handles != null && woke == 0) break;
      while (PeekMessage(out m, IntPtr.Zero, 0, 0, 1)) { TranslateMessage(ref m); DispatchMessage(ref m); }
    }
    if (process != IntPtr.Zero) CloseHandle(process);
    UnhookWinEvent(hook);
    foreach (var pair in held) SetLong(pair.Key, EX, new IntPtr(pair.Value));
    held.Clear();
  }
}
"""

CORES = ("xray", "sing-box", "sing-box-client", "mihomo", "mihomo-windows-amd64", "hysteria", "tuic-client",
         "naiveproxy", "clash", "clash-meta")


def _ps_list(items):
    import integration
    return "@(" + ",".join(integration.literal(str(item)) for item in items) + ")"


def _common(exe):
    import integration
    return (f"$exe={integration.literal(str(exe))}; $mark={integration.literal(str(MARK))}; "
            f"$tunmatch={integration.literal(TUN_MATCH)}; $cores={_ps_list(CORES)}; "
            "function YgTunUp { [bool](Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { "
            "$_.Status -eq 'Up' -and ($_.InterfaceDescription -match $tunmatch -or $_.Name -match $tunmatch) }) }; "
            "function YgOwn { @(Get-Process -Name 'v2rayN' -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $exe }) }; "
            "function YgStop { foreach($p in (YgOwn)){ Get-CimInstance Win32_Process -Filter \"ParentProcessId=$($p.Id)\" | "
            "Where-Object { $cores -contains [IO.Path]::GetFileNameWithoutExtension($_.Name) } | "
            "ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }; "
            "Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }; "
            "$d=(Get-Date).AddSeconds(8); while((YgOwn) -and (Get-Date) -lt $d){ Start-Sleep -Milliseconds 200 } }; "
            "function YgMark($s){ try { New-Item -ItemType Directory -Force -Path (Split-Path $mark) | Out-Null; "
            "(@{state=$s; at=[DateTimeOffset]::Now.ToUnixTimeSeconds()} | ConvertTo-Json -Compress) | "
            "Set-Content -LiteralPath $mark -Encoding UTF8 } catch {} }; ")


def launcher_script(exe, digest, seconds=QUIET_SECONDS):
    """The task's script, run at logon with the highest rights (see the module text)."""
    import integration
    return (
        _common(exe) + f"$sum={integration.literal(digest)}; "
        f"$choice={integration.literal(str(gate.V2RAY_PATH))}; "
        "if((Test-Path -LiteralPath $choice) -and ((Get-Content -LiteralPath $choice -Encoding UTF8 -Raw).Trim() -ne "
        "(Split-Path $exe))){ YgMark 'other'; exit 3 }; "
        "if(Get-Process -Name 'v2rayN' -ErrorAction SilentlyContinue | Where-Object { $_.Path -ne $exe }){ "
        "YgMark 'other'; exit 3 }; "
        f"$settings={integration.literal(str(settings_file(Path(exe).parent)))}; "
        "if(-not (Test-Path -LiteralPath $exe)){ YgMark 'missing'; exit 2 }; "
        "if((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -ne $sum){ YgMark 'changed'; exit 4 }; "
        "if(YgOwn){ YgMark 'running'; exit 0 }; "
        "if(-not (Test-Path -LiteralPath $settings)){ YgMark 'missing'; exit 2 }; "
        "$env:V2RAYN_LOCAL_APPLICATION_DATA_V2=if((Split-Path (Split-Path $settings)) -eq (Split-Path $exe)){'0'}else{'1'}; "
        f"Add-Type -TypeDefinition {integration.literal(QUIET_TYPE)}; [YgQuiet]::Start(); "
        "try { $r=Start-Process -FilePath $exe -WorkingDirectory (Split-Path $exe) -PassThru -ErrorAction Stop } "
        "catch { YgMark 'failed'; exit 5 }; YgMark 'started'; "
        f"[YgQuiet]::Watch([uint32]$r.Id, {int(seconds)}); "
        "if(YgTunUp){ YgMark 'tun' } else { YgMark 'no-tun' }"
    )


def task_action(exe, digest):
    import firewall
    return firewall.launch(launcher_script(exe, digest))


def register_code(exe, digest, user):
    import integration
    import firewall
    program, arguments = task_action(exe, digest)
    return (
        firewall.store_code(launcher_script(exe, digest)) +
        f"$task={integration.literal(TASK)}; $user={integration.literal(user)}; "
        f"$a=New-ScheduledTaskAction -Execute {integration.literal(program)} -Argument {integration.literal(arguments)}; "
        "$t=New-ScheduledTaskTrigger -AtLogOn -User $user; "
        "$p=New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest; "
        "$s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances "
        "IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 5) -StartWhenAvailable; "
        "Register-ScheduledTask -TaskPath '\\' -TaskName $task -Action $a -Trigger $t -Principal $p -Settings $s "
        "-Force | Out-Null; "
    )


ROLLBACK_FUNCTIONS = r"""
function YgRequireFileHash {
 if(-not (Get-Command Get-FileHash -ErrorAction SilentlyContinue)){
  Import-Module (Join-Path $PSHOME 'Modules\Microsoft.PowerShell.Utility\Microsoft.PowerShell.Utility.psd1') -ErrorAction Stop
 }
}
function YgTaskExists($task){
 [bool](Get-ScheduledTask -TaskPath '\' -ErrorAction Stop | Where-Object { $_.TaskName -eq $task })
}
function YgVpnRoute {
 $via=@(Find-NetRoute -RemoteIPAddress '1.1.1.1' -ErrorAction Stop | Where-Object { $_.InterfaceAlias })[0].InterfaceAlias
 [bool]($via -and (Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Name -eq $via -and $_.Status -eq 'Up' -and ($_.InterfaceDescription -match 'wintun|tun|sing' -or $_.Name -match 'wintun|tun|sing') }))
}
function YgCheckProfiles($items){
 $actual=@(Get-NetFirewallProfile -PolicyStore PersistentStore -ErrorAction Stop)
 foreach($e in $items){
  $now=$actual | Where-Object { $_.Name -eq $e.name }
  if(-not $now -or [string]$now.Enabled -ne $e.enabled -or [string]$now.DefaultOutboundAction -ne $e.action){ throw 'firewall' }
 }
}
function YgVpnRollback($rb, $task, $fw='none'){
 # This function also runs in the standalone recovery script. Never rely on the caller's error preference.
 $ErrorActionPreference='Stop'
 $pf=Join-Path $rb 'pending.json'; $step='read'
 try {
  if(-not (Test-Path -LiteralPath $pf)){ return 'none' }
  $p=Get-Content -Raw -Encoding UTF8 -LiteralPath $pf | ConvertFrom-Json
  $exe=[string]$p.exe; $target=[string]$p.target; $stage=[string]$p.stage; $done=@()
  $late=$stage -in 'stop','write','start','adapter'
  if(-not ($exe -match '\\v2rayN\.exe$') -or -not ($target -match '\\guiNConfig\.json$') -or
     (-not $late -and $stage -notin 'saved','task') -or $p.had -isnot [bool] -or $p.running -isnot [bool]){ return 'damaged' }
  $saved=Join-Path $rb 'guiNConfig.json'; $xml=Join-Path $rb 'task.xml'
  if($p.had -and $stage -ne 'saved'){ $original=Get-Content -Raw -LiteralPath $xml; [xml]$old=$original }
  function YgPreviousProcess { Get-Process -Name 'v2rayN' -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $exe } }
  if($late){
   $step='settings'
   YgRequireFileHash
   $hash=(Get-FileHash -LiteralPath $saved).Hash
   if(-not $hash -or ($p.hash -and $hash -ne $p.hash)){ throw 'backup' }
   foreach($x in @(YgPreviousProcess)){
    Get-CimInstance Win32_Process -Filter "ParentProcessId=$($x.Id)" | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Stop-Process -Id $x.Id -Force -ErrorAction SilentlyContinue
   }
   Start-Sleep -Milliseconds 800
   if(YgPreviousProcess){ throw 'busy' }
   Copy-Item -LiteralPath $saved -Destination $target -Force
   if((Get-FileHash -LiteralPath $target).Hash -ne $hash){ throw 'copy' }
   $done+='settings'
  }
  $step='task'
  if($stage -ne 'saved'){
   if($p.had){
    Register-ScheduledTask -TaskPath '\' -TaskName $task -Xml $original -Force | Out-Null
    [xml]$new=Export-ScheduledTask -TaskPath '\' -TaskName $task
    foreach($key in 'Actions','Triggers','Principals','Settings'){
     if($old.Task.$key.OuterXml -cne $new.Task.$key.OuterXml){ throw 'different task' }
    }
    $done+='task-back'
   } else {
    if(YgTaskExists $task){ Unregister-ScheduledTask -TaskPath '\' -TaskName $task -Confirm:$false }
    $done+='task-removed'
   }
  }
  if((YgTaskExists $task) -ne $p.had){ throw 'task' }
  $step='start'
  if($late -and $p.running){
   if($p.digest -and (Get-FileHash -LiteralPath $exe).Hash -ne $p.digest){ throw 'changed' }
   if($p.tun){
    $env:V2RAYN_LOCAL_APPLICATION_DATA_V2=if((Split-Path (Split-Path $target)) -eq (Split-Path $exe)){'0'}else{'1'}
    Start-Process -FilePath $exe -WorkingDirectory (Split-Path $exe) -ErrorAction Stop
   } else { Start-Process -FilePath (Join-Path $env:WINDIR 'explorer.exe') -ArgumentList ('"'+$exe+'"') }
   $done+='started'
  }
  $step='verify'
  $until=(Get-Date).AddSeconds(25)
  do {
   $ok=@(YgPreviousProcess).Count -eq [int]$p.running
   if($ok -and $p.running -and $p.port){ $ok=[bool](Get-NetTCPConnection -State Listen -LocalPort $p.port -ErrorAction SilentlyContinue) }
   if($ok -and $p.running -and $null -ne $p.tun){
    $up=[bool](Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Status -eq 'Up' -and ($_.InterfaceDescription -match 'wintun|tun|sing' -or $_.Name -match 'wintun|tun|sing') })
    $ok=$up -eq $p.tun
    if($ok -and $p.route){ try { $ok=YgVpnRoute } catch { $ok=$false } }
   }
   if($ok){ break }
   Start-Sleep -Milliseconds 500
  } while((Get-Date) -lt $until)
  if(-not $ok){ throw 'verify' }
  $step='firewall'
  if($fw -notin 'none','restored'){ throw 'firewall' }
  if($p.profiles){ YgCheckProfiles $p.profiles }
  $step='finish'
  Remove-Item -LiteralPath $pf -Force
  return ('restored:'+$stage+':'+($done -join '+'))
 } catch {
  # Do not keep stopping a user's VPN on every background poll after a failed automatic recovery.
  try { [IO.File]::SetLastWriteTimeUtc($pf,[DateTime]::UtcNow) } catch {}
  return ('failed:'+$step)
 }
}
function YgVpnLeftover($rb, $task, $minAge, $fw){
 $pf=Join-Path $rb 'pending.json'; if(-not (Test-Path -LiteralPath $pf)){ return 'none' }
 if(((Get-Date)-(Get-Item -LiteralPath $pf).LastWriteTime).TotalSeconds -lt $minAge){ return 'running' }
 return (YgVpnRollback $rb $task $fw)
}
"""


def _protect_code():
    """The rollback folder: administrators and SYSTEM write, the person only reads (an elevated helper acts on it)."""
    return ("New-Item -ItemType Directory -Force -Path $rb | Out-Null; "
            "icacls $rb /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' "
            "'*S-1-5-32-545:(OI)(CI)RX' | Out-Null; ")


def setup_code(exe, digest, user, ready=None, removals=(), wait=TUN_WAIT, fault="", tun=True):
    """The elevated part of «Настроить» for v2rayN. ready: the prepared settings file, or None when the settings
    are right already (then v2rayN is not stopped).

    The original state is saved before the first change (settings, the task as it was, whether v2rayN ran and
    with TUN) together with the stage reached, in the protected rollback folder. Any failure, also an error of
    Windows itself, goes to one `catch`, and the way back runs after it; a step cut off (killed, power loss) is
    finished by the firewall helper or the Start menu recovery from the same file.
    The outcome is a line in RESULT: ok | rolled-back|<stage>|<what was put back> (exit 3).
    fault: a stage name that fails on purpose (tests on a test Windows only).
    tun False: only the start with Windows; v2rayN and its settings are not touched."""
    import firewall
    import integration
    import v2rayn_tun
    target = settings_file(Path(exe).parent)
    restart = ready is not None
    lock, unlock = v2rayn_tun.lock_code(exe), v2rayn_tun.unlock_code()
    remove = "".join(
        (f"Remove-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -Name "
         f"{integration.literal(name)} -ErrorAction SilentlyContinue") if kind == "run" else
        (f"Unregister-ScheduledTask -TaskPath {integration.literal(name.rsplit(chr(92), 1)[0] + chr(92))} -TaskName "
         f"{integration.literal(name.rsplit(chr(92), 1)[1])} -Confirm:$false -ErrorAction SilentlyContinue")
        + "; " for kind, name in removals)
    try:
        port = int((read_settings(Path(exe).parent).get("Inbound") or [{}])[0].get("LocalPort") or 10808)
    except (OSError, ValueError, AttributeError, IndexError, TypeError):
        port = 10808
    return (
        f"$result={integration.literal(str(RESULT))}; "
        "function YgResult($s){ Set-Content -LiteralPath $result -Value $s -Encoding ASCII }; YgResult 'started'; " +
        _common(exe) + ROLLBACK_FUNCTIONS +
        f"$rb={integration.literal(str(ROLLBACK))}; $pending=Join-Path $rb 'pending.json'; "
        f"$task={integration.literal(TASK)}; $target={integration.literal(str(target))}; "
        f"$tunfile={integration.literal(str(firewall.TUN_PREVIOUS))}; $fault={integration.literal(fault)}; "
        + (f"$ready={integration.literal(str(ready))}; " if restart else "") +
        "$stage='saved'; $up=$false; $locked=$false; $failed=''; $had=$false; $wasRunning=$false; $wasTun=$false; "
        f"$digest={integration.literal(digest)}; $port={port}; $profiles=$null; $route=$false; "
        "function YgPending { $o=[ordered]@{exe=$exe; target=$target; had=$had; running=$wasRunning; tun=$wasTun; "
        "stage=$script:stage; hash=$hash; digest=$digest; port=$port; route=$route; profiles=$profiles; at=[DateTimeOffset]::Now.ToUnixTimeSeconds()}; "
        "$tmp=$pending+'.tmp'; [IO.File]::WriteAllText($tmp, ($o | ConvertTo-Json -Compress -Depth 4)); "
        "if(Test-Path -LiteralPath $pending){ [IO.File]::Replace($tmp,$pending,($pending+'.previous')) } "
        "else { [IO.File]::Move($tmp,$pending) } }; "
        "function YgStage($s){ $script:stage=$s; YgPending; if($fault -eq $s){ throw ('injected fault: '+$s) } }; "
        "$ErrorActionPreference='Stop'; " + _protect_code() +
        "if($LASTEXITCODE -ne 0){ throw 'rollback folder' }; "
        "$guard=[IO.File]::Open((Join-Path $rb 'setup.lock'),'OpenOrCreate','ReadWrite','None'); try { "
        "if((Test-Path -LiteralPath $pending) -or (Test-Path -LiteralPath $tunfile)){ YgResult 'pending'; exit 3 }; "
        "try { "
        # 1. the original state, before anything is changed
        "$had=YgTaskExists $task; "
        "$wasRunning=[bool](YgOwn); $wasTun=$wasRunning -and (YgTunUp); "
        "Remove-Item -LiteralPath (Join-Path $rb 'task.xml') -Force -ErrorAction SilentlyContinue; "
        "if($had){ Export-ScheduledTask -TaskPath '\\' -TaskName $task | Set-Content -LiteralPath (Join-Path $rb 'task.xml') -Encoding Unicode }; "
        "Copy-Item -LiteralPath $target -Destination (Join-Path $rb 'guiNConfig.json') -Force; "
        "YgRequireFileHash; $hash=(Get-FileHash -LiteralPath $target).Hash; "
        "if(-not $hash -or (Get-FileHash -LiteralPath (Join-Path $rb 'guiNConfig.json')).Hash -ne $hash){ throw 'backup' }; "
        "if($wasTun){ $route=YgVpnRoute }; YgStage 'saved'; "
        # 2. the changes
        "YgStage 'task'; " + register_code(exe, digest, user) +
        # the lock (only v2rayN may go online) matters only when TUN carried everything before the restart; with
        # TUN off programs went direct anyway, and a TUN that doesn't come up would cut the internet for a minute
        ("YgStage 'stop'; if($wasTun){ $locked=$true; " + lock + "}; YgStop; "
         "YgStage 'write'; Move-Item -LiteralPath $ready -Destination $target -Force; " if restart else "") +
        ("YgStage 'start'; Start-ScheduledTask -TaskPath '\\' -TaskName $task; "
         "YgStage 'adapter'; "
         f"$deadline=(Get-Date).AddSeconds({int(wait)}); "
         "while(-not $up -and (Get-Date) -lt $deadline){ Start-Sleep -Milliseconds 500; $up=[bool]((YgOwn) -and (YgTunUp)) }; "
         "if(-not $up){ throw 'the TUN adapter did not come up' }; Start-Sleep -Seconds 2 " if tun else "") +
        "} catch { $failed=[string]$_.Exception.Message; if(-not $failed){ $failed='error' } } "
        "finally { $fw='none'; if($locked){ try { " + unlock + " } catch { $fw='failed'; $failed='firewall' } } }; "
        "if($failed){ YgResult ('rollback|'+$stage); $back=YgVpnRollback $rb $task $fw; "
        "YgResult ('rolled-back|'+$stage+'|'+$back); exit 3 }; " + remove +
        "Remove-Item -LiteralPath $pending -Force; YgResult 'ok'; exit 0 } finally { $guard.Dispose() }"
    )


# ------------------------------------------------------------------ the setup step


class SetupError(OSError):
    """code: settings (v2rayN's settings unreadable), denied (Windows refused), failed (the elevated step did not
    run or was cut off), no-tun (rolled back: TUN did not come up), rollback (the way back is not confirmed)."""
    def __init__(self, code, text, stage="", back=None):
        super().__init__(text)
        self.code = code
        self.stage = stage
        self.back = back or {}


def denied(error):
    text = str(error).casefold()
    return any(word in text for word in ("canceled by the user", "cancelled by the user", "отменена пользователем",
                                         "1223", "operation was canceled"))


def fault_stage():
    """A stage to fail on purpose: only in the UI check on a test Windows (YG_UI_CHECK=1 and YG_FAULT)."""
    if os.environ.get("YG_UI_CHECK") == "1" and os.environ.get("YG_FAULT", "") in STAGES:
        return os.environ["YG_FAULT"]
    return ""


def run_conflict(root, data):
    inbound = data.get("Inbound") or data.get("inbound") or []
    if not inbound or not isinstance(inbound[0], dict):
        return False
    port = inbound[0].get("LocalPort")
    return bool(port and any(r.state == 2 and gate.local_side(r) in (("127.0.0.1", port), ("0.0.0.0", port))
                             for r in gate.tcp_table()) and not gate.verified_route(root))


def prepare(exe, user=None, tun=True):
    """Everything the elevated step needs: (code, info); code is None when v2rayN is set up already (then no
    Windows prompt). Nothing is changed here; the prepared settings file is written next to the real one.
    tun False: set up only the start with Windows; v2rayN keeps running and its settings stay as they are."""
    import firewall
    exe = Path(exe)
    root = exe.parent
    try:
        gate.ensure_single(exe)
    except OSError as error:
        raise SetupError("other", str(error)) from error
    if PENDING.exists() or firewall.TUN_PREVIOUS.exists():
        raise SetupError("rollback", tr("Сначала завершите восстановление сети.", "Finish network recovery first."))
    try:
        data = read_settings(root)
        needed = changes(data) if tun else {}
    except (OSError, ValueError) as error:
        raise SetupError("settings", tr("Настройки v2rayN не прочитались: файл guiNConfig.json повреждён или занят. "
                                        "Яйцегейт ничего не поменял.",
                                        "v2rayN's settings couldn't be read: guiNConfig.json is damaged or busy. "
                                        "Yaytsegate changed nothing.")) from error
    if run_conflict(root, data):
        raise SetupError("port", tr("Порт v2rayN занят другим процессом.", "Another process owns the v2rayN port."))
    digest = sha256(exe)
    _program, action = task_action(exe, digest)
    info = inspect(exe)
    info["task"] = task_state(expected=action)
    removals = other_autostarts(exe)
    info.update(digest=digest, action=action, removals=removals, ready="",
                previous={name: old for name, (old, _new) in needed.items()})
    if not tun and info["task"] == "ok" and not removals:
        return None, info
    if tun and not needed and info["running"] and info["tun_up"] and info["task"] == "ok" and not removals:
        return None, info   # everything is in place: no prompt, no restart, the task stays as it is
    ready = None
    if tun and (needed or not info["tun_up"]):
        ready = settings_file(root).with_name("guiNConfig.json.yg-tun")
        try:
            ready.write_text(json.dumps(with_changes(data), ensure_ascii=False, indent=2), encoding="utf-8")
        except (OSError, ValueError) as error:
            raise SetupError("settings", tr("Windows не дала записать настройки в папку v2rayN. Яйцегейт ничего не "
                                            "поменял.", "Windows didn't let settings be written to "
                                                                   "v2rayN's folder. Yaytsegate changed nothing.")) from error
    info["ready"] = str(ready) if ready else ""
    code = setup_code(exe, digest, user or firewall.current_user(), ready, removals, fault=fault_stage(), tun=tun)
    return code, info


def external_start(exe):
    """Report startup evidence only. Never run or parse a user's startup script."""
    import client_autostart
    import integration
    try:
        if any(not client_autostart.switched_off(name, client_autostart.APPROVED)
               for name in client_autostart.entries(exe)):
            return "direct"
        code = (
            "$exe=" + integration.literal(str(exe)) + "; "
            "$me=[Security.Principal.WindowsIdentity]::GetCurrent(); "
            "Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.Settings.Enabled -and "
            "$_.TaskName -ne " + integration.literal(TASK) + " -and "
            "$_.Principal.UserId -in @($me.Name,$me.User.Value,$env:USERNAME) -and "
            "($_.Triggers | Where-Object { $_.Enabled -and $_.CimClass.CimClassName -eq 'MSFT_TaskLogonTrigger' "
            "-and (!$_.UserId -or $_.UserId -in @($me.Name,$me.User.Value,$env:USERNAME)) }) "
            "} | ForEach-Object { $t=$_; foreach($a in $t.Actions){ "
            "if($a.Execute -and $a.Execute.Trim('\"') -eq $exe){'direct'} "
            "elseif($t.TaskName -match 'v2rayn' -and $a.Arguments -match 'v2rayn'){ 'script' } } }")
        rows = integration.ps(code).split()
        return "direct" if "direct" in rows else "script" if "script" in rows else ""
    except OSError:
        return "unknown"


def facts(exe, action=None):
    """What really is in place now, each part on its own: {"settings": bool|None, "tun": bool, "running": bool,
    "task": missing|ok|other|unknown, "others": int}. None for what could not be read."""
    exe = Path(exe)
    import client_autostart
    found = {"settings": None, "tun": tun_up(), "running": bool(client_autostart.pids_of(exe)),
             "task": task_state(expected=action), "others": None}
    if found["task"] == "missing":
        found["external"] = external_start(exe)
    try:
        setting = value(read_settings(exe.parent), "TunModeItem", "EnableTun")
        found["settings"] = setting if isinstance(setting, bool) else None
    except (OSError, ValueError):
        pass
    try:
        found["others"] = len(other_autostarts(exe))
    except OSError:
        pass
    return found


def outcome_line():
    try:
        line = RESULT.read_text(encoding="ascii").strip()
    except OSError:
        line = ""
    RESULT.unlink(missing_ok=True)
    return line


def stage_text(stage):
    pair = STAGE_TEXT.get(stage)
    return tr(*pair) if pair else ""


def finish(exe, info, error):
    """After the elevated step: check what is really in place, remember it, or raise a clear reason. After a
    way back the person's state is compared with the one before setup (settings, task, v2rayN running)."""
    if info.get("ready"):
        Path(info["ready"]).unlink(missing_ok=True)
    line = outcome_line()
    parts = line.split("|")
    if error is None and parts[0] != "ok":
        error = OSError("exit 3" if parts[0] == "rolled-back" else f"the step did not finish ({parts[0] or 'no result'})")
    if error is not None:
        if denied(error):
            raise SetupError("denied", tr("Без разрешения Windows нельзя включить TUN и запуск VPN вместе с "
                                          "компьютером. Яйцегейт ничего не поменял.", "Without Windows' permission TUN and starting the "
                                                                 "VPN with the computer can't be turned on. "
                                                                 "Yaytsegate changed nothing.")) from error
        stage = parts[1] if parts[0] in ("rolled-back", "rollback") and len(parts) > 1 else ""
        back = verify_back(exe, info)
        if parts[0] in ("pending", "rollback") or (parts[0] == "rolled-back" and
                (len(parts) < 3 or parts[2].split(":")[0] != "restored")):
            back["ok"] = False
            back["differs"].append(tr("восстановление не подтверждено", "recovery isn't confirmed"))
        if not back["ok"]:
            raise SetupError("rollback", tr("Настройка прервалась", "Setup stopped") +
                             (" " + stage_text(stage) if stage else "") +
                             tr(", и вернуть всё как было не удалось полностью: ", ", and putting everything back "
                                "didn't fully work: ") + ", ".join(back["differs"]) + ".", stage, back) from error
        if parts[0] == "rolled-back" and stage == "adapter":
            raise SetupError("no-tun", tr("Истекло время ожидания адаптера TUN. Яйцегейт вернул прежние настройки и проверил: v2rayN "
                                          "работает как раньше.",
                                          "Timed out waiting for the TUN adapter. Yaytsegate brought the old settings back and checked: "
                                          "v2rayN works as before."), stage, back) from error
        raise SetupError("failed", tr("Настройка прервалась", "Setup stopped") +
                         (" " + stage_text(stage) if stage else "") +
                         tr(". Яйцегейт вернул всё как было и проверил.", ". Yaytsegate put everything back and checked "
                                                                      "it."),
                         stage, back) from error
    remember(exe, info)


def remember(exe, info):
    import client_autostart
    old = load()
    save(exe=str(exe), digest=info["digest"], action=info["action"], version=info.get("version", ""),
         configured=time.time(),
         previous=old.get("previous") or info.get("previous", {}),   # the person's own values, from the first setup
         removed=old.get("removed", []) + [list(item) for item in info.get("removals", [])])
    client_autostart.set_enabled(str(exe), False)   # the task starts it now; no second, visible start
    remember_server(Path(exe).parent, force=True)


def verify_back(exe, info, wait=20.0, sleep=time.sleep):
    """After a way back: the real settings, the task and v2rayN as they were before setup.
    {"ok": bool, "differs": [what], "facts": {...}}"""
    import firewall
    deadline = time.monotonic() + wait
    while True:
        now = facts(exe, info.get("action"))
        differs = []
        if info.get("tun_on") is not None and now["settings"] is not None and now["settings"] != info["tun_on"]:
            differs.append(tr("TUN в настройках", "TUN in the settings"))
        if now["settings"] is None:
            differs.append(tr("настройки не читаются", "the settings can't be read"))
        if now["task"] != info.get("task") or now["task"] not in ("missing", "other", "ok"):
            differs.append(tr("задача автозапуска", "the autostart task"))
        if "tun_up" in info and now["tun"] != info["tun_up"]:
            differs.append(tr("адаптер TUN", "TUN adapter"))
        if not info.get("running") and now["running"]:
            differs.append(tr("v2rayN запущен", "v2rayN is running"))
        if info.get("running") and not now["running"]:
            differs.append(tr("v2rayN не запущен", "v2rayN isn't running"))
        elif info.get("running") and not listening(proxy_port(exe)):
            differs.append(tr("прокси v2rayN не отвечает", "v2rayN's proxy doesn't answer"))
        if firewall.TUN_PREVIOUS.exists():
            differs.append(tr("брандмауэр", "firewall"))
        if PENDING.exists():
            differs.append(tr("откат не завершён", "the way back didn't finish"))
        if not differs or PENDING.exists() or time.monotonic() >= deadline:
            return {"ok": not differs, "differs": differs, "facts": now}
        sleep(1.0)


def proxy_port(exe):
    try:
        return int((read_settings(Path(exe).parent).get("Inbound") or [{}])[0].get("LocalPort") or 10808)
    except (OSError, ValueError, AttributeError, IndexError, TypeError):
        return 10808


def listening(port, timeout=1.5):
    import socket
    try:
        with socket.create_connection(("127.0.0.1", int(port)), timeout=timeout):
            return True
    except (OSError, ValueError, TypeError, OverflowError):
        return False


def configure(exe, run=None):
    """Turn on TUN and the quiet start with Windows for this v2rayN: one UAC prompt (run=firewall.elevated),
    none when everything is in place already."""
    code, info = prepare(exe)
    if code is None:
        return info
    if run is None:
        import firewall
        run = firewall.elevated
    error = None
    try:
        run(code, tr("TUN и автозапуск v2rayN", "TUN and v2rayN autostart"))
    except OSError as caught:
        error = caught
    finish(exe, info, error)
    return info


def leftover():
    """A setup cut off before its end (its pending file is old): the way back is due."""
    try:
        return time.time() - PENDING.stat().st_mtime > PENDING_AGE
    except OSError:
        return False


def configured(exe):
    """Whether «Настроить» set up this v2rayN (the task starts it). Read from our own file: no PowerShell."""
    saved = load()
    try:
        return bool(saved.get("exe")) and Path(saved["exe"]).resolve() == Path(exe).resolve()
    except OSError:
        return False


def open_window(exe):
    """Signal the same named event as 7.25.6 App.OnStartup. Never spawn to raise a window."""
    import subprocess
    import ctypes as ct
    import hashlib
    from ctypes import wintypes as wt
    exe = Path(exe).resolve()
    if exe.name.lower() != gate.V2RAY_NAME.lower():
        subprocess.Popen([str(exe)], cwd=str(exe.parent), close_fds=True)
        return
    live = gate.ensure_single(exe)
    if not live:
        env = gate.launch_env(exe)
        if not gate.ensure_single(exe):
            subprocess.Popen([str(exe)], cwd=str(exe.parent), close_fds=True, env=env)
            return
        raise gate.conflict()
    gate.configs(exe.parent)
    api = ct.WinDLL("kernel32", use_last_error=True)
    api.OpenEventW.argtypes = [wt.DWORD, wt.BOOL, wt.LPCWSTR]
    api.OpenEventW.restype = wt.HANDLE
    api.SetEvent.argtypes = api.CloseHandle.argtypes = [wt.HANDLE]
    event = hashlib.md5(str(exe).encode(), usedforsecurity=False).hexdigest()
    handle = api.OpenEventW(2, False, event)
    if not handle:
        raise gate.conflict()
    try:
        if not api.SetEvent(handle):
            raise gate.conflict()
    finally:
        api.CloseHandle(handle)


def remove_code():
    """Elevated: take the start with Windows away (TUN in v2rayN stays as it is)."""
    import integration
    return f"Unregister-ScheduledTask -TaskPath '\\' -TaskName {integration.literal(TASK)} -Confirm:$false -ErrorAction SilentlyContinue"


def remove(run=None):
    if run is None:
        import firewall
        run = firewall.elevated
    run(remove_code(), tr("Автозапуск v2rayN", "v2rayN autostart"))
    save(exe="", action="", removed_task_at=time.time())


def restart(run=None):
    """The way back when TUN is down: run the task again (no UAC: it is the person's own task)."""
    import integration
    exe = load().get("exe")
    if exe:
        if gate.ensure_single(exe):
            gate.configs(Path(exe).parent)
            return
        gate.configs(Path(exe).parent)
        saved = load()
        if not saved.get("digest") or saved.get("action") != task_action(exe, saved["digest"])[1]:
            raise OSError(tr("Изменились параметры запуска. Повторите настройку v2rayN.",
                             "Launch settings changed. Run v2rayN setup again."))
        if gate.remembered() and Path(exe).parent != gate.remembered():
            raise OSError(tr("Автозапуск указывает на другую папку v2rayN. Повторите настройку.",
                             "Autostart points to another v2rayN folder. Run setup again."))
    (run or integration.ps)(f"Start-ScheduledTask -TaskPath '\\' -TaskName {integration.literal(TASK)}",
                            tr("Перезапуск v2rayN", "Restarting v2rayN"))


# ------------------------------------------------------------------ the server


def current_profile(root):
    """(id, digest) of the selected profile, or (id, None) when it is gone from v2rayN's list."""
    import catalog
    selected = catalog.selected(root)
    found = catalog.profiles(root, selected)
    return (selected, found[0].approval[1]) if found else (selected, None)


def remember_server(root, force=False, now=None, boot_time=None):
    """Remember the exact profile in use. Right after a start with Windows it is compared instead (see check)."""
    now = time.time() if now is None else now
    if not force:
        started = boot_time if boot_time is not None else _started_at()
        if started and now - started < BOOT_WINDOW:
            return None
    try:
        selected, digest = current_profile(root)
    except (OSError, ValueError, KeyError):
        return None
    if digest is None:
        return None
    save(server=[selected, digest], server_at=now)
    return selected, digest


LOGON_GAP = 180   # a start of v2rayN this soon after the person's session began is the start with Windows


def _started_at(logon=None):
    """When v2rayN was started with Windows (the task at logon), else None: a start by «Настроить», by the task run
    by hand or after a crash is not compared with the server before shutdown."""
    mark = start_mark()
    if mark.get("state") not in ("started", "tun", "no-tun"):
        return None
    at = float(mark.get("at") or 0)
    logon = logon_time() if logon is None else logon
    if logon and abs(at - logon) > LOGON_GAP:
        return None
    return at


def logon_time():
    """When this person's session began: the first Explorer of this user (it starts at logon). None if unknown."""
    try:
        import getpass
        import psutil
        me = getpass.getuser().lower()
        times = []
        for proc in psutil.process_iter(["name", "username", "create_time"]):
            info = proc.info
            if (info.get("name") or "").lower() == "explorer.exe" and \
                    (info.get("username") or "").lower().rpartition("\\")[2] == me:
                times.append(info["create_time"])
        return min(times) if times else None
    except Exception:
        return None


def server_problem(root, remembered=None):
    """None when v2rayN uses the remembered profile, else (code, text): gone, changed, other."""
    remembered = remembered or load().get("server")
    if not remembered:
        return None
    try:
        selected, digest = current_profile(root)
    except (OSError, ValueError, KeyError):
        return None
    if digest is None:
        return ("gone", tr("Сервера, который был выбран в v2rayN, больше нет в списке. Выберите другой.",
                           "The server chosen in v2rayN is no longer on the list. Choose another one."))
    if selected == remembered[0] and digest != remembered[1]:
        return ("changed", tr("У выбранного сервера поменялись настройки. Так бывает после обновления подписки. "
                              "Проверьте, тот ли это сервер.",
                              "The chosen server's settings changed. This happens after a subscription update. Check "
                              "that it's the right server."))
    if selected != remembered[0]:
        return ("other", tr("До перезапуска в v2rayN был выбран другой сервер. Выберите нужный.", "Another server was chosen in v2rayN before the restart. Choose the "
                                                "one you need."))
    return None


# ------------------------------------------------------------------ checks


ROUTE_PROBE = r"""
$tm=$args[0]; $ips=@($args[1] -split ',' | Where-Object { $_ });
$o=[ordered]@{tun=$null; routes=[ordered]@{}; v6=$false};
$a=Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Status -eq 'Up' -and ($_.InterfaceDescription -match $tm -or $_.Name -match $tm) } | Select-Object -First 1;
if($a){ $s=Get-NetAdapterStatistics -Name $a.Name -ErrorAction SilentlyContinue;
 $o.tun=[ordered]@{alias=[string]$a.Name; id=[string]$a.InterfaceGuid; index=$a.ifIndex; rx=$s.ReceivedBytes; tx=$s.SentBytes} }
foreach($ip in $ips){ $r=''; try { $r=[string](@(Find-NetRoute -RemoteIPAddress $ip -ErrorAction Stop | Where-Object { $_.InterfaceAlias })[0].InterfaceAlias) } catch { }; $o.routes[$ip]=$r }
$o.v6=@(Get-NetRoute -AddressFamily IPv6 -ErrorAction Stop | Where-Object { $_.DestinationPrefix -eq '::/0' }).Count -gt 0;
$o | ConvertTo-Json -Compress -Depth 4
"""


def route_probe(ips):
    """Windows' own view: the TUN adapter with its byte counters, the interface each address is routed through,
    and whether there is an IPv6 default route. A resolver setting does not prove DNS traffic used TUN."""
    import integration
    code = ("& {" + ROUTE_PROBE + "} " + integration.literal(TUN_MATCH) + " " +
            integration.literal(",".join(ips)))
    output = integration.ps(code, tr("Проверка маршрута", "Checking the route"))
    data = json.loads(output) if output.strip() else {}
    return data if isinstance(data, dict) else {}


def service_addresses(host=None):
    import socket
    from urllib.parse import urlsplit
    import leak_check
    host = host or urlsplit(leak_check.SERVICE).hostname
    found = {"v4": [], "v6": []}
    try:
        for family, _type, _proto, _name, address in socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP):
            key = "v4" if family == socket.AF_INET else "v6" if family == socket.AF_INET6 else None
            if key and address[0] not in found[key]:
                found[key].append(address[0])
    except OSError:
        pass
    return found


def _plain_exit(address, port=None):
    """Make one HTTPS request to the exact numeric address whose route was checked.
    Keep the service hostname for SNI, certificate verification and Host. No DNS retry or redirects."""
    import http.client
    from contextlib import closing
    import socket
    import ssl
    from urllib.parse import urlsplit
    import leak_check

    url = urlsplit(leak_check.SERVICE)
    context = ssl.create_default_context()
    conn = http.client.HTTPSConnection(url.hostname, timeout=12, context=context)
    try:
        if port is not None:
            # Pin the proxy control to the same IP family and destination as the TUN probe.
            # Only the CONNECT authority is numeric. TLS still authenticates the service name.
            from ipaddress import ip_address
            ip = ip_address(address)
            authority = f"[{ip}]" if ip.version == 6 else str(ip)
            with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=12)) as proxy:
                proxy.set_tunnel(authority, url.port or 443)
                proxy.connect()
                conn.sock = context.wrap_socket(proxy.sock, server_hostname=url.hostname)
        else:
            with socket.create_connection((address, url.port or 443), timeout=12) as raw:
                conn.sock = context.wrap_socket(raw, server_hostname=url.hostname)
        if conn.sock is None:
            raise OSError("no TLS connection")
        conn.request("GET", url.path or "/", headers={"User-Agent": product.APP_ID})
        with conn.getresponse() as reply:
            if reply.status != 200:
                return ""
            data = json.loads(reply.read(64 * 1024))
            return data.get("ip") if isinstance(data, dict) and data.get("success", True) else ""
    except http.client.HTTPException as error:
        raise OSError("control service") from error
    finally:
        conn.close()


def route_check(port, direct=None, through=None, probe=None, addresses=None):
    """Check each routable family separately. Never issue a probe over a known bypass.
    Only a completed probe earns 'tun'. Resolver settings alone say nothing about actual DNS traffic."""
    from ipaddress import ip_address
    details = {"v4": "unchecked", "v6": "unchecked", "dns": "unchecked"}

    def unknown(reason):
        return "unchecked", tr("Не удалось проверить: ", "Couldn't check: ") + reason, details

    if not port:
        return unknown(tr("VPN не отвечает.", "The VPN isn't responding."))
    found = addresses if addresses is not None else service_addresses()
    ips = found["v4"] + found["v6"]
    if not ips:
        return unknown(tr("не нашёлся адрес для проверки.", "no address to check was found."))
    check = probe or route_probe
    try:
        before = check(ips)
    except (OSError, ValueError):
        before = {}
    if not before or "tun" not in before:
        return unknown(tr("Windows не сказала, какой дорогой идёт трафик.", "Windows didn't say which way traffic goes."))
    if before["tun"] is None:
        if probe is None and tun_up():
            return unknown(tr("TUN включён, но Windows не подтвердила, что трафик идёт через него.",
                              "TUN is on, but Windows didn't confirm that traffic goes through it."))
        return "off", tr("TUN выключен.", "TUN is off."), details
    alias = before["tun"].get("alias")
    if probe is None and (alias or "").casefold() != TUN_ALIAS:
        return unknown(tr("Не тот адаптер TUN.", "Unexpected TUN adapter."))
    routes = before.get("routes") or {}
    incomplete = tr("непонятно, идёт ли трафик через VPN.", "it's unclear whether traffic goes through the VPN.")
    if not alias:
        return unknown(incomplete)
    targets = {}
    for family in ("v4", "v6"):
        family_ips = found[family]
        active_v6 = family == "v6" and before.get("v6")
        if not family_ips or (family == "v6" and before.get("v6") is False
                              and not any(routes.get(ip) for ip in family_ips)):
            if not active_v6:
                details[family] = "none"
            continue
        if any(routes.get(ip) and routes[ip] != alias for ip in family_ips):
            details[family] = "bypass"
            which = family.replace("v", "IPv")
            return "bad", tr(f"Трафик {which} идёт мимо TUN.", f"{which} traffic goes around TUN."), details
        if all(routes.get(ip) == alias for ip in family_ips):
            targets[family] = family_ips[0]
    if not targets or any(details[f] == "unchecked" and f not in targets for f in ("v4", "v6")):
        return unknown(incomplete)

    for family, address in targets.items():
        try:
            vpn = ip_address(through() if through else _plain_exit(address, port))
            if through is None:
                # Do not credit traffic generated by our proxy probe to the TUN request.
                snapshot = check(ips) or {}
                adapter = snapshot.get("tun") or {}
                if (any(adapter.get(k) != before["tun"].get(k) for k in ("alias", "id", "index"))
                        or snapshot.get("v6") != before.get("v6") or snapshot.get("routes") != routes):
                    return unknown(tr("во время проверки изменилась сеть.", "The network changed during the check."))
                before = snapshot
        except (OSError, ValueError, TypeError):
            return unknown(tr("сайт для проверки не открылся через VPN.", "the test site didn't open through the VPN."))
        tun = before["tun"]
        if type(tun.get("rx")) is not int or tun["rx"] < 0:
            return unknown(incomplete)
        try:
            own = ip_address(direct() if direct else _plain_exit(address))
            after = check(ips)
        except (OSError, ValueError, TypeError):
            return unknown(incomplete)
        current = (after or {}).get("tun") or {}
        if (any(current.get(k) != tun.get(k) for k in ("alias", "id", "index"))
                or type(current.get("rx")) is not int or current["rx"] < tun["rx"]
                or after.get("v6") != before.get("v6") or after.get("routes") != routes):
            return unknown(tr("во время проверки изменилась сеть.", "The network changed during the check."))
        if current["rx"] - tun["rx"] <= 1000 or own.version != vpn.version:
            return unknown(incomplete)
        if own != vpn:
            return "bad", tr("Сайт увидел не тот адрес, который даёт VPN.", "The site saw an address other than the VPN's."), details
        details[family] = "tun"
        before = after

    tested = ", ".join(f.replace("v", "IPv") for f in targets)
    return "ok", tr(f"Трафик идёт через TUN, проверено: {tested}. DNS не проверялся.",
                    f"Traffic goes through TUN, checked: {tested}. DNS wasn't checked."), details


def status(exe, now=None):
    """For Home and the tray: the state of the quiet start, TUN and the server. None when not configured."""
    if PENDING.exists():
        return {"pending": True, "leftover": leftover()}
    if not exe or not configured(exe):
        return None
    saved = load()
    import client_autostart
    now = time.time() if now is None else now
    mark = start_mark()
    running = bool(client_autostart.pids_of(exe))
    result = {"running": running, "tun": tun_up(), "mark": mark.get("state", ""), "server": None,
              "leftover": leftover(), "pending": PENDING.exists()}
    if mark.get("state") == "changed":
        result["problem"] = ("changed", tr("Файл v2rayN поменялся, скорее всего после обновления. Разрешите ещё раз "
                                           "запускать его с TUN.",
                                           "The v2rayN file changed, most likely after an update. Allow it to start "
                                           "with TUN again."))
    try:   # TUN turned off in v2rayN on purpose is the person's choice, not a failure
        result["tun_wanted"] = bool(value(read_settings(Path(exe).parent), "TunModeItem", "EnableTun"))
    except (OSError, ValueError):
        result["tun_wanted"] = True
    if mark.get("state") == "changed":
        pass
    elif running and result["tun_wanted"] and not result["tun"] and now - float(mark.get("at") or 0) > TUN_WAIT:
        result["problem"] = ("no-tun", tr("v2rayN работает, а TUN не запустился. Игры, консоль и другие программы "
                                          "без прокси сейчас выходят мимо VPN.", "v2rayN runs, but TUN didn't start. Games, the console and "
                                                      "other programs without a proxy now go around the VPN."))
    if running:
        result["server"] = server_problem(Path(exe).parent, saved.get("server"))
        if result["server"] and result["server"][0] in ("other", "changed"):
            # only a start with Windows is compared with the server before shutdown; later the selected server is
            # the person's own choice: remembered now (the background part would in a few seconds) and not reported
            if remember_server(Path(exe).parent, now=now) is not None:
                result["server"] = None
        if result["server"] is None and saved.get("server_down") and result["tun"]:
            result["server"] = ("down", tr(*DOWN_TEXT))
    return result


DOWN_TEXT = ("Сервер не отвечает. Выберите в v2rayN другой.",
             "The server doesn't answer. Choose another one in v2rayN.")
WATCH = {"told": set(), "down_checked": 0.0}
DOWN_RECHECK = 60


def watch(log=None, now=None, fetch=None, port=None):
    """Run by the background part every few seconds: remember the server, check once after each start that the
    last server answers, and return a problem (code, text) the first time it appears (for a tray notice)."""
    if leftover():   # a setup cut off earlier: the firewall helper puts back what it saved (no prompt)
        try:
            import firewall
            firewall.start_helper()
            if log:
                log("vpn setup leftover: helper started")
        except OSError:
            pass
    saved = load()
    exe = saved.get("exe")
    if not exe or not Path(exe).is_file():
        return None
    now = time.time() if now is None else now
    root = Path(exe).parent
    if gate.remembered() and gate.remembered() != root:
        return None
    remember_server(root, now=now)
    current = status(exe, now)
    if current is None or current.get("pending"):
        return None
    problem = current.get("problem") or current.get("server")
    started = float(start_mark().get("at") or 0)
    # once after each start; while the server is marked down, again every DOWN_RECHECK seconds so it clears
    due = (started and WATCH["down_checked"] < started and now - started > 20) or \
        (saved.get("server_down") and now - WATCH["down_checked"] > DOWN_RECHECK)
    if current["running"] and current["tun"] and (not problem or problem[0] == "down") and due:
        WATCH["down_checked"] = now
        try:
            import leak_check
            if fetch is None:
                route = gate.verified_route(root)
                if not route:
                    raise OSError("no verified proxy")
                leak_check.checked_exit(root, route[-1], selected=route[4])
            else:
                fetch(port)
            save(server_down=False)
            problem = None
        except (OSError, ValueError) as error:
            save(server_down=True)
            problem = ("down", tr(*DOWN_TEXT))
            if log:
                log(f"last server: {type(error).__name__}")
    if log:
        log(f"start={current['mark'] or '-'} running={current['running']} tun={current['tun']} "
            f"problem={problem[0] if problem else '-'}")
    if not problem:
        WATCH["told"].clear()
        return None
    if problem[0] in WATCH["told"]:
        return None
    WATCH["told"].add(problem[0])
    return problem
