"""Browser policies go through the administrator helper.

HKCU\\Software\\Policies is read-only without administrator rights. So Yaytsegate copies the browsers'
policy keys into its own mirror (HKCU\\Software\\Yaytsegate\\PolicyMirror), makes its changes there, and hands
only the difference to the helper task that the firewall already uses (one UAC prompt when it is installed).
Values of other programs are copied as they are, so the difference never touches them.
"""
import time
import msvcrt
from contextlib import contextmanager
from uuid import uuid4
import winreg as reg

import automatic
import gate
from i18n import tr

POLICIES = r"Software\Policies"
MIRROR = r"Software\Yaytsegate\PolicyMirror"
OPS = gate.ENV / "policy-ops.json"
RESULT = gate.ENV / "policy-result.txt"
KINDS = {reg.REG_DWORD: "DWord", reg.REG_SZ: "String", reg.REG_MULTI_SZ: "MultiString"}


def managed():
    import privacy_guard
    import system_block
    return sorted(set(privacy_guard.CHROMIUM.values()) | {privacy_guard.FIREFOX} | set(system_block.policy_paths()))


def _values(path):
    found = {}
    try:
        with reg.OpenKey(reg.HKEY_CURRENT_USER, path) as key:
            index = 0
            while True:
                try:
                    name, value, kind = reg.EnumValue(key, index)
                except OSError:
                    break
                found[name] = (kind, value)
                index += 1
    except OSError:
        pass
    return found


def _drop_mirror():
    def drop(path):
        try:
            with reg.OpenKey(reg.HKEY_CURRENT_USER, path) as key:
                names = []
                while True:
                    try:
                        names.append(reg.EnumKey(key, len(names)))
                    except OSError:
                        break
            for name in names:
                drop(path + "\\" + name)
            reg.DeleteKey(reg.HKEY_CURRENT_USER, path)
        except OSError:
            pass
    drop(MIRROR)


def prepare():
    """A fresh mirror holding a copy of the real policy values."""
    _drop_mirror()
    for path in managed():
        values = _values(POLICIES + "\\" + path)
        if not values:
            continue
        with reg.CreateKeyEx(reg.HKEY_CURRENT_USER, MIRROR + "\\" + path, 0, reg.KEY_SET_VALUE) as key:
            for name, (kind, value) in values.items():
                reg.SetValueEx(key, name, 0, kind, value)


def difference():
    ops = []
    for path in managed():
        real, wanted = _values(POLICIES + "\\" + path), _values(MIRROR + "\\" + path)
        for name, (kind, value) in wanted.items():
            if real.get(name) != (kind, value) and kind in KINDS:
                ops.append({"p": path, "n": name, "t": KINDS[kind], "v": value})
        for name in real:
            if name not in wanted:
                ops.append({"p": path, "n": name, "t": "", "v": None})
    return ops


@contextmanager
def exclusive():
    """The registry mirror and helper mailbox are shared by all windows and background jobs."""
    OPS.parent.mkdir(parents=True, exist_ok=True)
    with OPS.with_suffix(".lock").open("a+b") as lock:
        deadline = time.monotonic() + 14
        while True:
            try:
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise OSError(tr("Яйцегейт ещё меняет настройки браузеров. Подождите пару секунд.",
                                     "Yaytsegate is still changing browser settings. Wait a couple of seconds.")) from None
                time.sleep(.1)
        try:
            yield
        finally:
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)


def apply(ops, allow_prompt=True):
    """Only acknowledge our request, then check the policy values in Windows."""
    import diagnostics
    import firewall
    import integration
    if not ops:
        return 0
    state = firewall.helper_state()
    if state != "ok" and not allow_prompt:
        raise OSError(tr("Сначала обновите помощник на главной.", "Update the helper on Home first."))
    token = uuid4().hex
    RESULT.unlink(missing_ok=True)
    automatic.write_json(OPS, [dict(item, request=token) for item in ops])
    diagnostics.log("policies", f"{len(ops)} changes, helper {state}")
    try:
        if state == "ok":
            integration.ps(f"Start-ScheduledTask -TaskPath '\\' -TaskName {integration.literal(firewall.HELPER)}",
                           tr("Настройка браузеров", "Setting up browsers"), timeout=12)
        else:
            firewall.install_helper()
        deadline = time.monotonic() + 12
        while True:
            try:
                result = RESULT.read_text(encoding="utf-8-sig").strip()
            except (OSError, UnicodeError):
                result = ""
            if result.startswith(token + " "):
                result = result[len(token)+1:]
                break
            if time.monotonic() >= deadline:
                diagnostics.log("policies", "helper timeout")
                raise OSError(tr("Windows не применила настройки. Обновите помощник на главной.",
                                 "Windows didn't apply the settings. Update the helper on Home."))
            time.sleep(.15)
        if not result.startswith("ok "):
            raise OSError(result.removeprefix("error ").strip())
        missing = difference()
        if missing or result != f"ok {len(ops)}":
            raise OSError(tr("Windows применила не все настройки браузеров. Попробуйте ещё раз.",
                             "Windows didn't apply all browser settings. Try again."))
        diagnostics.log("policies", f"verified {len(ops)} settings")
        return len(ops)
    finally:
        OPS.unlink(missing_ok=True)


def run(change, allow_prompt=True):
    with exclusive():
        try:
            prepare()
            result = change(MIRROR)
            apply(difference(), allow_prompt)
            return result
        finally:
            _drop_mirror()


def script():
    """PowerShell for the helper: apply policy-ops.json to the allowed browser keys only."""
    import integration
    allowed = ",".join(integration.literal(path) for path in managed())
    return (
        f"$ops={integration.literal(OPS)}; $res={integration.literal(RESULT)}; "
        "if(Test-Path -LiteralPath $ops){ $request=''; $pref=$ErrorActionPreference; try { "
        "$ErrorActionPreference='Stop'; "
        "$batch=@((Get-Content -Raw -Encoding UTF8 -LiteralPath $ops | ConvertFrom-Json) | ForEach-Object { $_ }); "
        "$request=[string]$batch[0].request; if($request -notmatch '^[a-f0-9]{32}$'){ throw 'stale request' }; "
        f"$allowed=@({allowed}); $base='HKCU:\\Software\\Policies\\'; $touched=@{{}}; "
        "$n=0; foreach($o in $batch){ "
        " if($allowed -notcontains $o.p){ continue }; $k=$base+$o.p; $touched[$k]=1; $n++; "
        " if($null -eq $o.v){ Remove-ItemProperty -LiteralPath $k -Name $o.n -ErrorAction SilentlyContinue } "
        " else { if(-not (Test-Path -LiteralPath $k)){ New-Item -Path $k -Force | Out-Null }; "
        "  $v=$o.v; if($o.t -eq 'MultiString'){ $v=[string[]]@($o.v) } elseif($o.t -eq 'DWord'){ $v=[int]$o.v }; "
        "  New-ItemProperty -LiteralPath $k -Name $o.n -PropertyType $o.t -Value $v -Force | Out-Null } }; "
        "foreach($k in $touched.Keys){ $i=Get-Item -LiteralPath $k -ErrorAction SilentlyContinue; "
        " if($i -and $i.ValueCount -eq 0 -and $i.SubKeyCount -eq 0){ Remove-Item -LiteralPath $k } }; "
        "Set-Content -LiteralPath $res -Value ($request+' ok '+$n) -Encoding UTF8 "
        "} catch { Set-Content -LiteralPath $res -Value ($request+' error '+$_.Exception.Message) -Encoding UTF8 } finally { $ErrorActionPreference=$pref } }; "
    )
