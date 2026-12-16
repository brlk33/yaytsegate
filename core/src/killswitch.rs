//! The system-wide kill switch lives in Windows Firewall (firewall.py writes `kill-switch.json`, the elevated
//! "Yaytsegate Firewall" task applies it). The core does two small things for it:
//! - "Restore internet" from the tray: works even when the window or Python is broken;
//! - when a VPN (TUN) adapter appears or goes away, the task runs again, so the new adapter is allowed at once.
use serde_json::{json, Value};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const TASK: &str = "Yaytsegate Firewall";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// The block was applied and not lifted yet (the previous firewall defaults are saved only while it is on).
pub fn active(data: &Path) -> bool {
    let on = crate::state::read_json(&data.join("kill-switch.json")).ok()
        .and_then(|value| value.get("on").and_then(Value::as_bool)) == Some(true);
    on || data.join("kill-switch-previous.json").exists()
}

/// Run the elevated helper task (no prompt: it was registered with the user's one-time consent).
pub fn run_helper() -> bool {
    let system = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    Command::new(Path::new(&system).join("System32").join("schtasks.exe"))
        .args(["/Run", "/TN", TASK])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

/// A fresh request id (milliseconds, never below the last one): the helper echoes the id it read, so an answer
/// to an earlier run (the helper may be busy with one) is never taken for this request.
pub fn new_request(data: &Path) -> u64 {
    let file = data.join("firewall-request.txt");
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
    let last = std::fs::read_to_string(&file).ok().and_then(|text| text.trim().parse::<u64>().ok()).unwrap_or(0);
    let number = now.max(last + 1);
    let _ = std::fs::write(&file, number.to_string());
    number
}

/// The helper's answer: JSON (format 2) or the older one-line text, which becomes {"legacy": text}.
pub fn read_result(data: &Path) -> Option<Value> {
    let bytes = std::fs::read(data.join("firewall-result.txt")).ok()?;
    let text = String::from_utf8_lossy(bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes)).trim().to_string();
    if text.starts_with('{') {
        serde_json::from_str(&text).ok()
    } else if text.starts_with("ok") || text.starts_with("error") {
        Some(json!({"legacy": text, "ok": text.starts_with("ok")}))
    } else {
        None // caught while the helper is writing it
    }
}

pub enum Answer {
    Got(Value),
    NoTask,
    Silent,
}

/// Ask the helper and wait for the answer to THIS request. A start while the helper is busy is queued by the
/// task (and repeated every 10 s for an old task that drops it), so the request is never lost.
pub fn ask(data: &Path, timeout: Duration) -> Answer {
    let number = new_request(data);
    let asked = SystemTime::now();
    if !run_helper() {
        return Answer::NoTask;
    }
    let started = Instant::now();
    let mut retry = Instant::now();
    while started.elapsed() < timeout {
        if let Some(value) = read_result(data) {
            match value.get("id").and_then(Value::as_u64) {
                Some(id) if id >= number => return Answer::Got(value),
                None if value.get("legacy").is_some() => {
                    let fresh = std::fs::metadata(data.join("firewall-result.txt")).and_then(|m| m.modified())
                        .map(|at| at >= asked).unwrap_or(false);
                    if fresh {
                        return Answer::Got(value);
                    }
                }
                _ => {}
            }
        }
        if retry.elapsed() >= Duration::from_secs(10) {
            retry = Instant::now();
            run_helper();
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    Answer::Silent
}

/// Lift the block: the switch is turned off in the settings too, so nothing puts it back by itself (the
/// helper reads both files when it runs, so an older request can't bring the block back either).
pub fn lift(data: &Path) -> Answer {
    let kill = data.join("kill-switch.json");
    let mut wanted = crate::state::read_json(&kill).ok().filter(Value::is_object).unwrap_or_else(|| json!({}));
    wanted["on"] = Value::Bool(false);
    if wanted.get("lan").is_none() {
        wanted["lan"] = Value::Bool(true);
    }
    let _ = crate::state::write_json(&kill, &wanted, false);
    let strict = data.join("strict.json");
    if let Ok(mut settings) = crate::state::read_json(&strict) {
        if let Some(map) = settings.as_object_mut() {
            map.insert("kill_firewall".into(), Value::Bool(false));
            let _ = crate::state::write_json(&strict, &settings, false);
        }
    }
    ask(data, Duration::from_secs(45))
}

/// What "Restore internet" ended with, checked, not assumed.
#[derive(Debug, PartialEq)]
pub enum Restore {
    /// the block is gone and a control connection went through
    Done,
    /// the block is gone, but the control connection did not go through (no network, Wi-Fi…)
    LiftedOffline,
    /// Windows still blocks outgoing traffic; the word says why
    StillBlocked(&'static str),
    Failed(String),
    NoTask,
    Silent,
    /// another "Restore internet" is running right now
    Busy,
}

impl Restore {
    pub fn code(&self) -> (i32, String) {
        match self {
            Restore::Done => (0, "done".into()),
            Restore::LiftedOffline => (4, "lifted_offline".into()),
            Restore::StillBlocked(why) => (3, format!("still_blocked:{why}")),
            Restore::Failed(error) => (6, format!("failed:{error}")),
            Restore::NoTask => (7, "no_task".into()),
            Restore::Silent => (8, "no_answer".into()),
            Restore::Busy => (9, "busy".into()),
        }
    }
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateMutexW(attributes: isize, owner: i32, name: *const u16) -> isize;
    fn GetLastError() -> u32;
    fn ReleaseMutex(handle: isize) -> i32;
    fn CloseHandle(handle: isize) -> i32;
}

/// A plain connection past any proxy: is there internet now?
pub fn control_connection() -> bool {
    use std::net::{TcpStream, ToSocketAddrs};
    for target in ["www.msftconnecttest.com:80", "1.1.1.1:443"] {
        if let Ok(addresses) = target.to_socket_addrs() {
            for address in addresses.take(2) {
                if TcpStream::connect_timeout(&address, Duration::from_secs(5)).is_ok() {
                    return true;
                }
            }
        }
    }
    false
}

/// The whole "Restore internet": one at a time (tray clicks and the command line share a lock), the answer is
/// the helper's, and the internet is checked afterwards.
pub fn restore(data: &Path) -> Restore {
    let name: Vec<u16> = "Local\\Yaytsegate.RestoreInternet".encode_utf16().chain(Some(0)).collect();
    let lock = unsafe { CreateMutexW(0, 1, name.as_ptr()) };
    if lock == 0 {
        return Restore::Failed("lock".into());
    }
    if unsafe { GetLastError() } == 183 {
        unsafe { CloseHandle(lock) };
        return Restore::Busy;
    }
    let outcome = match lift(data) {
        Answer::NoTask => Restore::NoTask,
        Answer::Silent => Restore::Silent,
        Answer::Got(value) => judge(&value, control_connection),
    };
    crate::events::record(data, "firewall", "restore", outcome == Restore::Done, match &outcome {
        Restore::Done => "ok",
        Restore::LiftedOffline => "unreachable",
        Restore::StillBlocked(_) => "firewall_policy",
        Restore::Busy => "busy",
        Restore::Silent => "timeout",
        Restore::NoTask => "not_found",
        Restore::Failed(_) => "exc_other",
    }, &[("firewall", if matches!(outcome, Restore::Done | Restore::LiftedOffline) { "allow" } else { "unknown" })]);
    unsafe {
        ReleaseMutex(lock);
        CloseHandle(lock);
    }
    outcome
}

/// The helper's answer -> what the user is told. `online` is the control connection (asked only when needed).
pub fn judge(value: &Value, online: impl Fn() -> bool) -> Restore {
    if value.get("ok").and_then(Value::as_bool) != Some(true) {
        let error = value.get("error").and_then(Value::as_str).unwrap_or("").to_string();
        return Restore::Failed(if error.is_empty() { "helper".into() } else { error });
    }
    let blocked = value.get("profiles").and_then(Value::as_array).map(|profiles| profiles.iter().any(|item| {
        item.get("outbound").and_then(Value::as_str) == Some("Block")
    })).unwrap_or(false);
    if blocked {
        let word = |key: &str| value.get(key).and_then(Value::as_str).unwrap_or("");
        return Restore::StillBlocked(if word("previous") == "damaged" {
            "previous_damaged"
        } else if matches!(word("tun"), "unknown" | "damaged" | "running") {
            "tun_leftover"
        } else if word("kill") == "stuck" {
            "no_previous"
        } else {
            "policy"
        });
    }
    if online() { Restore::Done } else { Restore::LiftedOffline }
}

#[repr(C)]
struct Adapter {
    length: u32,
    index: u32,
    next: *const Adapter,
    name: *const u8,
    unicast: *const u8,
    anycast: *const u8,
    multicast: *const u8,
    dns: *const u8,
    suffix: *const u16,
    description: *const u16,
    friendly: *const u16,
    physical: [u8; 8],
    physical_len: u32,
    flags: u32,
    mtu: u32,
    kind: u32,
    status: u32,
}

#[link(name = "iphlpapi")]
extern "system" {
    fn GetAdaptersAddresses(family: u32, flags: u32, reserved: *const u8, buffer: *mut u8, size: *mut u32) -> u32;
}

unsafe fn text(pointer: *const u16) -> String {
    if pointer.is_null() {
        return String::new();
    }
    let mut length = 0;
    while length < 512 && *pointer.add(length) != 0 {
        length += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(pointer, length))
}

/// Watch both physical interfaces and TUN. Windows may reuse an alias across suspend/resume.
pub fn watch_apps(data: &Path) -> bool {
    crate::state::read_json(&data.join("firewall-programs.json")).ok()
        .and_then(|v| v.as_array().map(|apps| !apps.is_empty())).unwrap_or(false)
}

pub fn adapter_state() -> Option<Vec<(u32, String, u32)>> {
    let mut size: u32 = 32 * 1024;
    let mut buffer = vec![0u64; size as usize / 8];
    let flags = 0x1 | 0x2 | 0x4 | 0x8 | 0x100;
    let mut result = unsafe { GetAdaptersAddresses(0, flags, std::ptr::null(), buffer.as_mut_ptr().cast(), &mut size) };
    if result == 111 {   // ERROR_BUFFER_OVERFLOW
        buffer = vec![0u64; (size as usize).div_ceil(8)];
        result = unsafe { GetAdaptersAddresses(0, flags, std::ptr::null(), buffer.as_mut_ptr().cast(), &mut size) };
    }
    if result != 0 { return None; }
    let mut found = Vec::new();
    let mut current = buffer.as_ptr().cast::<Adapter>();
    while !current.is_null() {
        let adapter = unsafe { &*current };
        if (adapter.length as usize) < std::mem::size_of::<Adapter>() { return None; }
        let name = unsafe { text(adapter.friendly) };
        found.push((adapter.index, name, adapter.status));
        current = adapter.next;
    }
    found.sort_unstable();
    Some(found)
}

pub fn needs_refresh<T: PartialEq>(previous: Option<&T>, current: &T, elapsed: Duration) -> bool {
    previous != Some(current) || elapsed >= Duration::from_secs(30)
}

#[cfg(test)]
mod tests {
    #[test]
    fn adapter_appearing_disappearing_and_resume() {
        let before = [(7, "Ethernet", 1), (12, "tun", 1)];
        let down = [(7, "Ethernet", 1), (12, "tun", 2)];
        let wifi = [(3, "Wi-Fi", 1), (12, "tun", 1)];
        let d = std::time::Duration::from_secs(3);
        assert!(super::needs_refresh(None, &before, d));
        assert!(!super::needs_refresh(Some(&before), &before, d));
        assert!(super::needs_refresh(Some(&before), &down, d));
        assert!(super::needs_refresh(Some(&down), &wifi, d));
        assert!(super::needs_refresh(Some(&wifi), &wifi, d * 20));
        assert!(!super::adapter_state().unwrap().is_empty());
    }

    use super::*;

    fn answer(extra: Value, outbound: &str) -> Value {
        let mut value = json!({"ok": true, "id": 5, "kill": "off", "previous": "restored", "tun": "none",
                               "profiles": [{"name": "Domain", "outbound": outbound}, {"name": "Public", "outbound": outbound}]});
        for (key, item) in extra.as_object().unwrap() {
            value[key] = item.clone();
        }
        value
    }

    #[test]
    fn a_started_task_is_not_a_restored_internet() {
        assert_eq!(judge(&answer(json!({}), "NotConfigured"), || true), Restore::Done);
        assert_eq!(judge(&answer(json!({}), "NotConfigured"), || false), Restore::LiftedOffline, "both facts");
        assert_eq!(judge(&answer(json!({"previous": "damaged"}), "Block"), || true), Restore::StillBlocked("previous_damaged"));
        assert_eq!(judge(&answer(json!({"tun": "unknown"}), "Block"), || true), Restore::StillBlocked("tun_leftover"));
        assert_eq!(judge(&answer(json!({"kill": "stuck", "previous": "none"}), "Block"), || true), Restore::StillBlocked("no_previous"));
        assert_eq!(judge(&answer(json!({}), "Block"), || true), Restore::StillBlocked("policy"));
        assert_eq!(judge(&json!({"ok": false, "error": "Access is denied"}), || true), Restore::Failed("Access is denied".into()));
    }

    #[test]
    fn requests_only_grow_and_old_answers_are_not_taken() {
        let data = std::env::temp_dir().join(format!("ygcore-ks-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&data);
        std::fs::write(data.join("firewall-request.txt"), "99999999999999").unwrap();
        assert_eq!(new_request(&data), 100000000000000);
        std::fs::write(data.join("firewall-result.txt"), "\u{feff}").unwrap();
        assert!(read_result(&data).is_none());
        std::fs::write(data.join("firewall-result.txt"), "\u{feff}{\"id\": 7, \"ok\": true}").unwrap();
        assert_eq!(read_result(&data).unwrap()["id"], 7, "a BOM from PowerShell is fine");
        std::fs::write(data.join("firewall-result.txt"), "ok 1 kill 2 tun 0 Domain:True:Allow").unwrap();
        assert_eq!(read_result(&data).unwrap()["ok"], true);
    }
}
