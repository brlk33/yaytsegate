//! The background loop (port of global_mode.run): an app with a rule gets its server when it comes to
//! the front or starts; strict mode is kept; background.json tells the window what is going on.
//!
//! The front window comes from a Windows event (see `foreground`), not from polling; the list of
//! running rule apps is refreshed every 3 s or when an unknown window comes to the front.
use crate::keeper::Keeper;
use crate::policy::Policy;
use crate::rules::{self, Rule};
use crate::state;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const STATUS: &str = "background.json";
pub const HEAVY: Duration = Duration::from_secs(3);
pub const STATUS_EVERY: Duration = Duration::from_secs(4);

pub struct Worker {
    pub data: PathBuf,
    pub policy: Arc<Policy>,
    pub keeper: Option<Keeper>,
    pub client: String,
    rules: (Option<SystemTime>, Vec<Rule>),
    apps: HashMap<u32, Rule>,
    seen: HashSet<String>,
    previous_focus: Option<String>,
    previous_pid: u32,
    initial: bool,
    heavy_at: Option<Instant>,
    pub active: Option<String>,
    pub issue: String,
    written: (Value, Option<Instant>),
    /// The tray for balloons (None in tests).
    pub tray: Option<Arc<crate::tray::Shared>>,
}

/// Running processes of app rules: pid -> rule (routing_rules.processes).
pub fn rule_processes(rules: &[Rule]) -> HashMap<u32, Rule> {
    let apps: HashMap<String, &Rule> = rules.iter().filter(|r| r.kind == "app")
        .map(|r| (rules::normcase(&r.target), r)).collect();
    let names: HashSet<String> = apps.keys()
        .filter_map(|path| path.rsplit('\\').next().map(str::to_string)).collect();
    let mut found = HashMap::new();
    if names.is_empty() {
        return found;
    }
    for process in crate::procs::list() {
        if !names.contains(&process.name.to_lowercase()) {
            continue;
        }
        if let Some(path) = crate::owner::image_path(process.pid) {
            if let Some(rule) = apps.get(&rules::normcase(&path)) {
                found.insert(process.pid, (*rule).clone());
            }
        }
    }
    found
}

impl Worker {
    pub fn new(data: PathBuf, policy: Arc<Policy>, keeper: Option<Keeper>, client: &str) -> Self {
        Self { data, policy, keeper, client: client.into(), rules: (None, Vec::new()), apps: HashMap::new(),
               seen: HashSet::new(), previous_focus: None, previous_pid: 0, initial: true, heavy_at: None,
               active: None, issue: String::new(), written: (Value::Null, None), tray: None }
    }

    fn english(&self) -> bool {
        crate::policy::english(&self.data)
    }

    /// When the loop must wake next even without events.
    pub fn next_wake(&self) -> Duration {
        let heavy = self.heavy_at.map_or(Duration::ZERO, |at| HEAVY.saturating_sub(at.elapsed()));
        let status = self.written.1.map_or(Duration::ZERO, |at| STATUS_EVERY.saturating_sub(at.elapsed()));
        heavy.min(status).max(Duration::from_millis(50))
    }

    /// One pass. `front` is the pid of the window that just came to the front, if any.
    pub fn step(&mut self, front: Option<u32>) {
        let strict_prefix = if self.english() { "Proxy settings error: " } else { "Ошибка настройки прокси: " };
        let mut proxy_error = None;
        if let Some(keeper) = &mut self.keeper {
            if let Err(error) = keeper.tick() {
                proxy_error = Some(format!("{strict_prefix}{error}"));
            }
        }
        let front = front.unwrap_or(self.previous_pid);
        let new_front = front != 0 && !self.apps.contains_key(&front) && front != self.previous_pid;
        if self.heavy_at.is_none_or(|at| at.elapsed() >= HEAVY) || new_front {
            self.heavy_at = Some(Instant::now());
            let path = self.data.join(rules::FILE);
            let stamp = std::fs::metadata(&path).and_then(|m| m.modified()).ok();
            if stamp != self.rules.0 || self.rules.0.is_none() {
                self.rules = (stamp, rules::load(&self.data));
            }
            self.apps = rule_processes(&self.rules.1);
            self.policy.forget_selected(false);
            self.active = self.policy.selected();
        }
        self.previous_pid = front;
        self.keep_zone();
        if let Some(tunnels) = &self.policy.tunnels {
            tunnels.tick();
        }
        let present: HashSet<String> = self.apps.values().map(|r| r.id.clone()).collect();
        let focus = self.apps.get(&front).map(|r| r.id.clone());
        let purging = self.data.join("browser-cleanup.lock").exists();
        if !self.initial && !purging {
            let chosen = match &focus {
                Some(id) if Some(id) != self.previous_focus.as_ref() => self.apps.get(&front).cloned(),
                _ => self.apps.values().find(|r| !self.seen.contains(&r.id)).cloned(),
            };
            if let Some(rule) = chosen {
                match self.switch_for(&rule) {
                    Ok(()) => self.issue.clear(),
                    Err(error) => self.issue = format!("{} · {error}", rule.name),
                }
            }
        }
        self.initial = false;
        self.seen = present;
        self.previous_focus = focus;
        if let Some(keeper) = &self.keeper {
            if let Some(error) = proxy_error {
                self.issue = error;
            } else if !keeper.issue.is_empty() {
                self.issue = keeper.issue.clone();
            } else if self.issue.starts_with(strict_prefix) {
                self.issue.clear();
            }
        }
        self.write_status();
    }

    /// Apps with "the VPN country's zone" (and rule sites, see zone.rs): Windows follows the VPN country.
    fn keep_zone(&mut self) {
        let apps: Vec<&Rule> = self.apps.values().filter(|r| r.zone && !r.direct()).collect();
        let wanted: Vec<String> = apps.iter().map(|r| r.name.clone()).collect();
        let port = match apps.first() {
            Some(rule) => self.policy.rule_port(rule),
            None => crate::gate::Decider::upstream(&*self.policy),
        };
        self.policy.zone.tick(&wanted, port);
    }

    fn strict_on(&self) -> bool {
        state::read_json(&self.data.join("strict.json")).ok()
            .and_then(|value| value.get("enabled").and_then(Value::as_bool)).unwrap_or(false)
    }

    /// A rule app started or came to the front. v2rayN's shared server is never switched for it: the app's
    /// traffic goes through its own server in our xray (strict mode), or through v2rayN when its current
    /// server fits. Otherwise the rule stays, its traffic is held (the firewall keeps the app off the direct
    /// path) and the limit is shown.
    fn switch_for(&mut self, rule: &Rule) -> Result<(), String> {
        if rule.direct() || (self.strict_on() && self.policy.tunnel_for(rule).is_some()) {
            return Ok(());
        }
        let profile = self.policy.profile(rule);
        let fits = match (&profile, &self.active) {
            (Some(profile), Some(active)) => profile == active,
            (None, Some(active)) => {
                let approvals = self.policy.approvals();
                approvals.is_empty() || approvals.contains(active)
            }
            _ => false,
        };
        if fits {
            if let Some(active) = self.active.clone() {
                self.policy.remember(rule, &active);
            }
            return Ok(());
        }
        Err(if crate::policy::english(&self.data) {
            "another server is needed. The server in v2rayN is unchanged".into()
        } else {
            "нужен другой сервер. Сервер в v2rayN остался прежним".into()
        })
    }

    fn write_status(&mut self) {
        let strict = self.keeper.as_ref().map_or(json!({"enabled": false}), Keeper::snapshot);
        let status = json!({"mode": "global", "active": self.active, "client": self.client,
                            "pid": std::process::id(), "issue": self.issue, "strict": strict, "core": true,
                            "tunnels": self.policy.tunnels.as_ref().map(|t| t.running()).unwrap_or_default()});
        let stale = self.written.1.is_none_or(|at| at.elapsed() >= STATUS_EVERY);
        if status != self.written.0 || stale {
            let mut file = status.clone();
            let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0);
            file.as_object_mut().unwrap().insert("time".into(), json!(now));
            let _ = state::write_json(&self.data.join(STATUS), &file, false);
            self.written = (status, Some(Instant::now()));
        }
    }
}

/// Front window changes as a channel of pids: a hidden thread with SetWinEventHook and a message loop.
pub mod foreground {
    use std::sync::mpsc::{channel, Receiver, Sender};
    use std::sync::{Mutex, OnceLock};

    static SENDER: OnceLock<Mutex<Sender<u32>>> = OnceLock::new();

    #[link(name = "user32")]
    extern "system" {
        fn SetWinEventHook(min: u32, max: u32, module: isize, callback: Callback, pid: u32, thread: u32, flags: u32) -> isize;
        fn GetWindowThreadProcessId(window: isize, pid: *mut u32) -> u32;
        fn GetMessageW(message: *mut [u8; 64], window: isize, min: u32, max: u32) -> i32;
        fn TranslateMessage(message: *const [u8; 64]) -> i32;
        fn DispatchMessageW(message: *const [u8; 64]) -> isize;
        fn GetForegroundWindow() -> isize;
    }
    type Callback = extern "system" fn(isize, u32, isize, i32, i32, u32, u32);

    extern "system" fn changed(_hook: isize, _event: u32, window: isize, _object: i32, _child: i32, _thread: u32, _time: u32) {
        let mut pid = 0;
        unsafe { GetWindowThreadProcessId(window, &mut pid) };
        if let Some(sender) = SENDER.get() {
            let _ = sender.lock().unwrap().send(pid);
        }
    }

    pub fn current() -> u32 {
        let mut pid = 0;
        unsafe { GetWindowThreadProcessId(GetForegroundWindow(), &mut pid) };
        pid
    }

    /// Start watching; only one watcher per process.
    pub fn watch() -> Receiver<u32> {
        let (sender, receiver) = channel();
        if SENDER.set(Mutex::new(sender)).is_err() {
            panic!("foreground::watch called twice");
        }
        std::thread::Builder::new().name("foreground".into()).spawn(|| unsafe {
            const EVENT_SYSTEM_FOREGROUND: u32 = 3;
            const OUT_OF_CONTEXT_SKIP_OWN: u32 = 0x0000 | 0x0002;
            SetWinEventHook(EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_FOREGROUND, 0, changed, 0, 0, OUT_OF_CONTEXT_SKIP_OWN);
            let mut message = [0u8; 64];
            while GetMessageW(&mut message, 0, 0, 0) > 0 {
                TranslateMessage(&message);
                DispatchMessageW(&message);
            }
        }).expect("foreground thread");
        receiver
    }
}
