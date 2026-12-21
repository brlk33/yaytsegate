//! Where each connection goes (port of strict_gate.Policy.decide).
//!
//! Explicit denies and app constraints apply before neighbour exceptions. A rule never
//! switches the shared server, and an unavailable required route is refused.
use crate::gate::{Decider, Decision};
use crate::rules::{self, Rule};
use crate::state;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const BROWSER_EXES: &[&str] = &["firefox.exe", "chrome.exe", "msedge.exe", "brave.exe", "vivaldi.exe",
    "opera.exe", "chromium.exe", "browser.exe", "librewolf.exe", "waterfox.exe", "mullvadbrowser.exe",
    "floorp.exe", "zen.exe", "yandex.exe", "iexplore.exe", "thorium.exe", "arc.exe"];
/// neighbors.TOOLS entries that carry apps of their own: (key, processes, apps).
const TOOL_APPS: &[(&str, &[&str], &[&str])] = &[
    ("zapret", &["winws.exe", "winws2.exe"], &["discord.exe", "discordptb.exe", "discordcanary.exe"]),
];
const BUILTIN_TRACKERS: &str = include_str!("trackers.json");

pub fn english(data: &Path) -> bool {
    std::fs::read_to_string(data.join("language.txt")).map(|text| text.trim() == "en").unwrap_or(false)
}

/// What the policy asks the outside world. Everything is replaceable for tests.
pub struct Hooks {
    /// The VPN client's local proxy port.
    pub proxy_port: Box<dyn Fn() -> Option<u16> + Send + Sync>,
    /// The active server id while the client runs.
    pub selected: Box<dyn Fn() -> Option<String> + Send + Sync>,
    pub port_alive: Box<dyn Fn(u16) -> bool + Send + Sync>,
    /// Make the client use this server (None: any approved one).
    pub prepare: Box<dyn Fn(Option<&str>) -> Result<(), String> + Send + Sync>,
    /// The private browser's exe for the browser name in privacy.json.
    pub private_exe: Box<dyn Fn(&str) -> Option<String> + Send + Sync>,
    /// Lower-case names of running processes (for neighbour tools).
    pub running: Box<dyn Fn() -> HashSet<String> + Send + Sync>,
    /// True when this pid (or a parent) is a browser Yaytsegate started with the VPN zone.
    pub zoned: Box<dyn Fn(u32) -> bool + Send + Sync>,
    /// v2rayN's folder (its server list and xray.exe), for rules with their own server.
    pub root: Box<dyn Fn() -> Option<PathBuf> + Send + Sync>,
}

fn once_in(last: &Mutex<HashMap<String, Instant>>, key: &str, gap: Duration) -> bool {
    let mut last = last.lock().unwrap();
    if last.get(key).is_some_and(|moment| moment.elapsed() < gap) {
        return false;
    }
    last.insert(key.to_string(), Instant::now());
    true
}

/// Tracker domains: the built-in short list and the downloaded sorted list (lists/trackers.txt).
pub struct Trackers {
    builtin: Vec<String>,
    file: PathBuf,
    loaded: Mutex<(Option<std::time::SystemTime>, Vec<String>)>,
}

impl Trackers {
    pub fn new(data: &Path) -> Self {
        let builtin = serde_json::from_str(BUILTIN_TRACKERS).unwrap_or_default();
        Self { builtin, file: data.join("lists").join("trackers.txt"), loaded: Mutex::new((None, Vec::new())) }
    }

    pub fn contains(&self, host: &str) -> bool {
        let host = host.trim_matches('.').to_lowercase();
        if self.builtin.iter().any(|item| host == *item || host.ends_with(&format!(".{item}"))) {
            return true;
        }
        let stamp = std::fs::metadata(&self.file).and_then(|meta| meta.modified()).ok();
        let mut loaded = self.loaded.lock().unwrap();
        if loaded.0 != stamp {
            let mut lines: Vec<String> = std::fs::read_to_string(&self.file).unwrap_or_default()
                .lines().map(str::trim).filter(|line| !line.is_empty()).map(str::to_string).collect();
            lines.sort_unstable();
            *loaded = (stamp, lines);
        }
        let parts: Vec<&str> = host.split('.').collect();
        (0..parts.len().saturating_sub(1)).any(|start| loaded.1.binary_search(&parts[start..].join(".")).is_ok())
    }
}

struct Cached<T> {
    value: Option<(T, Instant)>,
}

impl<T: Clone> Cached<T> {
    fn get(&mut self, seconds: f64, produce: impl FnOnce() -> T) -> T {
        if let Some((value, stamp)) = &self.value {
            if stamp.elapsed().as_secs_f64() <= seconds {
                return value.clone();
            }
        }
        let value = produce();
        self.value = Some((value.clone(), Instant::now()));
        value
    }
    fn forget(&mut self) {
        self.value = None;
    }
}

impl<T> Default for Cached<T> {
    fn default() -> Self {
        Self { value: None }
    }
}

#[derive(Default)]
struct Caches {
    bypass: Cached<HashSet<String>>,
    trackers_on: Cached<bool>,
    warn_on: Cached<bool>,
    private: Cached<Option<String>>,
}

pub struct Policy {
    pub data: PathBuf,
    pub hooks: Hooks,
    pub zone: crate::zone::Zone,
    /// Our own xray for rules with their own server (None: v2rayN is switched instead, as before).
    pub tunnels: Option<crate::tunnels::Tunnels>,
    pub trackers: Trackers,
    notice_times: Mutex<HashMap<String, Instant>>,
    caches: Mutex<Caches>,
}

fn file(data: &Path, name: &str) -> Value {
    state::read_json(&data.join(name)).ok().filter(Value::is_object).unwrap_or_else(|| json!({}))
}

fn exe_name(exe: &str) -> String {
    Path::new(exe).file_name().map(|name| name.to_string_lossy().to_lowercase()).unwrap_or_default()
}

impl Policy {
    pub fn new(data: PathBuf, hooks: Hooks) -> Self {
        let trackers = Trackers::new(&data);
        Self { zone: crate::zone::Zone::new(data.clone()), tunnels: None, data, hooks, trackers,
               notice_times: Mutex::default(), caches: Mutex::default() }
    }

    fn tr(&self, russian: String, english: String) -> String {
        if self::english(&self.data) { english } else { russian }
    }

    fn privacy(&self) -> Value {
        file(&self.data, "privacy.json")
    }

    /// automatic.json "approved": the ids of ticked servers (None when the file is missing).
    pub fn approvals(&self) -> Vec<String> {
        file(&self.data, "automatic.json").get("approved").and_then(Value::as_array).map(|items| {
            items.iter().filter_map(|item| item.get(0).and_then(Value::as_str).map(str::to_string)).collect()
        }).unwrap_or_default()
    }

    fn pinned(&self) -> serde_json::Map<String, Value> {
        file(&self.data, "sticky-servers.json").as_object().cloned().unwrap_or_default()
    }

    /// global_mode.rule_profile: the rule's own server, or for "keep the server" the one it got first.
    pub fn profile(&self, rule: &Rule) -> Option<String> {
        if rule.profile.as_deref().is_some_and(|p| !p.is_empty()) || !rule.keep_server {
            return rule.profile.clone().filter(|p| !p.is_empty());
        }
        let server = self.pinned().get(&rule.id)?.as_str()?.to_string();
        if self.server_dead(&server) {
            // The kept server stopped answering: the rule takes the next working approved server.
            let mut data = self.pinned();
            data.remove(&rule.id);
            let _ = state::write_json(&self.data.join("sticky-servers.json"), &Value::Object(data), true);
            return None;
        }
        self.approvals().contains(&server).then_some(server)
    }

    fn server_dead(&self, server: &str) -> bool {
        self.tunnels.as_ref().is_some_and(|tunnels| tunnels.dead(server))
    }

    /// A short tray notice, at most once per `key` in `gap`.
    fn tell(&self, key: &str, gap: Duration, title: &str, text: &str) {
        if !once_in(&self.notice_times, key, gap) {
            return;
        }
        if let Some(tray) = self.zone.tray.lock().unwrap().as_ref() {
            tray.balloon(title, text, crate::tray::Click::Nothing);
        }
    }

    pub fn remember(&self, rule: &Rule, server: &str) {
        if !rule.keep_server || rule.profile.as_deref().is_some_and(|p| !p.is_empty()) {
            return;
        }
        let mut data = self.pinned();
        if data.get(&rule.id).and_then(Value::as_str) == Some(server) {
            return;
        }
        data.insert(rule.id.clone(), Value::String(server.to_string()));
        let _ = state::write_json(&self.data.join("sticky-servers.json"), &Value::Object(data), true);
    }

    pub fn selected(&self) -> Option<String> {
        (self.hooks.selected)()
    }

    /// global_mode.satisfied, and "keep the server" remembers the first fitting server.
    fn satisfied(&self, rule: &Rule) -> bool {
        let Some(server) = self.selected() else { return false };
        let fits = match self.profile(rule) {
            Some(profile) => server == profile,
            None => {
                let approvals = self.approvals();
                approvals.is_empty() || approvals.contains(&server)
            }
        };
        if fits {
            self.remember(rule, &server);
        }
        fits
    }

    fn bypass(&self) -> HashSet<String> {
        let neighbors = file(&self.data, "neighbors.json");
        let mut names: HashSet<String> = neighbors.get("bypass").and_then(Value::as_array).map(|items| {
            items.iter().filter_map(Value::as_str).map(rules::normcase).collect()
        }).unwrap_or_default();
        if neighbors.get("scan").and_then(Value::as_bool) != Some(false) {
            let running = (self.hooks.running)();
            for (key, processes, apps) in TOOL_APPS {
                let mode = neighbors.pointer(&format!("/modes/{key}")).and_then(Value::as_str).unwrap_or("coexist");
                if mode == "coexist" && processes.iter().any(|name| running.contains(*name)) {
                    names.extend(apps.iter().map(|app| app.to_string()));
                }
            }
        }
        names
    }

    fn checked_rules(&self) -> Option<Vec<Rule>> {
        // A replace can preserve the modification time (including rapid UI saves).
        rules::try_load(&self.data).ok()
    }

    /// The browser a rule site must open in: the private browser for "private only", else the rule's own.
    fn wanted_browser(&self, rule: &Rule) -> Option<String> {
        if rule.private_only {
            return self.caches.lock().unwrap().private.get(300.0, || {
                let name = self.privacy().get("private_browser").and_then(Value::as_str).unwrap_or("").to_string();
                if name.is_empty() { None } else { (self.hooks.private_exe)(&name) }
            });
        }
        rule.browser.clone().filter(|browser| !browser.is_empty())
    }

    /// A CONNECT can be prefetch, a service worker, or a background tab.
    /// Enforce the browser restriction, but never infer a user click from a connection.
    fn wrong_browser(&self, rule: &Rule, exe: &str) -> Option<Decision> {
        if rule.kind != "site" || !BROWSER_EXES.contains(&exe_name(exe).as_str()) {
            return None;
        }
        let wanted = self.wanted_browser(rule)?;
        if rules::same_program(&wanted, exe) {
            return None;
        }
        let stem = Path::new(&wanted).file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
        Some(Decision::block(self.tr(
            format!("«{}» открывается только в {stem}. Так выбрано в карточке сайта.", rule.name),
            format!("“{}” opens only in {stem}. That's set in the site's card.", rule.name),
        ), Some(rule.id.clone())))
    }

    /// A rule site in a browser: when the clock differs from the VPN country, Windows takes the VPN
    /// country's zone first (the site waits a few seconds at most). Never refuses.
    fn follow_zone(&self, rule: &Rule, name: &str, pid: Option<u32>, port: Option<u16>, own: bool) {
        if rule.kind != "site" || !BROWSER_EXES.contains(&name) {
            return;
        }
        let on = self.caches.lock().unwrap().warn_on.get(5.0, || {
            self.privacy().get("warn_risks").and_then(Value::as_bool).unwrap_or(true)
        });
        if on && !pid.is_some_and(|pid| (self.hooks.zoned)(pid)) {
            match self.privacy().get("zone_follow").and_then(Value::as_str).unwrap_or("") {
                "on" => self.zone.site(port, own),
                "" => self.zone.offer(),
                _ => {}
            }
        }
    }

    pub fn policy_changed(&self) {
        self.caches.lock().unwrap().bypass.forget();
    }

    /// A rule without a route of its own: it goes through v2rayN only when v2rayN's current server fits.
    /// The shared server is never switched for it (that cut every other program's connections); the rule is
    /// kept, its traffic is refused (never direct) and the limit is shown once.
    fn decide_rule(&self, rule: &Rule) -> Decision {
        let id = Some(rule.id.clone());
        if self.satisfied(rule) {
            return Decision::vpn(id);
        }
        let english = english(&self.data);
        let (title, text) = if english {
            ("This record needs another server".to_string(),
             format!("“{}” is set to another server. Switch the server in v2rayN, or choose the current one in the card.",
                     rule.name))
        } else {
            ("Нужен другой сервер".to_string(),
             format!("Для «{}» выбран другой сервер. Переключите сервер в v2rayN или выберите в карточке тот, который работает сейчас.", rule.name))
        };
        self.tell(&format!("route:{}", rule.id), Duration::from_secs(600), &title, &text);
        crate::events::record(&self.data, "rules", "apply", false, "no_vpn", &[("rule", "not_applied")]);
        Decision::block(text, id)
    }

    /// Whether a rule's open tunnels may stay: the VPN is up and the rule's server is still the active one.
    pub fn still_fits(&self, rule_id: &str) -> bool {
        let Some(rules) = self.checked_rules() else { return false };
        match rules.iter().find(|rule| rule.id == rule_id) {
            Some(rule) if rule.direct() => true,
            Some(rule) => self.tunnel_for(rule).is_some() || (self.satisfied(rule) && self.upstream().is_some()),
            None => false,
        }
    }

    /// Servers that rules use, started together in our own xray.
    fn wanted_servers(&self) -> std::collections::BTreeSet<String> {
        let rules = self.checked_rules().unwrap_or_default();
        rules.iter().filter(|rule| !rule.direct()).filter_map(|rule| self.profile(rule)).collect()
    }

    /// The local port of the rule's own server in our xray; None when the rule has no fixed server, the
    /// server can't run there or xray is down (then v2rayN is switched, as before).
    pub fn tunnel_for(&self, rule: &Rule) -> Option<u16> {
        let tunnels = self.tunnels.as_ref()?;
        let Some(server) = self.profile(rule) else { return self.any_approved_tunnel(rule, tunnels) };
        match tunnels.port_for(&server, (self.hooks.root)(), || self.wanted_servers()) {
            crate::tunnels::Route::Port(port) => Some(port),
            crate::tunnels::Route::Down(_) | crate::tunnels::Route::Unsupported => None,
        }
    }

    /// "Any approved server" while v2rayN's current one is not approved: the first approved server that runs
    /// in our own xray (a kept server is then remembered), so v2rayN is not switched.
    fn any_approved_tunnel(&self, rule: &Rule, tunnels: &crate::tunnels::Tunnels) -> Option<u16> {
        if self.satisfied(rule) {
            return None;   // v2rayN's own server fits: no need for another one
        }
        let mut approved: Vec<String> = self.approvals().into_iter().collect();
        approved.sort();
        for server in approved.into_iter().filter(|server| !tunnels.dead(server)).take(3) {
            if let crate::tunnels::Route::Port(port) = tunnels.port_for(&server, (self.hooks.root)(), || self.wanted_servers()) {
                self.remember(rule, &server);
                return Some(port);
            }
        }
        None
    }

    /// Where a rule's traffic leaves: its own server's port, v2rayN's port, or None (direct / VPN off).
    pub fn rule_port(&self, rule: &Rule) -> Option<u16> {
        if rule.direct() {
            return None;
        }
        self.tunnel_for(rule).or_else(|| self.upstream())
    }

}

impl Decider for Policy {
    fn upstream(&self) -> Option<u16> {
        // Never reuse a previous listener after a restart or accept a stale registry hint.
        (self.hooks.proxy_port)().filter(|&port| (self.hooks.port_alive)(port))
    }

    fn decide(&self, host: &str, exe: Option<&str>, pid: Option<u32>) -> Decision {
        let Ok(denied) = rules::blocked(&self.data) else {
            return Decision::block(self.tr("Список запретов не прочитан.".into(), "Cannot read block list.".into()), None);
        };
        if !denied.is_empty() && exe.is_none_or(|path| denied.iter().any(|item| rules::normcase(item) == rules::normcase(path))) {
            return Decision::block(self.tr("Запрет сети или неизвестная программа.".into(),
                                           "Network access denied or unknown application.".into()), None);
        }
        let decision = self.choose(host, exe, pid);
        if decision.action == crate::gate::Action::Direct {
            let path = self.data.join("strict.json");
            let strict = match state::read_json(&path) {
                Ok(value) if value.is_object() => value,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound && !path.exists() => json!({}),
                _ => return Decision::block("Не удалось проверить kill switch.", decision.rule),
            };
            if no_direct(&strict) || exe.is_some_and(|exe| held(&strict, exe))
                || (exe.is_none() && strict["kill_firewall"] == true && strict["kill_mode"] == "apps") {
                return Decision::block(self.tr("Kill switch запрещает прямое соединение.".into(),
                                               "The kill switch forbids a direct connection.".into()), decision.rule);
            }
        }
        decision
    }
}

/// The kill switch is on for all programs (settings from before 1.19 have no kill_mode and needed three switches).
fn no_direct(strict: &Value) -> bool {
    let on = |name: &str| strict.get(name).and_then(Value::as_bool) == Some(true);
    on("kill_all") || (on("kill_firewall") && strict.get("kill_mode").and_then(Value::as_str) == Some("all"))
}

/// This program is on the kill switch's own list and the list is in force.
fn held(strict: &Value, exe: &str) -> bool {
    strict.get("kill_firewall").and_then(Value::as_bool) == Some(true)
        && strict.get("kill_mode").and_then(Value::as_str) == Some("apps")
        && strict.get("kill_apps").and_then(Value::as_array).is_some_and(|items| items.iter()
            .filter_map(|item| item.get("exe").and_then(Value::as_str))
            .any(|item| rules::normcase(item) == rules::normcase(exe)))
}

impl Policy {
    fn choose(&self, host: &str, exe: Option<&str>, pid: Option<u32>) -> Decision {
        let Some(rules) = self.checked_rules() else {
            return Decision::block(self.tr("Список правил не прочитан.".into(), "Cannot read routing rules.".into()), None);
        };
        let rule = rules::rule_for(&rules, host, exe).cloned();
        if let (Some(site), Some(app)) = (&rule, exe.and_then(|path| rules::app_rule(&rules, path))) {
            if site.kind == "site" && (site.direct() != app.direct() ||
                (!site.direct() && (self.profile(site) != self.profile(app) || site.keep_server != app.keep_server))) {
                return Decision::block(self.tr("Конфликт маршрутов сайта и программы.".into(),
                                               "Conflicting site and application routes.".into()), Some(site.id.clone()));
            }
        }
        if exe.is_none() && rules.iter().any(|r| r.kind == "app") {
            return Decision::block(self.tr("Не удалось определить программу.".into(), "Unknown application.".into()), None);
        }
        let name = exe.map(exe_name).unwrap_or_default();
        if rule.is_none() && !name.is_empty() {
            let bypass = self.caches.lock().unwrap().bypass.get(5.0, || self.bypass());
            if bypass.contains(&name) || exe.is_some_and(|path| bypass.contains(&rules::normcase(path))) {
                return Decision::direct();
            }
        }
        if let (Some(rule), Some(exe)) = (&rule, exe) {
            if let Some(refusal) = self.wrong_browser(rule, exe) {
                return refusal;
            }
        }
        if rule.is_none() {
            let on = self.caches.lock().unwrap().trackers_on.get(3.0, || {
                self.privacy().get("block_trackers").and_then(Value::as_bool).unwrap_or(false)
            });
            if on && self.trackers.contains(host) {
                let mut decision = Decision::tracker();
                decision.reason = self.tr("Это адрес рекламы или слежки. Яйцегейт его закрыл.".into(), "This is an ad or tracking address. Yaytsegate closed it.".into());
                return decision;
            }
        }
        let Some(rule) = rule else {
            let upstream = self.upstream();
            if upstream.is_some() {
                return Decision::vpn(None);
            }
            if no_direct(&file(&self.data, "strict.json")) {
                return Decision::block(self.tr("VPN не работает, а kill switch закрывает интернет без него. Запустите VPN.".into(),
                                               "The VPN is down, and the kill switch closes the internet without it. Start the VPN.".into()), None);
            }
            return Decision::direct();
        };
        let id = Some(rule.id.clone());
        if rule.direct() {
            return Decision::direct_rule(id);
        }
        if let Some(port) = self.tunnel_for(&rule) {
            self.follow_zone(&rule, &name, pid, Some(port), true);
            return Decision::via(port, id);
        }
        if let Some(server) = self.profile(&rule).filter(|server| self.server_dead(server)) {
            // Its own server is down: never through another one, and never in silence.
            let english = english(&self.data);
            let (title, text) = if english {
                ("The server doesn't answer".to_string(),
                 format!("“{}” is set to a server that does not answer now. Choose another server in its card.", rule.name))
            } else {
                ("Сервер не отвечает".to_string(),
                 format!("Для «{}» выбран сервер, который сейчас не работает. Выберите другой в карточке.", rule.name))
            };
            self.tell(&format!("dead:{}:{server}", rule.id), Duration::from_secs(600), &title, &text);
            return Decision::block(text, id);
        }
        let upstream = self.upstream();
        if upstream.is_none() {
            return Decision::block(self.tr(
                format!("«{}» открывается только через VPN, а он не работает. Запустите VPN.", rule.name),
                format!("“{}” opens only through the VPN, and it's down. Start the VPN.", rule.name)), Some(rule.id.clone()));
        }
        self.follow_zone(&rule, &name, pid, upstream, false);
        self.decide_rule(&rule)
    }
}

/// zone_browser.controlled: the pid or one of its 4 nearest parents is a zoned browser.
pub fn zoned(data: &Path, pid: u32) -> bool {
    let registry = file(data, "zone-browsers.json");
    let Some(map) = registry.as_object() else { return false };
    if map.is_empty() {
        return false;
    }
    let processes = crate::procs::list();
    let parents: HashMap<u32, u32> = processes.iter().map(|p| (p.pid, p.parent)).collect();
    let browsers: HashSet<u32> = map.keys().filter_map(|key| key.parse().ok())
        .filter(|pid| parents.contains_key(pid)).collect();
    let mut current = pid;
    for _ in 0..5 {
        if browsers.contains(&current) {
            return true;
        }
        match parents.get(&current) {
            Some(&parent) if parent != 0 && parent != current => current = parent,
            _ => return false,
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::Action;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    struct World {
        selected: Arc<Mutex<Option<String>>>,
        switches: Arc<AtomicUsize>,
    }

    fn policy(name: &str, rules: Value, extra: &[(&str, Value)], vpn: bool) -> (Policy, World) {
        let data = std::env::temp_dir().join(format!("ygcore-policy-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data);
        std::fs::create_dir_all(&data).unwrap();
        state::write_json(&data.join(rules::FILE), &rules, false).unwrap();
        for (file, value) in extra {
            state::write_json(&data.join(file), value, false).unwrap();
        }
        let selected = Arc::new(Mutex::new(Some("a".to_string())));
        let switches = Arc::new(AtomicUsize::new(0));
        let (read, write, count) = (selected.clone(), selected.clone(), switches.clone());
        let hooks = Hooks {
            proxy_port: Box::new(move || vpn.then_some(10808)),
            selected: Box::new(move || read.lock().unwrap().clone()),
            port_alive: Box::new(|_| true),
            prepare: Box::new(move |profile| {
                count.fetch_add(1, Ordering::SeqCst);
                *write.lock().unwrap() = Some(profile.unwrap_or("a").to_string());
                Ok(())
            }),
            private_exe: Box::new(|_| Some("C:\\Tor\\firefox.exe".into())),
            running: Box::new(|| ["winws.exe".to_string()].into_iter().collect()),
            zoned: Box::new(|_| false),
            root: Box::new(|| None),
        };
        (Policy::new(data, hooks), World { selected, switches })
    }

    fn rule(id: &str, kind: &str, target: &str, extra: Value) -> Value {
        let mut value = json!({"id": id, "kind": kind, "name": id, "target": target});
        value.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        value
    }

    #[test]
    fn killswitch_beats_direct_and_unknown_clients_are_not_unprotected() {
        let direct = rule("shop", "site", "https://shop.example", json!({"route":"direct"}));
        let held = r"C:\VPN\shop.exe";
        let mode = json!({"kill_firewall":true,"kill_mode":"apps","kill_apps":[{"exe":held}]});
        for live in [true, false] {
            let (p, _) = policy("held-conflict", json!([direct.clone()]), &[("strict.json", mode.clone())], live);
            assert_ne!(p.decide("shop.example", Some(held), None).action, Action::Direct);
            assert_eq!(p.decide("shop.example", None, None).action, Action::Block);
            assert_eq!(p.decide("shop.example", Some(r"C:\Other\shop.exe"), None).action, Action::Direct);
            let all = json!({"kill_firewall":true,"kill_mode":"all"});
            let (p, _) = policy("all-conflict", json!([direct.clone()]), &[("strict.json", all)], live);
            assert_ne!(p.decide("shop.example", Some(held), None).action, Action::Direct);
        }
    }

    #[test]
    fn broken_rules_must_not_look_like_empty_rules() {
        let (p, _) = policy("bad-file", json!([]), &[], false);
        std::fs::write(p.data.join(rules::FILE), b"{").unwrap();
        assert_eq!(p.decide("shop.example", Some(r"C:\Browser.exe"), None).action, Action::Block);
    }

    #[test]
    fn exact_path_and_conflicts() {
        let rules = json!([rule("shop", "site", "https://ozon.ru", json!({"route":"direct"})),
                           rule("app", "app", r"C:\one\discord.exe", json!({}))]);
        let (p, _) = policy("contract-app", rules, &[], true);
        assert_eq!(p.decide("ozon.ru", Some(r"C:\one\discord.exe"), None).action, Action::Block);
        assert_eq!(p.decide("ozon.ru", Some(r"C:\two\discord.exe"), None).action, Action::Direct);
        assert_eq!(p.decide("ozon.ru", None, None).action, Action::Block);
    }

    #[test]
    fn absolute_block_beats_proxy_and_tun() {
        let (p, _) = policy("contract-deny", json!([]), &[("network-blocked.json",json!([r"C:\one\client.exe"]))], true);
        assert_eq!(p.decide("host.test", Some("c:/ONE/client.exe"), None).action, Action::Block);
        assert_eq!(p.decide("host.test", Some("c:/two/client.exe"), None).action, Action::Vpn);
    }

    #[test]
    fn explicit_idn_beats_suffix() {
        let rules = json!([rule("root","site","https://example.org",json!({"route":"direct"})),
                           rule("leaf","site","https://пример.example.org:8443/path",json!({}))]);
        let (p, _) = policy("contract-idn", rules, &[], false);
        assert_eq!(p.decide("XN--E1AFMKFD.example.org.", None, None).action, Action::Block);
    }

    #[test]
    fn immediate_listener_loss_and_stale_hint() {
        let rule = rule("r","site","https://host.test",json!({}));
        let (mut p, _) = policy("loss",json!([rule.clone()]),&[],true);
        assert_eq!(p.decide("host.test",None,None).action, Action::Vpn);
        p.hooks.port_alive = Box::new(|_| false);
        assert_eq!(p.decide("host.test",None,None).action, Action::Block);
        let (p, _) = policy("stale",json!([rule]),&[("strict.json",json!({"upstream":9000}))],false);
        assert_eq!(p.decide("host.test",None,None).action, Action::Block);
    }

    #[test]
    fn assets_are_exact_and_explicit_hosts_win() {
        let store = rule("shop","site","https://www.ozon.ru:443/cart?q=x",json!({"route":"direct"}));
        let leaf = rule("leaf","site","https://ir.ozone.ru",json!({}));
        let chat = rule("chat","site","https://chatgpt.com",json!({}));
        let (p, _) = policy("assets",json!([store,chat]),&[],true);
        for h in ["ozon.ru","cdn.ozone.ru","IR.OZONE.RU.","cdn1.ozone.ru"] {
            assert_eq!(p.decide(h,None,None).action,Action::Direct,"{h}");
        }
        for h in ["chatgpt.com","x.ir.ozone.ru","cdn.ozone.ru.example","ozone.ru","not-ozon.ru"] {
            assert_eq!(p.decide(h,None,None).action,Action::Vpn,"{h}");
        }
        for list in [json!([store,leaf]), json!([leaf,store])] {
            state::write_json(&p.data.join(rules::FILE), &list, false).unwrap();
            assert_eq!(p.decide("ir.ozone.ru",None,None).action,Action::Vpn);
        }
    }

    #[test]
    fn plain_traffic_follows_the_vpn_or_kill_switch() {
        let (on, _) = policy("plain-on", json!([]), &[], true);
        assert_eq!(on.decide("example.com", None, None).action, Action::Vpn);
        let (off, _) = policy("plain-off", json!([]), &[], false);
        assert_eq!(off.decide("example.com", None, None).action, Action::Direct);
        let (killed, _) = policy("plain-kill", json!([]), &[("strict.json", json!({"kill_all": true}))], false);
        assert_eq!(killed.decide("example.com", None, None).action, Action::Block);
        let (all, _) = policy("kill-all", json!([]), &[("strict.json", json!({"kill_firewall": true, "kill_mode": "all"}))], false);
        assert_eq!(all.decide("example.com", None, None).action, Action::Block);
        let chosen = json!({"kill_firewall": true, "kill_mode": "apps", "kill_apps": [{"name": "Steam", "exe": "C:\\Steam\\steam.exe"}]});
        let (some, _) = policy("kill-apps", json!([]), &[("strict.json", chosen.clone())], false);
        assert_eq!(some.decide("example.com", Some("c:\\steam\\Steam.exe"), None).action, Action::Block);
        assert_eq!(some.decide("example.com", Some("C:\\x\\other.exe"), None).action, Action::Direct);
        let (up, _) = policy("kill-apps-up", json!([]), &[("strict.json", chosen)], true);
        assert_eq!(up.decide("example.com", Some("C:\\Steam\\steam.exe"), None).action, Action::Vpn);
    }

    #[test]
    fn a_rule_never_switches_the_shared_server_and_never_goes_direct() {
        let rules = json!([rule("yt", "site", "https://youtube.com", json!({"profile": "b"})),
                           rule("mail", "site", "https://mail.example", json!({"profile": "a"}))]);
        let (policy, world) = policy("noswitch", rules, &[], true);
        let decision = policy.decide("i.ytimg.com", Some("C:\\app\\chrome.exe"), None);
        assert_eq!(decision.action, Action::Block, "server b can't run on its own here: held, not direct");
        assert_eq!(decision.rule.as_deref(), Some("yt"));
        assert_eq!(world.selected.lock().unwrap().as_deref(), Some("a"), "v2rayN stays on its server");
        // a parallel connection of another rule keeps working on the shared server
        assert_eq!(policy.decide("mail.example", None, None).action, Action::Vpn);
        assert_eq!(world.switches.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn direct_rule_skips_the_vpn_even_when_it_is_off() {
        let rules = json!([rule("bank", "site", "https://bank.example", json!({"route": "direct"}))]);
        let (policy, world) = policy("direct", rules, &[], false);
        let decision = policy.decide("bank.example", Some(r"C:\x\chrome.exe"), None);
        assert_eq!(decision.action, Action::Direct);
        assert_eq!(decision.rule.as_deref(), Some("bank"));
        assert_eq!(world.switches.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_dead_server_never_opens_the_site_and_a_kept_one_is_replaced() {
        let rules = json!([rule("gh", "site", "https://github.com", json!({"profile": "dead1"})),
                           rule("gm", "site", "https://gmail.com", json!({"keep_server": true}))]);
        let approved = json!({"approved": [["a", "A"], ["dead2", "D"]]});
        let (mut policy, world) = policy("dead", rules, &[("automatic.json", approved),
                                                          ("sticky-servers.json", json!({"gm": "dead2"}))], true);
        policy.hooks.root = Box::new(|| Some(PathBuf::from("C:\\v2rayN")));
        policy.tunnels = Some(crate::tunnels::tests::with_dead());
        let decision = policy.decide("github.com", None, None);
        assert_eq!(decision.action, Action::Block);
        assert!(decision.reason.contains("не работает"), "{}", decision.reason);
        assert_eq!(world.switches.load(Ordering::SeqCst), 0, "v2rayN is not switched to a dead server");
        assert_eq!(policy.decide("gmail.com", None, None).action, Action::Vpn);
        let pinned = state::read_json(&policy.data.join("sticky-servers.json")).unwrap();
        assert_eq!(pinned["gm"], "a", "the dead kept server gave way to the working one");
        policy.tunnels.as_ref().unwrap().stop();
    }

    #[test]
    fn a_site_rule_cannot_silently_override_direct_app() {
        let rules = json!([rule("gh", "site", "https://github.com", json!({})),
                           rule("tg", "app", r"C:\Apps\Telegram.exe", json!({"route": "direct"}))]);
        let (policy, _) = policy("anyapp", rules, &[], true);
        assert_eq!(policy.decide("github.com", Some(r"C:\Apps\Telegram.exe"), None).action, Action::Block);
        let decision = policy.decide("github.com", Some(r"C:\Edge\msedgewebview2.exe"), None);
        assert_eq!(decision.action, Action::Vpn);
        assert_eq!(decision.rule.as_deref(), Some("gh"));
        assert_eq!(policy.decide("telegram.org", Some(r"C:\Apps\Telegram.exe"), None).action, Action::Direct);
    }

    #[test]
    fn rule_without_vpn_is_blocked() {
        let rules = json!([rule("yt", "site", "https://youtube.com", json!({}))]);
        let (policy, _) = policy("novpn", rules, &[], false);
        assert_eq!(policy.decide("youtube.com", None, None).action, Action::Block);
    }

    #[test]
    fn keep_server_remembers_first() {
        let rules = json!([rule("gm", "site", "https://gmail.com", json!({"keep_server": true}))]);
        let approved = json!({"approved": [["a", "A"], ["b", "B"]]});
        let (policy, world) = policy("keep", rules, &[("automatic.json", approved)], true);
        assert_eq!(policy.decide("gmail.com", None, None).action, Action::Vpn);
        let pinned = state::read_json(&policy.data.join("sticky-servers.json")).unwrap();
        assert_eq!(pinned["gm"], "a");
        *world.selected.lock().unwrap() = Some("b".into());
        assert_eq!(policy.decide("gmail.com", None, None).action, Action::Block,
                   "its kept server is not the shared one now: held, never direct");
        assert_eq!(world.selected.lock().unwrap().as_deref(), Some("b"), "v2rayN is not switched back");
        assert_eq!(world.switches.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn neighbours_trackers_and_private() {
        let rules = json!([rule("p", "site", "https://secret.org", json!({"private_only": true})),
                           rule("d", "app", "C:\\D\\discord.exe", json!({}))]);
        let privacy = json!({"block_trackers": true, "private_browser": "Tor Browser"});
        let (policy, _) = policy("mixed", rules, &[("privacy.json", privacy)], true);
        assert_eq!(policy.decide("discord.com", Some("C:\\D\\Discord.exe"), None).action, Action::Vpn);
        assert!(policy.decide("mc.yandex.ru", Some("C:\\x\\chrome.exe"), None).tracker);
        let refused = policy.decide("secret.org", Some("C:\\x\\chrome.exe"), None);
        assert_eq!(refused.action, Action::Block);
        assert_eq!(policy.decide("secret.org", Some("C:\\Tor\\firefox.exe"), None).action, Action::Vpn);
    }

    #[test]
    fn site_with_its_own_browser_refuses_others_without_opening_anything() {
        let rules = json!([rule("gh", "site", "https://github.com", json!({"browser": r"C:\Apps\Opera\launcher.exe"}))]);
        let (policy, _) = policy("own-browser", rules, &[], true);
        assert_eq!(policy.decide("github.com", Some(r"C:\x\chrome.exe"), None).action, Action::Block);
        assert_eq!(policy.decide("github.com", Some(r"C:\x\chrome.exe"), None).action, Action::Block);
        for _ in 0..50 {
            assert_eq!(policy.decide("github.com", Some(r"C:\x\chrome.exe"), None).action, Action::Block);
        }
        assert!(!policy.notice_times.lock().unwrap().contains_key("gh"));
        assert_eq!(policy.decide("github.com", Some(r"C:\Apps\Opera\113.0\opera.exe"), None).action, Action::Vpn);
        assert_eq!(policy.decide("github.com", Some(r"C:\Tools\curl.exe"), None).action, Action::Vpn);
    }

    #[test]
    fn downloaded_tracker_list() {
        let (policy, _) = policy("list", json!([]), &[], true);
        std::fs::create_dir_all(policy.data.join("lists")).unwrap();
        std::fs::write(policy.data.join("lists").join("trackers.txt"), "zzz.example\nads.example.net\n").unwrap();
        assert!(policy.trackers.contains("x.ads.example.net"));
        assert!(!policy.trackers.contains("example.net"));
    }
}
