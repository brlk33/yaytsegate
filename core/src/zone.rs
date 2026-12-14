//! The VPN country's time zone without questions: while rule sites (in a browser) or apps with
//! "the VPN country's zone" are in use and the clock differs from the VPN exit, Windows' clock follows
//! the VPN country. One quiet balloon per zone; the user's own zone comes back when nothing needs it.
//!
//! The work is done by the old exe (`--core-task clock-match <port>` / `clock-restore`).
use crate::tray::{Click, Shared};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Sites keep the VPN zone this long after their last connection.
pub const SITE_HOLD: Duration = Duration::from_secs(15 * 60);
/// A rule site waits at most this long for the clock to follow the VPN.
pub const SITE_WAIT: Duration = Duration::from_secs(8);
const RETRY: Duration = Duration::from_secs(60);
/// A rule's own server (tunnels.rs) has its exit country checked again after this long.
const RECHECK: Duration = Duration::from_secs(30 * 60);

#[derive(Default)]
struct State {
    /// The leak check found the clock off the VPN country (its IANA zone).
    risk: Option<String>,
    /// The zone we switched Windows to (None: the user's own zone).
    matched: Option<String>,
    busy: bool,
    tried: Option<Instant>,
    site_at: Option<Instant>,
    told: HashSet<String>,
    /// Own servers' ports whose exit zone was checked, and when.
    checked: HashMap<u16, Instant>,
}

type Ask = dyn Fn(&[&str]) -> String + Send + Sync;

pub struct Zone {
    shared: Arc<(Mutex<State>, Condvar)>,
    data: PathBuf,
    pub tray: Mutex<Option<Arc<Shared>>>,
    ask: Arc<Ask>,
}

impl Zone {
    pub fn new(data: PathBuf) -> Self {
        let ask: Arc<Ask> = Arc::new(|args: &[&str]| {
            let mut all = vec!["--core-task"];
            all.extend_from_slice(args);
            crate::live::ask_old(&all, Duration::from_secs(60)).unwrap_or_default()
        });
        Self::with(data, ask)
    }

    pub fn with(data: PathBuf, ask: Arc<Ask>) -> Self {
        Self { shared: Arc::default(), data, tray: Mutex::new(None), ask }
    }

    /// From the leak check: the VPN country's zone when the clock is off it, else None.
    pub fn set_risk(&self, zone: Option<String>) {
        self.shared.0.lock().unwrap().risk = zone;
    }

    pub fn risk(&self) -> Option<String> {
        self.shared.0.lock().unwrap().risk.clone()
    }

    pub fn matched(&self) -> Option<String> {
        self.shared.0.lock().unwrap().matched.clone()
    }

    /// A rule site in a browser connects through `port`: follow the VPN zone first (waiting a few
    /// seconds) when needed. `own`: the rule's own server in our xray, whose exit the background leak
    /// check does not see, so it is checked here (the first time the site waits, later in the background).
    pub fn site(&self, port: Option<u16>, own: bool) {
        let (lock, ready) = &*self.shared;
        let mut state = lock.lock().unwrap();
        state.site_at = Some(Instant::now());
        if !state.busy {
            let Some(port) = port else { return };
            let wait = if own {
                let last = state.checked.get(&port).copied();
                if last.is_some_and(|at| at.elapsed() < RECHECK) {
                    return;
                }
                state.checked.insert(port, Instant::now());
                last.is_none()
            } else {
                if state.risk.is_none() || state.tried.is_some_and(|at| at.elapsed() < RETRY) {
                    return;
                }
                true
            };
            self.start(&mut state, vec!["clock-match".into(), port.to_string()], "");
            if !wait {
                return;
            }
        }
        let _ = ready.wait_timeout_while(state, SITE_WAIT, |state| state.busy);
    }

    /// From the background loop: names of running apps with "the VPN country's zone".
    pub fn tick(&self, apps: &[String], port: Option<u16>) {
        let mut state = self.shared.0.lock().unwrap();
        if state.busy {
            return;
        }
        let sites = state.site_at.is_some_and(|at| at.elapsed() < SITE_HOLD);
        if !apps.is_empty() && (state.matched.is_none() || state.risk.is_some()) {
            if state.tried.is_some_and(|at| at.elapsed() < RETRY) {
                return;
            }
            if let Some(port) = port {
                self.start(&mut state, vec!["clock-match".into(), port.to_string()], &apps.join(", "));
            }
        } else if apps.is_empty() && !sites && state.matched.is_some() {
            self.start(&mut state, vec!["clock-restore".into()], "");
        }
    }

    fn start(&self, state: &mut State, job: Vec<String>, names: &str) {
        state.busy = true;
        state.tried = Some(Instant::now());
        let (shared, ask, data, names) = (self.shared.clone(), self.ask.clone(), self.data.clone(), names.to_string());
        let tray = self.tray.lock().unwrap().clone();
        std::thread::spawn(move || {
            let args: Vec<&str> = job.iter().map(String::as_str).collect();
            let answer = ask(&args);
            let (lock, ready) = &*shared;
            let mut state = lock.lock().unwrap();
            state.busy = false;
            if let Some(found) = answer.strip_prefix("matched ") {
                let (iana, country) = found.split_once('|').unwrap_or((found, ""));
                state.matched = Some(iana.to_string());
                state.risk = None;
                if state.told.insert(iana.to_string()) {
                    if let Some(tray) = &tray {
                        let (title, text) = told(crate::policy::english(&data), iana, country, &names);
                        tray.balloon(&title, &text, Click::Nothing);
                    }
                }
            } else if let Some(zone) = answer.strip_prefix("same ") {
                state.risk = None;
                if state.matched.is_none() && !zone.is_empty() && answer_is_ours(&data) {
                    state.matched = Some(zone.to_string());
                }
            } else if job[0] == "clock-restore" {
                state.matched = None;
            }
            ready.notify_all();
        });
    }
}

/// The old exe keeps the user's own zone in privacy.json "zone_backup" while it is changed.
fn answer_is_ours(data: &std::path::Path) -> bool {
    crate::state::read_json(&data.join("privacy.json")).ok()
        .and_then(|value| value.get("zone_backup").and_then(|v| v.as_str()).map(|v| !v.is_empty()))
        .unwrap_or(false)
}

fn told(english: bool, iana: &str, country: &str, names: &str) -> (String, String) {
    let place = if country.is_empty() { iana.to_string() } else { format!("{country}, {iana}") };
    if english {
        let what = if names.is_empty() { "sites through the VPN".to_string() } else { names.to_string() };
        ("Time zone follows the VPN".into(),
         format!("Windows uses the VPN country's time ({place}) for {what}. Your own time is in the “Моё время” clock."))
    } else {
        let what = if names.is_empty() { "сайтов через VPN".to_string() } else { names.to_string() };
        ("Пояс как у VPN".into(),
         format!("Часы Windows идут по времени страны VPN ({place}) для {what}. Твоё время — в часах «Моё время»."))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn zone(answer: &'static str) -> (Zone, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        let data = std::env::temp_dir().join(format!("ygcore-zone-{}", std::process::id()));
        let ask: Arc<Ask> = Arc::new(move |args: &[&str]| {
            counter.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(50));
            if args[0] == "clock-restore" { "restored Europe/Moscow".into() } else { answer.into() }
        });
        (Zone::with(data, ask), calls)
    }

    #[test]
    fn site_waits_for_the_match_and_does_not_ask_twice() {
        let (zone, calls) = zone("matched Europe/Helsinki|FI");
        zone.site(Some(10808), false);
        assert_eq!(calls.load(Ordering::SeqCst), 0, "no risk: nothing to do");
        zone.set_risk(Some("Europe/Helsinki".into()));
        zone.site(Some(10808), false);
        assert_eq!(zone.matched().as_deref(), Some("Europe/Helsinki"));
        assert!(zone.risk().is_none());
        zone.site(Some(10808), false);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        zone.site(Some(20000), true);
        zone.site(Some(20000), true);
        assert_eq!(calls.load(Ordering::SeqCst), 2, "an own server is checked once");
    }

    #[test]
    fn restores_only_when_nothing_needs_the_zone() {
        let (zone, calls) = zone("matched Europe/Helsinki|FI");
        zone.tick(&["Telegram".into()], Some(10808));
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(zone.matched().as_deref(), Some("Europe/Helsinki"));
        zone.shared.0.lock().unwrap().site_at = Some(Instant::now());
        zone.tick(&[], Some(10808));
        std::thread::sleep(Duration::from_millis(200));
        assert!(zone.matched().is_some(), "a site was used a moment ago");
        zone.shared.0.lock().unwrap().site_at = None;
        zone.tick(&[], Some(10808));
        std::thread::sleep(Duration::from_millis(200));
        assert!(zone.matched().is_none());
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }
}
