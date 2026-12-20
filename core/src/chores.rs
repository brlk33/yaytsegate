//! Background chores of the old tray, handed to the old exe (`--core-task`) on a timetable:
//! starting the VPN at logon, lists, cleanup, forgetting old browser policies, updates, the leak-risk
//! check through the VPN (its answer goes to zone.rs), the
//! background privacy audit (`privacy-watch`, the job itself follows the user's interval) and the kill switch's
//! adapter watch (killswitch.rs), and the watch over v2rayN's start with Windows, TUN and server (`vpn-watch`).
use crate::live::ask_old;
use crate::policy::Policy;
use crate::tray::{Click, Shared};
use serde_json::Value;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[link(name = "kernel32")]
extern "system" {
    fn GetTickCount64() -> u64;
}

fn booting() -> bool {
    (unsafe { GetTickCount64() }) < 600_000
}

struct Job {
    name: &'static str,
    next: Instant,
    every: Option<Duration>,
    limit: Duration,
    busy: Arc<AtomicBool>,
}

impl Job {
    fn new(name: &'static str, first: u64, every: Option<u64>, limit: u64) -> Self {
        Self { name, next: Instant::now() + Duration::from_secs(first), every: every.map(Duration::from_secs),
               limit: Duration::from_secs(limit), busy: Arc::default() }
    }
}

fn strict_watching(data: &Path) -> bool {
    let read = |name: &str| crate::state::read_json(&data.join(name)).unwrap_or(Value::Null);
    read("strict.json").get("enabled").and_then(Value::as_bool) == Some(true)
        && read("privacy.json").get("warn_risks").and_then(Value::as_bool) != Some(false)
}

/// Runs forever on its own thread.
pub fn run(data: std::path::PathBuf, policy: Arc<Policy>, tray: Arc<Shared>) {
    let boot = booting();
    let pick = |normal: u64, at_boot: u64| if boot { at_boot } else { normal };
    let mut jobs = vec![
        Job::new("start-vpn", 0, None, 180),
        Job::new("forget-old", pick(20, 240), None, 120),
        Job::new("lists", pick(90, 300), Some(6 * 3600), 300),
        Job::new("cleanup", 60, Some(300), 600),
        // v2rayN set up by «Настроить»: TUN after logon, the same server as before, the last server answers.
        Job::new("vpn-watch", 40, Some(60), 90),
        Job::new("update", pick(30, 180), Some(1800), 600),
        // Most calls only record that background checks are alive; it audits when the user's interval is due.
        Job::new("privacy-watch", pick(600, 900), Some(1800), 300),
    ];
    // YG_SKIP_CHORES=a,b leaves jobs out (tests on a machine whose registry must stay as it is).
    let skip = std::env::var("YG_SKIP_CHORES").unwrap_or_default();
    jobs.retain(|job| !skip.split(',').any(|name| name.trim() == job.name));
    if !skip.split(',').any(|name| name.trim() == "package-watch") {
        let folder = data.clone();
        std::thread::spawn(move || crate::packages::watch(&folder));
    }
    let mut risk_next = Instant::now() + Duration::from_secs(pick(3, 120));
    let risk_busy = Arc::new(AtomicBool::new(false));
    let mut adapters_next = Instant::now();
    let mut adapters = None;
    let mut checked_at = std::time::SystemTime::now();
    let refreshing = Arc::new(AtomicBool::new(false));
    loop {
        // App-only blocks also depend on physical adapters. Recheck after a clock gap (sleep).
        if Instant::now() >= adapters_next && !refreshing.load(Ordering::Acquire) {
            adapters_next = Instant::now() + Duration::from_secs(3);
            if crate::killswitch::active(&data) || crate::killswitch::watch_apps(&data) {
                if let Some(now) = crate::killswitch::adapter_state() {
                    let elapsed = checked_at.elapsed().unwrap_or(Duration::MAX);
                    if crate::killswitch::needs_refresh(adapters.as_ref(), &now, elapsed) {
                        refreshing.store(true, Ordering::Release);
                        let busy = refreshing.clone();
                        std::thread::spawn(move || {
                            crate::killswitch::run_helper();
                            busy.store(false, Ordering::Release);
                        });
                        checked_at = std::time::SystemTime::now();
                    }
                    adapters = Some(now);
                }
            } else {
                adapters = None;
            }
        }
        for job in &mut jobs {
            if Instant::now() < job.next || job.busy.load(Ordering::Relaxed) {
                continue;
            }
            job.next = Instant::now() + job.every.unwrap_or(Duration::from_secs(u64::MAX / 4));
            job.busy.store(true, Ordering::Relaxed);
            let (name, limit, busy, tray) = (job.name, job.limit, job.busy.clone(), tray.clone());
            std::thread::spawn(move || {
                let result = ask_old(&["--core-task", name], limit);
                if name == "update" {
                    if let Ok(text) = &result {
                        if let Some(version) = text.strip_prefix("installing ") {
                            let english = crate::policy::english(&tray.data);
                            let message = if english { format!("Updating to {version}…") } else { format!("Обновляюсь до версии {version}…") };
                            tray.balloon("Яйцегейт", &message, Click::Nothing);
                        } else if let Some(version) = text.strip_prefix("available ") {
                            *tray.update.lock().unwrap() = Some(version.to_string());
                        }
                    }
                }
                busy.store(false, Ordering::Relaxed);
            });
        }
        // The leak-risk check through the VPN, every 5 minutes while strict mode watches for risks.
        if Instant::now() >= risk_next && !risk_busy.load(Ordering::Relaxed) {
            risk_next = Instant::now() + Duration::from_secs(20);
            if strict_watching(&data) {
                if let Some(port) = crate::gate::Decider::upstream(&*policy) {
                    risk_next = Instant::now() + Duration::from_secs(300);
                    risk_busy.store(true, Ordering::Relaxed);
                    let (policy, busy) = (policy.clone(), risk_busy.clone());
                    std::thread::spawn(move || {
                        if let Ok(text) = ask_old(&["--core-task", "risk-check", &port.to_string()], Duration::from_secs(60)) {
                            if let Ok(found) = serde_json::from_str::<Value>(&text) {
                                let risk = found.get("risk").and_then(Value::as_str).unwrap_or("");
                                let zone = found.get("zone").and_then(Value::as_str).unwrap_or("");
                                policy.zone.set_risk((!risk.is_empty() && !zone.is_empty()).then(|| zone.to_string()));
                            }
                        }
                        busy.store(false, Ordering::Relaxed);
                    });
                }
            }
        }
        // Balloons the old exe asks for (tray-notices.json): the newest one is shown.
        let notices = data.join("tray-notices.json");
        if notices.exists() {
            let items = crate::state::read_json(&notices).unwrap_or(Value::Null);
            let _ = std::fs::remove_file(&notices);
            if let Some(item) = items.as_array().and_then(|items| items.last()) {
                tray.balloon(item["title"].as_str().unwrap_or("Яйцегейт"), item["text"].as_str().unwrap_or(""), Click::Nothing);
            }
        }
        std::thread::sleep(Duration::from_millis(1500));
    }
}
