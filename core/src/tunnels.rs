//! Rules with their own server go through our own xray (one local HTTP port per server), so several
//! servers work at once and v2rayN is never switched. The config comes from the old exe
//! (`--core-task tunnel-config <v2rayN folder> <{"server": port}>`, xray_config.py); xray.exe is v2rayN's own.
//! xray runs in a job object: it ends together with the core.
use std::collections::{BTreeSet, HashMap};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// No rule used the tunnels this long: xray stops (it is started again on the next rule connection).
pub const IDLE: Duration = Duration::from_secs(15 * 60);
const RETRY: Duration = Duration::from_secs(15);
/// A server that did not answer is tried again after this long; a working one is checked again after LIVE.
const DEAD_AGAIN: Duration = Duration::from_secs(60);
const LIVE: Duration = Duration::from_secs(5 * 60);

pub enum Route {
    /// Connect through this local port.
    Port(u16),
    /// This server can't be run here (custom config, other core): use v2rayN as before.
    Unsupported,
    /// It should work but does not right now.
    Down(String),
}

type Ask = dyn Fn(&[&str]) -> Result<String, String> + Send + Sync;
type Start = dyn Fn(&str, &str) -> std::io::Result<Child> + Send + Sync;
/// Whether a server really reaches the internet through its local port.
type Probe = dyn Fn(u16) -> bool + Send + Sync;
/// server -> (checked at, works, being checked now)
type Health = Arc<Mutex<HashMap<String, (Instant, bool, bool)>>>;

#[derive(Default)]
struct Inner {
    root: Option<PathBuf>,
    ports: HashMap<String, u16>,
    running: BTreeSet<String>,
    skipped: HashMap<String, String>,
    child: Option<Child>,
    failed: Option<(Instant, String)>,
    used: Option<Instant>,
    /// v2rayN's server list as it was when xray started, and when that was last compared.
    stamp: Option<std::time::SystemTime>,
    looked: Option<Instant>,
}

/// When v2rayN's server list (guiNDB.db and its journal) last changed.
fn list_stamp(root: &std::path::Path) -> Option<std::time::SystemTime> {
    let folder = crate::v2rayn::binding(root)?.0;
    ["guiNDB.db", "guiNDB.db-wal"].iter()
        .filter_map(|name| std::fs::metadata(folder.join(name)).and_then(|meta| meta.modified()).ok())
        .max()
}

pub struct Tunnels {
    inner: Mutex<Inner>,
    ask: Arc<Ask>,
    start: Arc<Start>,
    probe: Arc<Probe>,
    health: Health,
    job: isize,
}

/// One small request through the server: most of v2rayN's servers in a subscription can be dead, and a
/// rule must not sit on a dead one in silence.
pub fn probe(port: u16) -> bool {
    use std::io::{Read, Write};
    for host in ["www.gstatic.com", "cp.cloudflare.com"] {
        let address = SocketAddr::from(([127, 0, 0, 1], port));
        let Ok(mut stream) = TcpStream::connect_timeout(&address, Duration::from_secs(1)) else { return false };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
        let request = format!("GET http://{host}/generate_204 HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        if stream.write_all(request.as_bytes()).is_err() {
            continue;
        }
        let mut head = [0u8; 16];
        if let Ok(count) = stream.read(&mut head) {
            let line = String::from_utf8_lossy(&head[..count]);
            if line.starts_with("HTTP/1.") && matches!(line.get(9..10), Some("2") | Some("3")) {
                return true;
            }
        }
    }
    false
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateJobObjectW(attributes: isize, name: *const u16) -> isize;
    fn SetInformationJobObject(job: isize, class: i32, info: *const u8, length: u32) -> i32;
    fn AssignProcessToJobObject(job: isize, process: isize) -> i32;
}

fn kill_on_close_job() -> isize {
    unsafe {
        let job = CreateJobObjectW(0, std::ptr::null());
        if job != 0 {
            // JOBOBJECT_EXTENDED_LIMIT_INFORMATION (144 bytes on x64); LimitFlags at offset 16.
            let mut info = [0u8; 144];
            info[16..20].copy_from_slice(&0x2000u32.to_le_bytes()); // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            SetInformationJobObject(job, 9, info.as_ptr(), info.len() as u32);
        }
        job
    }
}

fn free_port() -> Option<u16> {
    TcpListener::bind("127.0.0.1:0").ok()?.local_addr().ok().map(|address| address.port())
}

pub fn alive(port: u16) -> bool {
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&address, Duration::from_millis(300)).is_ok()
}

impl Tunnels {
    pub fn new() -> Self {
        let ask: Arc<Ask> = Arc::new(|args: &[&str]| {
            let mut all = vec!["--core-task"];
            all.extend_from_slice(args);
            crate::live::ask_old(&all, Duration::from_secs(60))
        });
        let start: Arc<Start> = Arc::new(|xray: &str, config: &str| {
            use std::os::windows::process::CommandExt;
            let folder = std::path::Path::new(xray).parent().map(PathBuf::from).unwrap_or_default();
            Command::new(xray).args(["run", "-c", config]).current_dir(folder)
                .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
                .creation_flags(0x0800_0000).spawn()
        });
        Self::with(ask, start, Arc::new(probe))
    }

    pub fn with(ask: Arc<Ask>, start: Arc<Start>, probe: Arc<Probe>) -> Self {
        Self { inner: Mutex::default(), ask, start, probe, health: Health::default(), job: kill_on_close_job() }
    }

    /// The server was checked and does not reach the internet (None: not known yet).
    pub fn dead(&self, server: &str) -> bool {
        self.health.lock().unwrap().get(server).is_some_and(|(_, works, _)| !works)
    }

    /// Check these servers now, all at once (after xray starts: the first connection knows the answer).
    fn check_now(&self, servers: Vec<(String, u16)>) {
        let probe = self.probe.clone();
        let results: Vec<(String, bool)> = std::thread::scope(|scope| {
            let handles: Vec<_> = servers.into_iter().map(|(server, port)| {
                let probe = probe.clone();
                scope.spawn(move || (server, probe(port)))
            }).collect();
            handles.into_iter().filter_map(|handle| handle.join().ok()).collect()
        });
        let mut health = self.health.lock().unwrap();
        for (server, works) in results {
            health.insert(server, (Instant::now(), works, false));
        }
    }

    /// Check one server again in the background when its answer is old.
    fn check_later(&self, server: &str, port: u16) {
        let mut health = self.health.lock().unwrap();
        let due = match health.get(server) {
            None => true,
            Some(&(_, _, true)) => false,
            Some(&(at, works, _)) => at.elapsed() > if works { LIVE } else { DEAD_AGAIN },
        };
        if !due {
            return;
        }
        let previous = health.get(server).map(|&(at, works, _)| (at, works)).unwrap_or((Instant::now(), true));
        health.insert(server.to_string(), (previous.0, previous.1, true));
        let (probe, shared, server) = (self.probe.clone(), self.health.clone(), server.to_string());
        std::thread::spawn(move || {
            let works = probe(port);
            shared.lock().unwrap().insert(server, (Instant::now(), works, false));
        });
    }

    /// The local port for this v2rayN server. `root` is v2rayN's folder; `wanted` are all servers rules
    /// use (started together, so a new rule rarely restarts xray).
    pub fn port_for(&self, server: &str, root: Option<PathBuf>, wanted: impl FnOnce() -> BTreeSet<String>) -> Route {
        let mut inner = self.inner.lock().unwrap();
        if inner.root != root {
            self.stop_locked(&mut inner);
            *inner = Inner { root: root.clone(), ..Default::default() };
            self.health.lock().unwrap().clear();
        }
        inner.used = Some(Instant::now());
        // A subscription update can change a server under the same id: start xray again with fresh settings.
        let mut changed = false;
        if let Some(root) = &root {
            if inner.looked.is_none_or(|at| at.elapsed() > Duration::from_secs(5)) {
                inner.looked = Some(Instant::now());
                let stamp = list_stamp(root);
                if inner.child.is_some() && stamp != inner.stamp {
                    self.stop_locked(&mut inner);
                    self.health.lock().unwrap().clear();
                    changed = true;
                    inner.skipped.clear();
                    inner.failed = None;
                }
            }
        }
        if inner.skipped.contains_key(server) {
            return Route::Unsupported;
        }
        let up = inner.child.as_mut().is_some_and(|child| matches!(child.try_wait(), Ok(None)));
        if up && !changed && inner.running.contains(server) {
            let port = inner.ports[server];
            if alive(port) {
                self.check_later(server, port);
                if self.dead(server) {
                    return Route::Down("server does not answer".into());
                }
                return Route::Port(port);
            }
        }
        if let Some((at, error)) = &inner.failed {
            if at.elapsed() < RETRY {
                return Route::Down(error.clone());
            }
        }
        let Some(root) = root else { return Route::Unsupported };
        let mut servers = wanted();
        servers.insert(server.to_string());
        servers.extend(inner.running.iter().cloned());
        servers.retain(|item| !inner.skipped.contains_key(item));
        match self.launch(&mut inner, &root, servers) {
            Ok(()) => {}
            Err(error) => {
                self.stop_locked(&mut inner);
                self.health.lock().unwrap().clear();
                inner.failed = Some((Instant::now(), error.clone()));
                return if inner.skipped.contains_key(server) { Route::Unsupported } else { Route::Down(error) };
            }
        }
        if inner.skipped.contains_key(server) {
            return Route::Unsupported;
        }
        match inner.ports.get(server) {
            Some(&port) if inner.running.contains(server) => {
                let unknown: Vec<(String, u16)> = {
                    let health = self.health.lock().unwrap();
                    inner.running.iter().filter(|item| !health.contains_key(*item))
                        .filter_map(|item| inner.ports.get(item).map(|&port| (item.clone(), port))).collect()
                };
                if !unknown.is_empty() {
                    self.check_now(unknown);
                }
                if self.dead(server) { Route::Down("server does not answer".into()) } else { Route::Port(port) }
            }
            _ => Route::Unsupported,
        }
    }

    fn launch(&self, inner: &mut Inner, root: &std::path::Path, servers: BTreeSet<String>) -> Result<(), String> {
        let mut ports = serde_json::Map::new();
        for server in &servers {
            let port = match inner.ports.get(server) {
                Some(&port) => port,
                None => free_port().ok_or("no free port")?,
            };
            inner.ports.insert(server.clone(), port);
            ports.insert(server.clone(), port.into());
        }
        let text = (self.ask)(&["tunnel-config", &root.display().to_string(), &serde_json::Value::Object(ports).to_string()])?;
        let answer: serde_json::Value = serde_json::from_str(text.trim()).map_err(|error| error.to_string())?;
        if let Some(skipped) = answer.get("skipped").and_then(|value| value.as_object()) {
            for (server, why) in skipped {
                inner.skipped.insert(server.clone(), why.as_str().unwrap_or("").to_string());
            }
        }
        if let Some(error) = answer.get("error").and_then(|value| value.as_str()) {
            return Err(error.to_string());
        }
        let (Some(xray), Some(config)) = (answer["xray"].as_str(), answer["config"].as_str()) else {
            return Err("no config".into());
        };
        let running: BTreeSet<String> = answer["ok"].as_array().into_iter().flatten()
            .filter_map(|item| item.as_str().map(str::to_string)).collect();
        let up = inner.child.as_mut().is_some_and(|child| matches!(child.try_wait(), Ok(None)));
        let stamp = list_stamp(root);
        if up && running == inner.running && stamp == inner.stamp
            && running.iter().all(|server| alive(inner.ports[server])) {
            return Ok(());   // only unsupported servers were added: the running xray stays as it is
        }
        if let Some(mut old) = inner.child.take() {
            let _ = old.kill();
            let _ = old.wait();
        }
        let child = (self.start)(xray, config).map_err(|error| error.to_string())?;
        if self.job != 0 {
            use std::os::windows::io::AsRawHandle;
            unsafe { AssignProcessToJobObject(self.job, child.as_raw_handle() as isize) };
        }
        inner.child = Some(child);
        self.health.lock().unwrap().clear();
        inner.running = running;
        inner.stamp = stamp;
        inner.failed = None;
        let ports: Vec<u16> = inner.running.iter().filter_map(|server| inner.ports.get(server).copied()).collect();
        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline {
            if ports.iter().all(|&port| alive(port)) {
                return Ok(());
            }
            if inner.child.as_mut().is_some_and(|child| !matches!(child.try_wait(), Ok(None))) {
                return Err("xray stopped".into());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Err("xray did not start".into())
    }

    /// From the background loop: stop xray after a long pause in rule traffic.
    pub fn tick(&self) {
        let mut inner = self.inner.lock().unwrap();
        if inner.child.is_some() && inner.used.is_none_or(|at| at.elapsed() > IDLE) {
            self.stop_locked(&mut inner);
        }
    }

    pub fn stop(&self) {
        let mut inner = self.inner.lock().unwrap();
        self.stop_locked(&mut inner);
    }

    fn stop_locked(&self, inner: &mut Inner) {
        if let Some(mut child) = inner.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        inner.running.clear();
    }

    /// Servers whose rules were moved here (for the window's status).
    pub fn running(&self) -> Vec<String> {
        self.inner.lock().unwrap().running.iter().cloned().collect()
    }

    /// Forget "unsupported" answers (after v2rayN's server list changed).
    pub fn forget(&self) {
        self.inner.lock().unwrap().skipped.clear();
    }
}

impl Default for Tunnels {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A stand-in for xray: a listener per port, kept by a sleeping helper process.
    pub fn fake(listeners: Arc<Mutex<Vec<TcpListener>>>, calls: Arc<AtomicUsize>) -> Tunnels {
        let seen = listeners.clone();
        let ask: Arc<Ask> = Arc::new(move |args: &[&str]| {
            calls.fetch_add(1, Ordering::SeqCst);
            let ports: serde_json::Value = serde_json::from_str(args[2]).unwrap();
            let mut ok = Vec::new();
            for (server, port) in ports.as_object().unwrap() {
                if server == "custom" {
                    continue;
                }
                if let Ok(listener) = TcpListener::bind(("127.0.0.1", port.as_u64().unwrap() as u16)) {
                    seen.lock().unwrap().push(listener);
                }
                ok.push(server.clone());
            }
            Ok(serde_json::json!({"xray": "x", "config": "c", "ok": ok, "skipped": {"custom": "type 2"}}).to_string())
        });
        let start: Arc<Start> = Arc::new(|_: &str, _: &str| {
            Command::new("cmd").args(["/c", "ping -n 30 127.0.0.1 >nul"]).stdout(Stdio::null()).spawn()
        });
        Tunnels::with(ask, start, Arc::new(|port: u16| alive(port)))
    }

    /// Like `fake`, but the servers named `dead*` don't reach the internet.
    pub fn with_dead() -> Tunnels {
        let mut tunnels = fake(Arc::default(), Arc::default());
        let ports: Arc<Mutex<HashMap<u16, String>>> = Arc::default();
        let seen = ports.clone();
        let inner_ask = tunnels.ask.clone();
        tunnels.ask = Arc::new(move |args: &[&str]| {
            let map: serde_json::Value = serde_json::from_str(args[2]).unwrap();
            for (server, port) in map.as_object().unwrap() {
                seen.lock().unwrap().insert(port.as_u64().unwrap() as u16, server.clone());
            }
            inner_ask(args)
        });
        tunnels.probe = Arc::new(move |port: u16| {
            !ports.lock().unwrap().get(&port).is_some_and(|server| server.starts_with("dead"))
        });
        tunnels
    }

    #[test]
    fn changing_client_invalidates_reused_server_id() {
        let calls = Arc::new(AtomicUsize::new(0));
        let tunnels = fake(Arc::default(), calls.clone());
        for root in [r"C:\fixture-a",r"C:\fixture-b"] {
            assert!(matches!(tunnels.port_for("same",Some(root.into()),BTreeSet::new),Route::Port(_)));
        }
        tunnels.stop();
        assert_eq!(calls.load(Ordering::SeqCst),2);
    }

    #[test]
    fn partial_start_does_not_publish_a_running_server() {
        let mut tunnels = fake(Arc::default(),Arc::default());
        tunnels.start = Arc::new(|_,_| Command::new("cmd").args(["/c","exit","1"]).spawn());
        tunnels.ask = Arc::new(|_| Ok(r#"{"xray":"x","config":"c","ok":["a"]}"#.into()));
        assert!(matches!(tunnels.port_for("a",Some(r"C:\fixture".into()),BTreeSet::new),Route::Down(_)));
        assert!(tunnels.running().is_empty());
        assert!(tunnels.inner.lock().unwrap().child.is_none());
    }

    #[test]
    fn a_dead_server_is_found_and_reported_down() {
        let tunnels = with_dead();
        let root = Some(PathBuf::from("C:\\v2rayN"));
        let wanted = || ["live".to_string(), "dead1".to_string()].into_iter().collect();
        assert!(matches!(tunnels.port_for("live", root.clone(), wanted), Route::Port(_)));
        assert!(tunnels.dead("dead1"), "checked together with the first server");
        assert!(matches!(tunnels.port_for("dead1", root, wanted), Route::Down(_)));
        assert!(!tunnels.dead("live"));
        tunnels.stop();
    }

    #[test]
    fn servers_run_together_and_custom_ones_fall_back() {
        let listeners = Arc::new(Mutex::new(Vec::new()));
        let calls = Arc::new(AtomicUsize::new(0));
        let tunnels = fake(listeners, calls.clone());
        let root = Some(PathBuf::from("C:\\v2rayN"));
        let wanted = || ["a".to_string(), "b".to_string()].into_iter().collect();
        let Route::Port(a) = tunnels.port_for("a", root.clone(), wanted) else { panic!("a") };
        let Route::Port(b) = tunnels.port_for("b", root.clone(), wanted) else { panic!("b") };
        assert_ne!(a, b);
        assert_eq!(calls.load(Ordering::SeqCst), 1, "both servers start in one xray");
        assert!(matches!(tunnels.port_for("custom", root.clone(), BTreeSet::new), Route::Unsupported));
        assert!(matches!(tunnels.port_for("custom", root, BTreeSet::new), Route::Unsupported));
        assert_eq!(calls.load(Ordering::SeqCst), 1, "the first answer already named it unsupported");
        tunnels.stop();
        assert!(tunnels.running().is_empty());
    }
}
