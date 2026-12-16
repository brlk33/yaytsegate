//! yaytsegate-core: the background part of Яйцегейт (replaces `Yaytsegate.exe --background`).
#![windows_subsystem = "windows"]
use std::sync::Arc;
use ygcore::{keeper, live, policy, state, worker};

#[link(name = "kernel32")]
extern "system" {
    fn CreateMutexW(attributes: isize, owner: i32, name: *const u16) -> isize;
    fn GetLastError() -> u32;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
    fn WaitForSingleObject(handle: isize, milliseconds: u32) -> u32;
}

/// Started by `Yaytsegate.exe --background`: end together with it. Windows stops the background task
/// (updates, turning off) by ending that process, and the core must not stay behind holding its files.
fn follow_launcher(data: std::path::PathBuf) {
    let me = std::process::id();
    let processes = ygcore::procs::list();
    let Some(parent) = processes.iter().find(|p| p.pid == me).map(|p| p.parent) else { return };
    let launcher = processes.iter().any(|p| p.pid == parent && p.name.eq_ignore_ascii_case("Yaytsegate.exe"));
    if !launcher {
        return;
    }
    let handle = unsafe { OpenProcess(0x0010_0000, 0, parent) }; // SYNCHRONIZE
    if handle == 0 {
        return;
    }
    std::thread::Builder::new().name("launcher".into()).spawn(move || {
        unsafe { WaitForSingleObject(handle, u32::MAX) };
        ygcore::tray::remove();
        // never leave the system proxy on a gate that is about to vanish
        keeper::Keeper::give_back(&data, &keeper::Registry::system(data.clone()));
        ygcore::events::record(&data, "core", "stop", true, "ok", &[]);
        std::process::exit(0);
    }).expect("launcher thread");
}

fn main() {
    // `yaytsegate-core.exe --restore-internet`: the tray's "Restore internet" without the tray (checked answer
    // on stdout, exit code: 0 done, 3 still blocked, 4 lifted but offline, 6 failed, 7 no helper, 8 no answer, 9 busy)
    if std::env::args().nth(1).as_deref() == Some("--restore-internet") {
        let (code, word) = ygcore::killswitch::restore(&state::env_dir()).code();
        println!("{word}");
        std::process::exit(code);
    }
    // The same lock as the old background: only one of them runs.
    // YG_INSTANCE gives a test copy a lock of its own.
    let suffix = std::env::var("YG_INSTANCE").map(|value| format!(".{value}")).unwrap_or_default();
    let name: Vec<u16> = format!("Local\\Yaytsegate.Background{suffix}").encode_utf16().chain(Some(0)).collect();
    let lock = unsafe { CreateMutexW(0, 0, name.as_ptr()) };
    if lock == 0 || unsafe { GetLastError() } == 183 {
        std::process::exit(1);
    }
    let data = state::env_dir();
    let _ = std::fs::create_dir_all(&data);
    follow_launcher(data.clone());
    {
        let data = data.clone();
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            ygcore::events::record(&data, "core", "crash", false, "crash", &[]);
            if std::thread::current().name() == Some("main") {
                keeper::Keeper::give_back(&data, &keeper::Registry::system(data.clone()));
            }
            previous(info);
        }));
    }
    ygcore::events::record(&data, "core", "start", true, "ok", &[]);
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()
        .expect("runtime");
    let mut policy = policy::Policy::new(data.clone(), live::v2rayn(&data));
    if std::env::var("YG_NO_TUNNELS").is_err() {
        policy.tunnels = Some(ygcore::tunnels::Tunnels::new());
    }
    let policy = Arc::new(policy);
    let keeper = keeper::Keeper::new(data.clone(), policy.clone(), keeper::Registry::system(data.clone()),
                                     runtime.handle().clone());
    let tray = ygcore::tray::start(data.clone());
    ygcore::taskclock::start(data.clone());
    let tray_for_worker = tray.clone();
    *policy.zone.tray.lock().unwrap() = Some(tray.clone());
    {
        let (data, policy) = (data.clone(), policy.clone());
        std::thread::Builder::new().name("chores".into())
            .spawn(move || ygcore::chores::run(data, policy, tray)).expect("chores thread");
    }
    let mut worker = worker::Worker::new(data, policy, Some(keeper), "v2rayN");
    worker.tray = Some(tray_for_worker);
    let fronts = worker::foreground::watch();
    let mut front = Some(worker::foreground::current());
    loop {
        worker.step(front.take());
        front = fronts.recv_timeout(worker.next_wake()).ok();
        while let Ok(newer) = fronts.try_recv() {
            front = Some(newer);
        }
    }
}
