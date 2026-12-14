//! Manual end-to-end check of rules with their own servers: the gate with the real v2rayN hooks and our
//! own xray, in a sandbox data folder (LOCALAPPDATA). Switching v2rayN is disabled here.
//! `cargo run --release --example e2e -- <gate port> <seconds>`
use std::sync::Arc;
use ygcore::{gate::Gate, live, policy::Policy, state, tunnels::Tunnels};

fn main() {
    let mut args = std::env::args().skip(1);
    let port: u16 = args.next().and_then(|a| a.parse().ok()).unwrap_or(18999);
    let seconds: u64 = args.next().and_then(|a| a.parse().ok()).unwrap_or(60);
    let data = state::env_dir();
    let mut hooks = live::v2rayn(&data);
    hooks.prepare = Box::new(|_| Err("switching is off in this check".into()));
    let mut policy = Policy::new(data, hooks);
    policy.tunnels = Some(Tunnels::new());
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let _gate = runtime.block_on(Gate::start(port, Arc::new(policy))).expect("gate");
    println!("gate on {port}");
    std::thread::sleep(std::time::Duration::from_secs(seconds));
}
