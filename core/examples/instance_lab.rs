//! Test-only live policy harness. Does not install a system proxy or change Windows settings.
use std::io::{BufRead, Write};
use std::sync::Arc;
use ygcore::{gate::Gate, live, policy::Policy};

#[tokio::main]
async fn main() {
    assert_eq!(std::env::var("YG_ISOLATED_LAB").as_deref(), Ok("1"));
    let dir = std::env::current_dir().unwrap();
    let hooks = live::v2rayn(&dir);
    let server = Gate::start(0, Arc::new(Policy::new(dir.clone(), hooks))).await.unwrap();
    println!("{}", server.port);
    std::io::stdout().flush().unwrap();
    for cmd in std::io::stdin().lock().lines() {
        if cmd.as_deref().ok() != Some("refresh") { break; }
        server.rules_changed();
        let hooks = live::v2rayn(&dir);
        println!("{}", (hooks.proxy_port)().unwrap_or_default());
        std::io::stdout().flush().unwrap();
    }
    server.stop();
}
