//! Offline browser fixture. No Windows proxy writes, user files, or VPN clients.
use std::io::{BufRead, Write};
use std::sync::Arc;
use ygcore::{gate::Gate, policy::{Hooks, Policy}};

#[tokio::main]
async fn main() {
    assert_eq!(std::env::var("YG_ISOLATED_LAB").as_deref(), Ok("1"));
    let relay = std::env::args().nth(1).unwrap().parse::<u16>().unwrap();
    let policy = Policy::new(std::env::current_dir().unwrap(), Hooks {
        proxy_port: Box::new(move || Some(relay)),
        selected: Box::new(|| Some("fixture".into())),
        port_alive: Box::new(ygcore::v2rayn::port_alive),
        prepare: Box::new(|_| panic!("No switching")),
        private_exe: Box::new(|_| None),
        running: Box::new(Default::default),
        zoned: Box::new(|_| true),
        root: Box::new(|| None),
    });
    let gate = Gate::start(0, Arc::new(policy)).await.unwrap();
    println!("{}", gate.port);
    std::io::stdout().flush().unwrap();
    for command in std::io::stdin().lock().lines() {
        if command.as_deref().ok() != Some("refresh") { break; }
        gate.rules_changed();
        println!("ready");
        std::io::stdout().flush().unwrap();
    }
    gate.stop();
}
