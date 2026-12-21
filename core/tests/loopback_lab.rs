//! Real Windows process owners, one local gate and a synthetic relay. No external traffic.
use serde_json::json;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream as Socket;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use ygcore::gate::Gate;
use ygcore::policy::{Hooks, Policy};
use ygcore::state;

fn open(port: u16, sink: u16) -> Option<Socket> {
    let mut s = Socket::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    write!(s, "CONNECT 127.0.0.1:{sink} HTTP/1.1\r\n\r\n").unwrap();
    let mut bytes = vec![];
    while !bytes.ends_with(b"\r\n\r\n") {
        let mut b = [0];
        s.read_exact(&mut b).unwrap();
        bytes.push(b[0]);
    }
    if bytes.starts_with(b"HTTP/1.1 200") { Some(s) } else {
        assert!(bytes.starts_with(b"HTTP/1.1 403") || bytes.starts_with(b"HTTP/1.1 502"));
        None
    }
}

fn probe(s: &mut Socket, who: u8) -> u8 {
    let mut answer = [0];
    if s.write_all(&[who]).is_err() || s.read_exact(&mut answer).is_err() { b'X' } else { answer[0] }
}

#[test]
fn lab_client() {
    let Ok(input) = std::env::var("YG_LOOPBACK_CLIENT") else { return };
    let values: Vec<_> = input.split(',').collect();
    let (port, sink, who) = (values[0].parse().unwrap(), values[1].parse().unwrap(), values[2].as_bytes()[0]);
    let mut held = None;
    for line in std::io::stdin().lock().lines() {
        let cmd = line.unwrap();
        if cmd == "end" { break; }
        let expected = cmd.as_bytes()[0];
        if let Some(s) = &mut held {
            assert_eq!(probe(s, who), expected, "existing");
            if expected == b'X' { held = None; }
        }
        let mut new = open(port, sink);
        assert_eq!(new.as_mut().map_or(b'X', |s| probe(s, who)), expected, "new");
        if held.is_none() { held = new; }
        println!("LAB-OK");
    }
}

struct App(Child, BufReader<std::process::ChildStdout>);
impl App {
    fn start(exe: &Path, port: u16, sink: u16, who: char) -> Self {
        let mut child = Command::new(exe).args(["--exact","lab_client","--nocapture"])
            .env("YG_LOOPBACK_CLIENT", format!("{port},{sink},{who}"))
            .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        Self(child, output)
    }
    fn send(&mut self, cmd: &str) { writeln!(self.0.stdin.as_mut().unwrap(), "{cmd}").unwrap(); }
    fn ack(&mut self) {
        let mut line = String::new();
        while !line.contains("LAB-OK") {
            assert_ne!(self.1.read_line(&mut line).unwrap(), 0, "client failed");
        }
    }
}
impl Drop for App {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test(flavor="multi_thread", worker_threads=4)]
async fn two_apps_three_losses() {
    let dir = std::env::temp_dir().join(format!("yg-loopback-{}",std::process::id()));
    let (a,b) = (dir.join("a/probe.exe"),dir.join("b/probe.exe"));
    for exe in [&a,&b] {
        std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
        std::fs::copy(std::env::current_exe().unwrap(),exe).unwrap();
    }
    state::write_json(&dir.join("routing-rules.json"),&json!([
        {"id":"a","kind":"app","target":a,"name":"A","route":"vpn"},
        {"id":"b","kind":"app","target":b,"name":"B","route":"direct"}
    ]),false).unwrap();
    state::write_json(&dir.join("strict.json"),&json!({"kill_firewall":true,"kill_mode":"apps",
        "kill_apps":[{"name":"A","exe":a}]}),false).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink = listener.local_addr().unwrap().port();
    let log = Arc::new(Mutex::new(Vec::new()));
    let events = log.clone();
    let server = tokio::spawn(async move {
        while let Ok((mut stream,_)) = listener.accept().await {
            let events = events.clone();
            tokio::spawn(async move {
                let mut route = b'D';
                while let Ok(byte) = stream.read_u8().await {
                    if byte == b'V' { route = b'V'; continue; }
                    events.lock().unwrap().push((byte,route));
                    if stream.write_u8(route).await.is_err() { break; }
                }
            });
        }
    });
    let port = Arc::new(Mutex::new(None));
    let read = port.clone();
    let policy = Arc::new(Policy::new(dir.clone(),Hooks {
        proxy_port: Box::new(move || *read.lock().unwrap()),
        selected: Box::new(|| Some("fixture".into())),
        port_alive: Box::new(|_| true),
        prepare: Box::new(|_| panic!("no switching")),
        private_exe: Box::new(|_| None),
        running: Box::new(Default::default),
        zoned: Box::new(|_| false),
        root: Box::new(|| None),
    }));
    let ga = Gate::start(0, policy.clone()).await.unwrap();
    let gb = ga.clone();
    let mut protected = App::start(&a,ga.port,sink,'A');
    let mut direct = App::start(&b,gb.port,sink,'B');
    let mut relay = None::<tokio::task::JoinHandle<()>>;
    for online in [false,true,false,true,false,true,false,true] {
        if online {
            let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
            *port.lock().unwrap() = Some(proxy.local_addr().unwrap().port());
            relay = Some(tokio::spawn(async move {
                let mut flows = tokio::task::JoinSet::new();
                while let Ok((mut client,_)) = proxy.accept().await {
                    flows.spawn(async move {
                        let mut head = Vec::new();
                        while !head.ends_with(b"\r\n\r\n") { head.push(client.read_u8().await.unwrap()); }
                        let mut out = TcpStream::connect(("127.0.0.1",sink)).await.unwrap();
                        out.write_u8(b'V').await.unwrap();
                        client.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                        let _ = tokio::io::copy_bidirectional(&mut client,&mut out).await;
                    });
                }
            }));
        } else if let Some(task) = relay.take() {
            task.abort();
            let _ = task.await;
            *port.lock().unwrap() = None;
        }
        // No cache invalidation from the test. The next connection has to notice the loss.
        let start = log.lock().unwrap().len();
        for _ in 0..5 {
            protected.send(if online {"V"} else {"X"});
            direct.send("D");
            protected.ack();
            direct.ack();
            tokio::time::sleep(Duration::from_millis(12)).await;
        }
        let records = log.lock().unwrap();
        let batch = &records[start..];
        assert!(batch.iter().all(|e| *e == (b'A',b'V') || *e == (b'B',b'D')));
        let via = batch.iter().filter(|e| e.0 == b'A').count();
        assert_eq!(via, if online {9} else {0});
        println!("relay={online} A_via={via} A_direct=0 B_direct={}",batch.len()-via);
    }
    // B has a live direct stream. Revoke it, prove neither old nor new data
    // reaches the receiver, then restore and use the exact same target.
    for _ in 0..3 {
        state::write_json(&dir.join("network-blocked.json"), &json!([b]), false).unwrap();
        ga.rules_changed();
        let start = log.lock().unwrap().len();
        for _ in 0..5 {
            direct.send("X");
            direct.ack();
        }
        assert_eq!(log.lock().unwrap().len(), start);
        state::write_json(&dir.join("network-blocked.json"), &json!([]), false).unwrap();
        ga.rules_changed();
        direct.send("D");
        direct.ack();
        assert_eq!(&log.lock().unwrap()[start..], &[(b'B', b'D')]);
        println!("B_blocked=0 B_positive_control=1");
    }
    for app in [&mut protected,&mut direct] {
        app.send("end");
        assert!(app.0.wait().unwrap().success());
    }
    ga.stop();

    server.abort();
    relay.unwrap().abort();
    for exe in [&a,&b] { let _ = std::fs::remove_file(exe); }
}
