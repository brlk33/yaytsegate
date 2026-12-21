use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use ygcore::gate::{Decider, Decision, Gate};

struct Test {
    upstream: u16,
}

impl Decider for Test {
    fn decide(&self, host: &str, exe: Option<&str>, pid: Option<u32>) -> Decision {
        assert_eq!(pid, Some(std::process::id()), "the gate finds the connecting program");
        assert!(exe.unwrap_or("").to_lowercase().ends_with(".exe"));
        match host {
            "bad.test" => Decision::block("Нельзя <сюда>", None),
            "tracker.test" => Decision::tracker(),
            "127.0.0.1" => Decision::direct(),
            _ => Decision::vpn(Some("rule-1".into())),
        }
    }
    fn upstream(&self) -> Option<u16> {
        Some(self.upstream)
    }
}

/// A server that answers every line with "echo:<line>".
async fn echo_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buffer = [0u8; 1024];
                while let Ok(read) = socket.read(&mut buffer).await {
                    if read == 0 { break; }
                    let mut reply = b"echo:".to_vec();
                    reply.extend_from_slice(&buffer[..read]);
                    if socket.write_all(&reply).await.is_err() { break; }
                }
            });
        }
    });
    port
}

/// A tiny HTTP CONNECT proxy standing in for the VPN client: it connects every tunnel to `target`.
async fn fake_vpn(target: u16) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    socket.read_exact(&mut byte).await.unwrap();
                    head.push(byte[0]);
                }
                assert!(head.starts_with(b"CONNECT site.test:443"));
                let mut far = TcpStream::connect(("127.0.0.1", target)).await.unwrap();
                socket.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut socket, &mut far).await;
            });
        }
    });
    port
}

async fn ask(gate: u16, request: &str) -> (TcpStream, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", gate)).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut reply = Vec::new();
    let mut buffer = [0u8; 4096];
    while !reply.windows(4).any(|w| w == b"\r\n\r\n") {
        let read = stream.read(&mut buffer).await.unwrap();
        if read == 0 { break; }
        reply.extend_from_slice(&buffer[..read]);
    }
    (stream, String::from_utf8_lossy(&reply).into_owned())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn routes_blocks_and_closes() {
    let echo = echo_server().await;
    let vpn = fake_vpn(echo).await;
    let gate = Gate::start(0, Arc::new(Test { upstream: vpn })).await.unwrap();

    let (mut tunnel, reply) = ask(gate.port, "CONNECT site.test:443 HTTP/1.1\r\nHost: site.test\r\n\r\n").await;
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    tunnel.write_all(b"hi").await.unwrap();
    let mut buffer = [0u8; 16];
    let read = tunnel.read(&mut buffer).await.unwrap();
    assert_eq!(&buffer[..read], b"echo:hi");

    let (_s, reply) = ask(gate.port, &format!("CONNECT 127.0.0.1:{echo} HTTP/1.1\r\n\r\n")).await;
    assert!(reply.starts_with("HTTP/1.1 200"), "direct: {reply}");

    let (mut blocked, reply) = ask(gate.port, "CONNECT bad.test:443 HTTP/1.1\r\n\r\n").await;
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
    let mut page = String::new();
    let _ = blocked.read_to_string(&mut page).await;
    assert!((reply + &page).contains("Нельзя &lt;сюда&gt;"));
    assert!(!gate.last_block.lock().unwrap().contains("bad.test"), "no host in the persisted snapshot");

    let (_t, reply) = ask(gate.port, "CONNECT tracker.test:443 HTTP/1.1\r\n\r\n").await;
    assert!(reply.contains("Content-Length: 0"));

    assert_eq!(gate.open_rules(), vec!["rule-1".to_string()]);
    gate.close_rule("rule-1");
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let read = tunnel.read(&mut buffer).await.unwrap_or(0);
    assert_eq!(read, 0, "the rule's tunnel is closed");
    use std::sync::atomic::Ordering::Relaxed;
    assert_eq!((gate.counts.vpn.load(Relaxed), gate.counts.direct.load(Relaxed), gate.counts.block.load(Relaxed),
                gate.counts.trackers.load(Relaxed)), (1, 1, 2, 1));
}

struct ChangingRoute(std::sync::atomic::AtomicU16);

struct Direct;
impl Decider for Direct {
    fn decide(&self, _: &str, _: Option<&str>, _: Option<u32>) -> Decision { Decision::direct() }
    fn upstream(&self) -> Option<u16> { None }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv6_connect_keeps_the_brackets_at_the_proxy() {
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = proxy.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let mut s = proxy.accept().await.unwrap().0;
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") { head.push(s.read_u8().await.unwrap()); }
        s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        String::from_utf8(head).unwrap()
    });
    let gate = Gate::start(0, Arc::new(ChangingRoute(std::sync::atomic::AtomicU16::new(port)))).await.unwrap();
    let _ = ask(gate.port,"CONNECT [2001:db8::1]:443 HTTP/1.1\r\n\r\n").await;
    assert!(server.await.unwrap().starts_with("CONNECT [2001:db8::1]:443 HTTP/1.1\r\nHost: [2001:db8::1]:443"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stopping_gate_also_closes_preexisting_unruled_direct_connections() {
    let echo = echo_server().await;
    let gate = Gate::start(0, Arc::new(Direct)).await.unwrap();
    let (mut client, reply) = ask(gate.port, &format!("CONNECT 127.0.0.1:{echo} HTTP/1.1\r\n\r\n")).await;
    assert!(reply.contains("200"));
    client.write_all(b"a").await.unwrap();
    client.read_exact(&mut [0; 6]).await.unwrap();
    gate.stop();
    let mut buffer = [0; 10];
    let read = tokio::time::timeout(std::time::Duration::from_secs(1), client.read(&mut buffer)).await;
    assert_eq!(read.expect("old direct connection stayed open").unwrap_or(0), 0);
}
impl Decider for ChangingRoute {
    fn decide(&self, _: &str, _: Option<&str>, _: Option<u32>) -> Decision {
        Decision::vpn(Some("protected".into()))
    }
    fn upstream(&self) -> Option<u16> {
        let v = self.0.load(std::sync::atomic::Ordering::SeqCst);
        (v != 0).then_some(v)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vpn_loss_never_falls_back_to_reachable_direct_destination() {
    let sink = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let route = Arc::new(ChangingRoute(std::sync::atomic::AtomicU16::new(0)));
    let gate = Gate::start(0, route).await.unwrap();
    let request = format!("CONNECT {} HTTP/1.1\r\n\r\n", sink.local_addr().unwrap());
    for _ in 0..10 {
        let (_,reply) = ask(gate.port, &request).await;
        assert!(reply.starts_with("HTTP/1.1 502"), "{reply}");
    }
    assert!(tokio::time::timeout(std::time::Duration::from_millis(100), sink.accept()).await.is_err());
    assert_eq!(gate.counts.direct.load(std::sync::atomic::Ordering::Relaxed),0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnect_and_second_proxy_do_not_break_existing_tunnel() {
    use std::sync::atomic::Ordering::SeqCst;
    let a = fake_vpn(echo_server().await).await;
    let b = fake_vpn(echo_server().await).await;
    let state = Arc::new(ChangingRoute(std::sync::atomic::AtomicU16::new(a)));
    let gate = Gate::start(0, state.clone()).await.unwrap();
    let req = "CONNECT site.test:443 HTTP/1.1\r\nHost: site.test\r\n\r\n";
    let (mut original,reply) = ask(gate.port,req).await;
    assert!(reply.starts_with("HTTP/1.1 200"));
    for port in [b,0,a,0,b] {
        state.0.store(port,SeqCst);
        let (mut new,reply) = ask(gate.port,req).await;
        if port == 0 {
            assert!(reply.starts_with("HTTP/1.1 502"));
        } else {
            assert!(reply.starts_with("HTTP/1.1 200"));
            new.write_all(b"b").await.unwrap();
            let mut answer = [0;6];
            new.read_exact(&mut answer).await.unwrap();
            assert_eq!(&answer,b"echo:b");
        }
        original.write_all(b"a").await.unwrap();
        let mut answer = [0;6];
        original.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer,b"echo:a");
    }
    assert_eq!(gate.counts.direct.load(SeqCst),0);
}
