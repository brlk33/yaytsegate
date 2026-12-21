//! The keeper with a fake registry: the real system proxy is never touched here.
use serde_json::json;
use std::sync::{Arc, Mutex};
use ygcore::keeper::{Keeper, Registry};
use ygcore::policy::{Hooks, Policy};
use ygcore::proxy::Setting;
use ygcore::state;

fn hooks() -> Hooks {
    Hooks {
        proxy_port: Box::new(|| Some(10808)),
        selected: Box::new(|| Some("a".into())),
        port_alive: Box::new(|_| true),
        prepare: Box::new(|_| Ok(())),
        private_exe: Box::new(|_| None),
        running: Box::new(Default::default),
        zoned: Box::new(|_| false),
        root: Box::new(|| None),
    }
}

struct Fake {
    setting: Arc<Mutex<Setting>>,
    writes: Arc<Mutex<usize>>,
}

fn keeper(name: &str, start: Setting, holder: Option<&'static str>, runtime: &tokio::runtime::Runtime) -> (Keeper, Fake) {
    let data = std::env::temp_dir().join(format!("ygcore-keeper-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    std::fs::create_dir_all(&data).unwrap();
    state::write_json(&data.join("strict.json"), &json!({"enabled": true, "port": 0}), false).unwrap();
    let setting = Arc::new(Mutex::new(start));
    let writes = Arc::new(Mutex::new(0));
    let (read, write, count) = (setting.clone(), setting.clone(), writes.clone());
    let registry = Registry {
        read: Box::new(move || Ok(read.lock().unwrap().clone())),
        write: Box::new(move |value| {
            *count.lock().unwrap() += 1;
            *write.lock().unwrap() = value.clone();
            Ok(())
        }),
        holder: Box::new(move |_| holder.map(str::to_string)),
        client_proxy: Box::new(move |_| holder.is_none()),
    };
    let policy = Arc::new(Policy::new(data.clone(), hooks()));
    (Keeper::new(data, policy, registry, runtime.handle().clone()), Fake { setting, writes })
}

fn v2rayn_proxy() -> Setting {
    Setting { enable: 1, server: "127.0.0.1:10808".into(), override_: "localhost;<local>".into() }
}

fn strict(keeper: &Keeper) -> serde_json::Value {
    state::read_json(&keeper.data.join("strict.json")).unwrap()
}

#[test]
fn claims_and_gives_back() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (mut keeper, fake) = keeper("claim", v2rayn_proxy(), None, &runtime);
    keeper.tick().unwrap();
    let port = keeper.gate.as_ref().unwrap().port;
    assert_eq!(fake.setting.lock().unwrap().server, format!("127.0.0.1:{port}"));
    let saved = strict(&keeper);
    assert_eq!(saved["claimed"], true);
    assert_eq!(saved["upstream"], 10808);
    assert_eq!(saved["saved"]["server"], "127.0.0.1:10808");
    keeper.tick().unwrap();
    assert_eq!(*fake.writes.lock().unwrap(), 1, "no rewrite while the proxy already points at the gate");
    assert_eq!(keeper.snapshot()["enabled"], true);

    let mut off = strict(&keeper);
    off["enabled"] = json!(false);
    state::write_json(&keeper.data.join("strict.json"), &off, false).unwrap();
    keeper.tick().unwrap();
    assert_eq!(*fake.setting.lock().unwrap(), v2rayn_proxy(), "the VPN client's own proxy is back");
    assert!(keeper.gate.is_none());
    assert_eq!(strict(&keeper)["claimed"], false);
}

#[test]
fn leaves_a_kept_neighbour_alone() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (mut keeper, fake) = keeper("yield", v2rayn_proxy(), Some("Psiphon"), &runtime);
    keeper.tick().unwrap();
    assert_eq!(*fake.writes.lock().unwrap(), 0);
    assert_eq!(keeper.yielded, "Psiphon");
    assert!(!keeper.issue.is_empty());
}

#[test]
fn does_not_overwrite_a_proxy_changed_meanwhile() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (mut keeper, fake) = keeper("changed", v2rayn_proxy(), None, &runtime);
    keeper.tick().unwrap();
    let other = Setting { enable: 1, server: "127.0.0.1:7890".into(), override_: String::new() };
    *fake.setting.lock().unwrap() = other.clone();
    let mut off = strict(&keeper);
    off["enabled"] = json!(false);
    state::write_json(&keeper.data.join("strict.json"), &off, false).unwrap();
    keeper.tick().unwrap();
    assert_eq!(*fake.setting.lock().unwrap(), other);
}

#[test]
fn a_core_that_ends_without_release_gives_the_proxy_back() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (mut keeper, fake) = keeper("dies", v2rayn_proxy(), None, &runtime);
    keeper.tick().unwrap();
    let port = keeper.gate.as_ref().unwrap().port;
    // the core ends the way it used to (launcher gone, panic): the gate is gone, the proxy still points at it
    keeper.gate.take().unwrap().stop();
    assert_eq!(fake.setting.lock().unwrap().server, format!("127.0.0.1:{port}"), "before: a dead port");
    assert!(Keeper::give_back(&keeper.data, &keeper.registry));
    assert_eq!(*fake.setting.lock().unwrap(), v2rayn_proxy(), "after: the VPN client's own proxy");
    assert_eq!(strict(&keeper)["claimed"], false);
    assert!(!Keeper::give_back(&keeper.data, &keeper.registry), "nothing to give back twice");
    let events = std::fs::read_to_string(keeper.data.join("logs").join("events.jsonl")).unwrap();
    assert!(events.contains("\"comp\":\"proxy\"") && events.contains("\"act\":\"restore\""));
}

#[test]
fn foreign_proxy_on_the_same_port_is_not_ours_to_restore() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (mut k, fake) = keeper("foreign", v2rayn_proxy(), None, &runtime);
    k.tick().unwrap();
    let other = Setting { enable: 1, server: format!("proxy.example:{}", k.gate.as_ref().unwrap().port), override_: "manual".into() };
    *fake.setting.lock().unwrap() = other.clone();
    assert!(!Keeper::give_back(&k.data, &k.registry));
    k.release(strict(&k).as_object().unwrap()).unwrap();
    assert_eq!(*fake.setting.lock().unwrap(), other);
}

#[test]
fn direct_sites_follow_proxy_resets_mode_changes_and_removals() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (mut k, fake) = keeper("direct-sites", v2rayn_proxy(), None, &runtime);
    let set_strict = |on| state::write_json(&k.data.join("strict.json"),
        &json!({"enabled":on,"port":0}), false).unwrap();
    set_strict(false);
    let file = k.data.join("routing-rules.json");
    state::write_json(&file, &json!([{"id":"shop","kind":"site","name":"shop",
        "target":"https://shop.example/cart","route":"direct"}]),false).unwrap();
    let direct = "localhost;<local>;*.shop.example;shop.example";
    k.tick().unwrap();
    assert_eq!(fake.setting.lock().unwrap().override_, direct);
    k.tick().unwrap();
    assert_eq!(*fake.writes.lock().unwrap(),1);
    *fake.setting.lock().unwrap() = v2rayn_proxy();
    k.tick().unwrap();
    assert_eq!(fake.setting.lock().unwrap().override_, direct);
    state::write_json(&k.data.join("strict.json"), &json!({"enabled":true,"port":0}), false).unwrap();
    k.tick().unwrap();
    assert!(!fake.setting.lock().unwrap().override_.contains("shop.example"));
    let mut value = strict(&k);
    value["enabled"] = json!(false);
    state::write_json(&k.data.join("strict.json"),&value,false).unwrap();
    k.tick().unwrap();
    assert_eq!(fake.setting.lock().unwrap().override_, direct);
    state::write_json(&file, &json!([]), false).unwrap();
    k.tick().unwrap();
    assert_eq!(*fake.setting.lock().unwrap(),v2rayn_proxy());
}

#[test]
fn exception_cleanup_respects_a_replacement_proxy() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (mut k, fake) = keeper("other-override", v2rayn_proxy(), None, &rt);
    state::write_json(&k.data.join("strict.json"), &json!({"enabled":false}), false).unwrap();
    state::write_json(&k.data.join("routing-rules.json"), &json!([{"id":"shop","kind":"site",
        "target":"https://shop.example","name":"shop","route":"direct"}]),false).unwrap();
    k.tick().unwrap();
    let replacement = Setting {enable:1, server:"other.example:10808".into(),override_:"shop.example".into()};
    *fake.setting.lock().unwrap() = replacement.clone();
    k.tick().unwrap();
    assert_eq!(*fake.setting.lock().unwrap(), replacement);
}
