//! Direct site rules when the browser talks to a local VPN proxy without the strict gateway.
//! Windows matches a host and its subdomains separately. Do not copy app rules or private data.
use crate::{keeper::Registry, proxy, rules, state};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io;
use std::path::Path;

const FILE: &str = "direct-sites.json";

// A port number alone is not proof that the system proxy belongs to the selected client.
pub fn client_proxy(dir: &Path, port: u16) -> bool {
    if proxy::has_pac() { return false; }
    let Some(root) = crate::v2rayn::root(dir) else { return false };
    crate::v2rayn::owns_port(&root, port)
}

fn valid_host(host: &str) -> bool {
    host.contains('.') && host.len() <= 253 && host.split('.').all(|label|
        !label.is_empty() && label.len() <= 63 && !label.starts_with('-') && !label.ends_with('-')
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

fn patterns(list: &[rules::Rule]) -> BTreeSet<String> {
    let domains = |direct| list.iter().filter(move |r| r.kind == "site" && r.direct() == direct)
        .flat_map(rules::site_domains);
    let protected: Vec<_> = domains(false).collect();
    let mut result = BTreeSet::new();
    for host in domains(true).filter(|s| valid_host(s)) {
        // A Windows wildcard cannot express "all except this VPN child". Fail towards the VPN.
        if rules::matches(&host, &protected) { continue; }
        if host.parse::<std::net::Ipv4Addr>().is_err()
            && !protected.iter().any(|other| other.ends_with(&format!(".{host}"))) {
            result.insert(format!("*.{host}"));
        }
        result.insert(host);
    }
    result
}

fn merge(current: &str, owned: &[String], wanted: BTreeSet<String>) -> (String, Vec<String>) {
    let mut kept: Vec<_> = if current.is_empty() { vec![] } else { current.split(';').collect() };
    for name in owned {
        if let Some(i) = kept.iter().rposition(|v| *v == name) { kept.remove(i); }
    }
    let added: Vec<_> = wanted.into_iter()
        .filter(|name| !kept.iter().any(|v| v.trim().eq_ignore_ascii_case(name))).collect();
    kept.extend(added.iter().map(String::as_str));
    (kept.join(";"), added)
}

/// Only own the entries we inserted. Reconcile even after v2rayN rewrites ProxyOverride on restart.
pub fn sync(dir: &Path, registry: &Registry, port: Option<u16>) -> io::Result<()> {
    let path = dir.join(FILE);
    let previous = if path.exists() { state::read_json(&path)? } else { Value::Null };
    let wanted = if port.is_some() { patterns(&rules::load(dir)) } else { BTreeSet::new() };
    if previous.is_null() && wanted.is_empty() { return Ok(()); }
    let current = (registry.read)()?;
    let owned: Vec<String> = previous["added"].as_array().into_iter().flatten()
        .filter_map(Value::as_str).filter(|v| valid_host(v.strip_prefix("*.").unwrap_or(v)))
        .map(str::to_owned).collect();
    let local = current.enable == 1 && !wanted.is_empty() && !current.server.contains([';', '='])
        && port.is_some_and(|p| proxy::local_port(&current.server) == Some(p) && (registry.client_proxy)(p));
    let (next, added) = merge(&current.override_, &owned, if local { wanted } else { BTreeSet::new() });
    let record = json!({"added":added, "server":current.server});
    if current.override_ != next {
        // Record pending ownership before changing Windows, so a failed update can be cleaned up on retry.
        let pending: BTreeSet<_> = owned.iter().chain(added.iter()).collect();
        state::write_json(&path, &json!({"added":pending,"server":current.server}), false)?;
        if (registry.read)()? != current {
            return Err(io::Error::other("Windows proxy changed during update"));
        }
        let mut updated = current;
        updated.override_ = next;
        (registry.write)(&updated)?;
        if (registry.read)()? != updated {
            return Err(io::Error::other("Windows did not apply proxy exceptions"));
        }
    }
    if added.is_empty() {
        if path.exists() { std::fs::remove_file(path)?; }
    } else if record != previous {
        state::write_json(&path, &record, false)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn rule(host: &str, route: &str) -> rules::Rule {
        serde_json::from_value(json!({"id":host,"name":"site","kind":"site",
                                      "target":format!("https://{host}/page"),"route":route})).unwrap()
    }

    #[test]
    fn exact_subdomain_conflict_and_invalid_patterns() {
        let list = [rule("www.Ozon.ru","direct"),rule("example.org","direct"),
                    rule("secure.example.org","vpn"),rule("*.ru","direct"),rule("evil.com;*","direct"),
                    rule("example.net","vpn"),rule("test.example.net","direct")];
        let got: Vec<_> = patterns(&list).into_iter().collect();
        assert_eq!(got, ["*.ozon.ru","example.org","ozon.ru"]);
    }

    #[test]
    fn preserve_manual_exceptions_and_never_duplicate() {
        let wanted = patterns(&[rule("www.shop.example","direct")]);
        let before = "localhost;SHOP.example;<local>";
        let (after, added) = merge(before, &[], wanted.clone());
        assert_eq!(added, ["*.shop.example"]);
        assert_eq!(merge(&after, &added, wanted), (after.clone(), added.clone()));
        assert_eq!(merge(&after, &added, BTreeSet::new()).0, before);
    }
}
