//! What the core needs to know about v2rayN (clients.V2rayN, catalog.selected, gate.configs/root).
use serde_json::Value;
use std::path::{Path, PathBuf};

pub const EXE: &str = "v2rayN.exe";

fn local() -> Option<PathBuf> {
    Some(PathBuf::from(std::env::var_os("LOCALAPPDATA")?).join("v2rayN"))
}

pub fn valid(root: &Path) -> bool {
    root.is_absolute() && root.join(EXE).is_file()
        && (root.join("guiConfigs/guiNDB.db").is_file()
            || local().is_some_and(|p| p.join("guiConfigs/guiNDB.db").is_file()))
}

fn client(list: &[crate::procs::Process]) -> Option<(u32, PathBuf)> {
    let mut found = list.iter().filter(|p| p.name.eq_ignore_ascii_case(EXE));
    let pid = found.next()?.pid;
    if found.next().is_some() { return None; }
    let exe = crate::owner::image_path(pid)?;
    Some((pid, Path::new(&exe).parent()?.to_owned()))
}

pub fn root(data: &Path) -> Option<PathBuf> {
    let path = data.join("v2ray-path.txt");
    let root = match std::fs::read_to_string(path) {
        Ok(text) => PathBuf::from(text.trim().trim_start_matches('\u{feff}')),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => client(&crate::procs::list())?.1,
        Err(_) => return None,
    };
    if !valid(&root) { return None; }
    match std::fs::read(data.join("v2ray-store.json")) {
        Ok(raw) => {
            let item: Value = serde_json::from_slice(&raw).ok()?;
            if norm(Path::new(item.get("root")?.as_str()?)) == norm(&root) {
                let expected = match item.get("mode")?.as_str()? {
                    "local" => local()?,
                    "portable" => root.clone(),
                    _ => return None,
                };
                if norm(&binding(&root)?.0) != norm(&expected.join("guiConfigs")) { return None; }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(_) => return None,
    }
    Some(root)
}

fn norm(path: &Path) -> PathBuf {
    crate::rules::normcase(&path.to_string_lossy()).into()
}

fn core(name: &str) -> bool {
    matches!(name.to_ascii_lowercase().as_str(), "xray.exe" | "sing-box.exe" | "sing-box-client.exe"
        | "mihomo.exe" | "mihomo-windows-amd64.exe" | "hysteria.exe" | "tuic-client.exe"
        | "naiveproxy.exe" | "clash.exe" | "clash-meta.exe" | "v2ray.exe")
}

fn store(root: &Path, local: Option<&Path>, image: &Path) -> Option<PathBuf> {
    if !core(image.file_name()?.to_str()?) { return None; }
    let mut stores = std::iter::once(root).chain(local)
        .filter(|dir| norm(image).starts_with(norm(&dir.join("bin"))));
    let first = stores.next()?;
    if stores.any(|other| norm(other) != norm(first)) { return None; }
    Some(first.join("guiConfigs"))
}

fn settings(dir: &Path) -> Option<Value> {
    let raw = std::fs::read_to_string(dir.join("guiNConfig.json")).ok()?;
    serde_json::from_str(raw.trim_start_matches('\u{feff}')).ok()
}

fn inbound(data: &Value) -> Option<u16> {
    data.get("Inbound").or_else(|| data.get("inbound"))?.get(0)?.get("LocalPort")?
        .as_u64().filter(|&p| p > 0 && p < 65536).map(|p| p as u16)
}

/// A database file or a listening port alone says nothing about the live profile.
/// v2rayN 7.25.6 starts its core under the *data* directory, including per-user installs.
pub fn binding(root: &Path) -> Option<(PathBuf, String, u16)> {
    let list = crate::procs::list();
    let (parent, exe_dir) = client(&list)?;
    if norm(&exe_dir) != norm(root) { return None; }
    let born = crate::owner::user_process_start(parent)?;
    let mut dir = None;
    let mut children = Vec::new();
    for p in list.iter().filter(|p| p.parent == parent && core(&p.name)) {
        let path = crate::owner::image_path(p.pid)?;
        let folder = store(root, local().as_deref(), Path::new(&path))?;
        if dir.as_ref().is_some_and(|d| d != &folder) { return None; }
        dir = Some(folder);
        children.push(p.pid);
    }
    let dir = dir?;
    let data = settings(&dir)?;
    let profile = data.get("IndexId")?.as_str().filter(|id| !id.is_empty())?;
    let port = inbound(&data)?;
    let owner = crate::owner::listener(port)?;
    if !children.contains(&owner) || crate::owner::user_process_start(owner)? < born
        || crate::owner::user_process_start(parent)? != born { return None; }
    Some((dir, profile.to_owned(), port))
}

pub fn owns_port(root: &Path, port: u16) -> bool {
    binding(root).is_some_and(|(_, _, actual)| port == actual)
}

pub fn port_alive(port: u16) -> bool {
    let address = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    std::net::TcpStream::connect_timeout(&address, std::time::Duration::from_millis(400)).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_to_core_store_not_exe_prefix() {
        let a = Path::new(r"C:\A");
        let b = Path::new(r"C:\Local\v2rayN");
        assert_eq!(store(a, Some(b), &b.join("bin/xray/xray.exe")), Some(b.join("guiConfigs")));
        assert!(store(a, Some(b), Path::new(r"C:\AB\bin\xray.exe")).is_none());
        assert!(store(a, Some(b), &a.join("bin/unknown.exe")).is_none());
    }

    #[test]
    fn reads_selected_and_port() {
        let root = std::env::temp_dir().join(format!("ygcore-v2-{}", std::process::id()));
        std::fs::create_dir_all(root.join("guiConfigs")).unwrap();
        std::fs::write(root.join(EXE), b"").unwrap();
        std::fs::write(root.join("guiConfigs").join("guiNDB.db"), b"").unwrap();
        std::fs::write(root.join("guiConfigs").join("guiNConfig.json"),
                       "\u{feff}{\"IndexId\":\"abc\",\"Inbound\":[{\"LocalPort\":10808}]}").unwrap();
        assert!(valid(&root));
        let data = settings(&root.join("guiConfigs")).unwrap();
        assert_eq!(data["IndexId"], "abc");
        assert_eq!(inbound(&data), Some(10808));
        assert!(!owns_port(&root, 10808));
        let _ = std::fs::remove_dir_all(root);
    }
}
