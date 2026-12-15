//! Observe Windows package registrations without launching a Python process on a timer.
//! The short validation job checks the manifest, saves changes and synchronizes Windows Firewall.
use crate::rules::{self, Rule};
use std::path::Path;
use std::time::{Duration, Instant};

#[link(name = "kernel32")]
extern "system" {
    fn GetPackagesByPackageFamily(family: *const u16, count: *mut u32, names: *mut *mut u16,
                                  length: *mut u32, buffer: *mut u16) -> i32;
}

fn package(path: &str) -> Option<(String, String)> {
    let parts: Vec<_> = path.split(['\\', '/']).collect();
    let folder = parts.windows(2).find(|p| p[0].eq_ignore_ascii_case("WindowsApps"))?[1];
    let fields: Vec<_> = folder.split('_').collect();
    if fields.len() != 5 || !fields[3].is_empty() || fields[4].len() != 13 || fields[0].is_empty() {
        return None;
    }
    Some((format!("{}_{}", fields[0], fields[4]), folder.to_lowercase()))
}

fn current(family: &str, expected: &str) -> bool {
    let key: Vec<u16> = family.encode_utf16().chain([0]).collect();
    // Windows fills both arrays. Read only the bounded string buffer, never dereference returned pointers.
    let mut buffer = [0u16; 4096];
    let mut names = [std::ptr::null_mut(); 32];
    let (mut count, mut length) = (names.len() as u32, buffer.len() as u32);
    let status = unsafe { GetPackagesByPackageFamily(key.as_ptr(), &mut count, names.as_mut_ptr(),
                                                    &mut length, buffer.as_mut_ptr()) };
    if status != 0 || count == 0 { return false; }
    let mut main = buffer.split(|ch| *ch == 0).take(count as usize)
        .map(String::from_utf16_lossy).filter(|s| s.contains("__"));
    main.next().is_some_and(|s| s.eq_ignore_ascii_case(expected)) && main.next().is_none()
}

fn needs_update(rule: &Rule) -> bool {
    if rule.kind != "app" { return false; }
    let Some((family, full)) = package(&rule.target) else { return false };
    !Path::new(&rule.target).is_file() || !current(&family, &full)
}

pub fn watch(data: &Path) {
    let file = data.join(rules::FILE);
    let pending = data.join("package-sync.pending");
    let mut stamp = None;
    let mut apps = Vec::new();
    let mut next = Instant::now();
    let mut delay = 3;
    loop {
        let version = file.metadata().and_then(|m| m.modified()).ok();
        if version != stamp {
            stamp = version;
            apps = rules::load(data);
            next = Instant::now();
            delay = 3;
        }
        if Instant::now() >= next && (pending.exists() || apps.iter().any(needs_update)) {
            let result = crate::live::ask_old(&["--core-task", "package-watch"], Duration::from_secs(90));
            delay = if result.as_deref() == Ok("ok") { 3 } else { (delay * 2).min(180) };
            next = Instant::now() + Duration::from_secs(delay);
        }
        std::thread::sleep(Duration::from_secs(3));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn package_identity_includes_publisher_not_version() {
        let a = package(r"D:\WindowsApps\Product.X_1.2.0.0_x64__abcdef1234567\app\a.exe").unwrap();
        let b = package(r"C:\Program Files\WindowsApps\Product.X_2.0.1.0_x64__abcdef1234567\app\a.exe").unwrap();
        assert_eq!(a.0, b.0);
        assert_ne!(a.1, b.1);
        assert!(package(r"D:\Programs\Product.X_1.2.0.0_x64__abcdef1234567\app\a.exe").is_none());
        assert!(package(r"C:\WindowsApps\App_1_x64__other\app\a.exe").is_none());
        assert!(!current("NoSuchApp_abcdef1234567", "bogus"));
    }
}
