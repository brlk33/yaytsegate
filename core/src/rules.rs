//! Site and app rules (routing-rules.json), shared with the old app (routing_rules.py, strict_gate.py).
use serde::Deserialize;
use std::path::Path;

#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct Rule {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub target: String,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub browser: Option<String>,
    #[serde(default)]
    pub keep_server: bool,
    #[serde(default)]
    pub private_only: bool,
    #[serde(default)]
    pub isolated: bool,
    #[serde(default)]
    pub parent: Option<String>,
    #[serde(default)]
    pub zone: bool,
    /// "direct": never through the VPN; anything else: only through the VPN.
    #[serde(default)]
    pub route: Option<String>,
}

impl Rule {
    pub fn direct(&self) -> bool {
        self.route.as_deref() == Some("direct")
    }
}

pub const BLOCKED: &str = "network-blocked.json";

pub fn blocked(folder: &Path) -> std::io::Result<Vec<String>> {
    let path = folder.join(BLOCKED);
    if !path.try_exists()? { return Ok(Vec::new()); }
    let list: Vec<String> = serde_json::from_value(crate::state::read_json(&path)?)?;
    if list.iter().any(|s| !Path::new(s).is_absolute() || !s.to_ascii_lowercase().ends_with(".exe")) {
        return Err(std::io::Error::other("invalid network block list"));
    }
    Ok(list)
}

pub const FILE: &str = "routing-rules.json";

/// Sites that live on several domains: a rule for the first covers the others (strict_gate.FAMILIES).
pub const FAMILIES: &[(&str, &[&str])] = &[
    ("youtube.com", &["youtu.be", "googlevideo.com", "ytimg.com", "ggpht.com", "youtube-nocookie.com",
                      "youtubei.googleapis.com", "youtube.googleapis.com", "yt.be"]),
    ("instagram.com", &["cdninstagram.com", "fbcdn.net", "igcdn.com"]),
    ("facebook.com", &["fbcdn.net", "fb.com", "facebook.net", "fbsbx.com"]),
    ("x.com", &["twitter.com", "twimg.com", "t.co"]),
    ("twitter.com", &["x.com", "twimg.com", "t.co"]),
    ("discord.com", &["discord.gg", "discordapp.com", "discordapp.net", "discord.media", "discordcdn.com"]),
    ("chatgpt.com", &["openai.com", "oaistatic.com", "oaiusercontent.com", "chat.openai.com"]),
    ("openai.com", &["chatgpt.com", "oaistatic.com", "oaiusercontent.com"]),
    ("claude.ai", &["anthropic.com", "claudeusercontent.com", "claude.com"]),
    ("netflix.com", &["nflxvideo.net", "nflximg.net", "nflxext.com", "nflxso.net"]),
    ("tiktok.com", &["tiktokcdn.com", "tiktokv.com", "ttwstatic.com", "byteoversea.com", "ibytedtos.com"]),
    ("spotify.com", &["scdn.co", "spotifycdn.com", "spotify.net"]),
    ("twitch.tv", &["ttvnw.net", "jtvnw.net", "twitchcdn.net"]),
    ("linkedin.com", &["licdn.com"]),
    ("soundcloud.com", &["sndcdn.com"]),
    ("medium.com", &["medium.org"]),
    ("notion.so", &["notion.site", "notion.com"]),
    ("figma.com", &["figma.net"]),
    ("gemini.google.com", &["bard.google.com"]),
];

/// Normalize both URL and CONNECT hosts using the same Windows IDN API as Python.
pub fn canonical_host(raw: &str) -> Option<String> {
    let host = raw.strip_suffix('.').unwrap_or(raw);
    if let Ok(ip) = host.parse::<std::net::IpAddr>() { return Some(ip.to_string()); }
    let ascii = if host.is_ascii() {
        host.to_ascii_lowercase()
    } else {
        use windows::Win32::Globalization::{IdnToAscii, IDN_USE_STD3_ASCII_RULES};
        let utf16: Vec<_> = host.encode_utf16().collect();
        let mut out = [0u16; 256];
        let n = unsafe { IdnToAscii(IDN_USE_STD3_ASCII_RULES, &utf16, Some(&mut out)) };
        if n <= 0 { return None; }
        String::from_utf16(&out[..n as usize]).ok()?.to_ascii_lowercase()
    };
    (ascii.len() <= 253 && ascii.split('.').all(|label|
        !label.is_empty() && label.len() <= 63 && !label.starts_with('-') && !label.ends_with('-')
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))).then_some(ascii)
}

pub const SHOP_RESOURCES: &[&str] = &["ir.ozone.ru", "cdn.ozone.ru", "cdn1.ozone.ru"];

/// The host of a URL, lower case, without "www." handling (like urlsplit(url).hostname).
pub fn hostname(url: &str) -> String {
    let rest = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit_once('@').map(|(_, host)| host).unwrap_or(authority);
    let host = if let Some(inner) = authority.strip_prefix('[') {
        inner.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    canonical_host(host).unwrap_or_default()
}

/// The domains a site rule covers: its own host (without www.) plus its family.
pub fn site_domains(rule: &Rule) -> Vec<String> {
    let mut host = hostname(&rule.target).trim_matches('.').to_string();
    if let Some(stripped) = host.strip_prefix("www.") {
        host = stripped.to_string();
    }
    let mut domains = vec![host.clone()];
    if rule.direct() { return domains; }
    for (root, related) in FAMILIES {
        if host == *root || host.ends_with(&format!(".{root}")) {
            for item in *related {
                if !domains.iter().any(|known| known == item) {
                    domains.push(item.to_string());
                }
            }
        }
    }
    domains
}

pub fn matches(host: &str, domains: &[String]) -> bool {
    let Some(host) = canonical_host(host) else { return false };
    domains.iter().any(|item| host == *item || host.ends_with(&format!(".{item}")))
}

/// Windows path comparison (os.path.normcase).
pub fn normcase(path: &str) -> String {
    path.replace('/', "\\").to_lowercase()
}

/// Whether two paths are the same program. A browser is often started through a launcher next to its
/// real exe (Opera's launcher.exe, Tor's start file, versioned folders), so an exe inside the launcher's
/// folder counts too, unless that folder is a shared root such as Program Files.
pub fn same_program(wanted: &str, running: &str) -> bool {
    let canonical = |path: &str| std::fs::canonicalize(path).map(|p| p.display().to_string())
        .unwrap_or_else(|_| path.to_string());
    let (a, b) = (normcase(&canonical(wanted)), normcase(&canonical(running)));
    let (a, b) = (a.trim_start_matches(r"\\?\").to_string(), b.trim_start_matches(r"\\?\").to_string());
    if a == b {
        return true;
    }
    let Some(folder) = Path::new(&a).parent().map(|p| p.display().to_string()) else { return false };
    let shared = ["program files", "program files (x86)", "programs", "local", "roaming", "appdata", "users", "windows"];
    let last = folder.rsplit('\\').next().unwrap_or("");
    folder.matches('\\').count() >= 2 && !shared.contains(&last) && b.starts_with(&format!("{folder}\\"))
}

pub fn load(folder: &Path) -> Vec<Rule> {
    try_load(folder).unwrap_or_default()
}

pub fn try_load(folder: &Path) -> std::io::Result<Vec<Rule>> {
    let path = folder.join(FILE);
    if !path.try_exists()? { return Ok(Vec::new()); }
    let mut rules = serde_json::from_value::<Vec<Rule>>(crate::state::read_json(&path)?)?;
    if rules.iter().any(|r| !matches!(r.kind.as_str(), "app" | "site") || r.target.trim().is_empty()
        || (r.kind == "site" && hostname(&r.target).is_empty())
        || (r.kind == "app" && (!Path::new(&r.target).is_absolute() || !r.target.to_ascii_lowercase().ends_with(".exe")))) {
        return Err(std::io::Error::other("invalid routing rule"));
    }
    for rule in &mut rules {
        if rule.kind == "app" && rule.target.to_lowercase().contains(r"\windowsapps\") {
            if let Ok(path) = std::fs::canonicalize(&rule.target) {
                rule.target = path.to_string_lossy().trim_start_matches(r"\\?\").to_string();
            }
        }
    }
    Ok(rules)
}

/// The rule for a connection: a site rule for the host first (a site keeps its rule whichever program
/// opens it), then the app rule for the program.
pub fn rule_for<'a>(rules: &'a [Rule], host: &str, exe: Option<&str>) -> Option<&'a Rule> {
    site_rule(rules, host).or_else(|| app_rule(rules, exe?))
}

pub fn site_rule<'a>(rules: &'a [Rule], host: &str) -> Option<&'a Rule> {
    // A broad direct exception must never swallow a protected site, in either list order.
    // Prefer an explicit host over a related domain and keep the first equal match.
    rules.iter().rev().filter(|rule| rule.kind == "site").filter_map(|rule| {
        let domains = site_domains(rule);
        if !matches(host, &domains) { return None; }
        let specificity = if matches(host, &domains[..1]) { domains[0].len() } else { 0 };
        Some(((!rule.direct(), specificity), rule))
    }).max_by_key(|(score, _)| *score).map(|(_, rule)| rule).or_else(|| {
        // Exact resources only. Never feed an inherited host back into suffix matching.
        if !SHOP_RESOURCES.contains(&canonical_host(host)?.as_str()) { return None; }
        site_rule(rules, "ozon.ru").filter(|shop| shop.direct())
    })
}

pub fn app_rule<'a>(rules: &'a [Rule], exe: &str) -> Option<&'a Rule> {
    let wanted = normcase(exe);
    rules.iter().find(|rule| rule.kind == "app" && normcase(&rule.target) == wanted)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site(target: &str) -> Rule {
        Rule { id: "a".into(), kind: "site".into(), name: "n".into(), target: target.into(), profile: None,
               browser: None, keep_server: false, private_only: false, isolated: false, parent: None, zone: false,
               route: None }
    }

    #[test]
    fn protected_sites_win_in_both_orders() {
        let mut broad = site("https://example.org");
        broad.route = Some("direct".into());
        let mut rules = [broad, site("https://secure.example.org")];
        for _ in 0..2 {
            assert!(!site_rule(&rules, "login.secure.example.org").unwrap().direct());
            assert!(site_rule(&rules, "shop.example.org").unwrap().direct());
            rules.reverse();
        }
    }

    #[test]
    fn families_and_subdomains() {
        let rule = site("https://www.youtube.com/");
        let domains = site_domains(&rule);
        assert!(matches("i.ytimg.com", &domains));
        assert!(matches("WWW.YouTube.com.", &domains));
        assert!(!matches("notyoutube.com", &domains));
    }

    #[test]
    fn hostnames() {
        assert_eq!(hostname("https://user@Example.com:8443/a?b"), "example.com");
        assert_eq!(hostname("http://[::1]:80/"), "::1");
        assert_eq!(hostname("example.org"), "example.org");
    }

    #[test]
    fn a_site_keeps_its_rule_in_any_program() {
        let mut app = site("C:/Apps/Discord.exe");
        app.kind = "app".into();
        app.id = "b".into();
        let rules = vec![site("https://discord.com"), app];
        assert_eq!(rule_for(&rules, "discord.com", Some(r"c:\apps\discord.exe")).unwrap().id, "a");
        assert_eq!(rule_for(&rules, "cdn.discordapp.com", None).unwrap().id, "a");
        assert_eq!(rule_for(&rules, "example.org", Some(r"c:\apps\discord.exe")).unwrap().id, "b");
    }
}

#[cfg(test)]
mod program_tests {
    use super::same_program;

    #[test]
    fn launchers_and_real_exes_match() {
        assert!(same_program(r"C:\Apps\Opera\launcher.exe", r"C:\Apps\Opera\113.0.1\opera.exe"));
        assert!(same_program(r"C:\Tor Browser\Browser\firefox.exe", r"c:\tor browser\browser\FIREFOX.EXE"));
        assert!(!same_program(r"C:\Tor Browser\Browser\firefox.exe", r"C:\Program Files\Mozilla Firefox\firefox.exe"));
        assert!(!same_program(r"C:\Program Files\x.exe", r"C:\Program Files\Google\Chrome\Application\chrome.exe"));
        assert!(!same_program(r"C:\Users\me\AppData\Local\b.exe", r"C:\Users\me\AppData\Local\Yandex\browser.exe"));
    }
}
