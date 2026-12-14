//! Safe events for the crash report (the same file and format as incident.py). Only fixed words go in:
//! a component, an action, a result, a code and states from a fixed list. No free text, ever.
use std::io::Write;
use std::path::Path;

const KEEP_BYTES: u64 = 400 * 300;

/// `comp`, `act` and `code` must be words from incident.py's lists; anything else is cleaned there anyway.
pub fn record(data: &Path, comp: &str, act: &str, ok: bool, code: &str, state: &[(&str, &str)]) {
    let folder = data.join("logs");
    let _ = std::fs::create_dir_all(&folder);
    let file = folder.join("events.jsonl");
    if std::fs::metadata(&file).map(|meta| meta.len() > KEEP_BYTES * 2).unwrap_or(false) {
        // incident.py trims to the last lines when it writes; here, keep the file from growing without bound
        if let Ok(text) = std::fs::read_to_string(&file) {
            let lines: Vec<&str> = text.lines().collect();
            let tail = lines[lines.len().saturating_sub(400)..].join("\n") + "\n";
            let _ = std::fs::write(&file, tail);
        }
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0);
    let mut event = serde_json::json!({"t": (now * 1000.0).round() / 1000.0, "comp": comp, "act": act, "ok": ok,
                                       "code": code, "op": null, "pid": std::process::id()});
    if !state.is_empty() {
        let map: serde_json::Map<String, serde_json::Value> =
            state.iter().map(|(key, value)| (key.to_string(), serde_json::Value::from(*value))).collect();
        event["state"] = serde_json::Value::Object(map);
    }
    if let Ok(mut handle) = std::fs::OpenOptions::new().create(true).append(true).open(&file) {
        let _ = writeln!(handle, "{event}");
    }
}
