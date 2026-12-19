//! Show the tray and optional home-time icon for a few seconds.
fn main() {
    let mut args = std::env::args().skip(1);
    let folder = args.next().expect("folder");
    let seconds = args.next().and_then(|value| value.parse().ok()).unwrap_or(10);
    let _tray = ygcore::tray::start(folder.into());
    std::thread::sleep(std::time::Duration::from_secs(seconds));
    ygcore::tray::remove();
}
