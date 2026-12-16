//! Shows the person's own time over the taskbar clock for some seconds: taskclock <folder with privacy.json> <seconds>
fn main() {
    let mut args = std::env::args().skip(1);
    let folder = args.next().expect("folder");
    let seconds = args.next().and_then(|value| value.parse().ok()).unwrap_or(10);
    ygcore::taskclock::run(folder.into(), Some(std::time::Duration::from_secs(seconds)));
}
