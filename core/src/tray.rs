//! The tray icon of the core: the old tray's menu (settings, rules, update, turn off) and balloons.
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

#[derive(Clone, Debug)]
pub enum Click {
    Nothing,
    Open,
    InstallUpdate,
}

#[derive(Default)]
pub struct Shared {
    pub update: Mutex<Option<String>>,
    balloons: Mutex<Vec<(String, String, Click)>>,
    last_click: Mutex<Option<Click>>,
    window: AtomicIsize,
    pub data: PathBuf,
}

static SHARED: OnceLock<Arc<Shared>> = OnceLock::new();

const WM_TRAY: u32 = 0x8000 + 1;
const WM_BALLOON: u32 = 0x8000 + 2;

#[repr(C)]
struct NotifyIcon {
    size: u32,
    window: isize,
    id: u32,
    flags: u32,
    callback: u32,
    icon: isize,
    tip: [u16; 128],
    state: u32,
    state_mask: u32,
    info: [u16; 256],
    timeout: u32,
    info_title: [u16; 64],
    info_flags: u32,
    guid: [u8; 16],
    balloon_icon: isize,
}

#[repr(C)]
struct WindowClass {
    size: u32,
    style: u32,
    procedure: extern "system" fn(isize, u32, usize, isize) -> isize,
    class_extra: i32,
    window_extra: i32,
    instance: isize,
    icon: isize,
    cursor: isize,
    background: isize,
    menu_name: *const u16,
    class_name: *const u16,
    small_icon: isize,
}

#[repr(C)]
struct Point {
    x: i32,
    y: i32,
}

#[link(name = "user32")]
extern "system" {
    fn SetTimer(window: isize, id: usize, interval: u32, callback: usize) -> usize;
    fn CreateIcon(instance: isize, width: i32, height: i32, planes: u8, bits: u8,
                  mask: *const u8, image: *const u8) -> isize;
    fn DestroyIcon(icon: isize) -> i32;
    fn RegisterClassExW(class: *const WindowClass) -> u16;
    fn CreateWindowExW(ex: u32, class: *const u16, name: *const u16, style: u32, x: i32, y: i32, w: i32, h: i32,
                       parent: isize, menu: isize, instance: isize, param: isize) -> isize;
    fn DefWindowProcW(window: isize, message: u32, w: usize, l: isize) -> isize;
    fn GetMessageW(message: *mut [u8; 64], window: isize, min: u32, max: u32) -> i32;
    fn TranslateMessage(message: *const [u8; 64]) -> i32;
    fn DispatchMessageW(message: *const [u8; 64]) -> isize;
    fn PostMessageW(window: isize, message: u32, w: usize, l: isize) -> i32;
    fn RegisterWindowMessageW(name: *const u16) -> u32;
    fn CreatePopupMenu() -> isize;
    fn AppendMenuW(menu: isize, flags: u32, id: usize, text: *const u16) -> i32;
    fn TrackPopupMenu(menu: isize, flags: u32, x: i32, y: i32, reserved: i32, window: isize, rect: isize) -> i32;
    fn DestroyMenu(menu: isize) -> i32;
    fn GetCursorPos(point: *mut Point) -> i32;
    fn SetForegroundWindow(window: isize) -> i32;
    fn LoadIconW(instance: isize, name: usize) -> isize;
    fn LoadImageW(instance: isize, name: usize, kind: u32, width: i32, height: i32, flags: u32) -> isize;
    fn GetSystemMetrics(index: i32) -> i32;
    fn MessageBoxW(window: isize, text: *const u16, caption: *const u16, kind: u32) -> i32;
}
#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(name: *const u16) -> isize;
}
#[link(name = "shell32")]
extern "system" {
    fn Shell_NotifyIconW(message: u32, data: *mut NotifyIcon) -> i32;
    fn ExtractIconExW(file: *const u16, index: i32, large: *mut isize, small: *mut isize, count: u32) -> u32;
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

fn copy(target: &mut [u16], text: &str) {
    let units: Vec<u16> = text.encode_utf16().take(target.len() - 1).collect();
    target[..units.len()].copy_from_slice(&units);
    target[units.len()] = 0;
}

fn english() -> bool {
    SHARED.get().is_some_and(|shared| crate::policy::english(&shared.data))
}

fn tr(russian: &str, english_text: &str) -> String {
    if english() { english_text.into() } else { russian.into() }
}

fn icon() -> isize {
    unsafe {
        let own = LoadImageW(GetModuleHandleW(std::ptr::null()), 1, 1, GetSystemMetrics(49), GetSystemMetrics(50), 0);
        if own != 0 {
            return own;
        }
    }
    if let Some(exe) = crate::live::old_exe() {
        let (mut large, mut small) = (0isize, 0isize);
        let path = wide(&exe.to_string_lossy());
        if unsafe { ExtractIconExW(path.as_ptr(), 0, &mut large, &mut small, 1) } > 0 && small != 0 {
            return small;
        }
    }
    unsafe { LoadIconW(0, 32512) }
}

fn base(window: isize) -> NotifyIcon {
    let mut data: NotifyIcon = unsafe { std::mem::zeroed() };
    data.size = std::mem::size_of::<NotifyIcon>() as u32;
    data.window = window;
    data.id = 1;
    data
}

fn add(window: isize) {
    let mut data = base(window);
    data.flags = 0x1 | 0x2 | 0x4; // message, icon, tip
    data.callback = WM_TRAY;
    data.icon = icon();
    copy(&mut data.tip, concat!("Яйцегейт ", env!("YG_APP_VERSION")));
    unsafe { Shell_NotifyIconW(0, &mut data) }; // NIM_ADD
}

fn refresh_clock(window: isize, recreated: bool) {
    use crate::taskclock::{own_zone, pixels, preview_zone, rules, time_in, vpn_display, words};
    use std::cell::RefCell;
    thread_local! {
        static ZONE: RefCell<Option<(String, windows::Win32::System::Time::DYNAMIC_TIME_ZONE_INFORMATION)>> =
            const { RefCell::new(None) };
        static LAST: RefCell<Option<(String, i32)>> = const { RefCell::new(None) };
    }
    let Some(shared) = SHARED.get() else { return };
    let Ok(settings) = crate::state::read_json(&shared.data.join("privacy.json")) else { return };
    let mut data = base(window);
    data.id = 2;
    LAST.with(|last| {
        let Ok(mut last) = last.try_borrow_mut() else { return };
        if recreated { *last = None; }
        let (zone, title) = if vpn_display(&settings) {
            let snapshot = crate::state::read_json(&shared.data.join("vpn-clock.json")).unwrap_or_default();
            let city = snapshot["iana"].as_str().unwrap_or("");
            (preview_zone(&snapshot), format!("{} · {city}", tr("VPN при проверке", "Last VPN check")))
        } else {
            (own_zone(&settings), tr("Моё время", "My time"))
        };
        let time = zone.and_then(|name| ZONE.with(|saved| {
            let mut saved = saved.borrow_mut();
            if saved.as_ref().is_none_or(|(old, _)| *old != name) {
                *saved = rules(&name).map(|zone| (name, zone));
            }
            saved.as_ref().and_then(|(_, zone)| time_in(zone))
        }));
        let Some(time) = time else {
            if last.take().is_some() { unsafe { Shell_NotifyIconW(2, &mut data) }; }
            return;
        };
        let (clock, date) = words(&time);
        let tip = format!("{title} · {clock} · {date}");
        let size = unsafe { GetSystemMetrics(49) }.clamp(16, 128);
        if last.as_ref().is_some_and(|(before, side)| *before == tip && *side == size) { return; }
        let image = pixels(time.wHour, time.wMinute, size as usize);
        let mask = vec![0u8; ((size + 15) / 16 * 2 * size) as usize];
        unsafe {
            data.icon = CreateIcon(0, size, size, 1, 32, mask.as_ptr(), image.as_ptr().cast());
            if data.icon == 0 { return; }
            data.flags = 2 | 4;
            copy(&mut data.tip, &tip);
            let updated = last.is_some() && Shell_NotifyIconW(1, &mut data) != 0;
            if updated || Shell_NotifyIconW(0, &mut data) != 0 {
                *last = Some((tip, size));
            }
            DestroyIcon(data.icon);
        }
    });
}

pub fn remove() {
    if let Some(shared) = SHARED.get() {
        let mut data = base(shared.window.load(Ordering::Relaxed));
        unsafe { Shell_NotifyIconW(2, &mut data) }; // NIM_DELETE
        data.id = 2;
        unsafe { Shell_NotifyIconW(2, &mut data) };
    }
}

/// Spawn the old exe with arguments, without waiting.
pub fn old(args: &[&str], breakaway: bool) {
    let Some(mut command) = crate::live::old_command() else { return };
    command.args(args);
    if breakaway && command.creation_flags(0x0100_0000).spawn().is_ok() {
        return;
    }
    let Some(mut command) = crate::live::old_command() else { return };
    let _ = command.args(args).spawn();
}

fn show_menu(window: isize) {
    let Some(shared) = SHARED.get() else { return };
    let rules = crate::rules::load(&shared.data);
    unsafe {
        let menu = CreatePopupMenu();
        AppendMenuW(menu, 0, 1, wide(&tr("Открыть настройки", "Open settings")).as_ptr());
        let sub = CreatePopupMenu();
        for (index, rule) in rules.iter().enumerate().take(200) {
            AppendMenuW(sub, 0, 100 + index, wide(&rule.name.replace('&', "&&")).as_ptr());
        }
        if rules.is_empty() {
            AppendMenuW(sub, 0x1 | 0x2, 0, wide(&tr("Список пуст", "The list is empty")).as_ptr()); // grayed
        }
        AppendMenuW(menu, 0x10, sub as usize, wide(&tr("Сайты и приложения", "Sites and apps")).as_ptr()); // MF_POPUP
        AppendMenuW(menu, 0, 4, wide(&tr("Какое время видят сайты", "Which time sites see")).as_ptr());
        if let Some(version) = shared.update.lock().unwrap().clone() {
            let text = tr(&format!("Перезапустить и обновить до {version}"), &format!("Restart and update to {version}"));
            AppendMenuW(menu, 0, 2, wide(&text).as_ptr());
        }
        AppendMenuW(menu, 0x800, 0, std::ptr::null()); // separator
        if crate::killswitch::active(&shared.data) {
            AppendMenuW(menu, 0, 5, wide(&tr("Вернуть интернет", "Restore internet")).as_ptr());
        }
        AppendMenuW(menu, 0, 3, wide(&tr("Выключить Яйцегейт", "Turn Yaytsegate off")).as_ptr());
        let mut point = Point { x: 0, y: 0 };
        GetCursorPos(&mut point);
        SetForegroundWindow(window);
        let chosen = TrackPopupMenu(menu, 0x100 | 0x8, point.x, point.y, 0, window, 0); // RETURNCMD | RIGHTBUTTON
        PostMessageW(window, 0, 0, 0);
        DestroyMenu(menu);
        match chosen {
            1 => old(&[], false),
            2 => old(&["--core-task", "install-update"], false),
            3 => turn_off(),
            4 => old(&["--core-task", "zone-check"], false),
            5 => restore_internet(shared.clone()),
            id if id >= 100 => {
                if let Some(rule) = rules.get(id as usize - 100) {
                    old(&["--open-rule", &rule.id], false);
                }
            }
            _ => {}
        }
    }
}

/// The emergency way back: the block "for all programs" is lifted by the core itself (no window, no Python),
/// through the helper task; if the task is gone, the old exe asks for administrator rights. What the user is
/// told comes from the helper's answer and a control connection, never from "the task started".
fn restore_internet(shared: Arc<Shared>) {
    std::thread::spawn(move || {
        use crate::killswitch::Restore;
        shared.balloon(&tr("Возвращаю интернет", "Restoring internet"),
                       &tr("Выключаю kill switch и проверяю подключение…",
                           "Turning the kill switch off and checking the connection…"), Click::Nothing);
        let recovery = tr("Если интернета нет, откройте «Пуск» → «Яйцегейт» → «Восстановление сети».",
                          "If there is no internet, open Start → Yaytsegate → Network recovery.");
        let (title, text) = match crate::killswitch::restore(&shared.data) {
            Restore::Done => (tr("Интернет работает", "The internet works"),
                              tr("Kill switch выключен. Включить его снова можно в «Подключении».",
                                 "The kill switch is off. Turn it on again in Connection.")),
            Restore::LiftedOffline => (tr("Kill switch выключен, но интернета нет", "The kill switch is off, but there is no internet"),
                tr("Яйцегейт ничего не закрывает. Проверьте Wi-Fi или кабель.",
                   "Yaytsegate closes nothing. Check Wi-Fi or the cable.")),
            Restore::StillBlocked(why) => (tr("Интернет всё ещё закрыт", "The internet is still closed"), format!("{} {recovery}", match why {
                "previous_damaged" | "no_previous" => tr("Яйцегейт не знает, какой была настройка брандмауэра раньше, поэтому не стал её менять.",
                                                         "Yaytsegate doesn't know what the firewall setting was before, so it left it alone."),
                "tun_leftover" => tr("TUN включился не до конца, и интернет остался закрытым.",
                                     "TUN didn't finish turning on and the internet stayed closed."),
                _ => tr("Его закрывает не Яйцегейт, а администратор или другая программа.",
                        "It isn't closed by Yaytsegate but by the administrator or another program."),
            })),
            Restore::Failed(error) => (tr("Не удалось вернуть интернет", "Could not restore internet"),
                                       format!("{} {error}. {recovery}", tr("Windows ответила:", "Windows answered:"))),
            Restore::Silent => (tr("Брандмауэр не ответил", "The firewall did not answer"),
                                format!("{} {recovery}", tr("Прошло 45 секунд. Попробуйте ещё раз.", "45 seconds have passed. Try again."))),
            Restore::Busy => (tr("Уже возвращаю интернет", "Already restoring internet"),
                              tr("Подождите, вы уже нажали.", "Wait, you already pressed it.")),
            Restore::NoTask => {
                old(&["--core-task", "lift-kill"], false);
                (tr("Возвращаю интернет", "Restoring internet"),
                 tr("Windows спросит разрешение. Нажмите «Да».",
                    "Windows asks for permission. Press Yes."))
            }
        };
        shared.balloon(&title, &text, Click::Nothing);
    });
}

fn turn_off() {
    std::thread::spawn(|| {
        // A plain Windows question: it opens at once, no window of the app is started for it.
        let text = wide(&tr("Выключить Яйцегейт?\n\nСайты будут открываться как обычно, пока вы не включите его снова.",
                            "Turn Yaytsegate off?\n\nSites open as usual until you turn it on again."));
        let caption = wide("Яйцегейт");
        // MB_YESNO | MB_ICONQUESTION | MB_SETFOREGROUND | MB_TOPMOST
        let answer = unsafe { MessageBoxW(0, text.as_ptr(), caption.as_ptr(), 0x4 | 0x20 | 0x1_0000 | 0x4_0000) };
        if answer == 6 {   // IDYES
            // Away from the scheduled task's job: turning off stops that task, and the core with it.
            old(&["--turn-off"], true);
            remove();
        }
    });
}

fn clicked(click: Click) {
    match click {
        Click::InstallUpdate => old(&["--core-task", "install-update"], false),
        Click::Open => old(&[], false),
        Click::Nothing => {}
    }
}

extern "system" fn procedure(window: isize, message: u32, w: usize, l: isize) -> isize {
    static RECREATED: OnceLock<u32> = OnceLock::new();
    let recreated = *RECREATED.get_or_init(|| unsafe { RegisterWindowMessageW(wide("TaskbarCreated").as_ptr()) });
    if message == recreated {
        add(window);
        refresh_clock(window, true);
        return 0;
    }
    match message {
        0x113 if w == 2 => { refresh_clock(window, false); 0 } // WM_TIMER
        WM_TRAY => {
            match (l & 0xFFFF) as u32 {
                0x202 => old(&[], false),                    // left click: the window
                0x205 | 0x7B => show_menu(window),           // right click / context menu
                0x405 => {                                   // balloon clicked
                    if let Some(click) = SHARED.get().and_then(|s| s.last_click.lock().unwrap().take()) {
                        clicked(click);
                    }
                }
                _ => {}
            }
            0
        }
        WM_BALLOON => {
            let Some(shared) = SHARED.get() else { return 0 };
            let items = std::mem::take(&mut *shared.balloons.lock().unwrap());
            if let Some((title, text, click)) = items.into_iter().last() {
                let mut data = base(window);
                data.flags = 0x10; // NIF_INFO
                copy(&mut data.info_title, &title);
                copy(&mut data.info, &text);
                data.info_flags = 0x1; // NIIF_INFO
                *shared.last_click.lock().unwrap() = Some(click);
                unsafe { Shell_NotifyIconW(1, &mut data) }; // NIM_MODIFY
            }
            0
        }
        _ => unsafe { DefWindowProcW(window, message, w, l) },
    }
}

impl Shared {
    /// Show a balloon; clicking it does `click`.
    pub fn balloon(&self, title: &str, text: &str, click: Click) {
        self.balloons.lock().unwrap().push((title.into(), text.into(), click));
        let window = self.window.load(Ordering::Relaxed);
        if window != 0 {
            unsafe { PostMessageW(window, WM_BALLOON, 0, 0) };
        }
    }
}

/// Start the tray on its own thread.
pub fn start(data: PathBuf) -> Arc<Shared> {
    let shared = Arc::new(Shared { data, ..Default::default() });
    let _ = SHARED.set(shared.clone());
    std::thread::Builder::new().name("tray".into()).spawn(|| unsafe {
        let name = wide("YaytsegateCoreTray");
        let class = WindowClass { size: std::mem::size_of::<WindowClass>() as u32, style: 0, procedure,
            class_extra: 0, window_extra: 0, instance: 0, icon: 0, cursor: 0, background: 0,
            menu_name: std::ptr::null(), class_name: name.as_ptr(), small_icon: 0 };
        RegisterClassExW(&class);
        let window = CreateWindowExW(0, name.as_ptr(), name.as_ptr(), 0, 0, 0, 0, 0, 0, 0, 0, 0);
        if let Some(shared) = SHARED.get() {
            shared.window.store(window, Ordering::Relaxed);
        }
        add(window);
        refresh_clock(window, true);
        SetTimer(window, 2, 5000, 0);
        let mut message = [0u8; 64];
        while GetMessageW(&mut message, 0, 0, 0) > 0 {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }).expect("tray thread");
    shared
}
