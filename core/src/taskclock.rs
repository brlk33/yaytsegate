//! The person's own time on the taskbar. While Windows' clock follows the VPN country (zone.rs, clock.py), a small
//! window lies exactly over the taskbar clock and shows the time the person lives by. Windows' clock stays where it
//! was: nothing is switched off in Windows, a click goes through to it, and it is back the moment this window goes.
use serde_json::Value;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};
use windows::core::{w, BOOL, PCWSTR};
use windows::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, POINT, RECT, SIZE, SYSTEMTIME, WPARAM};
use windows::Win32::Globalization::{GetDateFormatEx, GetTimeFormatEx, DATE_SHORTDATE, TIME_NOSECONDS};
use windows::Win32::Graphics::Gdi::*;
use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED};
use windows::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD};
use windows::Win32::System::SystemInformation::{GetLocalTime, GetSystemTime};
use windows::Win32::System::Time::{EnumDynamicTimeZoneInformation, SystemTimeToTzSpecificLocalTimeEx,
                                   DYNAMIC_TIME_ZONE_INFORMATION};
use windows::Win32::UI::Accessibility::*;
use windows::Win32::UI::HiDpi::*;
use windows::Win32::UI::WindowsAndMessaging::*;

/// The zone the person lives by while Windows shows another one; None: nothing to show.
pub fn own_zone(settings: &Value) -> Option<String> {
    if settings.get("own_clock").and_then(Value::as_bool) == Some(false) {
        return None;
    }
    settings.get("zone_backup").and_then(Value::as_str).filter(|zone| !zone.is_empty()).map(str::to_string)
}

fn text(units: &[u16]) -> String {
    String::from_utf16_lossy(&units[..units.iter().position(|unit| *unit == 0).unwrap_or(units.len())])
}

/// Windows' rules of a zone by its name ("Russian Standard Time").
pub fn rules(name: &str) -> Option<DYNAMIC_TIME_ZONE_INFORMATION> {
    (0..1000).map_while(|index| {
        let mut zone = DYNAMIC_TIME_ZONE_INFORMATION::default();
        (unsafe { EnumDynamicTimeZoneInformation(index, &mut zone) } == 0).then_some(zone)
    }).find(|zone| text(&zone.TimeZoneKeyName) == name)
}

/// The time now in a zone.
pub fn time_in(zone: &DYNAMIC_TIME_ZONE_INFORMATION) -> Option<SYSTEMTIME> {
    let mut local = SYSTEMTIME::default();
    unsafe { SystemTimeToTzSpecificLocalTimeEx(Some(zone), &GetSystemTime(), &mut local) }.ok()?;
    Some(local)
}

/// "17:42" and "16.12.2026", the way this Windows writes them.
pub fn words(time: &SYSTEMTIME) -> (String, String) {
    let (mut clock, mut date) = ([0u16; 64], [0u16; 64]);
    unsafe {
        GetTimeFormatEx(PCWSTR::null(), TIME_NOSECONDS, Some(time), PCWSTR::null(), Some(&mut clock));
        GetDateFormatEx(PCWSTR::null(), DATE_SHORTDATE, Some(time), PCWSTR::null(), Some(&mut date), PCWSTR::null());
    }
    (text(&clock), text(&date))
}

/// What part of the clock button is covered: all of it, or only the words when the bell stands next to them.
pub fn covered(width: i32, words: i32, scale: f32) -> i32 {
    let padding = (14.0 * scale).round() as i32;
    if width > words + padding + (14.0 * scale) as i32 { words + padding } else { width }
}

struct Face {
    window: HWND,
    bar: HWND,
    place: RECT,
    shown: (String, String),
    column: Vec<u32>,
    looks: u32,
}

fn class_of(window: HWND) -> String {
    let mut name = [0u16; 96];
    unsafe { GetClassNameW(window, &mut name) };
    text(&name)
}

fn rect(window: HWND) -> RECT {
    let mut area = RECT::default();
    let _ = unsafe { GetWindowRect(window, &mut area) };
    area
}

/// The taskbars of every monitor.
fn bars() -> Vec<HWND> {
    let mut found = Vec::new();
    unsafe {
        if let Ok(main) = FindWindowW(w!("Shell_TrayWnd"), PCWSTR::null()) {
            found.push(main);
        }
        let mut after = None;
        while let Ok(next) = FindWindowExW(None, after, w!("Shell_SecondaryTrayWnd"), PCWSTR::null()) {
            found.push(next);
            after = Some(next);
        }
    }
    found
}

extern "system" fn gather(window: HWND, list: LPARAM) -> BOOL {
    unsafe { (*(list.0 as *mut Vec<HWND>)).push(window) };
    true.into()
}

fn children(window: HWND) -> Vec<HWND> {
    let mut list: Vec<HWND> = Vec::new();
    let _ = unsafe { EnumChildWindows(Some(window), Some(gather), LPARAM(&mut list as *mut _ as isize)) };
    list
}

/// The taskbar clock on the screen: its own window on Windows 10, a button inside the taskbar on Windows 11.
fn clock_place(automation: &IUIAutomation, bar: HWND) -> Option<RECT> {
    let kids = children(bar);
    if let Some(old) = kids.iter().find(|kid| matches!(class_of(**kid).as_str(), "TrayClockWClass" | "ClockButton")) {
        return Some(rect(*old));
    }
    let host = kids.iter().find(|kid| class_of(**kid).ends_with("DesktopWindowContentBridge"))?;
    unsafe {
        let root = automation.ElementFromHandle(*host).ok()?;
        let condition = automation.CreatePropertyCondition(UIA_ClassNamePropertyId, &"SystemTray.OmniButton".into()).ok()?;
        let button = root.FindFirst(TreeScope_Descendants, &condition).ok()?;
        button.CurrentBoundingRectangle().ok()
    }
}

extern "system" fn procedure(window: HWND, message: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    match message {
        WM_NCHITTEST => LRESULT(-1), // HTTRANSPARENT: the click belongs to Windows' clock
        _ => unsafe { DefWindowProcW(window, message, w, l) },
    }
}

fn light_taskbar() -> bool {
    let (mut value, mut size) = (0u32, 4u32);
    unsafe {
        let _ = RegGetValueW(HKEY_CURRENT_USER, w!(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"),
                             w!("SystemUsesLightTheme"), RRF_RT_REG_DWORD, None, Some(&mut value as *mut _ as *mut _),
                             Some(&mut size));
    }
    value == 1
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().collect()
}

impl Face {
    fn new(bar: HWND) -> Option<Self> {
        let style = WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW;
        let window = unsafe {
            CreateWindowExW(style, w!("YaytsegateClock"), w!(""), WS_POPUP, 0, 0, 1, 1, None, None, None, None)
        }.ok()?;
        unsafe {        // a part of the taskbar: it slides out and hides together with it
            SetWindowLongPtrW(window, GWL_STYLE, WS_CHILD.0 as isize);
            if let Err(_e) = SetParent(window, Some(bar)) {
                let _ = DestroyWindow(window);
                return None;
            }
        }
        Some(Self { window, bar, place: RECT::default(), shown: Default::default(), column: Vec::new(), looks: 0 })
    }

    fn alive(&self) -> bool {
        unsafe { IsWindow(Some(self.window)).as_bool() && IsWindow(Some(self.bar)).as_bool() }
    }

    /// One look: where the clock is now, what stands behind it, what time it is.
    fn refresh(&mut self, automation: &IUIAutomation, zone: &DYNAMIC_TIME_ZONE_INFORMATION) {
        let bar = rect(self.bar);
        let Some(shown) = time_in(zone).map(|time| words(&time)) else { return };
        let out = self.slid_out(bar);
        // asking the taskbar where its clock is costs milliseconds: rarely, and never while it is hidden
        self.looks = if out && self.looks < 5 { self.looks + 1 } else { 0 };
        let place = if self.column.is_empty() || out && (self.looks == 1 || shown != self.shown) {
            let Some(place) = clock_place(automation, self.bar) else { return };
            RECT { left: place.left - bar.left, top: place.top - bar.top, right: place.right - bar.left,
                   bottom: place.bottom - bar.top }
        } else {
            self.place
        };
        if place.right <= place.left || place.bottom <= place.top {
            return;
        }
        let column = self.behind(bar, place).unwrap_or_else(|| self.column.clone());
        if column.is_empty() || (column == self.column && place == self.place && shown == self.shown) {
            return;
        }
        (self.column, self.place, self.shown) = (column, place, shown);
        self.draw();
    }

    /// Fully on the screen: not hidden and not on its way.
    fn slid_out(&self, bar: RECT) -> bool {
        let mut info = MONITORINFO { cbSize: size_of::<MONITORINFO>() as u32, ..Default::default() };
        let known = unsafe {
            GetMonitorInfoW(MonitorFromWindow(self.bar, MONITOR_DEFAULTTONEAREST), &mut info).as_bool()
        };
        known && bar.bottom <= info.rcMonitor.bottom && bar.top >= info.rcMonitor.top
    }

    /// The colours of the taskbar right beside the clock, top to bottom. None while the taskbar is hidden or moving.
    fn behind(&self, bar: RECT, place: RECT) -> Option<Vec<u32>> {
        if !self.slid_out(bar) {
            return None;
        }
        unsafe {
            let height = place.bottom - place.top;
            let screen = GetDC(None);
            let memory = CreateCompatibleDC(Some(screen));
            let (bitmap, pixels) = canvas(memory, 1, height)?;
            let before = SelectObject(memory, bitmap.into());
            let copied = BitBlt(memory, 0, 0, 1, height, Some(screen), bar.left + place.left - 3, bar.top + place.top, SRCCOPY);
            let column = std::slice::from_raw_parts(pixels, height as usize).iter().map(|p| p | 0xFF00_0000).collect();
            SelectObject(memory, before);
            let _ = DeleteObject(bitmap.into());
            let _ = DeleteDC(memory);
            ReleaseDC(None, screen);
            copied.ok().map(|_| column)
        }
    }

    fn draw(&self) {
        unsafe {
            let scale = GetDpiForWindow(self.bar).max(96) as f32 / 96.0;
            let (full, height) = (self.place.right - self.place.left, self.place.bottom - self.place.top);
            let screen = GetDC(None);
            let memory = CreateCompatibleDC(Some(screen));
            let font = CreateFontW(-(12.0 * scale).round() as i32, 0, 0, 0, 400, 0, 0, 0, DEFAULT_CHARSET,
                                   OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, ANTIALIASED_QUALITY, 0,
                                   w!("Segoe UI Variable Text"));
            let old_font = SelectObject(memory, font.into());
            let wide_of = |line: &str| {
                let mut size = SIZE::default();
                let _ = GetTextExtentPoint32W(memory, &wide(line), &mut size);
                size
            };
            let windows = words(&GetLocalTime());        // the words that have to be covered
            let widest = [&windows.0, &windows.1, &self.shown.0, &self.shown.1].iter().map(|l| wide_of(l).cx).max().unwrap_or(0);
            let width = covered(full, widest, scale);
            if let Some((bitmap, pixels)) = canvas(memory, width, height) {
                let before = SelectObject(memory, bitmap.into());
                let area = std::slice::from_raw_parts_mut(pixels, (width * height) as usize);
                let light = light_taskbar();
                // the words are drawn white on black first: their brightness is the coverage
                area.fill(0);
                SetBkMode(memory, TRANSPARENT);
                SetTextColor(memory, COLORREF(0x00FF_FFFF));
                let line = (16.0 * scale).round() as i32;
                let top = (height - 2 * line) / 2;
                for (number, words) in [&self.shown.0, &self.shown.1].into_iter().enumerate() {
                    let size = wide_of(words);
                    let x = width - (7.0 * scale).round() as i32 - size.cx;
                    let _ = TextOutW(memory, x, top + line * number as i32 + (line - size.cy) / 2, &wide(words));
                }
                let _ = GdiFlush();
                let ink: u32 = if light { 0x1A } else { 0xFF };
                for (index, pixel) in area.iter_mut().enumerate() {
                    let cover = (*pixel >> 8) & 0xFF;
                    let back = self.column[index / width as usize];
                    let mix = |shift: u32| (((back >> shift) & 0xFF) * (255 - cover) + ink * cover) / 255;
                    *pixel = 0xFF00_0000 | mix(16) << 16 | mix(8) << 8 | mix(0);
                }
                let (origin, at) = (POINT::default(), POINT { x: self.place.left, y: self.place.top });
                let blend = BLENDFUNCTION { BlendOp: AC_SRC_OVER as u8, SourceConstantAlpha: 255,
                                            AlphaFormat: AC_SRC_ALPHA as u8, ..Default::default() };
                let _ = UpdateLayeredWindow(self.window, Some(screen), Some(&at), Some(&SIZE { cx: width, cy: height }),
                                            Some(memory), Some(&origin), COLORREF(0), Some(&blend), ULW_ALPHA);
                let _ = SetWindowPos(self.window, Some(HWND_TOP), 0, 0, 0, 0,
                                     SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW);
                SelectObject(memory, before);
                let _ = DeleteObject(bitmap.into());
            }
            SelectObject(memory, old_font);
            let _ = DeleteObject(font.into());
            let _ = DeleteDC(memory);
            ReleaseDC(None, screen);
        }
    }
}

impl Drop for Face {
    fn drop(&mut self) {
        let _ = unsafe { DestroyWindow(self.window) };
    }
}

/// A 32-bit picture, rows top to bottom, with its pixels.
unsafe fn canvas(memory: HDC, width: i32, height: i32) -> Option<(HBITMAP, *mut u32)> {
    let info = BITMAPINFO { bmiHeader: BITMAPINFOHEADER { biSize: size_of::<BITMAPINFOHEADER>() as u32, biWidth: width,
        biHeight: -height, biPlanes: 1, biBitCount: 32, ..Default::default() }, ..Default::default() };
    let mut pixels = std::ptr::null_mut();
    let bitmap = unsafe { CreateDIBSection(Some(memory), &info, DIB_RGB_COLORS, &mut pixels, None, 0) }.ok()?;
    (!pixels.is_null()).then_some((bitmap, pixels as *mut u32))
}

/// Own thread: sleeps while Windows shows the person's own time, otherwise looks at the taskbar once a second.
pub fn start(data: PathBuf) {
    let _ = std::thread::Builder::new().name("clock".into()).spawn(move || run(data, None));
}

pub fn run(data: PathBuf, until: Option<Duration>) {
    let began = std::time::Instant::now();
    let file = data.join("privacy.json");
    let (mut stamp, mut zone): (Option<SystemTime>, Option<DYNAMIC_TIME_ZONE_INFORMATION>) = (None, None);
    let mut faces: Vec<Face> = Vec::new();
    let mut automation: Option<IUIAutomation> = None;
    while until.is_none_or(|time| began.elapsed() < time) {
        let now = std::fs::metadata(&file).and_then(|meta| meta.modified()).ok();
        if now != stamp {
            stamp = now;
            zone = crate::state::read_json(&file).ok().and_then(|data| own_zone(&data)).and_then(|name| rules(&name));
        }
        let Some(own) = zone else {
            faces.clear();
            pump();
            std::thread::sleep(Duration::from_secs(2));
            continue;
        };
        if automation.is_none() {
            unsafe {
                SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
                let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
                let class = WNDCLASSW { lpfnWndProc: Some(procedure), lpszClassName: w!("YaytsegateClock"), ..Default::default() };
                RegisterClassW(&class);
                automation = CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER).ok();
            }
        }
        if let Some(automation) = &automation {
            faces.retain(Face::alive);       // Explorer started again: its windows and ours are gone
            for bar in bars() {
                if !faces.iter().any(|face| face.bar == bar) {
                    faces.extend(Face::new(bar));
                }
            }
            for face in &mut faces {
                face.refresh(automation, &own);
            }
        }
        for _ in 0..10 {
            pump();
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

fn pump() {
    let mut message = MSG::default();
    while unsafe { PeekMessageW(&mut message, None, 0, 0, PM_REMOVE) }.as_bool() {
        unsafe { DispatchMessageW(&message) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn shown_only_while_windows_has_another_zone() {
        assert_eq!(own_zone(&json!({})), None);
        assert_eq!(own_zone(&json!({"zone_backup": ""})), None);
        assert_eq!(own_zone(&json!({"zone_backup": "Russian Standard Time"})).as_deref(), Some("Russian Standard Time"));
        assert_eq!(own_zone(&json!({"zone_backup": "Russian Standard Time", "own_clock": false})), None);
    }

    #[test]
    fn time_is_counted_in_the_persons_zone() {
        let (moscow, utc) = (rules("Russian Standard Time").unwrap(), rules("UTC").unwrap());
        let (here, there) = (time_in(&moscow).unwrap(), time_in(&utc).unwrap());
        assert_eq!((here.wHour + 24 - there.wHour) % 24, 3);
        assert!(rules("No Such Zone").is_none());
        let (clock, date) = words(&here);
        assert!(!clock.is_empty() && !date.is_empty());
    }

    #[test]
    fn the_bell_beside_the_clock_stays_visible() {
        assert_eq!(covered(70, 57, 1.0), 70);
        assert_eq!(covered(96, 57, 1.0), 71);
    }
}
