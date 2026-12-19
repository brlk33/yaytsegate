//! Home time as an ordinary notification-area icon. No windows over Explorer or UI Automation.
use serde_json::Value;
use windows::core::PCWSTR;
use windows::Win32::Foundation::SYSTEMTIME;
use windows::Win32::Globalization::{GetDateFormatEx, GetTimeFormatEx, DATE_SHORTDATE, TIME_NOSECONDS};
use windows::Win32::System::SystemInformation::GetSystemTime;
use windows::Win32::System::Time::{EnumDynamicTimeZoneInformation, SystemTimeToTzSpecificLocalTimeEx,
                                   DYNAMIC_TIME_ZONE_INFORMATION};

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


/// A two-line face, hours above minutes. Draw in a 16-unit grid scaled to the small icon size.
pub fn pixels(hour: u16, minute: u16, size: usize) -> Vec<u32> {
    const DIGITS: [[u8; 7]; 10] = [
        [14,17,17,17,17,17,14], [4,12,4,4,4,4,14], [14,17,1,2,4,8,31],
        [30,1,1,14,1,1,30], [2,6,10,18,31,2,2], [31,16,16,30,1,1,30],
        [14,16,16,30,17,17,14], [31,1,2,4,8,8,8], [14,17,17,14,17,17,14],
        [14,17,17,15,1,1,14],
    ];
    let mut image = vec![0xff152536; size * size];
    for y in 0..size {
        let row = y * 16 / size;
        if row % 8 == 7 { continue; }
        let value = if row < 8 { hour } else { minute } as usize;
        for x in 0..size {
            let col = x * 16 / size;
            let (digit, bit) = match col {
                2..=6 => (value / 10, 6 - col),
                9..=13 => (value % 10, 13 - col),
                _ => continue,
            };
            if DIGITS[digit][row % 8] & (1 << bit) != 0 {
                image[y * size + x] = if row < 8 { 0xffffffff } else { 0xff76e2ff };
            }
        }
    }
    image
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
    fn minutes_change_only_the_lower_line() {
        for size in [16, 20, 24, 32] {
            let a = pixels(23, 59, size);
            let b = pixels(23, 0, size);
            assert_eq!(&a[..size*size/2], &b[..size*size/2]);
            assert_ne!(a, b);
        }
    }
}
