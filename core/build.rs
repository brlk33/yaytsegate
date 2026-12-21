//! Windows resources for yaytsegate-core.exe: the app icon (tray) and the name Task Manager shows.
use std::path::PathBuf;
use std::process::Command;

/// A wide string for the resource compiler, non-ASCII letters as \xNNNN (windres ignores code pages).
fn escaped(text: &str) -> String {
    text.encode_utf16()
        .map(|unit| if unit < 128 { (unit as u8 as char).to_string() } else { format!("\\x{unit:04x}") })
        .collect()
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../gate.ico");
    println!("cargo:rerun-if-env-changed=YG_VERSION");
    let version = std::env::var("YG_VERSION").unwrap_or_else(|_| std::env::var("CARGO_PKG_VERSION").unwrap());
    println!("cargo:rustc-env=YG_APP_VERSION={version}");
    let mut numbers: Vec<u32> = version.split('.').filter_map(|part| part.parse().ok()).collect();
    numbers.resize(4, 0);
    let commas = numbers.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let icon = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("..").join("gate.ico");
    let icon = icon.display().to_string().replace('\\', "/");
    let name = escaped("Яйцегейт");
    let rc = format!(r##"1 ICON "{icon}"
1 VERSIONINFO
FILEVERSION {commas}
PRODUCTVERSION {commas}
FILEOS 0x40004
FILETYPE 0x1
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "041904B0"
    BEGIN
      VALUE "CompanyName", "Yaytsa Cloud"
      VALUE "FileDescription", L"{name}"
      VALUE "FileVersion", "{version}"
      VALUE "ProductName", L"{name}"
      VALUE "ProductVersion", "{version}"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x0419, 1200
  END
END
"##);
    let source = out.join("core.rc");
    let object = out.join("core-res.o");
    std::fs::write(&source, rc).unwrap();
    println!("cargo:rerun-if-env-changed=WINDRES");
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") && std::env::var_os("WINDRES").is_none() {
        let resource = out.join("core.res");
        // The SDK tool may decode absolute paths in the system code page. Use local ASCII names.
        std::fs::copy("../gate.ico", out.join("gate.ico")).unwrap();
        let local = std::fs::read_to_string(&source).unwrap().replace(&icon, "gate.ico");
        std::fs::write(out.join("local.rc"), local).unwrap();
        let result = Command::new("rc.exe").current_dir(&out)
            .args(["/nologo", "/fo", "core.res", "local.rc"]).output();
        if result.is_ok_and(|output| output.status.success()) && resource.is_file() {
            println!("cargo:rustc-link-arg-bins={}", resource.display());
            return;
        }
    }
    let tool = std::env::var("WINDRES").unwrap_or_else(|_| "x86_64-w64-mingw32-windres".into());
    let status = Command::new(tool).arg(&source).arg("-O").arg("coff").arg("-o").arg(&object).status();
    match status {
        Ok(status) if status.success() => println!("cargo:rustc-link-arg-bins={}", object.display()),
        _ => println!("cargo:warning=windres failed: the core is built without icon and version info"),
    }
}
