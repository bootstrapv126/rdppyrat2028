//! Lấy thông tin hệ điều hành Windows đang chạy: tên, phiên bản (22H2, 24H2...),
//! build + UBR (vd. 19045.3803) và kiến trúc gốc của hệ điều hành.
//!
//! Nguồn chính là registry `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`
//! (CurrentBuildNumber + UBR — đây chính là số build mà `winver` hiển thị).
//! Nếu không đọc được registry thì dùng lệnh `ver`.

use std::fmt;
use std::path::PathBuf;

#[cfg(windows)]
use anyhow::Context;
use anyhow::Result;

use crate::build::{Build, windows_version_of};
use crate::winbindex::Arch;

#[derive(Debug, Clone)]
pub struct OsInfo {
    /// vd. "Windows 11 Pro"
    pub product_name: String,
    /// vd. "23H2" (DisplayVersion / ReleaseId)
    pub display_version: Option<String>,
    pub edition: Option<String>,
    /// Build đầy đủ, vd. 22631.4460
    pub build: Build,
    /// Kiến trúc gốc của Windows (không phải của tiến trình này).
    pub arch: Arch,
    /// vd. C:\Windows
    pub system_root: PathBuf,
    /// Nguồn thông tin: "registry" hoặc "ver"
    pub source: &'static str,
}

impl OsInfo {
    /// Khóa phiên bản tương ứng trong Winbindex, vd. `22H2`, `11-23H2`.
    pub fn winbindex_key(&self) -> Option<&'static str> {
        windows_version_of(self.build.major)
    }
}

impl fmt::Display for OsInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.product_name)?;
        if let Some(v) = &self.display_version {
            write!(f, " {v}")?;
        }
        write!(
            f,
            " — build {} ({}) — {}",
            self.build,
            self.winbindex_key().unwrap_or("?"),
            self.arch.name()
        )
    }
}

/// Chuyển giá trị PROCESSOR_ARCHITECTURE (AMD64, x86, ARM64, ARM) sang [`Arch`].
#[cfg_attr(not(windows), allow(dead_code))]
pub fn arch_from_processor_architecture(s: &str) -> Option<Arch> {
    match s.trim().to_ascii_uppercase().as_str() {
        "AMD64" | "X64" | "EM64T" => Some(Arch::X64),
        "X86" | "I386" | "I686" => Some(Arch::X86),
        "ARM64" | "AARCH64" => Some(Arch::Arm64),
        "ARM" => Some(Arch::Arm),
        _ => None,
    }
}

/// Kiến trúc gốc của Windows lấy từ biến môi trường (dùng khi không đọc được registry).
/// Tiến trình 32-bit chạy trên Windows 64-bit thấy giá trị thật trong PROCESSOR_ARCHITEW6432.
#[cfg_attr(not(windows), allow(dead_code))]
fn arch_from_env() -> Option<Arch> {
    ["PROCESSOR_ARCHITEW6432", "PROCESSOR_ARCHITECTURE"]
        .iter()
        .filter_map(|v| std::env::var(v).ok())
        .find_map(|v| arch_from_processor_architecture(&v))
}

/// Windows 11 vẫn ghi "Windows 10" trong ProductName; sửa lại theo số build.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn fix_product_name(name: &str, build: u32) -> String {
    if build >= 22000 && name.contains("Windows 10") {
        name.replacen("Windows 10", "Windows 11", 1)
    } else {
        name.to_string()
    }
}

/// Phát hiện hệ điều hành đang chạy.
pub fn detect() -> Result<OsInfo> {
    #[cfg(windows)]
    {
        match detect_registry() {
            Ok(i) => Ok(i),
            Err(e) => {
                eprintln!("  ! không đọc được registry ({e:#}), dùng lệnh `ver`");
                detect_ver()
            }
        }
    }
    #[cfg(not(windows))]
    {
        anyhow::bail!(
            "không phải Windows: không tự lấy được phiên bản hệ điều hành.\n\
             Hãy chỉ định build, vd. --build 19045.3803 (có thể kèm --system-root <thư mục Windows>)"
        )
    }
}

#[cfg(windows)]
fn detect_registry() -> Result<OsInfo> {
    use winreg::RegKey;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let cv = hklm
        .open_subkey_with_flags(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            KEY_READ | KEY_WOW64_64KEY,
        )
        .context("mở khóa CurrentVersion")?;
    let s = |n: &str| {
        cv.get_value::<String, _>(n)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };

    let major: u32 = s("CurrentBuildNumber")
        .or_else(|| s("CurrentBuild"))
        .context("thiếu CurrentBuildNumber")?
        .parse()
        .context("CurrentBuildNumber không phải số")?;
    let ubr = cv.get_value::<u32, _>("UBR").ok();

    let arch = hklm
        .open_subkey_with_flags(
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
            KEY_READ | KEY_WOW64_64KEY,
        )
        .and_then(|k| k.get_value::<String, _>("PROCESSOR_ARCHITECTURE"))
        .ok()
        .and_then(|a| arch_from_processor_architecture(&a))
        .or_else(arch_from_env)
        .unwrap_or(Arch::host());

    let system_root = s("SystemRoot")
        .or_else(|| std::env::var("SystemRoot").ok())
        .unwrap_or_else(|| r"C:\Windows".into());

    Ok(OsInfo {
        product_name: fix_product_name(
            &s("ProductName").unwrap_or_else(|| "Windows".into()),
            major,
        ),
        display_version: s("DisplayVersion").or_else(|| s("ReleaseId")),
        edition: s("EditionID"),
        build: Build::new(major, ubr),
        arch,
        system_root: PathBuf::from(system_root),
        source: "registry",
    })
}

#[cfg(windows)]
fn detect_ver() -> Result<OsInfo> {
    let build = crate::build::detect_local_build_ver()?;
    Ok(OsInfo {
        product_name: fix_product_name("Windows", build.major),
        display_version: None,
        edition: None,
        build,
        arch: arch_from_env().unwrap_or(Arch::host()),
        system_root: PathBuf::from(
            std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()),
        ),
        source: "ver",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn processor_arch() {
        assert_eq!(arch_from_processor_architecture("AMD64"), Some(Arch::X64));
        assert_eq!(arch_from_processor_architecture("ARM64"), Some(Arch::Arm64));
        assert_eq!(arch_from_processor_architecture("x86"), Some(Arch::X86));
        assert_eq!(arch_from_processor_architecture("IA64"), None);
    }

    #[test]
    fn product_name() {
        assert_eq!(fix_product_name("Windows 10 Pro", 22631), "Windows 11 Pro");
        assert_eq!(fix_product_name("Windows 10 Pro", 19045), "Windows 10 Pro");
    }
}
