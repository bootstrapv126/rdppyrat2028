//! Số hiệu build Windows (vd. `19045.3803`) và bảng ánh xạ phiên bản → build gốc.

use std::fmt;
use std::str::FromStr;

use anyhow::{Context, Result, bail};

/// Một build Windows: `major` (vd. 19045) và UBR – Update Build Revision (vd. 3803).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Build {
    pub major: u32,
    pub ubr: Option<u32>,
}

impl Build {
    pub fn new(major: u32, ubr: Option<u32>) -> Self {
        Self { major, ubr }
    }

    /// Các build chỉ khác nhau bởi "enablement package" dùng chung bộ file và chung UBR:
    /// 19041–19045 (Win10 2004→22H2), 18362/18363, 22621/22631 (Win11 22H2/23H2),
    /// 26100/26200/26300 (Win11 24H2/25H2). Ví dụ 22631.4460 dùng đúng file của 22621.4460.
    pub fn family(self) -> u32 {
        match self.major {
            18362 | 18363 => 18362,
            19041..=19045 => 19041,
            22621 | 22631 => 22621,
            26100 | 26200 | 26300 => 26100,
            m => m,
        }
    }

    /// Cùng một bản cập nhật (cùng họ build và cùng UBR).
    pub fn same_update(self, other: Build) -> bool {
        self.family() == other.family() && self.ubr == other.ubr
    }
}

/// Sắp xếp theo (họ build, UBR) để 19041.x và 19045.x so sánh được với nhau.
impl Ord for Build {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.family(), self.ubr, self.major).cmp(&(other.family(), other.ubr, other.major))
    }
}

impl PartialOrd for Build {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Build {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.ubr {
            Some(u) => write!(f, "{}.{}", self.major, u),
            None => write!(f, "{}", self.major),
        }
    }
}

impl FromStr for Build {
    type Err = anyhow::Error;

    /// Chấp nhận `19045`, `19045.3803` hoặc dạng đầy đủ `10.0.19045.3803`.
    fn from_str(s: &str) -> Result<Self> {
        let parts: Vec<&str> = s.trim().split('.').collect();
        let nums: Vec<u32> = parts
            .iter()
            .map(|p| p.parse::<u32>())
            .collect::<Result<_, _>>()
            .with_context(|| format!("build không hợp lệ: {s:?}"))?;
        match nums.as_slice() {
            [major] => Ok(Build::new(*major, None)),
            [major, ubr] => Ok(Build::new(*major, Some(*ubr))),
            [10, 0, major] => Ok(Build::new(*major, None)),
            [10, 0, major, ubr] => Ok(Build::new(*major, Some(*ubr))),
            _ => bail!("build không hợp lệ: {s:?} (ví dụ hợp lệ: 19045 hoặc 19045.3803)"),
        }
    }
}

/// Build gốc (RTM) của từng khóa phiên bản Windows mà Winbindex dùng.
pub fn base_build_of(windows_version: &str) -> Option<u32> {
    Some(match windows_version.to_ascii_lowercase().as_str() {
        "1507" => 10240,
        "1511" => 10586,
        "1607" => 14393,
        "1703" => 15063,
        "1709" => 16299,
        "1803" => 17134,
        "1809" => 17763,
        "1903" => 18362,
        "1909" => 18363,
        "2004" => 19041,
        "20h2" => 19042,
        "21h1" => 19043,
        "21h2" => 19044,
        "22h2" => 19045,
        "11-21h2" => 22000,
        "11-22h2" => 22621,
        "11-23h2" => 22631,
        "11-24h2" => 26100,
        "11-25h2" => 26200,
        "11-26h1" => 28000,
        _ => return None,
    })
}

/// Ngược lại với [`base_build_of`]: build → khóa phiên bản Winbindex.
pub fn windows_version_of(major: u32) -> Option<&'static str> {
    Some(match major {
        10240 => "1507",
        10586 => "1511",
        14393 => "1607",
        15063 => "1703",
        16299 => "1709",
        17134 => "1803",
        17763 => "1809",
        18362 => "1903",
        18363 => "1909",
        19041 => "2004",
        19042 => "20H2",
        19043 => "21H1",
        19044 => "21H2",
        19045 => "22H2",
        22000 => "11-21H2",
        22621 => "11-22H2",
        22631 => "11-23H2",
        26100 => "11-24H2",
        26200 => "11-25H2",
        28000 => "11-26H1",
        _ => return None,
    })
}

/// Chuẩn hóa tên phiên bản người dùng nhập về đúng khóa Winbindex.
/// `22H2`, `win10-22h2`, `Windows 10 22H2` → `22h2`; `11 24H2`, `win11-24h2` → `11-24h2`.
pub fn normalize_windows_version(s: &str) -> String {
    let mut v = s.trim().to_ascii_lowercase().replace([' ', '_'], "-");
    for prefix in ["windows-", "windows", "win-", "win"] {
        if let Some(rest) = v.strip_prefix(prefix) {
            v = rest.to_string();
            break;
        }
    }
    if let Some(rest) = v.strip_prefix("10-") {
        v = rest.to_string();
    }
    v
}

/// Lấy build của máy Windows đang chạy bằng lệnh `ver` (dự phòng khi không đọc được registry).
#[cfg(windows)]
pub fn detect_local_build_ver() -> Result<Build> {
    let out = std::process::Command::new("cmd")
        .args(["/C", "ver"])
        .output()
        .context("không chạy được `cmd /C ver`")?;
    let text = String::from_utf8_lossy(&out.stdout);
    parse_ver_output(&text)
        .with_context(|| format!("không đọc được build từ kết quả `ver`: {}", text.trim()))
}

/// Phân tích chuỗi như `Microsoft Windows [Version 10.0.19045.3803]`.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn parse_ver_output(text: &str) -> Option<Build> {
    let start = text.find('[')?;
    let end = text[start..].find(']')? + start;
    let inner = &text[start + 1..end];
    let ver = inner.split_whitespace().last()?;
    ver.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_builds() {
        assert_eq!("19045".parse::<Build>().unwrap(), Build::new(19045, None));
        assert_eq!(
            "19045.3803".parse::<Build>().unwrap(),
            Build::new(19045, Some(3803))
        );
        assert_eq!(
            "10.0.22631.4460".parse::<Build>().unwrap(),
            Build::new(22631, Some(4460))
        );
        assert!("abc".parse::<Build>().is_err());
        assert!(Build::new(19045, Some(10)) > Build::new(19045, Some(9)));
        assert!(Build::new(19041, Some(3803)) > Build::new(19045, Some(3758)));
        assert!(Build::new(22631, Some(4460)).same_update(Build::new(22621, Some(4460))));
        assert!(!Build::new(22631, Some(4460)).same_update(Build::new(26100, Some(4460))));
    }

    #[test]
    fn normalize() {
        assert_eq!(normalize_windows_version("22H2"), "22h2");
        assert_eq!(normalize_windows_version("Windows 10 22H2"), "22h2");
        assert_eq!(normalize_windows_version("win11-24h2"), "11-24h2");
        assert_eq!(normalize_windows_version("11 24H2"), "11-24h2");
        assert_eq!(base_build_of("11-24H2"), Some(26100));
    }

    #[test]
    fn ver_output() {
        assert_eq!(
            parse_ver_output("\r\nMicrosoft Windows [Version 10.0.19045.3803]\r\n"),
            Some(Build::new(19045, Some(3803)))
        );
        assert_eq!(
            parse_ver_output("Microsoft Windows [Phiên bản 10.0.26100.2314]"),
            Some(Build::new(26100, Some(2314)))
        );
    }
}
