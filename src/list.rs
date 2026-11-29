//! Đọc file danh sách (update.txt).
//!
//! Chấp nhận các dạng dòng:
//! ```text
//! --- 1. NHOM TEP LOI RDP SERVER ---      ← tiêu đề nhóm: bỏ qua
//! # chú thích / ; chú thích / // chú thích ← bỏ qua
//! termsrv.dll                             ← chỉ tên file
//! System32\drivers\rdpwd.sys              ← giữ đường dẫn tương đối để lưu đúng thư mục
//! C:\Windows\System32\mstsc.exe           ← bỏ phần ổ đĩa + "Windows"
//! %SystemRoot%\SysWOW64\mstscax.dll       ← SysWOW64 = bản 32-bit
//! ```
//! Ký tự ẩn hay gặp khi chép từ web/Word (zero-width space U+200B, BOM, NBSP) được loại bỏ.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    /// Tên file, chữ thường, vd. `rdpwd.sys`
    pub name: String,
    /// Thư mục tương đối so với %SystemRoot%, vd. `System32/drivers` (nếu dòng có đường dẫn)
    pub rel: Option<PathBuf>,
}

impl Item {
    /// Dòng ghi rõ `SysWOW64\...` → chỉ cần bản 32-bit.
    pub fn is_wow64_path(&self) -> bool {
        self.rel
            .as_ref()
            .and_then(|r| r.components().next())
            .is_some_and(|c| {
                c.as_os_str()
                    .to_string_lossy()
                    .eq_ignore_ascii_case("syswow64")
            })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Line {
    Empty,
    Item(Item),
    /// Dòng không hiểu được (in cảnh báo)
    Invalid(String),
}

const INVISIBLE: [char; 6] = [
    '\u{200B}', '\u{200C}', '\u{200D}', '\u{2060}', '\u{FEFF}', '\u{00AD}',
];

pub fn parse_line(raw: &str) -> Line {
    let cleaned: String = raw
        .chars()
        .filter(|c| !INVISIBLE.contains(c))
        .map(|c| if c == '\u{00A0}' { ' ' } else { c })
        .collect();
    let mut s = cleaned.trim();
    if s.is_empty() {
        return Line::Empty;
    }
    const COMMENT: [&str; 8] = ["#", ";", "//", "--", "==", "**", "[", "::"];
    if COMMENT.iter().any(|p| s.starts_with(p)) || s.to_ascii_lowercase().starts_with("rem ") {
        return Line::Empty;
    }
    // Chú thích cuối dòng: "termsrv.dll   # dịch vụ RDP"
    for sep in [" #", "\t#", " //", " ;"] {
        if let Some(i) = s.find(sep) {
            s = s[..i].trim_end();
        }
    }
    let s = s.trim_matches(|c| c == '"' || c == '\'');

    let comps: Vec<&str> = s.split(['\\', '/']).filter(|c| !c.is_empty()).collect();
    let Some((name, dirs)) = comps.split_last() else {
        return Line::Empty;
    };
    if !valid_file_name(name) {
        return Line::Invalid(s.to_string());
    }

    // Bỏ "C:", "%SystemRoot%", "%windir%", "Windows" ở đầu.
    let mut start = 0;
    for (i, c) in dirs.iter().enumerate() {
        let l = c.to_ascii_lowercase();
        if l.ends_with(':') || (l.starts_with('%') && l.ends_with('%')) || l == "windows" {
            start = i + 1;
        }
    }
    let dirs = &dirs[start..];
    let rel = (!dirs.is_empty()).then(|| dirs.iter().collect::<PathBuf>());
    Line::Item(Item {
        name: name.to_ascii_lowercase(),
        rel,
    })
}

/// Tên file hợp lệ: không có khoảng trắng, có phần mở rộng 1–5 ký tự chữ/số.
fn valid_file_name(name: &str) -> bool {
    let Some((stem, ext)) = name.rsplit_once('.') else {
        return false;
    };
    !stem.is_empty()
        && (1..=5).contains(&ext.len())
        && ext.chars().all(|c| c.is_ascii_alphanumeric())
        && !name
            .chars()
            .any(|c| c.is_whitespace() || "<>:\"|?*".contains(c))
}

/// Đọc file danh sách; trả về các mục (đã bỏ trùng) và các dòng không hợp lệ.
pub fn read(path: &Path) -> Result<(Vec<Item>, Vec<String>)> {
    let bytes = fs::read(path).with_context(|| format!("không đọc được {}", path.display()))?;
    Ok(parse_text(&decode(&bytes)))
}

/// Hỗ trợ UTF-8 và UTF-16 (Notepad "Unicode").
fn decode(bytes: &[u8]) -> String {
    let utf16 = |le: bool| {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| {
                if le {
                    u16::from_le_bytes([c[0], c[1]])
                } else {
                    u16::from_be_bytes([c[0], c[1]])
                }
            })
            .collect();
        String::from_utf16_lossy(&units)
    };
    match bytes {
        [0xFF, 0xFE, ..] => utf16(true),
        [0xFE, 0xFF, ..] => utf16(false),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

pub fn parse_text(text: &str) -> (Vec<Item>, Vec<String>) {
    let mut items: Vec<Item> = Vec::new();
    let mut invalid = Vec::new();
    for line in text.lines() {
        match parse_line(line) {
            Line::Empty => {}
            Line::Invalid(l) => invalid.push(l),
            Line::Item(it) => {
                if !items.contains(&it) {
                    items.push(it);
                }
            }
        }
    }
    (items, invalid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_format() {
        let text = "\u{200B}--- 1. NHOM TEP LOI RDP SERVER (TermService & Listener) ---\n\
                    \u{200B}\n\
                    \u{200B}System32\\termsrv.dll\n\
                    System32\\drivers\\rdpwd.sys\n\
                    C:\\Windows\\System32\\mstsc.exe\n\
                    %SystemRoot%\\SysWOW64\\mstscax.dll\n\
                    qwinsta.exe   # ghi chú\n\
                    System32\\termsrv.dll\n\
                    day la dong rac\n";
        let (items, invalid) = parse_text(text);
        let names: Vec<_> = items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "termsrv.dll",
                "rdpwd.sys",
                "mstsc.exe",
                "mstscax.dll",
                "qwinsta.exe"
            ]
        );
        assert_eq!(items[0].rel, Some(PathBuf::from("System32")));
        assert_eq!(items[1].rel, Some(["System32", "drivers"].iter().collect()));
        assert_eq!(items[2].rel, Some(PathBuf::from("System32")));
        assert!(items[3].is_wow64_path());
        assert_eq!(items[4].rel, None);
        assert_eq!(invalid, ["day la dong rac"]);
    }

    #[test]
    fn utf16() {
        let mut b = vec![0xFF, 0xFE];
        for u in "System32\\tscon.exe\r\n".encode_utf16() {
            b.extend(u.to_le_bytes());
        }
        let (items, _) = parse_text(&decode(&b));
        assert_eq!(items[0].name, "tscon.exe");
    }
}
