//! Đối chiếu với kho thành phần WinSxS của máy (`%SystemRoot%\WinSxS\Manifests`).
//!
//! Mỗi bản cập nhật cài một manifest cho từng thành phần, tên file dạng
//! `amd64_microsoft-windows-ntdll_31bf3856ad364e35_10.0.19041.3636_none_<hash>.manifest`.
//! Winbindex lưu đúng các tên này (khóa `assemblies`) cho từng bản file, nên chỉ cần xem
//! manifest nào đang có trên máy là biết CHÍNH XÁC bản file nào thuộc hệ điều hành đang chạy,
//! kể cả khi file đó đã bị xóa khỏi System32.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};

pub struct Manifests {
    names: HashSet<String>,
    /// identity (bỏ version/culture/hash) → (version cao nhất, tên manifest đầy đủ)
    newest: HashMap<String, (Vec<u32>, String)>,
}

impl Manifests {
    pub fn load(dir: &Path) -> Result<Self> {
        let rd = fs::read_dir(dir).with_context(|| format!("không đọc được {}", dir.display()))?;
        let mut names = HashSet::new();
        let mut newest: HashMap<String, (Vec<u32>, String)> = HashMap::new();
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().to_ascii_lowercase();
            if let Some(stem) = name.strip_suffix(".manifest") {
                if let (Some(id), Some(ver)) = (identity(stem), assembly_version(stem)) {
                    let slot = newest
                        .entry(id)
                        .or_insert_with(|| (ver.clone(), stem.to_string()));
                    if ver > slot.0 {
                        *slot = (ver, stem.to_string());
                    }
                }
                names.insert(stem.to_string());
            }
        }
        Ok(Self { names, newest })
    }

    pub fn len(&self) -> usize {
        self.names.len()
    }

    pub fn contains(&self, assembly: &str) -> bool {
        self.names.contains(&assembly.to_ascii_lowercase())
    }

    /// Manifest có version cao nhất trên máy của cùng thành phần với `assembly`.
    pub fn newest_of(&self, assembly: &str) -> Option<(&[u32], &str)> {
        let (v, n) = self
            .newest
            .get(&identity(&assembly.to_ascii_lowercase())?)?;
        Some((v.as_slice(), n.as_str()))
    }
}

/// Phần định danh thành phần (bỏ `_<version>_<culture>_<hash>`).
pub fn identity(assembly: &str) -> Option<String> {
    let parts: Vec<&str> = assembly.split('_').collect();
    (parts.len() >= 6).then(|| parts[..parts.len() - 3].join("_"))
}

/// Lấy version từ tên assembly: `<arch>_<tên>_<token>_<version>_<culture>_<hash>`.
pub fn assembly_version(assembly: &str) -> Option<Vec<u32>> {
    let parts: Vec<&str> = assembly.split('_').collect();
    if parts.len() < 6 {
        return None;
    }
    parts[parts.len() - 3]
        .split('.')
        .map(|p| p.parse().ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_from_name() {
        assert_eq!(
            assembly_version(
                "wow64_microsoft-windows-ntdll_31bf3856ad364e35_10.0.17134.228_none_44ee7a03868e4026"
            ),
            Some(vec![10, 0, 17134, 228])
        );
        assert_eq!(assembly_version("abc"), None);
        assert_eq!(
            identity("amd64_microsoft-windows-ntdll_31bf3856ad364e35_10.0.1.2_none_ab").as_deref(),
            Some("amd64_microsoft-windows-ntdll_31bf3856ad364e35")
        );
    }
}
