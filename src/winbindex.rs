//! Đọc cơ sở dữ liệu Winbindex (https://winbindex.m417z.com) và chọn đúng bản file theo build.
//!
//! Mỗi tên file có một tệp `by_filename_compressed/<tên>.json.gz`, là một object JSON
//! có khóa là SHA-256 của từng bản file:
//! ```json
//! { "<sha256>": {
//!     "fileInfo": { "machineType": 34404, "timestamp": 1286850309, "virtualSize": 1155072,
//!                   "size": 1120256, "version": "10.0.19041.84 (WinBuild...)", ... },
//!     "windowsVersions": {
//!       "2004": { "BASE": { "windowsVersionInfo": { "releaseDate": "2020-05-27" } },
//!                 "KB4557957": { "updateInfo": { "releaseVersion": "19041.329",
//!                                                "releaseDate": "2020-06-09" }, ... } } } } }
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use serde::Deserialize;
use serde_json::Value;

use crate::build::{Build, base_build_of, normalize_windows_version};
use crate::msdl::{self, Http};
use crate::winsxs::{Manifests, assembly_version};

/// Kiến trúc CPU (theo `machineType` trong PE header).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, clap::ValueEnum)]
pub enum Arch {
    X86,
    X64,
    Arm,
    Arm64,
}

impl Arch {
    pub fn machine(self) -> u16 {
        match self {
            Arch::X86 => 0x014c,
            Arch::X64 => 0x8664,
            Arch::Arm => 0x01c4,
            Arch::Arm64 => 0xaa64,
        }
    }

    pub fn from_machine(m: u16) -> Option<Arch> {
        [Arch::X86, Arch::X64, Arch::Arm, Arch::Arm64]
            .into_iter()
            .find(|a| a.machine() == m)
    }

    pub fn name(self) -> &'static str {
        match self {
            Arch::X86 => "x86",
            Arch::X64 => "x64",
            Arch::Arm => "arm",
            Arch::Arm64 => "arm64",
        }
    }

    /// Kiến trúc của chính chương trình này (mặc định hợp lý khi chạy trên Windows).
    pub fn host() -> Arch {
        match std::env::consts::ARCH {
            "x86" => Arch::X86,
            "aarch64" => Arch::Arm64,
            "arm" => Arch::Arm,
            _ => Arch::X64,
        }
    }

    /// Winbindex tách dữ liệu ARM64 sang một kho riêng.
    pub fn dataset(self) -> &'static str {
        match self {
            Arch::Arm64 => "arm64",
            _ => "main",
        }
    }
}

/// Các URL gốc của dữ liệu Winbindex (thử lần lượt; GitHub raw là bản sao dự phòng).
pub fn default_bases(arch: Arch) -> Vec<String> {
    match arch.dataset() {
        "arm64" => vec![
            "https://m417z.com/winbindex-data-arm64".into(),
            "https://raw.githubusercontent.com/m417z/winbindex-data-arm64/gh-pages".into(),
        ],
        _ => vec![
            "https://winbindex.m417z.com/data".into(),
            "https://raw.githubusercontent.com/m417z/winbindex/gh-pages/data".into(),
        ],
    }
}

pub fn data_url(base: &str, file_name: &str) -> String {
    format!(
        "{}/by_filename_compressed/{}.json.gz",
        base.trim_end_matches('/'),
        file_name.to_ascii_lowercase()
    )
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FileInfo {
    pub description: Option<String>,
    pub machine_type: Option<u16>,
    pub md5: Option<String>,
    pub sha1: Option<String>,
    pub sha256: Option<String>,
    pub size: Option<u64>,
    pub timestamp: Option<u64>,
    pub version: Option<String>,
    pub virtual_size: Option<u64>,
    pub last_section_pointer_to_raw_data: Option<u64>,
    pub last_section_virtual_address: Option<u64>,
    pub signing_status: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawEntry {
    #[serde(default)]
    file_info: FileInfo,
    #[serde(default)]
    windows_versions: BTreeMap<String, BTreeMap<String, Value>>,
}

/// Một lần phát hành chứa bản file: bản gốc (BASE) hoặc một bản cập nhật KB.
#[derive(Debug, Clone)]
pub struct Release {
    /// Khóa phiên bản Winbindex: `1809`, `22H2`, `11-24H2`, ...
    pub windows_version: String,
    /// `BASE` hoặc mã KB (vd. `KB5032189`).
    pub update: String,
    pub build: Option<Build>,
    pub release_date: Option<String>,
    /// Tên các assembly (manifest WinSxS) chứa bản file này trong lần phát hành đó.
    pub assemblies: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub sha256: String,
    pub info: FileInfo,
    pub releases: Vec<Release>,
}

impl Entry {
    pub fn arch(&self) -> Option<Arch> {
        self.info.machine_type.and_then(Arch::from_machine)
    }

    pub fn arch_name(&self) -> String {
        match (self.arch(), self.info.machine_type) {
            (Some(a), _) => a.name().into(),
            (None, Some(m)) => format!("0x{m:x}"),
            (None, None) => "?".into(),
        }
    }

    /// Phần số của chuỗi version, vd. `10.0.19041.84`.
    pub fn file_version(&self) -> Option<&str> {
        self.info.version.as_deref()?.split_whitespace().next()
    }

    pub fn latest_build(&self) -> Option<Build> {
        self.releases.iter().filter_map(|r| r.build).max()
    }

    /// Các cặp (TimeDateStamp, SizeOfImage) dùng để ghép URL msdl.
    ///
    /// - Có đủ `timestamp` + `virtualSize` → đúng 1 URL.
    /// - Chỉ có `size` + `lastSection*` → sinh danh sách ứng viên SizeOfImage
    ///   (thuật toán giống Winbindex / DeltaDownloader), phải kiểm tra SHA-256 sau khi tải.
    pub fn download_ids(&self) -> Vec<(u32, u32)> {
        let i = &self.info;
        let Some(ts) = i.timestamp else { return vec![] };
        let ts = ts as u32;
        if let Some(vs) = i.virtual_size.filter(|v| *v > 0) {
            return vec![(ts, vs as u32)];
        }
        let (Some(size), Some(ptr), Some(va)) = (
            i.size,
            i.last_section_pointer_to_raw_data,
            i.last_section_virtual_address,
        ) else {
            return vec![];
        };
        const PAGE: u64 = 0x1000;
        let mapped = |s: u64| (s + PAGE - 1) & !(PAGE - 1);
        let Some(tail) = size.checked_sub(ptr) else {
            return vec![];
        };
        let highest = mapped(va + tail);
        let lowest = va + PAGE;
        let mut out = Vec::new();
        let mut s = highest;
        while s >= lowest && out.len() < 256 {
            out.push((ts, s as u32));
            s -= PAGE;
        }
        out
    }

    /// Có URL chính xác (không phải đoán ứng viên) hay không.
    pub fn has_exact_id(&self) -> bool {
        self.info.timestamp.is_some() && self.info.virtual_size.is_some_and(|v| v > 0)
    }
}

/// Toàn bộ dữ liệu Winbindex của một tên file.
#[derive(Debug, Clone)]
pub struct Index {
    pub file_name: String,
    pub entries: Vec<Entry>,
}

impl Index {
    pub fn parse(file_name: &str, json: &[u8]) -> Result<Index> {
        let raw: BTreeMap<String, RawEntry> =
            serde_json::from_slice(json).context("JSON của Winbindex không hợp lệ")?;
        let entries = raw
            .into_iter()
            .map(|(sha256, e)| {
                let mut releases = Vec::new();
                for (winver, updates) in &e.windows_versions {
                    for (update, data) in updates {
                        releases.push(parse_release(winver, update, data));
                    }
                }
                releases.sort_by(|a, b| {
                    a.build
                        .cmp(&b.build)
                        .then(a.release_date.cmp(&b.release_date))
                });
                Entry {
                    sha256: sha256.to_ascii_lowercase(),
                    info: e.file_info,
                    releases,
                }
            })
            .collect();
        Ok(Index {
            file_name: file_name.to_ascii_lowercase(),
            entries,
        })
    }

    pub fn parse_gz(file_name: &str, gz: &[u8]) -> Result<Index> {
        let mut json = Vec::new();
        flate2::read::GzDecoder::new(gz)
            .read_to_end(&mut json)
            .context("giải nén .json.gz thất bại")?;
        Index::parse(file_name, &json)
    }

    /// Bản cập nhật mới nhất mà Winbindex biết cho một họ build (để cảnh báo dữ liệu bị trễ).
    pub fn newest_known(&self, family: u32) -> Option<Build> {
        self.entries
            .iter()
            .flat_map(|e| e.releases.iter().filter_map(|r| r.build))
            .filter(|b| b.family() == family)
            .max()
    }

    pub fn find_sha256(&self, sha256: &str) -> Option<&Entry> {
        self.entries
            .iter()
            .find(|e| e.sha256.eq_ignore_ascii_case(sha256))
    }
}

fn parse_release(winver: &str, update: &str, data: &Value) -> Release {
    let (build, date) = if update == "BASE" {
        let date = data
            .pointer("/windowsVersionInfo/releaseDate")
            .and_then(Value::as_str)
            .map(str::to_owned);
        // Bản gốc: coi như UBR = 0 để luôn đứng trước mọi bản cập nhật của cùng build.
        (base_build_of(winver).map(|b| Build::new(b, Some(0))), date)
    } else {
        let info = data.get("updateInfo");
        let build = info
            .and_then(|i| i.get("releaseVersion"))
            .and_then(Value::as_str)
            .and_then(|s| s.split([',', ' ']).next()?.parse().ok());
        let date = info
            .and_then(|i| i.get("releaseDate").or_else(|| i.get("created")))
            .map(|v| match v {
                Value::String(s) => s.chars().take(10).collect(),
                other => other.to_string(),
            });
        (build, date)
    };
    let assemblies = data
        .get("assemblies")
        .and_then(Value::as_object)
        .map(|m| m.keys().map(|k| k.to_ascii_lowercase()).collect())
        .unwrap_or_default();
    Release {
        windows_version: winver.to_string(),
        update: update.to_string(),
        build,
        release_date: date,
        assemblies,
    }
}

/// Điều kiện lọc khi chọn bản file.
#[derive(Debug, Clone, Default)]
pub struct Query {
    pub arch: Option<Arch>,
    pub build: Option<Build>,
    pub windows_version: Option<String>,
    /// Chỉ nhận bản khớp đúng build (không lùi về bản cũ hơn gần nhất).
    pub exact: bool,
    /// Lấy tất cả các bản khớp thay vì chỉ bản mới nhất.
    pub all: bool,
}

/// Căn cứ để chọn một bản file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Basis {
    /// File cùng tên đang có trên máy, SHA-256 khớp Winbindex.
    LocalFile,
    /// Manifest của thành phần chứa file đang được cài trong WinSxS của máy.
    Installed,
    /// File nằm trong đúng bản cập nhật của build yêu cầu.
    Update,
    /// File không đổi ở build yêu cầu → bản gần nhất trước đó (vẫn là bản có trên máy ở build đó).
    Previous,
    /// Bản mới nhất khớp bộ lọc.
    Latest,
}

impl Basis {
    pub fn note(self) -> &'static str {
        match self {
            Basis::LocalFile => "khớp SHA-256 với file đang có trên máy",
            Basis::Installed => "khớp manifest WinSxS đang cài trên máy",
            Basis::Update => "nằm đúng trong bản cập nhật của build",
            Basis::Previous => "file không đổi ở build này → bản gần nhất trước đó",
            Basis::Latest => "bản mới nhất khớp bộ lọc",
        }
    }
}

/// Một bản file được chọn, kèm lần phát hành khớp với truy vấn.
#[derive(Debug, Clone)]
pub struct Selected<'a> {
    pub entry: &'a Entry,
    pub release: Option<&'a Release>,
    pub basis: Basis,
}

/// Chọn bản file phù hợp.
///
/// - `--build 19045.3803`: bản nằm trong đúng bản cập nhật đó. Nếu file không thay đổi ở
///   bản cập nhật đó (nên không có trong danh sách), lùi về bản mới nhất có UBR ≤ 3803
///   của cùng build (đây chính là bản đang có trên máy ở build đó), trừ khi `exact`.
/// - `--build 19045`: bản mới nhất của build 19045 (hoặc tất cả nếu `all`).
/// - Các build cùng "họ" (xem [`Build::family`]) được coi là một: 22631.4460 ≡ 22621.4460.
/// - `--winver 22H2`: lọc theo phiên bản Windows.
pub fn select<'a>(index: &'a Index, q: &Query) -> Vec<Selected<'a>> {
    let winver = q.windows_version.as_deref().map(normalize_windows_version);
    let release_ok = |r: &Release| {
        winver
            .as_deref()
            .is_none_or(|w| r.windows_version.eq_ignore_ascii_case(w))
    };
    let arch_ok = |e: &Entry| q.arch.is_none_or(|a| e.arch() == Some(a));

    // (entry, release khớp tốt nhất của entry đó)
    let mut candidates: Vec<(&Entry, Option<&Release>)> = Vec::new();
    for e in index.entries.iter().filter(|e| arch_ok(e)) {
        let best = e
            .releases
            .iter()
            .filter(|r| release_ok(r))
            .filter(|r| match (q.build, r.build) {
                (None, _) => true,
                (Some(qb), Some(rb)) => {
                    rb.family() == qb.family() && qb.ubr.is_none_or(|qu| rb.ubr.unwrap_or(0) <= qu)
                }
                (Some(_), None) => false,
            })
            .max_by_key(|r| (r.build, r.release_date.clone()));
        let matched = best.is_some() || (q.build.is_none() && winver.is_none());
        if matched {
            candidates.push((e, best));
        }
    }

    let mut out: Vec<Selected<'a>> = match q.build {
        Some(qb) if qb.ubr.is_some() => {
            // Xét riêng từng kiến trúc: x64 có thể đổi ở KB này còn bản x86 (SysWOW64) thì không.
            let archs: BTreeSet<Option<Arch>> = candidates.iter().map(|(e, _)| e.arch()).collect();
            let mut out = Vec::new();
            for a in archs {
                let group: Vec<_> = candidates
                    .iter()
                    .filter(|(e, _)| e.arch() == a)
                    .cloned()
                    .collect();
                let exact: Vec<Selected> = group
                    .iter()
                    .filter_map(|(e, _)| {
                        let r = e.releases.iter().find(|r| {
                            release_ok(r) && r.build.is_some_and(|b| b.same_update(qb))
                        })?;
                        Some(Selected {
                            entry: e,
                            release: Some(r),
                            basis: Basis::Update,
                        })
                    })
                    .collect();
                if !exact.is_empty() {
                    out.extend(exact);
                } else if !q.exact {
                    // Bản mới nhất có build ≤ build yêu cầu.
                    out.extend(pick_latest(&group, Basis::Previous));
                }
            }
            out
        }
        _ if q.all => candidates
            .iter()
            .map(|(e, r)| Selected {
                entry: e,
                release: *r,
                basis: Basis::Latest,
            })
            .collect(),
        _ => pick_latest(&candidates, Basis::Latest),
    };

    out.sort_by(|a, b| {
        b.release
            .and_then(|r| r.build)
            .cmp(&a.release.and_then(|r| r.build))
            .then(a.entry.arch().cmp(&b.entry.arch()))
    });
    out
}

/// Với mỗi kiến trúc, giữ (các) bản có release mới nhất.
fn pick_latest<'a>(cands: &[(&'a Entry, Option<&'a Release>)], basis: Basis) -> Vec<Selected<'a>> {
    let mut best: BTreeMap<Option<Arch>, Option<Build>> = BTreeMap::new();
    for (e, r) in cands {
        let b = r.and_then(|r| r.build).or_else(|| e.latest_build());
        let slot = best.entry(e.arch()).or_insert(b);
        if b > *slot {
            *slot = b;
        }
    }
    cands
        .iter()
        .filter(|(e, r)| {
            let b = r.and_then(|r| r.build).or_else(|| e.latest_build());
            best.get(&e.arch()) == Some(&b)
        })
        .map(|(e, r)| Selected {
            entry: e,
            release: *r,
            basis,
        })
        .collect()
}

/// Bản file có SHA-256 trùng với file đang có trên máy.
pub fn select_local<'a>(index: &'a Index, arch: Arch, sha256: &str) -> Option<Selected<'a>> {
    let e = index
        .find_sha256(sha256)
        .filter(|e| e.arch().is_none_or(|a| a == arch))?;
    Some(Selected {
        entry: e,
        release: e.releases.last(),
        basis: Basis::LocalFile,
    })
}

/// Bản file thuộc thành phần đang cài trong WinSxS của máy.
///
/// Nếu WinSxS còn giữ nhiều phiên bản (bản cũ chưa được dọn bằng Disk Cleanup / DISM),
/// ưu tiên bản có lần phát hành không mới hơn build đang chạy, rồi tới assembly version cao nhất.
pub fn select_installed<'a>(
    index: &'a Index,
    arch: Arch,
    os_build: Option<Build>,
    manifests: &Manifests,
) -> Option<Selected<'a>> {
    let not_newer = |rb: Option<Build>| match (os_build, rb) {
        (Some(ob), Some(rb)) => rb.family() == ob.family() && rb <= ob,
        _ => false,
    };
    let mut best: Option<((bool, Vec<u32>), Selected<'a>)> = None;
    for e in index.entries.iter().filter(|e| e.arch() == Some(arch)) {
        let present: Vec<(&Release, Vec<u32>)> = e
            .releases
            .iter()
            .flat_map(|r| {
                r.assemblies
                    .iter()
                    .filter(|a| manifests.contains(a))
                    .map(move |a| (r, assembly_version(a).unwrap_or_default()))
            })
            .collect();
        let Some(ver) = present.iter().map(|(_, v)| v.clone()).max() else {
            continue;
        };
        let ok = present.iter().any(|(r, _)| not_newer(r.build));
        let release = present
            .iter()
            .filter(|(r, _)| not_newer(r.build))
            .map(|(r, _)| *r)
            .max_by_key(|r| r.build)
            .or_else(|| present.iter().map(|(r, _)| *r).max_by_key(|r| r.build));
        let key = (ok, ver);
        if best.as_ref().is_none_or(|(k, _)| key > *k) {
            best = Some((
                key,
                Selected {
                    entry: e,
                    release,
                    basis: Basis::Installed,
                },
            ));
        }
    }
    best.map(|(_, s)| s)
}

static DEAD_BASES: std::sync::Mutex<BTreeSet<String>> = std::sync::Mutex::new(BTreeSet::new());

/// Tải (có cache) dữ liệu Winbindex cho một tên file.
pub struct Winbindex<'h> {
    pub http: &'h Http,
    pub cache_dir: Option<PathBuf>,
    pub refresh: bool,
    pub max_age: Duration,
    /// Ghi đè URL gốc (nếu rỗng thì dùng `default_bases`).
    pub bases: Vec<String>,
}

impl Winbindex<'_> {
    fn cache_path(&self, arch: Arch, file_name: &str) -> Option<PathBuf> {
        self.cache_dir.as_ref().map(|d| {
            d.join(arch.dataset())
                .join(format!("{}.json.gz", file_name.to_ascii_lowercase()))
        })
    }

    /// `Ok(None)` nếu Winbindex không có file này.
    pub fn load(&self, file_name: &str, arch: Arch) -> Result<Option<Index>> {
        let cache = self.cache_path(arch, file_name);
        if let Some(p) = &cache
            && !self.refresh
            && is_fresh(p, self.max_age)
            && let Ok(gz) = fs::read(p)
            && let Ok(idx) = Index::parse_gz(file_name, &gz)
        {
            return Ok(Some(idx));
        }

        let bases = if self.bases.is_empty() {
            default_bases(arch)
        } else {
            self.bases.clone()
        };
        let mut last_err = None;
        let mut not_found = false;
        // Nguồn đã lỗi kết nối trong lần chạy này thì bỏ qua (trừ khi mọi nguồn đều lỗi),
        // để không phải chờ thử lại cho từng file.
        let dead = DEAD_BASES.lock().map(|d| d.clone()).unwrap_or_default();
        let alive: Vec<&String> = bases.iter().filter(|b| !dead.contains(*b)).collect();
        let order: Vec<&String> = if alive.is_empty() {
            bases.iter().collect()
        } else {
            alive
        };
        for base in order {
            let url = data_url(base, file_name);
            match self.http.get(&url) {
                Ok(Some(gz)) => {
                    let idx = Index::parse_gz(file_name, &gz)
                        .with_context(|| format!("dữ liệu lỗi từ {url}"))?;
                    if let Some(p) = &cache {
                        let _ = msdl::write_file(p, &gz);
                    }
                    return Ok(Some(idx));
                }
                Ok(None) => not_found = true,
                Err(e) => {
                    if let Ok(mut d) = DEAD_BASES.lock()
                        && d.insert(base.clone())
                    {
                        eprintln!(
                            "  ! nguồn dữ liệu {base} không truy cập được, chuyển sang nguồn dự phòng"
                        );
                    }
                    last_err = Some(e);
                }
            }
        }

        // Mạng lỗi nhưng còn cache cũ → dùng tạm.
        if let Some(p) = &cache
            && let Ok(gz) = fs::read(p)
            && let Ok(idx) = Index::parse_gz(file_name, &gz)
        {
            eprintln!(
                "  ! không cập nhật được dữ liệu, dùng cache cũ: {}",
                p.display()
            );
            return Ok(Some(idx));
        }
        match (not_found, last_err) {
            (true, _) => Ok(None),
            (false, Some(e)) => Err(e),
            (false, None) => Ok(None),
        }
    }
}

fn is_fresh(p: &Path, max_age: Duration) -> bool {
    fs::metadata(p)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| SystemTime::now().duration_since(t).ok())
        .is_some_and(|age| age <= max_age)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{
      "aaaa": {
        "fileInfo": {"machineType": 34404, "timestamp": 1000, "virtualSize": 8192,
                     "size": 5000, "version": "10.0.19041.84 (WinBuild.160101.0800)"},
        "windowsVersions": {
          "2004": {"BASE": {"windowsVersionInfo": {"releaseDate": "2020-05-27"}},
                   "KB1": {"updateInfo": {"releaseVersion": "19041.329", "releaseDate": "2020-06-09"},
                           "assemblies": {"amd64_test_31bf3856ad364e35_10.0.19041.84_none_aaaa": {}}}},
          "22H2": {"KB2": {"updateInfo": {"releaseVersion": "19045.2006", "releaseDate": "2022-10-18"}}}
        }
      },
      "bbbb": {
        "fileInfo": {"machineType": 34404, "timestamp": 2000, "virtualSize": 12288,
                     "size": 6000, "version": "10.0.19041.3636"},
        "windowsVersions": {
          "22H2": {"KB3": {"updateInfo": {"releaseVersion": "19045.3636", "releaseDate": "2023-11-14"},
                           "assemblies": {"amd64_test_31bf3856ad364e35_10.0.19041.3636_none_bbbb": {}}},
                   "KB4": {"updateInfo": {"releaseVersion": "19045.3693", "releaseDate": "2023-11-30"}}}
        }
      },
      "cccc": {
        "fileInfo": {"machineType": 332, "timestamp": 3000, "virtualSize": 4096, "size": 3000},
        "windowsVersions": {
          "22H2": {"KB3": {"updateInfo": {"releaseVersion": "19045.3636", "releaseDate": "2023-11-14"}}}
        }
      },
      "dddd": {
        "fileInfo": {"machineType": 34404, "timestamp": 4000, "size": 20480,
                     "lastSectionPointerToRawData": 16384, "lastSectionVirtualAddress": 20480},
        "windowsVersions": {
          "11-24H2": {"KB9": {"updateInfo": {"releaseVersion": "26100.2314", "releaseDate": "2024-11-12"}}}
        }
      }
    }"#;

    fn idx() -> Index {
        Index::parse("test.dll", SAMPLE.as_bytes()).unwrap()
    }

    fn shas(v: &[Selected]) -> Vec<String> {
        v.iter().map(|s| s.entry.sha256.clone()).collect()
    }

    #[test]
    fn exact_build() {
        let i = idx();
        let q = Query {
            arch: Some(Arch::X64),
            build: Some("19045.3693".parse().unwrap()),
            ..Default::default()
        };
        let s = select(&i, &q);
        assert_eq!(shas(&s), ["bbbb"]);
        assert_eq!(s[0].basis, Basis::Update);
    }

    #[test]
    fn fallback_to_previous() {
        let i = idx();
        // 19045.3000 không có → lùi về bản gần nhất ≤ 3000 là 19045.2006 (aaaa)
        let q = Query {
            arch: Some(Arch::X64),
            build: Some("19045.3000".parse().unwrap()),
            ..Default::default()
        };
        let s = select(&i, &q);
        assert_eq!(shas(&s), ["aaaa"]);
        assert_eq!(s[0].basis, Basis::Previous);
        let q = Query { exact: true, ..q };
        assert!(select(&i, &q).is_empty());
    }

    #[test]
    fn latest_of_major_and_arch_filter() {
        let i = idx();
        let q = Query {
            build: Some("19045".parse().unwrap()),
            ..Default::default()
        };
        let mut s = shas(&select(&i, &q));
        s.sort();
        assert_eq!(s, ["bbbb", "cccc"]); // x64 mới nhất + x86 mới nhất
        let q = Query {
            arch: Some(Arch::X86),
            build: Some("19045".parse().unwrap()),
            ..Default::default()
        };
        assert_eq!(shas(&select(&i, &q)), ["cccc"]);
    }

    #[test]
    fn enablement_package_family() {
        let i = idx();
        // 19041.329 (2004) và truy vấn 19045.329 là cùng một bản cập nhật
        let q = Query {
            arch: Some(Arch::X64),
            build: Some("19045.329".parse().unwrap()),
            ..Default::default()
        };
        let s = select(&i, &q);
        assert_eq!(shas(&s), ["aaaa"]);
        assert_eq!(s[0].basis, Basis::Update);
    }

    #[test]
    fn base_and_winver() {
        let i = idx();
        let q = Query {
            build: Some("19041.0".parse().unwrap()),
            ..Default::default()
        };
        assert_eq!(shas(&select(&i, &q)), ["aaaa"]);
        let q = Query {
            windows_version: Some("win11 24h2".into()),
            ..Default::default()
        };
        assert_eq!(shas(&select(&i, &q)), ["dddd"]);
    }

    #[test]
    fn installed_and_local() {
        let i = idx();
        let dir = std::env::temp_dir().join(format!("winbin-dl-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // Máy còn giữ cả hai manifest: bản cũ (aaaa) và bản mới (bbbb).
        for n in [
            "amd64_test_31bf3856ad364e35_10.0.19041.84_none_aaaa",
            "amd64_test_31bf3856ad364e35_10.0.19041.3636_none_bbbb",
        ] {
            std::fs::write(dir.join(format!("{n}.manifest")), b"").unwrap();
        }
        let m = Manifests::load(&dir).unwrap();
        let os = Some("19045.3803".parse().unwrap());
        let s = select_installed(&i, Arch::X64, os, &m).unwrap();
        assert_eq!(s.entry.sha256, "bbbb");
        assert_eq!(s.basis, Basis::Installed);
        // Máy ở build cũ hơn: bản mới (manifest đang chờ) không được ưu tiên.
        let s = select_installed(&i, Arch::X64, Some("19041.400".parse().unwrap()), &m).unwrap();
        assert_eq!(s.entry.sha256, "aaaa");
        assert!(select_installed(&i, Arch::X86, os, &m).is_none());
        std::fs::remove_dir_all(&dir).unwrap();

        assert_eq!(
            select_local(&i, Arch::X64, "BBBB").unwrap().entry.sha256,
            "bbbb"
        );
        assert!(select_local(&i, Arch::X86, "bbbb").is_none());
        assert_eq!(i.newest_known(19041), Some("19045.3693".parse().unwrap()));
    }

    #[test]
    fn candidate_ids() {
        let i = idx();
        let e = i.find_sha256("dddd").unwrap();
        assert!(!e.has_exact_id());
        // tail = 20480-16384 = 4096; highest = map(20480+4096) = 24576; lowest = 20480+4096
        assert_eq!(e.download_ids(), vec![(4000, 24576)]);
        let a = i.find_sha256("aaaa").unwrap();
        assert_eq!(a.download_ids(), vec![(1000, 8192)]);
        assert_eq!(a.file_version(), Some("10.0.19041.84"));
    }
}
