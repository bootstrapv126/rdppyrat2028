//! Thư viện offline: tải trước phiên bản của các file (trong update.txt) cho nhiều build
//! Windows 10/11 vào thư mục `data/`, rồi phục vụ lại offline mà không cần mạng.
//!
//! Bố cục:
//!   data/pool/<sha256>        — nội dung file (khử trùng lặp: mỗi phiên bản lưu một lần)
//!   data/library.tsv          — manifest: build, arch, file, version, sha256, pool
//!
//! Build mặc định (major) phủ các bản Windows 10/11 client; xem `DEFAULT_BUILDS`.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use anyhow::{Context, Result};

use crate::App;
use crate::build::{Build, windows_version_of};
use crate::msdl;
use crate::winbindex::{self, Arch, Query};

/// Các build major của Windows 10/11 (client) để dựng thư viện mặc định.
/// Nguồn: lịch sử phiên bản Windows 10 & 11.
pub const DEFAULT_BUILDS: &[u32] = &[
    // Windows 10
    10240, 10586, 14393, 15063, 16299, 17134, 17763, 18362, 18363, 19041, 19042, 19043, 19044,
    19045, // Windows 11
    22000, 22621, 22631, 26100, 26200, 26300,
];

pub fn manifest_path(dir: &Path) -> PathBuf {
    dir.join("library.tsv")
}

fn pool_rel(sha: &str) -> String {
    format!("pool/{sha}")
}

/// Một dòng manifest.
#[derive(Clone)]
pub struct Row {
    pub build: u32,
    pub arch: Arch,
    pub file: String,
    pub version: String,
    pub sha256: String,
    pub pool: String,
}

// ───────────────────────────── dựng thư viện ─────────────────────────────

pub struct BuildOpts {
    pub out: PathBuf,
    pub builds: Vec<Build>,
    pub archs: Vec<Arch>,
    pub files: Vec<(String, Option<PathBuf>)>,
    pub jobs: usize,
    pub dry_run: bool,
}

pub fn build(app: &App, opts: &BuildOpts) -> Result<bool> {
    fs::create_dir_all(opts.out.join("pool")).ok();
    let total = opts.files.len();
    let threads = opts.jobs.clamp(1, total.clamp(1, 64));
    println!(
        "Dựng thư viện: {} file × {} build × {} kiến trúc → {} ({} luồng)",
        total,
        opts.builds.len(),
        opts.archs.len(),
        opts.out.display(),
        threads
    );

    let next = AtomicUsize::new(0);
    let failures = AtomicUsize::new(0);
    let rows: Mutex<Vec<Row>> = Mutex::new(Vec::new());
    let missing: Mutex<Vec<String>> = Mutex::new(Vec::new());

    thread::scope(|sc| {
        for _ in 0..threads {
            let (next, rows, missing, failures) = (&next, &rows, &missing, &failures);
            sc.spawn(move || {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some((name, _rel)) = opts.files.get(i) else {
                        break;
                    };
                    let (r, miss, fails) = build_one(app, opts, name);
                    failures.fetch_add(fails, Ordering::Relaxed);
                    rows.lock().unwrap().extend(r);
                    if let Some(m) = miss {
                        missing.lock().unwrap().push(m);
                    }
                }
            });
        }
    });
    let failures = failures.into_inner();

    let mut rows = rows.into_inner().unwrap();
    rows.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then(a.arch.name().cmp(b.arch.name()))
            .then(a.build.cmp(&b.build))
    });
    if !opts.dry_run {
        write_manifest(&opts.out, &rows)?;
    }

    // Tổng kết
    let miss = missing.into_inner().unwrap();
    let uniq: HashSet<&str> = rows.iter().map(|r| r.sha256.as_str()).collect();
    println!("\nXong:");
    println!(
        "  {} mục (build×file×arch) có dữ liệu, {} phiên bản khác nhau.",
        rows.len(),
        uniq.len()
    );
    if !miss.is_empty() {
        println!(
            "  {} file KHÔNG có trong Winbindex (không tải được theo build): {}",
            miss.len(),
            miss.join(", ")
        );
        println!(
            "    → các file này chỉ lấy được bằng phương pháp PE header trên máy chạy đúng build."
        );
    }
    if failures > 0 {
        println!("  {failures} lượt tải LỖI (mạng/ghi đĩa) — xem các dòng ✗ ở trên.");
    }
    if !opts.dry_run {
        println!("  Manifest: {}", manifest_path(&opts.out).display());
    }
    // Thất bại nếu có lỗi tải, hoặc có file cần tải (được index) mà không lấy được gì.
    let had_indexed = miss.len() < total && !opts.builds.is_empty();
    let got_nothing = !opts.dry_run && rows.is_empty() && had_indexed;
    Ok(opts.dry_run || (failures == 0 && !got_nothing))
}

fn build_one(app: &App, opts: &BuildOpts, name: &str) -> (Vec<Row>, Option<String>, usize) {
    let mut fails = 0usize;
    let mut rows = Vec::new();
    let mut indexed = false;
    for &arch in &opts.archs {
        let index = match app.winbindex().load(name, arch) {
            Ok(Some(i)) => i,
            Ok(None) => continue,
            Err(e) => {
                eprintln!("  ! [{}] {name}: lỗi dữ liệu Winbindex: {e:#}", arch.name());
                continue;
            }
        };
        indexed = true;
        for &b in &opts.builds {
            let q = Query {
                arch: Some(arch),
                build: Some(b),
                ..Default::default()
            };
            let sel = winbindex::select(&index, &q);
            let Some(s) = sel.first() else { continue };
            let e = s.entry;
            let sha = e.sha256.clone();
            let version = e
                .file_version()
                .unwrap_or_else(|| sha.get(..8).unwrap_or(&sha))
                .to_string();
            let pool = opts.out.join(pool_rel(&sha));

            if opts.dry_run {
                rows.push(Row {
                    build: b.major,
                    arch,
                    file: index.file_name.clone(),
                    version,
                    sha256: sha,
                    pool: pool_rel(&e.sha256),
                });
                continue;
            }
            // Đã có trong pool (phiên bản này tải cho build khác rồi) → khỏi tải lại.
            if !pool.is_file() {
                let ids = e.download_ids();
                match msdl::fetch_binary(
                    &app.http,
                    &app.global.symbol_server,
                    &index.file_name,
                    &ids,
                    Some(&sha),
                ) {
                    Ok(Some(f)) => {
                        if let Err(err) = msdl::write_file(&pool, &f.data) {
                            eprintln!("  ✗ {name} {b}: ghi pool lỗi: {err:#}");
                            fails += 1;
                            continue;
                        }
                        println!(
                            "  ✓ {} [{}] {version} (build {b}) {} byte",
                            index.file_name,
                            arch.name(),
                            f.data.len()
                        );
                    }
                    Ok(None) => {
                        eprintln!(
                            "  - {name} [{}] build {b}: msdl không có (404)",
                            arch.name()
                        );
                        continue;
                    }
                    Err(err) => {
                        eprintln!("  ✗ {name} [{}] build {b}: {err:#}", arch.name());
                        fails += 1;
                        continue;
                    }
                }
            }
            rows.push(Row {
                build: b.major,
                arch,
                file: index.file_name.clone(),
                version,
                sha256: sha,
                pool: pool_rel(&e.sha256),
            });
        }
    }
    let miss = (!indexed).then(|| name.to_ascii_lowercase());
    (rows, miss, fails)
}

fn write_manifest(dir: &Path, rows: &[Row]) -> Result<()> {
    let mut s = String::from(
        "# winbin-dl offline library v1\n# build\tarch\tfile\tversion\tsha256\tpool\n",
    );
    for r in rows {
        s.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\n",
            r.build,
            r.arch.name(),
            r.file,
            r.version,
            r.sha256,
            r.pool
        ));
    }
    msdl::write_file(&manifest_path(dir), s.as_bytes())
}

// ───────────────────────────── dùng thư viện (offline) ─────────────────────────────

/// Thư viện đã nạp vào bộ nhớ để tra khi tải offline.
pub struct Library {
    pub dir: PathBuf,
    rows: Vec<Row>,
}

impl Library {
    pub fn load(dir: &Path) -> Result<Library> {
        let text = fs::read_to_string(manifest_path(dir))
            .with_context(|| format!("không đọc được manifest {}", manifest_path(dir).display()))?;
        let mut rows = Vec::new();
        for line in text.lines() {
            if line.starts_with('#') || line.trim().is_empty() {
                continue;
            }
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() < 6 {
                continue;
            }
            let (Some(arch), Ok(build)) = (arch_from(f[1]), f[0].parse::<u32>()) else {
                continue;
            };
            rows.push(Row {
                build,
                arch,
                file: f[2].to_ascii_lowercase(),
                version: f[3].to_string(),
                sha256: f[4].to_string(),
                pool: f[5].to_string(),
            });
        }
        Ok(Library {
            dir: dir.to_path_buf(),
            rows,
        })
    }

    /// Tìm file phù hợp: cùng tên + kiến trúc, cùng "họ" build và build ≤ yêu cầu (mới nhất).
    /// Không có build yêu cầu → lấy build cao nhất.
    pub fn lookup(
        &self,
        name: &str,
        arch: Arch,
        build: Option<Build>,
    ) -> Option<(PathBuf, String, String)> {
        let name = name.to_ascii_lowercase();
        let cand: Vec<&Row> = self
            .rows
            .iter()
            .filter(|r| r.file == name && r.arch == arch)
            .collect();
        let best = match build {
            Some(b) => {
                let fam: Vec<&&Row> = cand
                    .iter()
                    .filter(|r| Build::new(r.build, None).family() == b.family())
                    .collect();
                // Ưu tiên build ≤ build yêu cầu (mới nhất), nếu không có thì build nhỏ nhất cùng họ.
                fam.iter()
                    .filter(|r| r.build <= b.major)
                    .max_by_key(|r| r.build)
                    .or_else(|| fam.iter().min_by_key(|r| r.build))
                    .map(|r| **r)
            }
            None => cand.iter().max_by_key(|r| r.build).copied(),
        }?;
        Some((
            self.dir.join(&best.pool),
            best.sha256.clone(),
            best.version.clone(),
        ))
    }
}

fn arch_from(s: &str) -> Option<Arch> {
    match s {
        "x86" => Some(Arch::X86),
        "x64" => Some(Arch::X64),
        "arm" => Some(Arch::Arm),
        "arm64" => Some(Arch::Arm64),
        _ => None,
    }
}

/// Phục vụ một file từ thư viện (dùng trong download). Trả `(dữ liệu, sha, version)`.
pub fn serve(
    lib: &Library,
    name: &str,
    arch: Arch,
    build: Option<Build>,
) -> Result<Option<(Vec<u8>, String, String)>> {
    let Some((pool, sha, version)) = lib.lookup(name, arch, build) else {
        return Ok(None);
    };
    let data = fs::read(&pool).with_context(|| format!("không đọc được {}", pool.display()))?;
    if msdl::sha256_hex(&data) != sha {
        anyhow::bail!("SHA-256 trong thư viện không khớp cho {name}");
    }
    Ok(Some((data, sha, version)))
}

/// Tên phiên bản đọc được (để hiển thị).
pub fn build_label(b: u32) -> String {
    match windows_version_of(b) {
        Some(v) => format!("{b} ({v})"),
        None => b.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_roundtrip_and_lookup() {
        let dir = std::env::temp_dir().join(format!("winbin-lib-{}", std::process::id()));
        fs::create_dir_all(dir.join("pool")).unwrap();
        let rows = vec![
            Row {
                build: 19045,
                arch: Arch::X64,
                file: "termsrv.dll".into(),
                version: "10.0.19041.3636".into(),
                sha256: "aaaa".into(),
                pool: "pool/aaaa".into(),
            },
            Row {
                build: 22631,
                arch: Arch::X64,
                file: "termsrv.dll".into(),
                version: "10.0.22621.4391".into(),
                sha256: "bbbb".into(),
                pool: "pool/bbbb".into(),
            },
        ];
        write_manifest(&dir, &rows).unwrap();
        let lib = Library::load(&dir).unwrap();
        // 22631.xxxx → chọn dòng build 22631 (cùng họ 22621)
        let (_, sha, _) = lib
            .lookup(
                "termsrv.dll",
                Arch::X64,
                Some("22631.4460".parse().unwrap()),
            )
            .unwrap();
        assert_eq!(sha, "bbbb");
        // 19045.yyyy → chọn 19045
        let (_, sha, _) = lib
            .lookup(
                "TERMSRV.DLL",
                Arch::X64,
                Some("19045.9999".parse().unwrap()),
            )
            .unwrap();
        assert_eq!(sha, "aaaa");
        // x86 không có
        assert!(lib.lookup("termsrv.dll", Arch::X86, None).is_none());
        fs::remove_dir_all(&dir).ok();
    }
}
