//! Luồng tải nhiều file song song, chọn đúng bản theo hệ điều hành đang chạy.
//!
//! Thứ tự chọn bản file cho mỗi (tên file, kiến trúc) khi biết máy đích (`Target`):
//!   1. File cùng tên đang có trong System32/SysWOW64/drivers → lấy đúng bản có SHA-256 đó.
//!   2. Manifest WinSxS đang cài → đúng bản thuộc thành phần đang cài trên máy.
//!   3. Theo build + UBR (vd. 19045.3803): bản trong đúng KB, hoặc bản gần nhất trước đó.
//!
//! Nếu bản cần lấy còn nguyên trong kho WinSxS của máy thì sao chép (kiểm tra SHA-256),
//! không cần tải từ Internet.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::Instant;

use anyhow::{Context, Result};

use crate::App;
use crate::msdl;
use crate::pe;
use crate::winbindex::{self, Arch, Basis, Entry, Index, Query, Selected};
use crate::winsxs::{Manifests, assembly_version};

/// Tùy chọn lưu file (lấy từ dòng lệnh).
#[derive(Clone, Debug)]
pub struct SaveOpts {
    pub out: PathBuf,
    pub flat: bool,
    pub pdb: bool,
    pub dry_run: bool,
    pub force: bool,
    pub only_missing: bool,
}

/// Máy Windows đích (máy đang chạy, hoặc một thư mục Windows offline qua --system-root).
pub struct Target {
    pub system_root: PathBuf,
    pub is_64bit: bool,
    pub manifests: Option<Manifests>,
}

impl Target {
    pub fn new(system_root: PathBuf, use_winsxs: bool) -> Target {
        let is_64bit = system_root.join("SysWOW64").is_dir();
        let manifests = if use_winsxs {
            let dir = system_root.join("WinSxS").join("Manifests");
            match Manifests::load(&dir) {
                Ok(m) => {
                    println!("Kho WinSxS: {} manifest ({})", m.len(), dir.display());
                    Some(m)
                }
                Err(e) => {
                    println!("  ! không đọc được WinSxS ({e:#}) → chỉ chọn bản theo build");
                    None
                }
            }
        } else {
            None
        };
        Target {
            system_root,
            is_64bit,
            manifests,
        }
    }

    /// Thư mục hệ thống của một kiến trúc: DLL 32-bit trên Windows 64-bit nằm ở SysWOW64.
    pub fn system_dir(&self, arch: Arch) -> PathBuf {
        if arch == Arch::X86 && self.is_64bit {
            self.system_root.join("SysWOW64")
        } else {
            self.system_root.join("System32")
        }
    }

    /// Thư mục con (tương đối) để lưu file, mô phỏng vị trí trên máy.
    pub fn rel_dir(&self, name: &str, arch: Arch) -> PathBuf {
        let base = PathBuf::from(if arch == Arch::X86 && self.is_64bit {
            "SysWOW64"
        } else {
            "System32"
        });
        if name.to_ascii_lowercase().ends_with(".sys") {
            base.join("drivers")
        } else {
            base
        }
    }

    pub fn search_dirs(&self, arch: Arch) -> Vec<PathBuf> {
        let sys = self.system_dir(arch);
        vec![sys.clone(), sys.join("drivers"), self.system_root.clone()]
    }

    /// File cùng tên đang có trên máy (không phân biệt hoa/thường).
    pub fn local_file(&self, name: &str, arch: Arch) -> Option<PathBuf> {
        self.search_dirs(arch)
            .into_iter()
            .map(|d| d.join(name))
            .find(|p| p.is_file())
    }
}

/// Cấu hình dùng chung (chỉ đọc) cho mọi luồng.
pub struct Plan {
    /// build / winver / exact / all (arch được đặt riêng cho từng việc)
    pub query: Query,
    pub target: Option<Target>,
    pub save: SaveOpts,
}

/// Một việc: một tên file, tải cho một hoặc nhiều kiến trúc.
#[derive(Clone, Debug)]
pub struct Job {
    pub name: String,
    pub archs: Vec<Arch>,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
pub enum Outcome {
    Downloaded,
    CopiedFromWinSxS,
    AlreadyPresent,
    SkippedPresentOnSystem,
    NoSuchArch,
    DryRun,
    NotInWinbindex,
    NoMatchingVersion,
    NoDownloadInfo,
    NotOnServer,
    Failed,
}

impl Outcome {
    pub fn ok(self) -> bool {
        matches!(
            self,
            Outcome::Downloaded
                | Outcome::CopiedFromWinSxS
                | Outcome::AlreadyPresent
                | Outcome::SkippedPresentOnSystem
                | Outcome::NoSuchArch
                | Outcome::DryRun
        )
    }

    pub fn label(self) -> &'static str {
        match self {
            Outcome::Downloaded => "đã tải từ msdl",
            Outcome::CopiedFromWinSxS => "đã chép từ kho WinSxS của máy",
            Outcome::AlreadyPresent => "đã có sẵn trong thư mục lưu",
            Outcome::SkippedPresentOnSystem => "bỏ qua: đã có trên máy (--only-missing)",
            Outcome::NoSuchArch => "không có bản cho kiến trúc này (bình thường)",
            Outcome::DryRun => "chỉ in URL (--dry-run)",
            Outcome::NotInWinbindex => "không có trong Winbindex",
            Outcome::NoMatchingVersion => "không có bản khớp build/phiên bản",
            Outcome::NoDownloadInfo => "Winbindex thiếu TimeDateStamp/SizeOfImage",
            Outcome::NotOnServer => "msdl không có file (404)",
            Outcome::Failed => "lỗi",
        }
    }

    fn code(self) -> &'static str {
        match self {
            Outcome::Downloaded => "downloaded",
            Outcome::CopiedFromWinSxS => "copied_winsxs",
            Outcome::AlreadyPresent => "already_present",
            Outcome::SkippedPresentOnSystem => "skipped_present",
            Outcome::NoSuchArch => "no_such_arch",
            Outcome::DryRun => "dry_run",
            Outcome::NotInWinbindex => "not_in_winbindex",
            Outcome::NoMatchingVersion => "no_matching_version",
            Outcome::NoDownloadInfo => "no_download_info",
            Outcome::NotOnServer => "not_on_server",
            Outcome::Failed => "failed",
        }
    }
}

/// Một dòng của báo cáo report.csv.
#[derive(Debug, Clone, Default)]
struct Row {
    name: String,
    arch: String,
    status: String,
    version: String,
    basis: String,
    release: String,
    sha256: String,
    source: String,
    path: String,
}

struct JobReport {
    name: String,
    log: String,
    results: Vec<(Outcome, Row)>,
}

/// Chạy toàn bộ danh sách việc với `threads` luồng song song.
pub fn run(app: &App, plan: &Plan, jobs: Vec<Job>, threads: usize) -> Result<bool> {
    let total = jobs.len();
    let threads = threads.clamp(1, total.max(1));
    println!("Bắt đầu: {total} file, {threads} luồng song song\n");
    let started = Instant::now();

    let next = AtomicUsize::new(0);
    let (tx, rx) = mpsc::channel::<JobReport>();
    let mut reports = Vec::with_capacity(total);

    thread::scope(|sc| {
        for _ in 0..threads {
            let tx = tx.clone();
            let (next, jobs) = (&next, &jobs);
            sc.spawn(move || {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(job) = jobs.get(i) else { break };
                    if tx.send(process_job(app, plan, job)).is_err() {
                        break;
                    }
                }
            });
        }
        drop(tx);
        // Luồng chính in kết quả theo thứ tự hoàn thành, không bị chồng chéo.
        for (k, rep) in rx.iter().enumerate() {
            print!("[{}/{total}] {}", k + 1, rep.log);
            reports.push(rep);
        }
    });

    // Tổng kết
    let mut summary: BTreeMap<Outcome, Vec<String>> = BTreeMap::new();
    let mut rows = Vec::new();
    for rep in &reports {
        for (o, row) in &rep.results {
            let label = if row.arch.is_empty() {
                rep.name.clone()
            } else {
                format!("{}[{}]", rep.name, row.arch)
            };
            summary.entry(*o).or_default().push(label);
            rows.push(row.clone());
        }
    }
    println!(
        "\nTổng kết ({total} file, {:.1} giây):",
        started.elapsed().as_secs_f64()
    );
    let mut all_ok = true;
    for (o, files) in &summary {
        all_ok &= o.ok();
        println!(
            "  {:<42} {:>4}: {}",
            o.label(),
            files.len(),
            files.join(", ")
        );
    }

    if !rows.is_empty() {
        rows.sort_by(|a, b| a.name.cmp(&b.name).then(a.arch.cmp(&b.arch)));
        let report = plan.save.out.join("report.csv");
        match write_report(&report, &rows) {
            Ok(()) => println!("Báo cáo: {}", report.display()),
            Err(e) => println!("  ! không ghi được báo cáo: {e:#}"),
        }
    }
    Ok(all_ok)
}

fn write_report(path: &Path, rows: &[Row]) -> Result<()> {
    let esc = |s: &str| {
        if s.contains([',', '"', '\n']) {
            format!("\"{}\"", s.replace('"', "\"\""))
        } else {
            s.to_string()
        }
    };
    let mut out = String::from("file,arch,status,version,basis,release,sha256,source,path\n");
    for r in rows {
        let cols = [
            &r.name, &r.arch, &r.status, &r.version, &r.basis, &r.release, &r.sha256, &r.source,
            &r.path,
        ];
        let line: Vec<String> = cols.iter().map(|c| esc(c)).collect();
        out.push_str(&line.join(","));
        out.push('\n');
    }
    msdl::write_file(path, out.as_bytes())
}

fn process_job(app: &App, plan: &Plan, job: &Job) -> JobReport {
    let mut log = String::new();
    let _ = writeln!(log, "{}", job.name);
    let mut results = Vec::new();
    // Dữ liệu Winbindex chung cho x86/x64; ARM64 ở kho riêng.
    let mut indexes: HashMap<&'static str, Option<Index>> = HashMap::new();

    for &arch in &job.archs {
        let base_row = Row {
            name: job.name.to_ascii_lowercase(),
            arch: arch.name().into(),
            ..Default::default()
        };
        let index = match indexes.get(arch.dataset()) {
            Some(i) => i.as_ref(),
            None => match app.winbindex().load(&job.name, arch) {
                Ok(i) => indexes.entry(arch.dataset()).or_insert(i).as_ref(),
                Err(e) => {
                    let _ = writeln!(
                        log,
                        "  ✗ [{}] lỗi tải dữ liệu Winbindex: {e:#}",
                        arch.name()
                    );
                    results.push(with_status(&base_row, Outcome::Failed));
                    continue;
                }
            },
        };
        let Some(index) = index else {
            let _ = writeln!(
                log,
                "  - [{}] Winbindex không có dữ liệu cho file này",
                arch.name()
            );
            results.push(with_status(&base_row, Outcome::NotInWinbindex));
            continue;
        };
        match process_arch(app, plan, index, arch, &base_row, &mut log) {
            Ok(mut r) => results.append(&mut r),
            Err(e) => {
                let _ = writeln!(log, "  ✗ [{}] {e:#}", arch.name());
                results.push(with_status(&base_row, Outcome::Failed));
            }
        }
    }
    JobReport {
        name: job.name.to_ascii_lowercase(),
        log,
        results,
    }
}

fn with_status(row: &Row, o: Outcome) -> (Outcome, Row) {
    let mut r = row.clone();
    r.status = o.code().into();
    (o, r)
}

/// Chọn (các) bản file cho một kiến trúc.
fn choose<'a>(
    plan: &Plan,
    index: &'a Index,
    arch: Arch,
    local_sha: Option<(&Path, &str)>,
    log: &mut String,
) -> Vec<Selected<'a>> {
    if let Some(t) = &plan.target {
        if let Some((p, sha)) = local_sha {
            match winbindex::select_local(index, arch, sha) {
                Some(s) => return vec![s],
                None => {
                    let _ = writeln!(
                        log,
                        "    ! {} có SHA-256 không nằm trong Winbindex (đã bị sửa/thay thế?) → không dùng làm căn cứ",
                        p.display()
                    );
                }
            }
        }
        if let Some(m) = &t.manifests
            && let Some(s) = winbindex::select_installed(index, arch, plan.query.build, m)
        {
            return vec![s];
        }
    }
    let mut q = plan.query.clone();
    q.arch = Some(arch);
    let sel = winbindex::select(index, &q);
    if let Some(b) = q.build
        && b.ubr.is_some()
        && let Some(known) = index.newest_known(b.family())
        && known < b
        && sel.iter().any(|s| s.basis == Basis::Previous)
    {
        let _ = writeln!(
            log,
            "    ! Winbindex mới có dữ liệu tới {known}, máy ở {b}: nếu file đổi trong bản cập nhật mới hơn thì bản dưới đây có thể chưa đúng"
        );
    }
    sel
}

fn process_arch(
    app: &App,
    plan: &Plan,
    index: &Index,
    arch: Arch,
    base_row: &Row,
    log: &mut String,
) -> Result<Vec<(Outcome, Row)>> {
    let name = &index.file_name;
    let mut results = Vec::new();

    // Ví dụ termsrv.dll không có bản 32-bit: với --wow64 thì đây là chuyện bình thường.
    if !index.entries.iter().any(|e| e.arch() == Some(arch)) {
        let _ = writeln!(
            log,
            "  - [{}] Microsoft không phát hành bản {} của file này",
            arch.name(),
            arch.name()
        );
        results.push(with_status(base_row, Outcome::NoSuchArch));
        return Ok(results);
    }

    // File cùng tên đang có trên máy?
    let local = plan.target.as_ref().and_then(|t| t.local_file(name, arch));
    if plan.save.only_missing
        && let Some(p) = &local
    {
        let _ = writeln!(log, "  = [{}] đã có trên máy: {}", arch.name(), p.display());
        let (o, mut r) = with_status(base_row, Outcome::SkippedPresentOnSystem);
        r.path = p.display().to_string();
        results.push((o, r));
        return Ok(results);
    }
    let local_sha = match &local {
        Some(p) => fs::read(p).ok().map(|b| (p.clone(), msdl::sha256_hex(&b))),
        None => None,
    };

    let selected = choose(
        plan,
        index,
        arch,
        local_sha.as_ref().map(|(p, s)| (p.as_path(), s.as_str())),
        log,
    );
    if selected.is_empty() {
        let _ = writeln!(
            log,
            "  - [{}] không có bản nào khớp (xem: winbin-dl list {name})",
            arch.name()
        );
        results.push(with_status(base_row, Outcome::NoMatchingVersion));
        return Ok(results);
    }

    let single = selected.len() == 1;
    for s in &selected {
        let e = s.entry;
        let release = match s.release {
            Some(r) => format!(
                "{} {} ({})",
                r.windows_version,
                r.update,
                r.build.map(|b| b.to_string()).unwrap_or_else(|| "?".into())
            ),
            None => "-".into(),
        };
        let _ = writeln!(
            log,
            "  • [{}] {} — {} — {}",
            arch.name(),
            e.file_version().unwrap_or("?"),
            release,
            s.basis.note()
        );
        let mut row = base_row.clone();
        row.version = e.file_version().unwrap_or("").into();
        row.basis = format!("{:?}", s.basis);
        row.release = release;
        row.sha256 = e.sha256.clone();

        let dest = dest_path(plan, name, arch, e, single);
        row.path = dest.display().to_string();
        let o = save_entry(app, plan, name, e, &dest, &mut row, log)?;
        row.status = o.code().into();
        results.push((o, row));
    }

    // WinSxS có bản mới hơn mà Winbindex chưa biết → lấy thẳng từ kho WinSxS.
    if let Some(r) = newer_than_winbindex(plan, index, arch, &selected, base_row, log)? {
        results.push(r);
    }
    Ok(results)
}

fn dest_path(plan: &Plan, name: &str, arch: Arch, e: &Entry, single: bool) -> PathBuf {
    let out = &plan.save.out;
    if plan.save.flat && single {
        return out.join(name);
    }
    if single {
        return match &plan.target {
            Some(t) => out.join(t.rel_dir(name, arch)).join(name),
            None => out.join(arch.name()).join(name),
        };
    }
    let ver = e.file_version().unwrap_or(&e.sha256[..8]);
    out.join(arch.name())
        .join(format!("{ver}_{}", &e.sha256[..8]))
        .join(name)
}

/// Các assembly của bản file này đang có manifest trên máy.
fn present_assemblies<'a>(e: &'a Entry, m: &Manifests) -> Vec<&'a str> {
    let mut v: Vec<&str> = e
        .releases
        .iter()
        .flat_map(|r| r.assemblies.iter())
        .filter(|a| m.contains(a))
        .map(String::as_str)
        .collect();
    v.sort();
    v.dedup();
    v
}

fn save_entry(
    app: &App,
    plan: &Plan,
    name: &str,
    e: &Entry,
    dest: &Path,
    row: &mut Row,
    log: &mut String,
) -> Result<Outcome> {
    let server = &app.global.symbol_server;
    let ids = e.download_ids();

    if plan.save.dry_run {
        if ids.is_empty() {
            let _ = writeln!(log, "    (không ghép được URL msdl)");
        }
        for (ts, vs) in &ids {
            let _ = writeln!(log, "    {}", msdl::binary_url(server, name, *ts, *vs));
        }
        row.source = ids
            .first()
            .map(|(t, v)| msdl::binary_url(server, name, *t, *v))
            .unwrap_or_default();
        return Ok(Outcome::DryRun);
    }

    if !plan.save.force
        && let Ok(existing) = fs::read(dest)
        && msdl::sha256_hex(&existing) == e.sha256
    {
        let _ = writeln!(log, "    = đã có: {}", dest.display());
        return Ok(Outcome::AlreadyPresent);
    }

    // 1) Còn nguyên trong kho WinSxS của máy → chép, khỏi tải.
    if let Some(t) = &plan.target
        && let Some(m) = &t.manifests
    {
        for a in present_assemblies(e, m) {
            let src = t.system_root.join("WinSxS").join(a).join(name);
            if let Ok(data) = fs::read(&src)
                && msdl::sha256_hex(&data) == e.sha256
            {
                msdl::write_file(dest, &data)?;
                let _ = writeln!(
                    log,
                    "    ✓ {} (chép từ WinSxS, SHA-256 khớp)\n      ← {}",
                    dest.display(),
                    src.display()
                );
                row.source = src.display().to_string();
                if plan.save.pdb {
                    download_pdb_for(app, &data, dest.parent().unwrap_or(&plan.save.out), log);
                }
                return Ok(Outcome::CopiedFromWinSxS);
            }
        }
    }

    // 2) Tải từ msdl.microsoft.com.
    if ids.is_empty() {
        let _ = writeln!(
            log,
            "    - không ghép được URL (Winbindex thiếu TimeDateStamp/SizeOfImage)"
        );
        return Ok(Outcome::NoDownloadInfo);
    }
    if !e.has_exact_id() {
        let _ = writeln!(
            log,
            "    (Winbindex chỉ có dữ liệu một phần: thử {} URL ứng viên)",
            ids.len()
        );
    }
    match msdl::fetch_binary(&app.http, server, name, &ids, Some(&e.sha256))? {
        Some(f) => {
            msdl::write_file(dest, &f.data)?;
            let _ = writeln!(
                log,
                "    ✓ {} ({} byte, SHA-256 khớp)\n      ← {}",
                dest.display(),
                f.data.len(),
                f.url
            );
            row.source = f.url.clone();
            if plan.save.pdb {
                download_pdb_for(app, &f.data, dest.parent().unwrap_or(&plan.save.out), log);
            }
            Ok(Outcome::Downloaded)
        }
        None => {
            let _ = writeln!(log, "    - msdl.microsoft.com không có file này (404)");
            Ok(Outcome::NotOnServer)
        }
    }
}

/// Phát hiện trường hợp máy đã cài bản cập nhật mới hơn dữ liệu Winbindex: WinSxS có manifest
/// version cao hơn bản vừa chọn và manifest đó không có trong Winbindex. Khi đó lấy file từ
/// thư mục payload của thành phần trong WinSxS (nếu còn).
fn newer_than_winbindex(
    plan: &Plan,
    index: &Index,
    arch: Arch,
    selected: &[Selected],
    base_row: &Row,
    log: &mut String,
) -> Result<Option<(Outcome, Row)>> {
    let (Some(t), [s]) = (&plan.target, selected) else {
        return Ok(None);
    };
    let Some(m) = &t.manifests else {
        return Ok(None);
    };
    let known = |full: &str| {
        index.entries.iter().any(|e| {
            e.releases
                .iter()
                .any(|r| r.assemblies.iter().any(|a| a == full))
        })
    };
    let mine: Vec<&str> = s
        .entry
        .releases
        .iter()
        .flat_map(|r| r.assemblies.iter().map(String::as_str))
        .collect();
    let mut newer: Option<String> = None;
    for a in &mine {
        if let Some((ver, full)) = m.newest_of(a)
            && assembly_version(a).is_some_and(|v| ver > v.as_slice())
            && !known(full)
        {
            newer = Some(full.to_string());
            break;
        }
    }
    let Some(full) = newer else { return Ok(None) };
    let name = &index.file_name;
    let src = t.system_root.join("WinSxS").join(&full).join(name);
    let _ = writeln!(
        log,
        "    ! máy có thành phần mới hơn dữ liệu Winbindex: {full}"
    );
    let Ok(data) = fs::read(&src) else {
        let _ = writeln!(
            log,
            "      không có file đầy đủ trong WinSxS ({}); hãy chạy lại sau khi Winbindex cập nhật (--refresh)",
            src.display()
        );
        return Ok(None);
    };
    if pe::parse(&data).is_err() {
        return Ok(None);
    }
    let dest = plan
        .save
        .out
        .join("winsxs-newer")
        .join(arch.name())
        .join(&full)
        .join(name);
    if !plan.save.dry_run {
        msdl::write_file(&dest, &data)?;
    }
    let _ = writeln!(
        log,
        "      ✓ {} bản mới hơn từ WinSxS (chưa đối chiếu được SHA-256 với Winbindex): {}",
        if plan.save.dry_run {
            "sẽ chép"
        } else {
            "đã chép"
        },
        dest.display()
    );
    let mut row = base_row.clone();
    row.version = assembly_version(&full)
        .map(|v| v.iter().map(u32::to_string).collect::<Vec<_>>().join("."))
        .unwrap_or_default();
    row.basis = "InstalledNewerThanWinbindex".into();
    row.sha256 = msdl::sha256_hex(&data);
    row.source = src.display().to_string();
    row.path = dest.display().to_string();
    let o = if plan.save.dry_run {
        Outcome::DryRun
    } else {
        Outcome::CopiedFromWinSxS
    };
    Ok(Some(with_status_row(row, o)))
}

fn with_status_row(mut row: Row, o: Outcome) -> (Outcome, Row) {
    row.status = o.code().into();
    (o, row)
}

pub fn download_pdb_for(app: &App, pe_bytes: &[u8], dir: &Path, log: &mut String) {
    let res = (|| -> Result<()> {
        let info = pe::parse(pe_bytes)?;
        let Some(pdb) = info.pdb else {
            let _ = writeln!(log, "      (file không có thông tin PDB)");
            return Ok(());
        };
        let url = msdl::pdb_url(&app.global.symbol_server, &pdb.name, &pdb.guid, pdb.age);
        match app.http.get(&url).context("tải PDB")? {
            Some(data) => {
                let dest = dir.join(&pdb.name);
                msdl::write_file(&dest, &data)?;
                let _ = writeln!(log, "      ✓ PDB: {} ← {url}", dest.display());
            }
            None => {
                let _ = writeln!(log, "      - không có PDB trên server: {url}");
            }
        }
        Ok(())
    })();
    if let Err(e) = res {
        let _ = writeln!(log, "      ✗ PDB: {e:#}");
    }
}
