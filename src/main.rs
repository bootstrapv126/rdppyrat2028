//! winbin-dl — tải các file hệ thống Windows (DLL/SYS/EXE...) theo đúng build/phiên bản
//! trực tiếp từ Microsoft Symbol Server (msdl.microsoft.com), dùng dữ liệu Winbindex.

mod build;
mod msdl;
mod pe;
mod winbindex;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};

use build::Build;
use msdl::Http;
use winbindex::{Arch, Entry, Query, Selected, Winbindex};

#[derive(Parser)]
#[command(
    name = "winbin-dl",
    version,
    about = "Tải file hệ thống Windows (DLL/SYS/EXE) theo build từ msdl.microsoft.com, dùng dữ liệu Winbindex",
    after_help = "Ví dụ:\n  \
      winbin-dl list termsrv.dll --build 19045\n  \
      winbin-dl download termsrv.dll rdpwd.sys --build 19045.3803\n  \
      winbin-dl download -l thieu.txt --build auto -o C:\\dll\n  \
      winbin-dl missing app.exe --download --build 22631.4460\n  \
      winbin-dl pe C:\\Windows\\System32\\ntdll.dll --download-pdb"
)]
struct Cli {
    #[command(flatten)]
    global: GlobalOpts,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Args)]
struct GlobalOpts {
    /// Thư mục cache dữ liệu Winbindex
    #[arg(long, global = true, default_value = ".winbindex-cache")]
    cache_dir: PathBuf,
    /// Không dùng cache
    #[arg(long, global = true)]
    no_cache: bool,
    /// Bỏ qua cache, tải lại dữ liệu Winbindex mới nhất
    #[arg(long, global = true)]
    refresh: bool,
    /// URL gốc dữ liệu Winbindex (lặp lại được). Mặc định: winbindex.m417z.com rồi GitHub raw
    #[arg(long = "winbindex-url", global = true, value_name = "URL")]
    winbindex_urls: Vec<String>,
    /// Symbol server
    #[arg(long, global = true, default_value = msdl::DEFAULT_SYMBOL_SERVER)]
    symbol_server: String,
    /// Số lần thử lại khi lỗi mạng
    #[arg(long, global = true, default_value_t = 3)]
    retries: u32,
}

#[derive(Subcommand)]
enum Cmd {
    /// Liệt kê các bản (version/build/KB) của một file trong Winbindex
    List(ListArgs),
    /// Tải file theo build/phiên bản Windows
    Download(DownloadArgs),
    /// Tìm các DLL bị thiếu mà file EXE/DLL cần (đệ quy), tùy chọn tải về
    Missing(MissingArgs),
    /// Đọc TimeDateStamp/SizeOfImage/PDB của file PE có sẵn và tải lại từ msdl (kiểu symchk)
    Pe(PeArgs),
    /// Ghép URL msdl từ tên file + TimeDateStamp + SizeOfImage
    Url(UrlArgs),
}

#[derive(Args, Clone)]
struct SelectOpts {
    /// Build Windows: 19045, 19045.3803, 10.0.22631.4460 hoặc `auto` (build của máy này)
    #[arg(short, long)]
    build: Option<String>,
    /// Phiên bản Windows theo khóa Winbindex: 1809, 21H2, 22H2, 11-23H2, 11-24H2...
    #[arg(short = 'w', long = "winver")]
    windows_version: Option<String>,
    /// Kiến trúc (mặc định: theo máy đang chạy)
    #[arg(short, long, value_enum)]
    arch: Option<Arch>,
    /// Chỉ nhận bản khớp đúng build, không lùi về bản gần nhất trước đó
    #[arg(long)]
    exact: bool,
    /// Lấy mọi bản khớp thay vì chỉ bản mới nhất
    #[arg(long)]
    all: bool,
}

#[derive(Args)]
struct ListArgs {
    /// Tên file, vd. termsrv.dll
    name: String,
    #[command(flatten)]
    sel: SelectOpts,
    /// Chỉ in URL tải (để đưa vào aria2c/wget)
    #[arg(long)]
    urls: bool,
    /// Giới hạn số dòng
    #[arg(long)]
    limit: Option<usize>,
}

#[derive(Args, Clone)]
struct DlOpts {
    /// Thư mục lưu
    #[arg(short, long, default_value = "downloads")]
    out: PathBuf,
    /// Lưu thẳng <out>/<tên_file> thay vì <out>/<arch>/<tên_file>/<version>/<tên_file>
    #[arg(long)]
    flat: bool,
    /// Tải luôn file PDB (symbol) tương ứng
    #[arg(long)]
    pdb: bool,
    /// Chỉ in URL, không tải
    #[arg(long)]
    dry_run: bool,
    /// Ghi đè file đã có
    #[arg(long)]
    force: bool,
}

#[derive(Args)]
struct DownloadArgs {
    /// Tên các file cần tải, vd. termsrv.dll rdpwd.sys
    names: Vec<String>,
    /// File danh sách (mỗi dòng một tên file, `#` là chú thích)
    #[arg(short, long = "list")]
    list: Option<PathBuf>,
    #[command(flatten)]
    sel: SelectOpts,
    #[command(flatten)]
    dl: DlOpts,
}

#[derive(Args)]
struct MissingArgs {
    /// File EXE/DLL/SYS cần kiểm tra
    #[arg(required = true)]
    files: Vec<PathBuf>,
    /// Thư mục tìm DLL (lặp lại được). Mặc định: thư mục của file + System32/SysWOW64 (trên Windows)
    #[arg(short = 'd', long = "search-dir")]
    search_dirs: Vec<PathBuf>,
    /// Không kiểm tra đệ quy phụ thuộc của các DLL tìm thấy
    #[arg(long)]
    no_recursive: bool,
    /// Ghi danh sách DLL thiếu ra file (dùng lại với `download -l`)
    #[arg(long)]
    write: Option<PathBuf>,
    /// Tải luôn các DLL thiếu
    #[arg(long)]
    download: bool,
    #[command(flatten)]
    sel: SelectOpts,
    #[command(flatten)]
    dl: DlOpts,
}

#[derive(Args)]
struct PeArgs {
    /// File PE (exe/dll/sys) có sẵn
    #[arg(required = true)]
    files: Vec<PathBuf>,
    /// Tải lại chính file đó từ msdl (bản gốc, chưa bị sửa)
    #[arg(long)]
    download_bin: bool,
    /// Tải file PDB tương ứng
    #[arg(long)]
    download_pdb: bool,
    /// Tra Winbindex để biết file thuộc bản cập nhật (KB) nào
    #[arg(long)]
    lookup: bool,
    /// Thư mục lưu
    #[arg(short, long, default_value = "downloads")]
    out: PathBuf,
}

#[derive(Args)]
struct UrlArgs {
    name: String,
    /// TimeDateStamp (thập phân hoặc 0x...)
    timestamp: String,
    /// SizeOfImage (thập phân hoặc 0x...)
    size_of_image: String,
}

struct App {
    http: Http,
    global: GlobalOpts,
}

impl App {
    fn winbindex(&self) -> Winbindex<'_> {
        Winbindex {
            http: &self.http,
            cache_dir: (!self.global.no_cache).then(|| self.global.cache_dir.clone()),
            refresh: self.global.refresh,
            max_age: Duration::from_secs(24 * 3600),
            bases: self.global.winbindex_urls.clone(),
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = (|| -> Result<bool> {
        let app = App {
            http: Http::new(cli.global.retries)?,
            global: cli.global,
        };
        match cli.cmd {
            Cmd::List(a) => cmd_list(&app, a),
            Cmd::Download(a) => cmd_download(&app, a),
            Cmd::Missing(a) => cmd_missing(&app, a),
            Cmd::Pe(a) => cmd_pe(&app, a),
            Cmd::Url(a) => cmd_url(a),
        }
    })();
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("Lỗi: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn make_query(sel: &SelectOpts, default_arch: Option<Arch>) -> Result<Query> {
    let build = match sel.build.as_deref() {
        None => None,
        Some(b) if b.eq_ignore_ascii_case("auto") => {
            let b = build::detect_local_build()?;
            eprintln!("Build của máy này: {b}");
            Some(b)
        }
        Some(b) => Some(b.parse::<Build>()?),
    };
    Ok(Query {
        arch: sel.arch.or(default_arch),
        build,
        windows_version: sel.windows_version.clone(),
        exact: sel.exact,
        all: sel.all,
    })
}

fn release_label(s: &Selected) -> String {
    match s.release {
        Some(r) => {
            let b = r.build.map(|b| b.to_string()).unwrap_or_else(|| "?".into());
            format!("{} {} ({})", r.windows_version, r.update, b)
        }
        None => "-".into(),
    }
}

fn entry_urls(server: &str, name: &str, e: &Entry) -> Vec<String> {
    e.download_ids()
        .into_iter()
        .map(|(ts, vs)| msdl::binary_url(server, name, ts, vs))
        .collect()
}

// ───────────────────────────── list ─────────────────────────────

fn cmd_list(app: &App, a: ListArgs) -> Result<bool> {
    let mut q = make_query(&a.sel, None)?;
    let arch = q.arch.unwrap_or(Arch::host());
    let Some(index) = app.winbindex().load(&a.name, arch)? else {
        bail!("Winbindex không có dữ liệu cho {}", a.name);
    };
    if q.build.is_none() && q.windows_version.is_none() {
        q.all = true;
    }
    let sel = winbindex::select(&index, &q);
    let shown = a.limit.unwrap_or(usize::MAX);

    if a.urls {
        for s in sel.iter().take(shown) {
            for u in entry_urls(&app.global.symbol_server, &index.file_name, s.entry) {
                println!("{u}");
            }
        }
        return Ok(!sel.is_empty());
    }

    println!(
        "{}: {} bản trong Winbindex, {} bản khớp điều kiện",
        index.file_name,
        index.entries.len(),
        sel.len()
    );
    println!(
        "{:<5} {:<24} {:>10}  {:<34} {:<6} URL",
        "ARCH", "VERSION", "SIZE", "PHÁT HÀNH (khớp/mới nhất)", "SHA256"
    );
    for s in sel.iter().take(shown) {
        let e = s.entry;
        let urls = entry_urls(&app.global.symbol_server, &index.file_name, e);
        let url = match urls.len() {
            0 => "(không có URL: thiếu TimeDateStamp/SizeOfImage)".to_string(),
            1 => urls[0].clone(),
            n => format!(
                "{} (+{} URL ứng viên, cần kiểm tra SHA-256)",
                urls[0],
                n - 1
            ),
        };
        println!(
            "{:<5} {:<24} {:>10}  {:<34} {:<6} {}{}",
            e.arch_name(),
            e.file_version().unwrap_or("?"),
            e.info
                .size
                .map(|s| s.to_string())
                .unwrap_or_else(|| "?".into()),
            release_label(s),
            &e.sha256[..e.sha256.len().min(6)],
            url,
            if s.fallback {
                "  [bản gần nhất trước build yêu cầu]"
            } else {
                ""
            }
        );
    }
    Ok(!sel.is_empty())
}

// ─────────────────────────── download ───────────────────────────

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
enum Outcome {
    Downloaded,
    AlreadyPresent,
    DryRun,
    NotInWinbindex,
    NoMatchingVersion,
    NoDownloadInfo,
    NotOnServer,
    Failed,
}

impl Outcome {
    fn ok(self) -> bool {
        matches!(
            self,
            Outcome::Downloaded | Outcome::AlreadyPresent | Outcome::DryRun
        )
    }

    fn label(self) -> &'static str {
        match self {
            Outcome::Downloaded => "đã tải",
            Outcome::AlreadyPresent => "đã có sẵn (SHA-256 khớp)",
            Outcome::DryRun => "chỉ in URL (--dry-run)",
            Outcome::NotInWinbindex => "không có trong Winbindex",
            Outcome::NoMatchingVersion => "không có bản khớp build/phiên bản",
            Outcome::NoDownloadInfo => "Winbindex thiếu TimeDateStamp/SizeOfImage",
            Outcome::NotOnServer => "msdl không có file (404)",
            Outcome::Failed => "lỗi",
        }
    }
}

fn read_name_list(path: &Path) -> Result<Vec<String>> {
    let text =
        fs::read_to_string(path).with_context(|| format!("không đọc được {}", path.display()))?;
    Ok(text
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
        // Cho phép dòng chứa đường dẫn đầy đủ: lấy tên file.
        .map(|l| l.rsplit(['\\', '/']).next().unwrap_or(l).to_string())
        .collect())
}

fn cmd_download(app: &App, a: DownloadArgs) -> Result<bool> {
    let mut names = a.names.clone();
    if let Some(l) = &a.list {
        names.extend(read_name_list(l)?);
    }
    if names.is_empty() {
        bail!("chưa có tên file nào (truyền tên file hoặc --list <file>)");
    }
    if a.sel.build.is_none() && a.sel.windows_version.is_none() && !a.sel.all {
        bail!(
            "cần chỉ định --build <số build|auto> hoặc --winver <phiên bản> (hoặc --all để lấy bản mới nhất)"
        );
    }
    let q = make_query(&a.sel, Some(Arch::host()))?;
    let jobs: Vec<(String, Query)> = names.into_iter().map(|n| (n, q.clone())).collect();
    run_downloads(app, &jobs, &a.dl)
}

fn run_downloads(app: &App, jobs: &[(String, Query)], dl: &DlOpts) -> Result<bool> {
    let mut summary: BTreeMap<Outcome, Vec<String>> = BTreeMap::new();
    for (name, q) in jobs {
        let outcome = download_one(app, name, q, dl).unwrap_or_else(|e| {
            eprintln!("  ✗ {name}: {e:#}");
            Outcome::Failed
        });
        summary.entry(outcome).or_default().push(name.clone());
    }
    println!("\nTổng kết:");
    let mut all_ok = true;
    for (o, files) in &summary {
        all_ok &= o.ok();
        println!(
            "  {:<40} {:>3}: {}",
            o.label(),
            files.len(),
            files.join(", ")
        );
    }
    Ok(all_ok)
}

fn download_one(app: &App, name: &str, q: &Query, dl: &DlOpts) -> Result<Outcome> {
    let arch = q.arch.unwrap_or(Arch::host());
    println!("▶ {name} [{}]", arch.name());
    let Some(index) = app.winbindex().load(name, arch)? else {
        println!("  - Winbindex không có dữ liệu cho file này");
        return Ok(Outcome::NotInWinbindex);
    };
    let selected = winbindex::select(&index, q);
    if selected.is_empty() {
        println!("  - không có bản nào khớp điều kiện (thử `winbin-dl list {name}`)");
        return Ok(Outcome::NoMatchingVersion);
    }

    let mut worst = Outcome::Downloaded;
    let mut used_dirs: HashSet<PathBuf> = HashSet::new();
    let flat = dl.flat && selected.len() == 1;
    if dl.flat && !flat {
        println!(
            "  ! có {} bản khớp, không dùng được --flat cho file này",
            selected.len()
        );
    }

    for s in &selected {
        let e = s.entry;
        println!(
            "  • {} {} — {}{}",
            e.arch_name(),
            e.file_version().unwrap_or("?"),
            release_label(s),
            if s.fallback {
                " [file không đổi ở build yêu cầu → dùng bản gần nhất trước đó]"
            } else {
                ""
            }
        );
        let ids = e.download_ids();
        if ids.is_empty() {
            println!("    - không ghép được URL (Winbindex thiếu TimeDateStamp/SizeOfImage)");
            worst = worst.max(Outcome::NoDownloadInfo);
            continue;
        }

        let dest = if flat {
            dl.out.join(&index.file_name)
        } else {
            let ver = e.file_version().unwrap_or(&e.sha256[..8]).to_string();
            let mut dir = dl.out.join(e.arch_name()).join(&index.file_name).join(&ver);
            if !used_dirs.insert(dir.clone()) {
                dir = dl
                    .out
                    .join(e.arch_name())
                    .join(&index.file_name)
                    .join(format!("{ver}_{}", &e.sha256[..8]));
            }
            dir.join(&index.file_name)
        };

        if dl.dry_run {
            for (ts, vs) in &ids {
                println!(
                    "    {}",
                    msdl::binary_url(&app.global.symbol_server, &index.file_name, *ts, *vs)
                );
            }
            worst = worst.max(Outcome::DryRun);
            continue;
        }

        if !dl.force
            && let Ok(existing) = fs::read(&dest)
            && msdl::sha256_hex(&existing) == e.sha256
        {
            println!("    = đã có: {}", dest.display());
            worst = worst.max(Outcome::AlreadyPresent);
            continue;
        }

        if !e.has_exact_id() {
            println!(
                "    (Winbindex chỉ có dữ liệu một phần: thử {} URL ứng viên)",
                ids.len()
            );
        }
        match msdl::fetch_binary(
            &app.http,
            &app.global.symbol_server,
            &index.file_name,
            &ids,
            Some(&e.sha256),
        )? {
            Some(f) => {
                msdl::write_file(&dest, &f.data)?;
                println!(
                    "    ✓ {} ({} byte, SHA-256 khớp)\n      ← {}",
                    dest.display(),
                    f.data.len(),
                    f.url
                );
                if dl.pdb {
                    download_pdb_for(app, &f.data, dest.parent().unwrap_or(&dl.out));
                }
            }
            None => {
                println!("    - msdl.microsoft.com không có file này (404)");
                worst = worst.max(Outcome::NotOnServer);
            }
        }
    }
    Ok(worst)
}

fn download_pdb_for(app: &App, pe_bytes: &[u8], dir: &Path) {
    let res = (|| -> Result<()> {
        let info = pe::parse(pe_bytes)?;
        let Some(pdb) = info.pdb else {
            println!("      (file không có thông tin PDB)");
            return Ok(());
        };
        let url = msdl::pdb_url(&app.global.symbol_server, &pdb.name, &pdb.guid, pdb.age);
        match app.http.get(&url)? {
            Some(data) => {
                let dest = dir.join(&pdb.name);
                msdl::write_file(&dest, &data)?;
                println!("      ✓ PDB: {} ← {url}", dest.display());
            }
            None => println!("      - không có PDB trên server: {url}"),
        }
        Ok(())
    })();
    if let Err(e) = res {
        println!("      ✗ PDB: {e:#}");
    }
}

// ─────────────────────────── missing ───────────────────────────

fn default_system_dirs(arch: Option<Arch>) -> Vec<PathBuf> {
    if !cfg!(windows) {
        return vec![];
    }
    let root = PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()));
    let wow = root.join("SysWOW64");
    let mut dirs = Vec::new();
    // DLL 32-bit trên Windows 64-bit nằm ở SysWOW64.
    if arch == Some(Arch::X86) && wow.is_dir() {
        dirs.push(wow);
    } else {
        dirs.push(root.join("System32"));
    }
    dirs.push(root.join("System32").join("drivers"));
    dirs.push(root);
    dirs
}

fn list_dir_lower(dir: &Path, into: &mut HashMap<String, PathBuf>) {
    if let Ok(rd) = fs::read_dir(dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_file() {
                into.entry(ent.file_name().to_string_lossy().to_ascii_lowercase())
                    .or_insert(p);
            }
        }
    }
}

fn cmd_missing(app: &App, a: MissingArgs) -> Result<bool> {
    // Đọc file gốc trước để biết kiến trúc.
    let mut roots = Vec::new();
    for f in &a.files {
        let bytes = fs::read(f).with_context(|| format!("không đọc được {}", f.display()))?;
        let info = pe::parse(&bytes).with_context(|| f.display().to_string())?;
        roots.push((f.clone(), info));
    }
    let main_arch = roots.first().and_then(|(_, i)| i.arch());

    let mut dirs: Vec<PathBuf> = a.search_dirs.clone();
    for (f, _) in &roots {
        if let Some(p) = f.parent() {
            dirs.push(if p.as_os_str().is_empty() {
                PathBuf::from(".")
            } else {
                p.to_path_buf()
            });
        }
    }
    if a.search_dirs.is_empty() {
        dirs.extend(default_system_dirs(main_arch));
    }
    let mut known: HashMap<String, PathBuf> = HashMap::new();
    for d in &dirs {
        list_dir_lower(d, &mut known);
    }
    println!(
        "Tìm DLL trong: {}",
        dirs.iter()
            .map(|d| d.display().to_string())
            .collect::<Vec<_>>()
            .join("; ")
    );

    // BFS qua cây phụ thuộc.
    let mut queue: VecDeque<(String, PeInfoRef)> = VecDeque::new();
    for (f, info) in roots {
        queue.push_back((f.display().to_string(), PeInfoRef::Parsed(info)));
    }
    let mut visited: HashSet<String> = HashSet::new();
    // tên DLL thiếu → (các file cần nó, kiến trúc)
    let mut missing: BTreeMap<String, (Vec<String>, Option<Arch>)> = BTreeMap::new();
    let mut checked = 0usize;

    while let Some((who, r)) = queue.pop_front() {
        let info = match r {
            PeInfoRef::Parsed(i) => i,
            PeInfoRef::Path(p) => match fs::read(&p).ok().and_then(|b| pe::parse(&b).ok()) {
                Some(i) => i,
                None => continue,
            },
        };
        checked += 1;
        for dll in &info.imports {
            if pe::is_api_set(dll) {
                continue;
            }
            let lc = dll.to_ascii_lowercase();
            if let Some(path) = known.get(&lc) {
                if !a.no_recursive && visited.insert(lc.clone()) {
                    queue.push_back((dll.clone(), PeInfoRef::Path(path.clone())));
                }
            } else {
                let m = missing
                    .entry(lc)
                    .or_insert_with(|| (Vec::new(), info.arch()));
                if !m.0.contains(&who) {
                    m.0.push(who.clone());
                }
            }
        }
    }

    println!("Đã kiểm tra {checked} file PE.");
    if missing.is_empty() {
        println!("Không thiếu DLL nào.");
        return Ok(true);
    }
    println!("Thiếu {} DLL:", missing.len());
    for (dll, (by, arch)) in &missing {
        println!(
            "  {dll:<32} [{}] ← cần bởi {}",
            arch.map(|a| a.name()).unwrap_or("?"),
            by.join(", ")
        );
    }
    if let Some(w) = &a.write {
        let text: String = missing.keys().map(|k| format!("{k}\n")).collect();
        fs::write(w, text).with_context(|| format!("không ghi được {}", w.display()))?;
        println!("Đã ghi danh sách vào {}", w.display());
    }

    if !a.download {
        println!("\nGợi ý: thêm --download --build <build|auto> để tải các file này.");
        return Ok(false);
    }
    if a.sel.build.is_none() && a.sel.windows_version.is_none() && !a.sel.all {
        bail!("cần --build <số build|auto> hoặc --winver <phiên bản> khi dùng --download");
    }
    let base_q = make_query(&a.sel, None)?;
    let jobs: Vec<(String, Query)> = missing
        .into_iter()
        .map(|(dll, (_, arch))| {
            let mut q = base_q.clone();
            q.arch = a.sel.arch.or(arch).or(Some(Arch::host()));
            (dll, q)
        })
        .collect();
    run_downloads(app, &jobs, &a.dl)
}

enum PeInfoRef {
    Parsed(pe::PeInfo),
    Path(PathBuf),
}

// ───────────────────────────── pe ─────────────────────────────

fn cmd_pe(app: &App, a: PeArgs) -> Result<bool> {
    let mut ok = true;
    for f in &a.files {
        let bytes = fs::read(f).with_context(|| format!("không đọc được {}", f.display()))?;
        let info = pe::parse(&bytes).with_context(|| f.display().to_string())?;
        let name = f
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .context("đường dẫn không có tên file")?;
        let sha = msdl::sha256_hex(&bytes);
        let bin_url = msdl::binary_url(
            &app.global.symbol_server,
            &name,
            info.timestamp,
            info.size_of_image,
        );

        println!("{}", f.display());
        println!(
            "  Machine       : 0x{:04x} ({})",
            info.machine,
            info.arch().map(|a| a.name()).unwrap_or("?")
        );
        println!(
            "  TimeDateStamp : 0x{:08X} ({})",
            info.timestamp, info.timestamp
        );
        println!(
            "  SizeOfImage   : 0x{:x} ({})",
            info.size_of_image, info.size_of_image
        );
        println!("  SHA-256       : {sha}");
        println!("  URL file      : {bin_url}");
        if let Some(p) = &info.pdb {
            println!(
                "  PDB           : {} (GUID+Age {})",
                p.name,
                msdl::pdb_id(&p.guid, p.age)
            );
            println!(
                "  URL PDB       : {}",
                msdl::pdb_url(&app.global.symbol_server, &p.name, &p.guid, p.age)
            );
        }
        let imports: Vec<_> = info
            .imports
            .iter()
            .filter(|d| !pe::is_api_set(d))
            .cloned()
            .collect();
        if !imports.is_empty() {
            println!("  Import        : {}", imports.join(", "));
        }

        if a.lookup {
            let arch = info.arch().unwrap_or(Arch::host());
            match app.winbindex().load(&name, arch) {
                Ok(Some(idx)) => match idx.find_sha256(&sha) {
                    Some(e) => {
                        println!(
                            "  Winbindex     : {} — có trong:",
                            e.file_version().unwrap_or("?")
                        );
                        for r in &e.releases {
                            println!(
                                "                  {} {} {} {}",
                                r.windows_version,
                                r.update,
                                r.build.map(|b| b.to_string()).unwrap_or_default(),
                                r.release_date.as_deref().unwrap_or("")
                            );
                        }
                    }
                    None => println!(
                        "  Winbindex     : SHA-256 không có trong Winbindex (file đã bị sửa / không phải bản của Microsoft?)"
                    ),
                },
                Ok(None) => println!("  Winbindex     : không có dữ liệu cho {name}"),
                Err(e) => println!("  Winbindex     : lỗi {e:#}"),
            }
        }

        let dir = a.out.join(format!(
            "{name}_{}",
            msdl::file_id(info.timestamp, info.size_of_image)
        ));
        if a.download_bin {
            match msdl::fetch_binary(
                &app.http,
                &app.global.symbol_server,
                &name,
                &[(info.timestamp, info.size_of_image)],
                None,
            )? {
                Some(fetched) => {
                    let dest = dir.join(&name);
                    msdl::write_file(&dest, &fetched.data)?;
                    let same = fetched.sha256 == sha;
                    println!(
                        "  ✓ đã tải {} {}",
                        dest.display(),
                        if same {
                            "(giống hệt file gốc)"
                        } else {
                            "(KHÁC file đang có → file local đã bị sửa/hỏng?)"
                        }
                    );
                }
                None => {
                    println!("  - msdl không có file này (404)");
                    ok = false;
                }
            }
        }
        if a.download_pdb {
            download_pdb_for(app, &bytes, &dir);
        }
        println!();
    }
    Ok(ok)
}

// ───────────────────────────── url ─────────────────────────────

fn parse_num(s: &str) -> Result<u32> {
    let s = s.trim();
    let r = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => u32::from_str_radix(h, 16),
        None => s.parse(),
    };
    r.with_context(|| format!("số không hợp lệ: {s}"))
}

fn cmd_url(a: UrlArgs) -> Result<bool> {
    let ts = parse_num(&a.timestamp)?;
    let size = parse_num(&a.size_of_image)?;
    println!(
        "{}",
        msdl::binary_url(msdl::DEFAULT_SYMBOL_SERVER, &a.name, ts, size)
    );
    Ok(true)
}
