//! winbin-dl — tải các file hệ thống Windows (DLL/SYS/EXE...) theo đúng build/phiên bản
//! trực tiếp từ Microsoft Symbol Server (msdl.microsoft.com), dùng dữ liệu Winbindex.
//!
//! Chạy không tham số: đọc danh sách file trong `update.txt`, tự lấy phiên bản Windows đang
//! chạy và tải song song đúng bản file của hệ điều hành đó.

mod build;
mod download;
mod list;
mod msdl;
mod os;
mod pe;
mod winbindex;
mod winsxs;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};

use build::Build;
use download::{Job, Plan, SaveOpts, Target};
use msdl::Http;
use winbindex::{Arch, Basis, Entry, Query, Selected, Winbindex};

/// Tên file danh sách mặc định.
const DEFAULT_LIST: &str = "update.txt";

#[derive(Parser)]
#[command(
    name = "winbin-dl",
    version,
    about = "Tải file hệ thống Windows (DLL/SYS/EXE) đúng phiên bản Windows đang chạy, từ msdl.microsoft.com + Winbindex",
    after_help = "Chạy không tham số = `winbin-dl download`: đọc update.txt, tự lấy phiên bản Windows đang chạy, tải song song.\n\n\
      Ví dụ:\n  \
      winbin-dl                                   (update.txt + Windows đang chạy)\n  \
      winbin-dl os                                (xem phiên bản Windows phát hiện được)\n  \
      winbin-dl download -l update.txt -j 16 --wow64\n  \
      winbin-dl download termsrv.dll rdpwd.sys --build 19045.3803\n  \
      winbin-dl list termsrv.dll --build 19045\n  \
      winbin-dl missing app.exe --download\n  \
      winbin-dl pe C:\\Windows\\System32\\ntdll.dll --download-pdb"
)]
struct Cli {
    #[command(flatten)]
    global: GlobalOpts,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Args)]
pub struct GlobalOpts {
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
    pub symbol_server: String,
    /// Số lần thử lại khi lỗi mạng
    #[arg(long, global = true, default_value_t = 3)]
    retries: u32,
}

#[derive(Subcommand)]
enum Cmd {
    /// Tải file theo phiên bản Windows đang chạy (mặc định) hoặc theo build chỉ định
    Download(DownloadArgs),
    /// Hiện phiên bản Windows đang chạy (build, UBR, kiến trúc, WinSxS)
    Os(OsArgs),
    /// Liệt kê các bản (version/build/KB) của một file trong Winbindex
    List(ListArgs),
    /// Tìm các DLL bị thiếu mà file EXE/DLL cần (đệ quy), tùy chọn tải về
    Missing(MissingArgs),
    /// Đọc TimeDateStamp/SizeOfImage/PDB của file PE có sẵn và tải lại từ msdl (kiểu symchk)
    Pe(PeArgs),
    /// Ghép URL msdl từ tên file + TimeDateStamp + SizeOfImage
    Url(UrlArgs),
}

#[derive(Args, Clone, Default)]
struct SelectOpts {
    /// Build Windows: 19045, 19045.3803, 10.0.22631.4460 hoặc `auto`.
    /// Bỏ trống (và không có --winver/--all) = tự lấy phiên bản Windows đang chạy
    #[arg(short, long)]
    build: Option<String>,
    /// Phiên bản Windows theo khóa Winbindex: 1809, 21H2, 22H2, 11-23H2, 11-24H2...
    #[arg(short = 'w', long = "winver")]
    windows_version: Option<String>,
    /// Kiến trúc, lặp lại hoặc ngăn cách bằng dấu phẩy (mặc định: kiến trúc của Windows đang chạy)
    #[arg(short, long, value_enum, value_delimiter = ',')]
    arch: Vec<Arch>,
    /// Tải thêm bản 32-bit (SysWOW64) trên Windows 64-bit
    #[arg(long)]
    wow64: bool,
    /// Chỉ nhận bản khớp đúng build, không lùi về bản gần nhất trước đó
    #[arg(long)]
    exact: bool,
    /// Lấy mọi bản khớp thay vì chỉ bản mới nhất (chế độ thủ công)
    #[arg(long)]
    all: bool,
    /// Thư mục Windows để đối chiếu (file local + WinSxS). Mặc định: %SystemRoot% của máy đang chạy
    #[arg(long, value_name = "DIR")]
    system_root: Option<PathBuf>,
    /// Không đối chiếu manifest WinSxS
    #[arg(long)]
    no_winsxs: bool,
}

#[derive(Args)]
struct OsArgs {
    /// Thư mục Windows (mặc định: của máy đang chạy)
    #[arg(long, value_name = "DIR")]
    system_root: Option<PathBuf>,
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
    /// Số luồng tải song song
    #[arg(short = 'j', long = "jobs", default_value_t = 8)]
    jobs: usize,
    /// Lưu thẳng <out>/<tên_file>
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
    /// Bỏ qua file đã có trên máy (chỉ tải file còn thiếu)
    #[arg(long)]
    only_missing: bool,
    /// Không dùng dữ liệu Winbindex: chỉ tải theo PE header của file trên máy / trong WinSxS
    #[arg(long)]
    no_winbindex: bool,
    /// Dùng Winbindex trước (đối chiếu SHA-256) thay vì tải theo PE header của file trên máy
    #[arg(long)]
    winbindex_first: bool,
}

impl DlOpts {
    fn save_opts(&self) -> SaveOpts {
        SaveOpts {
            out: self.out.clone(),
            flat: self.flat,
            pdb: self.pdb,
            dry_run: self.dry_run,
            force: self.force,
            only_missing: self.only_missing,
        }
    }
}

#[derive(Args)]
struct DownloadArgs {
    /// Tên các file cần tải, vd. termsrv.dll rdpwd.sys
    names: Vec<String>,
    /// File danh sách (mỗi dòng một tên file, `#` là chú thích). Mặc định: update.txt
    #[arg(short, long = "list")]
    list: Option<PathBuf>,
    #[command(flatten)]
    sel: SelectOpts,
    #[command(flatten)]
    dl: DlOpts,
}

/// Dùng để tạo `DownloadArgs` mặc định khi chạy không có lệnh con.
#[derive(Parser)]
struct DefaultDownload {
    #[command(flatten)]
    a: DownloadArgs,
}

#[derive(Args)]
struct MissingArgs {
    /// File EXE/DLL/SYS cần kiểm tra
    #[arg(required = true)]
    files: Vec<PathBuf>,
    /// Thư mục tìm DLL (lặp lại được). Mặc định: thư mục của file + System32/SysWOW64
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

pub struct App {
    pub http: Http,
    pub global: GlobalOpts,
}

impl App {
    pub fn winbindex(&self) -> Winbindex<'_> {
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
    let cmd = cli
        .cmd
        .unwrap_or_else(|| Cmd::Download(DefaultDownload::parse_from(["winbin-dl"]).a));
    let result = (|| -> Result<bool> {
        let app = App {
            http: Http::new(cli.global.retries)?,
            global: cli.global,
        };
        match cmd {
            Cmd::Download(a) => cmd_download(&app, a),
            Cmd::Os(a) => cmd_os(a),
            Cmd::List(a) => cmd_list(&app, a),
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

/// Truy vấn cho lệnh `list` (không cần thông tin máy đích).
fn make_query(sel: &SelectOpts) -> Result<Query> {
    let build = match sel.build.as_deref() {
        None => None,
        Some(b) if b.eq_ignore_ascii_case("auto") => {
            let os = os::detect()?;
            eprintln!("Windows đang chạy: {os}");
            Some(os.build)
        }
        Some(b) => Some(b.parse::<Build>()?),
    };
    Ok(Query {
        arch: sel.arch.first().copied(),
        build,
        windows_version: sel.windows_version.clone(),
        exact: sel.exact,
        all: sel.all,
    })
}

/// Kết quả phân giải: truy vấn, máy đích và các kiến trúc mặc định.
struct Resolved {
    query: Query,
    target: Option<Target>,
    archs: Vec<Arch>,
}

/// Quyết định tải theo Windows đang chạy (mặc định) hay theo build người dùng chỉ định.
fn resolve(sel: &SelectOpts) -> Result<Resolved> {
    let auto = match sel.build.as_deref() {
        None => sel.windows_version.is_none() && !sel.all,
        Some(b) => b.eq_ignore_ascii_case("auto"),
    };
    let is_64 = |a: Arch| matches!(a, Arch::X64 | Arch::Arm64);

    if auto {
        let os = os::detect().context("cần biết phiên bản Windows để tải đúng bản file")?;
        println!("Windows đang chạy: {os}  [nguồn: {}]", os.source);
        if os.build.ubr.is_none() {
            println!(
                "  ! không đọc được UBR (số bản cập nhật) → sẽ lấy bản mới nhất của build {}",
                os.build.major
            );
        }
        let root = sel
            .system_root
            .clone()
            .unwrap_or_else(|| os.system_root.clone());
        let target = Target::new(root, !sel.no_winsxs);
        let mut archs = if sel.arch.is_empty() {
            vec![os.arch]
        } else {
            sel.arch.clone()
        };
        if sel.wow64 && is_64(os.arch) && !archs.contains(&Arch::X86) {
            archs.push(Arch::X86);
        }
        return Ok(Resolved {
            query: Query {
                arch: None,
                build: Some(os.build),
                windows_version: None,
                exact: sel.exact,
                all: false,
            },
            target: Some(target),
            archs,
        });
    }

    let build = sel.build.as_deref().map(str::parse::<Build>).transpose()?;
    let mut archs = if sel.arch.is_empty() {
        vec![Arch::host()]
    } else {
        sel.arch.clone()
    };
    if sel.wow64 && archs.iter().any(|a| is_64(*a)) && !archs.contains(&Arch::X86) {
        archs.push(Arch::X86);
    }
    if let Some(b) = build {
        println!(
            "Build chỉ định: {b} ({})",
            build::windows_version_of(b.major).unwrap_or("?")
        );
    }
    Ok(Resolved {
        query: Query {
            arch: None,
            build,
            windows_version: sel.windows_version.clone(),
            exact: sel.exact,
            all: sel.all,
        },
        target: sel
            .system_root
            .clone()
            .map(|r| Target::new(r, !sel.no_winsxs)),
        archs,
    })
}

// ───────────────────────────── os ─────────────────────────────

fn cmd_os(a: OsArgs) -> Result<bool> {
    let os = os::detect()?;
    println!("Hệ điều hành    : {}", os.product_name);
    println!(
        "Phiên bản       : {}",
        os.display_version.as_deref().unwrap_or("?")
    );
    println!("Edition         : {}", os.edition.as_deref().unwrap_or("?"));
    println!("Build           : {}", os.build);
    println!("Khóa Winbindex  : {}", os.winbindex_key().unwrap_or("?"));
    println!("Kiến trúc       : {}", os.arch.name());
    println!("SystemRoot      : {}", os.system_root.display());
    println!("Nguồn           : {}", os.source);
    let root = a.system_root.unwrap_or(os.system_root);
    let t = Target::new(root, true);
    println!(
        "Windows 64-bit  : {}",
        if t.is_64bit {
            "có (có SysWOW64)"
        } else {
            "không"
        }
    );
    Ok(true)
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
    let mut q = make_query(&a.sel)?;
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
            if s.basis == Basis::Previous {
                "  [bản gần nhất trước build yêu cầu]"
            } else {
                ""
            }
        );
    }
    Ok(!sel.is_empty())
}

// ─────────────────────────── download ───────────────────────────

/// Tìm update.txt ở thư mục hiện tại, rồi tới thư mục chứa file chạy.
fn find_default_list() -> Option<PathBuf> {
    let cwd = PathBuf::from(DEFAULT_LIST);
    if cwd.is_file() {
        return Some(cwd);
    }
    let exe_dir = std::env::current_exe().ok()?.parent()?.join(DEFAULT_LIST);
    exe_dir.is_file().then_some(exe_dir)
}

fn make_plan(r: Resolved, dl: &DlOpts, jobs: &[Job]) -> Plan {
    Plan {
        query: r.query,
        target: r.target,
        save: dl.save_opts(),
        use_winbindex: !dl.no_winbindex,
        use_reference: !dl.winbindex_first || dl.no_winbindex,
        wanted: jobs.iter().map(|j| j.name.clone()).collect(),
    }
}

fn cmd_download(app: &App, a: DownloadArgs) -> Result<bool> {
    let mut items: Vec<list::Item> = Vec::new();
    for n in &a.names {
        match list::parse_line(n) {
            list::Line::Item(it) => items.push(it),
            _ => bail!("tên file không hợp lệ: {n:?}"),
        }
    }
    let list_path = match &a.list {
        Some(l) => Some(l.clone()),
        None if items.is_empty() => Some(find_default_list().with_context(|| {
            format!("không tìm thấy {DEFAULT_LIST} (đặt cạnh file chạy hoặc dùng --list <file>)")
        })?),
        None => None,
    };
    if let Some(l) = &list_path {
        let (from_file, invalid) = list::read(l)?;
        println!("Danh sách: {} ({} file)", l.display(), from_file.len());
        for line in &invalid {
            println!("  ! bỏ qua dòng không phải tên file: {line:?}");
        }
        for it in from_file {
            if !items.contains(&it) {
                items.push(it);
            }
        }
    }
    if items.is_empty() {
        bail!("danh sách file trống");
    }

    let r = resolve(&a.sel)?;
    let jobs: Vec<Job> = items
        .into_iter()
        .map(|it| {
            // Dòng ghi rõ SysWOW64\... → chỉ tải bản 32-bit.
            let archs = if it.is_wow64_path() && a.sel.arch.is_empty() {
                vec![Arch::X86]
            } else {
                r.archs.clone()
            };
            Job {
                name: it.name,
                rel: it.rel,
                archs,
            }
        })
        .collect();
    println!(
        "Kiến trúc: {}   Lưu vào: {}",
        r.archs
            .iter()
            .map(|a| a.name())
            .collect::<Vec<_>>()
            .join(", "),
        a.dl.out.display()
    );
    let plan = make_plan(r, &a.dl, &jobs);
    download::run(app, &plan, jobs, a.dl.jobs)
}

// ─────────────────────────── missing ───────────────────────────

fn cmd_missing(app: &App, a: MissingArgs) -> Result<bool> {
    // Đọc file gốc trước để biết kiến trúc.
    let mut roots = Vec::new();
    for f in &a.files {
        let bytes = fs::read(f).with_context(|| format!("không đọc được {}", f.display()))?;
        let info = pe::parse(&bytes).with_context(|| f.display().to_string())?;
        roots.push((f.clone(), info));
    }
    let main_arch = roots
        .first()
        .and_then(|(_, i)| i.arch())
        .unwrap_or(Arch::host());

    // Máy đích: chỉ cần khi tìm trong thư mục hệ thống hoặc khi tải.
    let resolved = if a.download || (a.search_dirs.is_empty() && cfg!(windows)) {
        Some(resolve(&a.sel)?)
    } else {
        None
    };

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
    if a.search_dirs.is_empty()
        && let Some(t) = resolved.as_ref().and_then(|r| r.target.as_ref())
    {
        dirs.extend(t.search_dirs(main_arch));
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

    let Some(r) = resolved.filter(|_| a.download) else {
        println!("\nGợi ý: thêm --download để tải các file này đúng phiên bản Windows đang chạy.");
        return Ok(false);
    };
    // Mỗi DLL tải theo kiến trúc của file cần nó (DLL 32-bit cho chương trình 32-bit).
    let jobs: Vec<Job> = missing
        .into_iter()
        .map(|(dll, (_, arch))| Job {
            name: dll,
            rel: None,
            archs: if a.sel.arch.is_empty() {
                vec![arch.unwrap_or(r.archs[0])]
            } else {
                a.sel.arch.clone()
            },
        })
        .collect();
    let plan = make_plan(r, &a.dl, &jobs);
    download::run(app, &plan, jobs, a.dl.jobs)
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
            let mut log = String::new();
            download::download_pdb_for(app, &bytes, &dir, &mut log);
            print!("{log}");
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
