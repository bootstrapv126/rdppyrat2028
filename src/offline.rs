//! Luồng làm việc khi máy đích KHÔNG có mạng (air-gap).
//!
//! Ý tưởng: máy không mạng vẫn tự tính được URL tải từ msdl cho các file nó có sẵn (đọc
//! TimeDateStamp + SizeOfImage từ file trong System32 / WinSxS — xem `download.rs`), và tính
//! được URL PDB của `termsrv.dll`. Nó ghi tất cả ra một file kế hoạch `winbin-dl-plan.txt`.
//!
//! 1. Máy không mạng:  `winbin-dl`  →  tự phát hiện offline  →  xuất `winbin-dl-plan.txt`.
//! 2. Máy có mạng:     `winbin-dl fetch winbin-dl-plan.txt`  →  tải về thư mục `winbin-dl-payload/`.
//! 3. Chép `winbin-dl-payload/` về đặt cạnh file exe trên máy không mạng, chạy lại `winbin-dl`:
//!    nó thấy payload + plan, xác minh (SHA-256 hoặc TimeDateStamp/SizeOfImage) rồi dựng lại bố
//!    cục `downloads/…` và sinh `rdpwrap.ini` — tất cả không cần mạng.
//!
//! Những file máy không mạng không tự tính được URL (không có sẵn, không trong WinSxS) được ghi
//! với `url=-`; máy có mạng sẽ tự tra Winbindex theo (tên, build, kiến trúc) để tải.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;

use anyhow::{Context, Result, bail};

use crate::App;
use crate::build::Build;
use crate::download::{Target, map_rel};
use crate::msdl;
use crate::pe;
use crate::winbindex::{self, Arch, Query};

pub const PLAN_FILE: &str = "winbin-dl-plan.txt";
pub const PAYLOAD_DIR: &str = "winbin-dl-payload";
const PLAN_VERSION: u32 = 1;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File,
    Pdb,
}

#[derive(Clone)]
pub struct Entry {
    pub kind: Kind,
    pub name: String,
    pub arch: Option<Arch>,
    /// Thư mục tương đối dưới %SystemRoot%, vd. "System32" hoặc "System32/drivers".
    pub rel: Option<String>,
    pub url: Option<String>,
    pub sha256: Option<String>,
    pub timestamp: Option<u32>,
    pub size_of_image: Option<u32>,
    /// Tên file trong thư mục payload (duy nhất).
    pub payload: String,
}

#[derive(Clone)]
pub struct Meta {
    pub os: String,
    pub build: Option<Build>,
    pub symbol_server: String,
    pub rdpwrap_ini: bool,
}

pub struct Plan {
    pub meta: Meta,
    pub entries: Vec<Entry>,
}

fn arch_opt(s: &str) -> Option<Arch> {
    match s {
        "x86" => Some(Arch::X86),
        "x64" => Some(Arch::X64),
        "arm" => Some(Arch::Arm),
        "arm64" => Some(Arch::Arm64),
        _ => None,
    }
}

impl Plan {
    pub fn serialize(&self) -> String {
        let mut s = String::new();
        let _ = writeln!(s, "# winbin-dl offline plan v{PLAN_VERSION}");
        let _ = writeln!(s, "# Máy có mạng chạy:  winbin-dl fetch {PLAN_FILE}");
        let _ = writeln!(s, "meta.version={PLAN_VERSION}");
        let _ = writeln!(s, "meta.os={}", self.meta.os.replace('\n', " "));
        if let Some(b) = self.meta.build {
            let _ = writeln!(s, "meta.build={b}");
        }
        let _ = writeln!(s, "meta.symbol_server={}", self.meta.symbol_server);
        let _ = writeln!(s, "meta.rdpwrap_ini={}", self.meta.rdpwrap_ini as u8);
        s.push('\n');
        s.push_str("# E<TAB>kind<TAB>name<TAB>arch<TAB>rel<TAB>url<TAB>sha256<TAB>timestamp<TAB>size<TAB>payload\n");
        let d = |o: &Option<String>| o.clone().unwrap_or_else(|| "-".into());
        let h = |o: Option<u32>| o.map(|v| format!("{v:x}")).unwrap_or_else(|| "-".into());
        for e in &self.entries {
            let kind = if e.kind == Kind::Pdb { "pdb" } else { "file" };
            let arch = e.arch.map(|a| a.name()).unwrap_or("-");
            let _ = writeln!(
                s,
                "E\t{kind}\t{}\t{arch}\t{}\t{}\t{}\t{}\t{}\t{}",
                e.name,
                e.rel.clone().unwrap_or_else(|| "-".into()),
                d(&e.url),
                d(&e.sha256),
                h(e.timestamp),
                h(e.size_of_image),
                e.payload
            );
        }
        // Danh sách URL đã biết, để tiện tải tay bằng aria2c/wget.
        s.push_str("\n# Các URL đã biết (tải tay nếu muốn):\n");
        for e in &self.entries {
            if let Some(u) = &e.url {
                let _ = writeln!(s, "#   {u}");
            }
        }
        s
    }

    pub fn parse(text: &str) -> Result<Plan> {
        let mut os = String::new();
        let mut build = None;
        let mut symbol_server = msdl::DEFAULT_SYMBOL_SERVER.to_string();
        let mut rdpwrap_ini = false;
        let mut entries = Vec::new();
        let opt = |s: &str| (s != "-").then(|| s.to_string());
        let hex = |s: &str| {
            (s != "-")
                .then(|| u32::from_str_radix(s, 16).ok())
                .flatten()
        };
        for line in text.lines() {
            if let Some(v) = line.strip_prefix("meta.") {
                let (k, val) = v.split_once('=').unwrap_or((v, ""));
                match k {
                    "os" => os = val.to_string(),
                    "build" => build = val.parse().ok(),
                    "symbol_server" if !val.is_empty() => symbol_server = val.to_string(),
                    "rdpwrap_ini" => rdpwrap_ini = val == "1",
                    _ => {}
                }
            } else if let Some(rest) = line.strip_prefix("E\t") {
                let f: Vec<&str> = rest.split('\t').collect();
                if f.len() < 9 {
                    bail!("dòng kế hoạch sai định dạng: {line}");
                }
                entries.push(Entry {
                    kind: if f[0] == "pdb" { Kind::Pdb } else { Kind::File },
                    name: f[1].to_string(),
                    arch: arch_opt(f[2]),
                    rel: opt(f[3]),
                    url: opt(f[4]),
                    sha256: opt(f[5]),
                    timestamp: hex(f[6]),
                    size_of_image: hex(f[7]),
                    payload: f[8].to_string(),
                });
            }
        }
        if entries.is_empty() {
            bail!("file kế hoạch không có mục nào");
        }
        Ok(Plan {
            meta: Meta {
                os,
                build,
                symbol_server,
                rdpwrap_ini,
            },
            entries,
        })
    }
}

/// Bối cảnh để dựng kế hoạch (máy không mạng).
pub struct ExportCtx<'a> {
    pub os: String,
    pub build: Option<Build>,
    pub symbol_server: String,
    pub rdpwrap_ini: bool,
    pub target: Option<&'a Target>,
    pub use_reference: bool,
    pub wanted: &'a HashSet<String>,
}

/// Dựng kế hoạch từ danh sách (tên file, thư mục tương đối, các kiến trúc).
pub fn export(ctx: &ExportCtx, jobs: &[(String, Option<PathBuf>, Vec<Arch>)]) -> Plan {
    let mut entries = Vec::new();
    let mut n = 0u32;
    let mut next = |name: &str, arch: Option<Arch>| {
        n += 1;
        match arch {
            Some(a) => format!("{n:04}_{}_{name}", a.name()),
            None => format!("{n:04}_{name}"),
        }
    };
    let mut termsrv_bytes: Option<Vec<u8>> = None;

    for (name, rel, archs) in jobs {
        for &arch in archs {
            let mut e = Entry {
                kind: Kind::File,
                name: name.to_ascii_lowercase(),
                arch: Some(arch),
                rel: rel.as_ref().map(|r| r.to_string_lossy().replace('\\', "/")),
                url: None,
                sha256: None,
                timestamp: None,
                size_of_image: None,
                payload: next(&name.to_ascii_lowercase(), Some(arch)),
            };
            // Thử tính URL từ PE header của file trên máy / trong WinSxS.
            if ctx.use_reference
                && let Some(t) = ctx.target
                && let Some((ts, size, sha, src)) =
                    reference_pe(t, name, rel.as_deref(), arch, ctx.build, ctx.wanted)
            {
                e.url = Some(msdl::binary_url(&ctx.symbol_server, &e.name, ts, size));
                e.timestamp = Some(ts);
                e.size_of_image = Some(size);
                e.sha256 = Some(sha);
                if e.name == "termsrv.dll" && termsrv_bytes.is_none() {
                    termsrv_bytes = fs::read(&src).ok();
                }
                if e.rel.is_none() {
                    e.rel = Some(
                        t.rel_dir(&e.name, arch)
                            .to_string_lossy()
                            .replace('\\', "/"),
                    );
                }
            }
            entries.push(e);
        }
    }

    // PDB của termsrv.dll để sinh rdpwrap.ini (URL tính offline từ GUID trong file).
    if ctx.rdpwrap_ini
        && let Some(bytes) = &termsrv_bytes
        && let Ok(info) = pe::parse(bytes)
        && let Some(pdb) = info.pdb
    {
        n += 1;
        entries.push(Entry {
            kind: Kind::Pdb,
            name: pdb.name.clone(),
            arch: None,
            rel: None,
            url: Some(msdl::pdb_url(
                &ctx.symbol_server,
                &pdb.name,
                &pdb.guid,
                pdb.age,
            )),
            sha256: None,
            timestamp: None,
            size_of_image: None,
            payload: format!("{n:04}_{}", pdb.name),
        });
    }

    Plan {
        meta: Meta {
            os: ctx.os.clone(),
            build: ctx.build,
            symbol_server: ctx.symbol_server.clone(),
            rdpwrap_ini: ctx.rdpwrap_ini,
        },
        entries,
    }
}

/// Đọc TimeDateStamp/SizeOfImage/SHA-256 từ file trên máy hoặc bản trong WinSxS.
fn reference_pe(
    t: &Target,
    name: &str,
    rel: Option<&Path>,
    arch: Arch,
    build: Option<Build>,
    wanted: &HashSet<String>,
) -> Option<(u32, u32, String, PathBuf)> {
    let mut srcs: Vec<PathBuf> = Vec::new();
    if let Some(p) = t.local_file(name, arch, rel) {
        srcs.push(p);
    }
    for (p, _) in t.winsxs_copies(name, arch, build, wanted) {
        srcs.push(p);
    }
    for src in srcs {
        let Ok(bytes) = fs::read(&src) else { continue };
        let Ok(info) = pe::parse(&bytes) else {
            continue;
        };
        if info.arch() != Some(arch) {
            continue;
        }
        return Some((
            info.timestamp,
            info.size_of_image,
            msdl::sha256_hex(&bytes),
            src,
        ));
    }
    None
}

// ───────────────────────────── fetch (máy có mạng) ─────────────────────────────

/// Tải toàn bộ file trong kế hoạch về `out` (thư mục payload), chạy song song.
pub fn fetch(app: &App, plan: &Plan, out: &Path, threads: usize) -> Result<bool> {
    let total = plan.entries.len();
    let threads = threads.clamp(1, total.max(1).min(64));
    println!(
        "Tải {total} file theo kế hoạch, {threads} luồng (OS: {})",
        plan.meta.os
    );
    fs::create_dir_all(out).ok();

    let next = AtomicUsize::new(0);
    let (tx, rx) = mpsc::channel::<(bool, String)>();
    thread::scope(|sc| {
        for _ in 0..threads {
            let tx = tx.clone();
            let (next, entries) = (&next, &plan.entries);
            sc.spawn(move || {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(e) = entries.get(i) else { break };
                    let msg = fetch_one(app, plan, e, out);
                    if tx.send(msg).is_err() {
                        break;
                    }
                }
            });
        }
        drop(tx);
        let mut done = 0;
        for (ok, line) in rx {
            done += 1;
            print!("[{done}/{total}] {}{line}", if ok { "" } else { "✗ " });
        }
    });

    // Kiểm kê: payload nào có mặt.
    let present = plan
        .entries
        .iter()
        .filter(|e| out.join(&e.payload).is_file())
        .count();
    println!("\nXong: {present}/{total} file trong {}", out.display());
    if present < total {
        println!(
            "  ! còn {} file chưa tải được (xem log trên).",
            total - present
        );
    }
    println!(
        "Chép thư mục {} về máy không mạng, đặt cạnh winbin-dl rồi chạy lại winbin-dl.",
        out.display()
    );
    Ok(present == total)
}

fn fetch_one(app: &App, plan: &Plan, e: &Entry, out: &Path) -> (bool, String) {
    let dest = out.join(&e.payload);
    if dest.is_file() {
        return (true, format!("= {} (đã có)\n", e.payload));
    }
    let r = (|| -> Result<String> {
        // Có URL sẵn → tải thẳng; không thì tra Winbindex theo (tên, build, kiến trúc).
        if let Some(url) = &e.url {
            let data = app.http.get(url)?.with_context(|| format!("404: {url}"))?;
            verify(e, &data)?;
            msdl::write_file(&dest, &data)?;
            Ok(format!("{} ← {url}\n", e.payload))
        } else {
            let (data, url) = resolve_via_winbindex(app, plan, e)?;
            msdl::write_file(&dest, &data)?;
            Ok(format!("{} ← {url} (qua Winbindex)\n", e.payload))
        }
    })();
    match r {
        Ok(line) => (true, line),
        Err(err) => (false, format!("{}: {err:#}\n", e.name)),
    }
}

/// Kiểm tra file tải về: ưu tiên SHA-256, nếu không có thì so TimeDateStamp/SizeOfImage.
fn verify(e: &Entry, data: &[u8]) -> Result<()> {
    if let Some(sha) = &e.sha256 {
        let got = msdl::sha256_hex(data);
        if !sha.eq_ignore_ascii_case(&got) {
            // Với mục lấy từ PE header của file trên máy, SHA nguồn có thể khác bản gốc nếu file
            // trên máy đã bị sửa — khi đó dựa vào TimeDateStamp/SizeOfImage thay vì báo lỗi.
            if e.timestamp.is_none() {
                bail!("SHA-256 không khớp");
            }
        } else {
            return Ok(());
        }
    }
    if let (Some(ts), Some(size)) = (e.timestamp, e.size_of_image) {
        let info = pe::parse(data).context("file tải về không phải PE")?;
        if (info.timestamp, info.size_of_image) != (ts, size) {
            bail!("TimeDateStamp/SizeOfImage không khớp kế hoạch");
        }
    }
    Ok(())
}

fn resolve_via_winbindex(app: &App, plan: &Plan, e: &Entry) -> Result<(Vec<u8>, String)> {
    let arch = e.arch.context("mục thiếu kiến trúc")?;
    let index = app
        .winbindex()
        .load(&e.name, arch)?
        .with_context(|| format!("Winbindex không có {}", e.name))?;
    let q = Query {
        arch: Some(arch),
        build: plan.meta.build,
        windows_version: None,
        exact: false,
        all: false,
    };
    let sel = winbindex::select(&index, &q);
    let s = sel
        .first()
        .context("không có bản khớp build trong Winbindex")?;
    let ids = s.entry.download_ids();
    let f = msdl::fetch_binary(
        &app.http,
        &plan.meta.symbol_server,
        &index.file_name,
        &ids,
        Some(&s.entry.sha256),
    )?
    .context("msdl không có file")?;
    Ok((f.data, f.url))
}

// ───────────────────────── unpack (máy không mạng, tiếp tục) ─────────────────────────

pub struct Unpacked {
    pub copied: usize,
    pub failed: usize,
    pub termsrv: Vec<PathBuf>,
    pub pdbs: Vec<PathBuf>,
}

/// Xác minh payload rồi dựng lại bố cục `downloads/System32/…` để chạy tiếp.
pub fn unpack(plan: &Plan, payload: &Path, out: &Path, is_64bit: bool) -> Result<Unpacked> {
    let mut u = Unpacked {
        copied: 0,
        failed: 0,
        termsrv: Vec::new(),
        pdbs: Vec::new(),
    };
    for e in &plan.entries {
        let src = payload.join(&e.payload);
        if !src.is_file() {
            println!("  - thiếu trong payload: {} ({})", e.payload, e.name);
            u.failed += 1;
            continue;
        }
        let data = fs::read(&src).with_context(|| format!("đọc {}", src.display()))?;
        if let Err(err) = verify(e, &data) {
            println!("  ✗ {} xác minh lỗi: {err:#}", e.name);
            u.failed += 1;
            continue;
        }
        let dest = match e.kind {
            Kind::Pdb => out.join("pdb").join(&e.name),
            Kind::File => {
                let arch = e.arch.unwrap_or(Arch::X64);
                let rel = e
                    .rel
                    .as_deref()
                    .map(|r| map_rel(Path::new(r), arch, is_64bit))
                    .unwrap_or_else(|| {
                        PathBuf::from(if arch == Arch::X86 && is_64bit {
                            "SysWOW64"
                        } else {
                            "System32"
                        })
                    });
                out.join(rel).join(&e.name)
            }
        };
        msdl::write_file(&dest, &data)?;
        println!("  ✓ {} → {}", e.name, dest.display());
        u.copied += 1;
        if e.kind == Kind::Pdb {
            u.pdbs.push(dest);
        } else if e.name == "termsrv.dll" {
            u.termsrv.push(dest);
        }
    }
    Ok(u)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let plan = Plan {
            meta: Meta {
                os: "Windows 11 Pro 23H2".into(),
                build: Some("22631.4460".parse().unwrap()),
                symbol_server: msdl::DEFAULT_SYMBOL_SERVER.into(),
                rdpwrap_ini: true,
            },
            entries: vec![
                Entry {
                    kind: Kind::File,
                    name: "termsrv.dll".into(),
                    arch: Some(Arch::X64),
                    rel: Some("System32".into()),
                    url: Some("https://msdl/termsrv.dll/AABBe000/termsrv.dll".into()),
                    sha256: Some("ABCD".into()),
                    timestamp: Some(0xAABB),
                    size_of_image: Some(0xe000),
                    payload: "0001_x64_termsrv.dll".into(),
                },
                Entry {
                    kind: Kind::File,
                    name: "rdpwd.sys".into(),
                    arch: Some(Arch::X64),
                    rel: Some("System32/drivers".into()),
                    url: None,
                    sha256: None,
                    timestamp: None,
                    size_of_image: None,
                    payload: "0002_x64_rdpwd.sys".into(),
                },
            ],
        };
        let text = plan.serialize();
        let p2 = Plan::parse(&text).unwrap();
        assert_eq!(p2.meta.build, Some("22631.4460".parse().unwrap()));
        assert!(p2.meta.rdpwrap_ini);
        assert_eq!(p2.entries.len(), 2);
        assert_eq!(p2.entries[0].timestamp, Some(0xAABB));
        assert_eq!(p2.entries[0].size_of_image, Some(0xe000));
        assert_eq!(p2.entries[0].rel.as_deref(), Some("System32"));
        assert_eq!(p2.entries[1].url, None);
        assert_eq!(p2.entries[1].rel.as_deref(), Some("System32/drivers"));
    }
}
