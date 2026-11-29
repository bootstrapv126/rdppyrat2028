//! Microsoft Symbol Server (msdl.microsoft.com): ghép URL và tải file có kiểm tra SHA-256.
//!
//! Định dạng URL của file nhị phân (exe/dll/sys):
//!   `<server>/<tên_file>/<TimeDateStamp:%08X><SizeOfImage:%x>/<tên_file>`
//! Định dạng URL của PDB:
//!   `<server>/<tên.pdb>/<GUID:32 hex hoa><Age:%X>/<tên.pdb>`

use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::thread::sleep;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use reqwest::StatusCode;
use reqwest::blocking::Client;
use sha2::{Digest, Sha256};

pub const DEFAULT_SYMBOL_SERVER: &str = "https://msdl.microsoft.com/download/symbols";

/// User-Agent giống symchk.exe / SymSrv của Microsoft.
pub const USER_AGENT: &str = "Microsoft-Symbol-Server/10.0.10036.206";

/// `TimeDateStamp` 8 chữ số hex HOA + `SizeOfImage` hex thường, không đệm.
pub fn file_id(timestamp: u32, size_of_image: u32) -> String {
    format!("{timestamp:08X}{size_of_image:x}")
}

pub fn binary_url(server: &str, name: &str, timestamp: u32, size_of_image: u32) -> String {
    format!(
        "{}/{name}/{}/{name}",
        server.trim_end_matches('/'),
        file_id(timestamp, size_of_image)
    )
}

/// GUID trong CodeView RSDS: Data1 (u32 LE), Data2 (u16 LE), Data3 (u16 LE), Data4 (8 byte).
pub fn pdb_id(guid: &[u8; 16], age: u32) -> String {
    let d1 = u32::from_le_bytes([guid[0], guid[1], guid[2], guid[3]]);
    let d2 = u16::from_le_bytes([guid[4], guid[5]]);
    let d3 = u16::from_le_bytes([guid[6], guid[7]]);
    format!(
        "{d1:08X}{d2:04X}{d3:04X}{}{age:X}",
        hex::encode_upper(&guid[8..16])
    )
}

pub fn pdb_url(server: &str, pdb_name: &str, guid: &[u8; 16], age: u32) -> String {
    format!(
        "{}/{pdb_name}/{}/{pdb_name}",
        server.trim_end_matches('/'),
        pdb_id(guid, age)
    )
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// HTTP client dùng chung (có retry) cho cả Winbindex lẫn msdl.
pub struct Http {
    client: Client,
    retries: u32,
}

impl Http {
    pub fn new(retries: u32) -> Result<Self> {
        let client = Client::builder()
            .user_agent(USER_AGENT)
            .connect_timeout(Duration::from_secs(20))
            .timeout(Duration::from_secs(600))
            .redirect(reqwest::redirect::Policy::limited(10))
            .build()
            .context("không khởi tạo được HTTP client")?;
        Ok(Self { client, retries })
    }

    /// Kiểm tra có mạng tới symbol server không. Dò file liveness chuẩn `pingme.txt` (SymSrv),
    /// nới thời gian chờ để mạng chậm/CDN không bị coi nhầm là mất mạng. `true` nếu nhận được bất
    /// kỳ phản hồi HTTP nào (kể cả 404); `false` chỉ khi lỗi tầng kết nối.
    pub fn reachable(&self, server: &str) -> bool {
        let url = format!("{}/pingme.txt", server.trim_end_matches('/'));
        let quick = Client::builder()
            .user_agent(USER_AGENT)
            .connect_timeout(Duration::from_secs(12))
            .timeout(Duration::from_secs(20))
            .build();
        let client = quick.as_ref().unwrap_or(&self.client);
        // Thử tối đa 2 lần để bỏ qua trục trặc thoáng qua.
        for attempt in 0..2 {
            if client.get(&url).send().is_ok() {
                return true;
            }
            if attempt == 0 {
                sleep(Duration::from_millis(400));
            }
        }
        false
    }

    /// GET một URL. Trả `Ok(None)` khi máy chủ báo 404 (không có file).
    pub fn get(&self, url: &str) -> Result<Option<Vec<u8>>> {
        let mut last_err = None;
        for attempt in 0..=self.retries {
            if attempt > 0 {
                sleep(Duration::from_millis(500 * 2u64.pow(attempt - 1)));
            }
            match self.client.get(url).send() {
                Ok(resp) => {
                    let status = resp.status();
                    if status == StatusCode::NOT_FOUND {
                        return Ok(None);
                    }
                    if status.is_success() {
                        match resp.bytes() {
                            Ok(b) => return Ok(Some(b.to_vec())),
                            Err(e) => last_err = Some(anyhow::Error::new(e)),
                        }
                    } else if status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS {
                        last_err = Some(anyhow::anyhow!("HTTP {status}"));
                    } else {
                        bail!("{url}: HTTP {status}");
                    }
                }
                Err(e) => last_err = Some(anyhow::Error::new(e)),
            }
        }
        Err(last_err
            .unwrap_or_else(|| anyhow::anyhow!("lỗi không xác định"))
            .context(format!("tải thất bại: {url}")))
    }
}

/// Kết quả của một lần thử tải file nhị phân.
pub struct Fetched {
    pub url: String,
    pub data: Vec<u8>,
    pub sha256: String,
}

/// Số URL ứng viên dò song song cùng lúc (khi Winbindex chỉ có dữ liệu một phần).
const CANDIDATE_CONCURRENCY: usize = 6;

/// Thử từng cặp (TimeDateStamp, SizeOfImage).
///
/// - **Một URL (id chính xác do Winbindex cung cấp):** chấp nhận ngay file msdl trả về — đó là
///   binary Microsoft định địa chỉ bởi (TimeDateStamp, SizeOfImage), kể cả khi SHA-256 lệch với
///   bản ghi Winbindex (dữ liệu Winbindex lấy từ VirusTotal, có thể lệch revision/chữ ký, hoặc
///   nhiều bản dùng chung một id). `Fetched.sha256` là SHA thực của file tải về để bên gọi đối
///   chiếu/ghi lại.
/// - **Nhiều URL ứng viên (thiếu SizeOfImage):** phải có `expected_sha256` để chọn đúng; dò
///   **song song** và dừng khi SHA khớp.
pub fn fetch_binary(
    http: &Http,
    server: &str,
    name: &str,
    ids: &[(u32, u32)],
    expected_sha256: Option<&str>,
) -> Result<Option<Fetched>> {
    // Một URL: địa chỉ chính xác → nhận file msdl phục vụ (không bác bỏ theo SHA).
    if ids.len() <= 1 {
        for &(ts, size) in ids {
            let url = binary_url(server, name, ts, size);
            let Some(data) = http.get(&url)? else {
                continue;
            };
            let sha256 = sha256_hex(&data);
            return Ok(Some(Fetched { url, data, sha256 }));
        }
        return Ok(None);
    }

    let cursor = AtomicUsize::new(0);
    let stop = AtomicBool::new(false);
    let found: Mutex<Option<Fetched>> = Mutex::new(None);
    let mismatched: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let last_err: Mutex<Option<anyhow::Error>> = Mutex::new(None);
    let workers = ids.len().min(CANDIDATE_CONCURRENCY);

    std::thread::scope(|sc| {
        for _ in 0..workers {
            let (cursor, stop, found, mismatched, last_err) =
                (&cursor, &stop, &found, &mismatched, &last_err);
            sc.spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let i = cursor.fetch_add(1, Ordering::Relaxed);
                    let Some(&(ts, size)) = ids.get(i) else { break };
                    let url = binary_url(server, name, ts, size);
                    match http.get(&url) {
                        Ok(None) => {}
                        Ok(Some(data)) => {
                            let sha256 = sha256_hex(&data);
                            match expected_sha256 {
                                Some(exp) if !exp.eq_ignore_ascii_case(&sha256) => {
                                    mismatched.lock().unwrap().push(url);
                                }
                                _ => {
                                    *found.lock().unwrap() = Some(Fetched { url, data, sha256 });
                                    stop.store(true, Ordering::Relaxed);
                                    break;
                                }
                            }
                        }
                        Err(e) => *last_err.lock().unwrap() = Some(e),
                    }
                }
            });
        }
    });

    if let Some(f) = found.into_inner().unwrap() {
        return Ok(Some(f));
    }
    let mismatched = mismatched.into_inner().unwrap();
    if !mismatched.is_empty() {
        bail!(
            "đã tải được nhưng SHA-256 không khớp với Winbindex: {}",
            mismatched.join(", ")
        );
    }
    if let Some(e) = last_err.into_inner().unwrap() {
        return Err(e);
    }
    Ok(None)
}

/// Ghi file an toàn: ghi ra `*.part` rồi đổi tên.
pub fn write_file(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)
            .with_context(|| format!("không tạo được thư mục {}", dir.display()))?;
    }
    // Tên tạm duy nhất để nhiều luồng ghi song song không giẫm lên nhau.
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(format!(".{}.{n}.part", std::process::id()));
    let tmp = path.with_file_name(tmp_name);
    {
        let mut f =
            fs::File::create(&tmp).with_context(|| format!("không ghi được {}", tmp.display()))?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("không đổi tên thành {}", path.display()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_match_winbindex_js() {
        // termsrv.dll 10.0.19041.84: timestamp 1286850309, virtualSize 1155072
        assert_eq!(file_id(1286850309, 1155072), "4CB3C70511a000");
        assert_eq!(file_id(0x0123, 0xABC), "00000123abc");
        assert_eq!(
            binary_url(DEFAULT_SYMBOL_SERVER, "rdpwd.sys", 0x67123456, 0x2a000),
            "https://msdl.microsoft.com/download/symbols/rdpwd.sys/671234562a000/rdpwd.sys"
        );
    }

    #[test]
    fn pdb_guid_format() {
        // GUID {3844DBB9-2017-4967-BE7A-A4A2C20430FA}, age 1
        let guid = [
            0xB9, 0xDB, 0x44, 0x38, 0x17, 0x20, 0x67, 0x49, 0xBE, 0x7A, 0xA4, 0xA2, 0xC2, 0x04,
            0x30, 0xFA,
        ];
        assert_eq!(pdb_id(&guid, 1), "3844DBB920174967BE7AA4A2C20430FA1");
        assert_eq!(pdb_id(&guid, 0x1F), "3844DBB920174967BE7AA4A2C20430FA1F");
    }

    #[test]
    fn exact_single_id_accepts_despite_sha() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let body = b"MSDL-SERVES-THIS".to_vec();
        let bodyc = body.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut st) = stream else { continue };
                let mut buf = [0u8; 1024];
                let _ = st.read(&mut buf);
                let h = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    bodyc.len()
                );
                let _ = st.write_all(h.as_bytes());
                let _ = st.write_all(&bodyc);
            }
        });
        let http = Http::new(1).unwrap();
        let server = format!("http://127.0.0.1:{port}/download/symbols");
        // id chính xác (1 cặp), SHA kỳ vọng SAI → vẫn nhận file, trả SHA thực
        let f = fetch_binary(
            &http,
            &server,
            "rwinsta.exe",
            &[(0x1111_2222, 0xc000)],
            Some("deadbeef"),
        )
        .unwrap()
        .expect("id chính xác phải nhận file msdl phục vụ");
        assert_eq!(f.sha256, sha256_hex(&body));
        assert!(f.url.ends_with("/rwinsta.exe"));
    }

    #[test]
    fn parallel_candidates_find_unique_match() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let body = b"REAL-FILE-CONTENTS-123".to_vec();
        let ts = 0x1111_2222u32;
        let want_size = 0x2_a000u32;
        let correct = file_id(ts, want_size); // chỉ URL này tồn tại
        let bodyc = body.clone();
        let correct_srv = correct.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut st) = stream else { continue };
                let mut buf = [0u8; 2048];
                let n = st.read(&mut buf).unwrap_or(0);
                let line = String::from_utf8_lossy(&buf[..n]);
                let first = line.lines().next().unwrap_or("");
                if first.contains(&correct_srv) {
                    let h = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        bodyc.len()
                    );
                    let _ = st.write_all(h.as_bytes());
                    let _ = st.write_all(&bodyc);
                } else {
                    let _ = st.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
            }
        });

        let http = Http::new(1).unwrap();
        let server = format!("http://127.0.0.1:{port}/download/symbols");
        let sha = sha256_hex(&body);
        // 20 ứng viên, cái đúng (k=10) nằm giữa
        let ids: Vec<(u32, u32)> = (0..20u32).map(|k| (ts, 0x2_0000u32 + k * 0x1000)).collect();
        assert!(ids.contains(&(ts, want_size)));
        let f = fetch_binary(&http, &server, "rdpwd.sys", &ids, Some(&sha))
            .unwrap()
            .expect("phải tìm thấy ứng viên đúng");
        assert_eq!(f.sha256, sha);
        assert!(f.url.contains(&correct));

        // SHA kỳ vọng sai → không chấp nhận, báo mismatch
        let bad = fetch_binary(&http, &server, "rdpwd.sys", &ids, Some("deadbeef"));
        assert!(bad.is_err());
    }
}
