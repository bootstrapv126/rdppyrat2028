//! Microsoft Symbol Server (msdl.microsoft.com): ghép URL và tải file có kiểm tra SHA-256.
//!
//! Định dạng URL của file nhị phân (exe/dll/sys):
//!   `<server>/<tên_file>/<TimeDateStamp:%08X><SizeOfImage:%x>/<tên_file>`
//! Định dạng URL của PDB:
//!   `<server>/<tên.pdb>/<GUID:32 hex hoa><Age:%X>/<tên.pdb>`

use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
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

    /// Kiểm tra có mạng tới máy chủ không (timeout ngắn, không retry).
    /// `Ok(true)` nếu kết nối được (kể cả khi máy chủ trả 404); `Ok(false)` nếu lỗi kết nối.
    pub fn reachable(&self, url: &str) -> bool {
        let quick = Client::builder()
            .user_agent(USER_AGENT)
            .connect_timeout(Duration::from_secs(6))
            .timeout(Duration::from_secs(10))
            .build();
        match quick {
            Ok(c) => c.get(url).send().is_ok(),
            Err(_) => self.client.get(url).send().is_ok(),
        }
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

/// Thử lần lượt từng cặp (TimeDateStamp, SizeOfImage); nếu có `expected_sha256` thì chỉ
/// chấp nhận file có hash khớp (cần thiết khi chỉ có danh sách "ứng viên" SizeOfImage).
pub fn fetch_binary(
    http: &Http,
    server: &str,
    name: &str,
    ids: &[(u32, u32)],
    expected_sha256: Option<&str>,
) -> Result<Option<Fetched>> {
    let mut mismatched = Vec::new();
    for &(ts, size) in ids {
        let url = binary_url(server, name, ts, size);
        let Some(data) = http.get(&url)? else {
            continue;
        };
        let sha256 = sha256_hex(&data);
        match expected_sha256 {
            Some(exp) if !exp.eq_ignore_ascii_case(&sha256) => mismatched.push(url),
            _ => return Ok(Some(Fetched { url, data, sha256 })),
        }
    }
    if !mismatched.is_empty() {
        bail!(
            "đã tải được nhưng SHA-256 không khớp với Winbindex: {}",
            mismatched.join(", ")
        );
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
}
