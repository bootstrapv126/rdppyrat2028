//! Chép file đã tải tới đúng vị trí trên hệ thống — một cách an toàn.
//!
//! Nguyên tắc:
//! - Luôn **sao lưu** file cũ (`<tên>.bak-<thời gian>`) trước khi ghi đè.
//! - Yêu cầu chạy bằng quyền Administrator.
//! - KHÔNG tự chiếm quyền sở hữu (takeown) hay đổi ACL để ghi đè file hệ thống đang được
//!   TrustedInstaller bảo vệ, và không tắt bảo vệ file của Windows: nếu không ghi được thì báo
//!   rõ chứ không "ép". (RDP Wrapper không cần thay file hệ thống; chỉ cần đặt đúng `rdpwrap.ini`.)
//! - File `rdpwrap.ini` được chép vào thư mục cài RDP Wrapper (mặc định
//!   `%ProgramFiles%\RDP Wrapper`), đây mới là "đúng vị trí" của nó.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};

use crate::msdl;

/// Kết quả một lần chép.
pub enum Copied {
    Ok {
        dest: PathBuf,
        backup: Option<PathBuf>,
    },
    Unchanged(PathBuf),
    /// Không ghi được (thường do file hệ thống được bảo vệ) — kèm lý do.
    Blocked {
        dest: PathBuf,
        reason: String,
    },
}

fn timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Kiểm tra quyền Administrator (chỉ trên Windows): thử tạo file tạm trong System32.
/// Trả về `Ok(())` nếu ghi được, lỗi nếu không.
pub fn check_admin() -> Result<()> {
    #[cfg(windows)]
    {
        let sys = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let probe = Path::new(&sys)
            .join("System32")
            .join(format!(".winbin-dl-probe-{}", timestamp()));
        match std::fs::File::create(&probe) {
            Ok(_) => {
                let _ = std::fs::remove_file(&probe);
                Ok(())
            }
            Err(e) => bail!(
                "chưa có quyền ghi vào System32 ({e}). Hãy chạy winbin-dl bằng quyền Administrator \
                 (chuột phải → Run as administrator)."
            ),
        }
    }
    #[cfg(not(windows))]
    {
        bail!("cài đặt vào hệ thống chỉ chạy trên Windows")
    }
}

/// Chép `src` → `dest`, sao lưu file cũ. Không ép ghi đè file được bảo vệ.
pub fn copy_with_backup(src: &Path, dest: &Path, dry_run: bool) -> Result<Copied> {
    let new = std::fs::read(src).with_context(|| format!("không đọc được {}", src.display()))?;

    // Giống hệt file đang có → bỏ qua.
    if let Ok(cur) = std::fs::read(dest)
        && cur == new
    {
        return Ok(Copied::Unchanged(dest.to_path_buf()));
    }

    if dry_run {
        return Ok(Copied::Ok {
            dest: dest.to_path_buf(),
            backup: None,
        });
    }

    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).ok();
    }

    // Sao lưu file cũ nếu có.
    let backup = if dest.exists() {
        let bak = dest.with_file_name(format!(
            "{}.bak-{}",
            dest.file_name().unwrap_or_default().to_string_lossy(),
            timestamp()
        ));
        match std::fs::copy(dest, &bak) {
            Ok(_) => Some(bak),
            Err(e) => {
                return Ok(Copied::Blocked {
                    dest: dest.to_path_buf(),
                    reason: format!("không sao lưu được file cũ: {e}"),
                });
            }
        }
    } else {
        None
    };

    // Ghi đè. File hệ thống do TrustedInstaller sở hữu sẽ lỗi "Access denied" tại đây — ta báo
    // lại chứ không chiếm quyền sở hữu.
    match write_over(dest, &new) {
        Ok(()) => Ok(Copied::Ok {
            dest: dest.to_path_buf(),
            backup,
        }),
        Err(e) => Ok(Copied::Blocked {
            dest: dest.to_path_buf(),
            reason: format!(
                "{e}. File hệ thống này do TrustedInstaller bảo vệ; winbin-dl không tự đổi quyền \
                 sở hữu. Nếu thật sự cần thay (để sửa file gốc), hãy tự chịu trách nhiệm chiếm \
                 quyền thủ công rồi chép lại từ bản sao lưu."
            ),
        }),
    }
}

fn write_over(dest: &Path, data: &[u8]) -> Result<()> {
    // Ghi ra file tạm cùng thư mục rồi đổi tên (tránh ghi dở nếu lỗi).
    let tmp = dest.with_file_name(format!(
        "{}.new-{}",
        dest.file_name().unwrap_or_default().to_string_lossy(),
        timestamp()
    ));
    msdl::write_file(&tmp, data)?;
    if let Err(e) = std::fs::rename(&tmp, dest) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

/// Thư mục cài RDP Wrapper mặc định.
pub fn default_rdpwrap_dir() -> PathBuf {
    let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
    Path::new(&pf).join("RDP Wrapper")
}

/// Khởi động lại dịch vụ Remote Desktop (TermService) bằng `net`.
pub fn restart_termservice() -> Result<()> {
    #[cfg(windows)]
    {
        run_net(&["stop", "TermService", "/y"])?;
        run_net(&["start", "TermService"])?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        bail!("chỉ chạy trên Windows")
    }
}

#[cfg(windows)]
fn run_net(args: &[&str]) -> Result<()> {
    let out = std::process::Command::new("net")
        .args(args)
        .output()
        .context("không chạy được lệnh net")?;
    if !out.status.success() {
        let msg = String::from_utf8_lossy(&out.stderr);
        let msg2 = String::from_utf8_lossy(&out.stdout);
        eprintln!("  ! net {}: {}{}", args.join(" "), msg.trim(), msg2.trim());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_and_copy() {
        let dir = std::env::temp_dir().join(format!("winbin-install-test-{}", timestamp()));
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("src.bin");
        let dest = dir.join("dest.bin");
        std::fs::write(&src, b"new").unwrap();
        std::fs::write(&dest, b"old").unwrap();

        match copy_with_backup(&src, &dest, false).unwrap() {
            Copied::Ok {
                backup: Some(b), ..
            } => {
                assert_eq!(std::fs::read(&dest).unwrap(), b"new");
                assert_eq!(std::fs::read(&b).unwrap(), b"old");
            }
            _ => panic!("mong đợi Ok có backup"),
        }
        // Lần hai: giống hệt → Unchanged.
        assert!(matches!(
            copy_with_backup(&src, &dest, false).unwrap(),
            Copied::Unchanged(_)
        ));
        std::fs::remove_dir_all(&dir).ok();
    }
}
