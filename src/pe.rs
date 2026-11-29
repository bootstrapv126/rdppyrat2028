//! Đọc thông tin PE cần cho Symbol Server (giống symchk.exe):
//! TimeDateStamp, SizeOfImage, thông tin PDB (CodeView RSDS) và danh sách DLL được import.

use anyhow::{Context, Result};
use goblin::pe::PE;
use goblin::pe::section_table::SectionTable;

use crate::winbindex::Arch;

#[derive(Debug, Clone)]
pub struct PdbInfo {
    /// Chỉ tên file (bỏ đường dẫn build), vd. `ntdll.pdb`.
    pub name: String,
    pub guid: [u8; 16],
    pub age: u32,
}

#[derive(Debug, Clone)]
pub struct PeInfo {
    pub machine: u16,
    pub timestamp: u32,
    pub size_of_image: u32,
    pub pdb: Option<PdbInfo>,
    /// FileVersion trong VS_VERSION_INFO, vd. `10.0.19041.3636`
    pub file_version: Option<String>,
    /// DLL import thường + delay-load (giữ nguyên chữ hoa/thường, không trùng lặp).
    pub imports: Vec<String>,
}

impl PeInfo {
    pub fn arch(&self) -> Option<Arch> {
        Arch::from_machine(self.machine)
    }
}

pub fn parse(bytes: &[u8]) -> Result<PeInfo> {
    let pe = PE::parse(bytes).context("không phải file PE hợp lệ")?;
    let opt = pe
        .header
        .optional_header
        .context("file PE không có Optional Header")?;

    let pdb = pe
        .debug_data
        .as_ref()
        .and_then(|d| d.codeview_pdb70_debug_info.as_ref())
        .map(|cv| {
            let raw = cv.filename.split(|b| *b == 0).next().unwrap_or_default();
            let full = String::from_utf8_lossy(raw).to_string();
            let name = full.rsplit(['\\', '/']).next().unwrap_or(&full).to_string();
            PdbInfo {
                name,
                guid: cv.signature,
                age: cv.age,
            }
        });

    let mut imports: Vec<String> = Vec::new();
    let mut push = |name: &str| {
        if !name.is_empty() && !imports.iter().any(|x| x.eq_ignore_ascii_case(name)) {
            imports.push(name.to_string());
        }
    };
    for lib in &pe.libraries {
        push(lib);
    }
    if let Some(dd) = opt.data_directories.get_delay_import_descriptor() {
        for name in delay_imports(bytes, &pe.sections, pe.image_base, dd.virtual_address) {
            push(&name);
        }
    }

    let file_version = pe
        .resource_data
        .as_ref()
        .and_then(|r| r.version_info.as_ref())
        .and_then(|v| v.fixed_info.as_ref())
        .map(|f| {
            format!(
                "{}.{}.{}.{}",
                f.file_version_ms >> 16,
                f.file_version_ms & 0xffff,
                f.file_version_ls >> 16,
                f.file_version_ls & 0xffff
            )
        });

    Ok(PeInfo {
        machine: pe.header.coff_header.machine,
        file_version,
        timestamp: pe.header.coff_header.time_date_stamp,
        size_of_image: opt.windows_fields.size_of_image,
        pdb,
        imports,
    })
}

fn rva_to_offset(sections: &[SectionTable], rva: u32) -> Option<usize> {
    sections.iter().find_map(|s| {
        let span = s.virtual_size.max(s.size_of_raw_data);
        (rva >= s.virtual_address && rva < s.virtual_address.wrapping_add(span))
            .then(|| (rva - s.virtual_address + s.pointer_to_raw_data) as usize)
    })
}

fn read_u32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

fn read_cstr(b: &[u8], off: usize) -> Option<String> {
    let s = b.get(off..)?;
    let end = s.iter().position(|c| *c == 0)?.min(260);
    Some(String::from_utf8_lossy(&s[..end]).to_string())
}

/// Bảng IMAGE_DELAYLOAD_DESCRIPTOR (32 byte/phần tử, kết thúc bằng phần tử rỗng).
fn delay_imports(
    bytes: &[u8],
    sections: &[SectionTable],
    image_base: u64,
    rva: u32,
) -> Vec<String> {
    let mut out = Vec::new();
    let Some(mut off) = rva_to_offset(sections, rva) else {
        return out;
    };
    for _ in 0..1024 {
        let (Some(attrs), Some(name_ref)) = (read_u32(bytes, off), read_u32(bytes, off + 4)) else {
            break;
        };
        if name_ref == 0 {
            break;
        }
        // Bit 0 = 0: định dạng cũ (VC6) dùng VA thay vì RVA.
        let name_rva = if attrs & 1 == 0 {
            (name_ref as u64).wrapping_sub(image_base) as u32
        } else {
            name_ref
        };
        if let Some(name) = rva_to_offset(sections, name_rva).and_then(|o| read_cstr(bytes, o)) {
            out.push(name);
        }
        off += 32;
    }
    out
}

/// DLL "API set" (api-ms-win-*, ext-ms-*) là tên ảo do loader ánh xạ, không phải file thật.
pub fn is_api_set(dll: &str) -> bool {
    let l = dll.to_ascii_lowercase();
    l.starts_with("api-ms-win-") || l.starts_with("ext-ms-")
}
