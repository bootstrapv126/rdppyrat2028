//! Port của RDPWrapOffsetFinder (https://github.com/llccd/RDPWrapOffsetFinder, bản dùng symbol)
//! sang Rust: đọc `termsrv.dll` + PDB public symbol của nó để sinh `rdpwrap.ini` cho RDP Wrapper.
//!
//! Cơ chế (giống bản gốc):
//!   1. Lấy FileVersion + Machine + ImageBase từ `termsrv.dll`.
//!   2. Đọc PDB (tải sẵn từ msdl) để lấy RVA các symbol public:
//!      `CSLQuery::bServerSku`, `CSLQuery::Initialize`, `CDefPolicy::Query`,
//!      `CEnforcementCore::GetInstanceOfTSLicense`, `CSLQuery::IsLicenseTypeLocalOnly`,
//!      `CSessionArbitrationHelper::IsSingleSessionPerUserEnabled` / `CUtils::IsSingleSessionPerUser`,
//!      `memset`, `__imp_VerifyVersionInfoW`, `SLGetWindowsInformationDWORDWrapper`.
//!   3. Dịch ngược (iced-x86) vài hàm để tính offset: LocalOnlyPatch, DefPolicyPatch, SingleUserPatch.
//!   4. In ra section `[maj.min.build.rev]` và `[maj.min.build.rev-SLInit]`.
//!
//! Lưu ý: cần PDB đúng của chính bản `termsrv.dll` đó. x64 được port đầy đủ; x86 là thử nghiệm
//! (như bản gốc cũng ghi chú); ARM64 chỉ sinh được phần symbol (SLInit), không có 3 patch dịch ngược.

use std::fs::File;
use std::path::Path;

use anyhow::{Context, Result, bail};
use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};
use pdb::FallibleIterator;

use crate::pe;

/// Kết quả sinh ini.
pub struct IniResult {
    /// FileVersion, vd. "10.0.19041.3636"
    pub version: String,
    pub arch: &'static str,
    /// Nội dung ini (một hoặc hai section)
    pub ini: String,
    /// Các cảnh báo (symbol/pattern không tìm thấy) — không đưa vào ini.
    pub warnings: Vec<String>,
}

struct Pe {
    machine: u16,
    bitness: u32,
    image_base: u64,
    file_version_ms: u32,
    file_version_ls: u32,
    /// (RVA bắt đầu .text, dữ liệu .text)
    text_va: u32,
    text: Vec<u8>,
}

fn load_pe(bytes: &[u8]) -> Result<Pe> {
    let obj = goblin::pe::PE::parse(bytes).context("không đọc được termsrv.dll (PE)")?;
    let opt = obj
        .header
        .optional_header
        .context("PE thiếu Optional Header")?;
    let machine = obj.header.coff_header.machine;
    let bitness = if obj.is_64 { 64 } else { 32 };
    let info = pe::parse(bytes)?;
    let (ms, ls) = version_ms_ls(&info.file_version);
    let sec = obj
        .sections
        .iter()
        .find(|s| s.name().map(|n| n == ".text").unwrap_or(false))
        .context("không tìm thấy section .text")?;
    let start = sec.pointer_to_raw_data as usize;
    let end = start + sec.size_of_raw_data as usize;
    let text = bytes
        .get(start..end.min(bytes.len()))
        .context("dữ liệu .text ngoài phạm vi file")?
        .to_vec();
    Ok(Pe {
        machine,
        bitness,
        image_base: opt.windows_fields.image_base,
        file_version_ms: ms,
        file_version_ls: ls,
        text_va: sec.virtual_address,
        text,
    })
}

/// "10.0.19041.3636" → (0x000A0000, 0x4A61_0E34...)
fn version_ms_ls(v: &Option<String>) -> (u32, u32) {
    let parts: Vec<u32> = v
        .as_deref()
        .unwrap_or("0.0.0.0")
        .split('.')
        .map(|p| p.parse().unwrap_or(0))
        .collect();
    let g = |i: usize| parts.get(i).copied().unwrap_or(0);
    ((g(0) << 16) | g(1), (g(2) << 16) | g(3))
}

const MACHINE_ARM64: u16 = 0xaa64;

/// Bảng symbol public đọc từ PDB.
struct Symbols {
    list: Vec<(String, u32)>,
}

impl Symbols {
    fn load(pdb_path: &Path) -> Result<Symbols> {
        let file = File::open(pdb_path)
            .with_context(|| format!("không mở được PDB {}", pdb_path.display()))?;
        let mut pdb = pdb::PDB::open(file).context("PDB không hợp lệ")?;
        let am = pdb.address_map().context("PDB thiếu address map")?;
        let table = pdb.global_symbols().context("PDB thiếu global symbols")?;
        let mut it = table.iter();
        let mut list = Vec::new();
        while let Some(sym) = it.next().context("đọc symbol")? {
            if let Ok(pdb::SymbolData::Public(p)) = sym.parse()
                && let Some(rva) = p.offset.to_rva(&am)
            {
                list.push((p.name.to_string().into_owned(), rva.0));
            }
        }
        if list.is_empty() {
            bail!("PDB không có public symbol (sai loại PDB?)");
        }
        Ok(Symbols { list })
    }

    /// RVA của symbol thành viên lớp `Class::member` (so khớp tên mangled `?member@Class@@`).
    fn member(&self, class: &str, member: &str) -> Option<u32> {
        let prefix = format!("?{member}@{class}@@");
        self.exact_or_prefix(&prefix)
    }

    /// RVA của symbol có tên khớp một trong các dạng cho trước (đúng tên hoặc tiền tố mangled).
    fn any(&self, names: &[&str]) -> Option<u32> {
        names.iter().find_map(|n| self.exact_or_prefix(n))
    }

    fn exact_or_prefix(&self, pat: &str) -> Option<u32> {
        self.list
            .iter()
            .find(|(n, _)| n == pat || n.starts_with(pat))
            .map(|(_, rva)| *rva)
    }
}

/// Sinh rdpwrap.ini cho một termsrv.dll (cần PDB tương ứng).
pub fn generate(termsrv: &[u8], pdb_path: &Path) -> Result<IniResult> {
    let pe = load_pe(termsrv)?;
    let syms = Symbols::load(pdb_path)?;
    let arch = match (pe.machine, pe.bitness) {
        (MACHINE_ARM64, _) => "arm64",
        (_, 64) => "x64",
        _ => "x86",
    };
    let ver = format!(
        "{}.{}.{}.{}",
        pe.file_version_ms >> 16,
        pe.file_version_ms & 0xffff,
        pe.file_version_ls >> 16,
        pe.file_version_ls & 0xffff
    );
    let mut out = String::new();
    let mut warn = Vec::new();
    out.push_str(&format!("[{ver}]\n"));

    let arm64 = pe.machine == MACHINE_ARM64;
    let dec = Disasm::new(&pe);

    // ---- SingleUserPatch (CSessionArbitrationHelper / CUtils) ----
    if !arm64 {
        let memset = syms.any(&["memset", "_memset"]);
        let verify = syms
            .any(&["__imp_VerifyVersionInfoW", "__imp__VerifyVersionInfoW@16"])
            .map(|r| {
                if pe.bitness == 32 {
                    r.wrapping_add(pe.image_base as u32)
                } else {
                    r
                }
            });
        if let (Some(memset), Some(verify)) = (memset, verify) {
            let single = syms
                .member("CSessionArbitrationHelper", "IsSingleSessionPerUserEnabled")
                .or_else(|| syms.member("CUtils", "IsSingleSessionPerUser"));
            match single {
                Some(rva) => {
                    match dec.single_user_patch(rva as u64, memset as u64, verify as u64) {
                        Some(lines) => out.push_str(&lines),
                        None => warn.push("SingleUserPatch: không tìm thấy pattern".into()),
                    }
                }
                None => warn.push("SingleUserPatch: thiếu symbol IsSingleSessionPerUser".into()),
            }
        } else {
            warn.push("SingleUserPatch: thiếu symbol memset / VerifyVersionInfoW".into());
        }
    } else {
        warn.push("SingleUserPatch: chưa hỗ trợ ARM64".into());
    }

    // ---- DefPolicyPatch (CDefPolicy::Query) ----
    match syms.member("CDefPolicy", "Query") {
        Some(rva) if !arm64 => match dec.def_policy_patch(rva as u64) {
            Some(lines) => out.push_str(&lines),
            None => warn.push("DefPolicyPatch: không tìm thấy pattern".into()),
        },
        Some(_) => warn.push("DefPolicyPatch: chưa hỗ trợ ARM64".into()),
        None => warn.push("CDefPolicy::Query không tìm thấy".into()),
    }

    // Windows 7 trở về trước: dừng.
    if pe.file_version_ms <= 0x0006_0001 {
        return Ok(IniResult {
            version: ver,
            arch,
            ini: out,
            warnings: warn,
        });
    }

    // Windows 8: chỉ có SLPolicy.
    if pe.file_version_ms == 0x0006_0002 {
        match syms.any(&[
            "SLGetWindowsInformationDWORDWrapper",
            "?SLGetWindowsInformationDWORDWrapper@@",
        ]) {
            Some(rva) => {
                let cp = dec.sl_policy_cp(rva as u64);
                let a = if pe.bitness == 64 { "x64" } else { "x86" };
                out.push_str(&format!(
                    "SLPolicyInternal.{a}=1\nSLPolicyOffset.{a}={rva:X}\nSLPolicyFunc.{a}={}\n",
                    if cp { "New_Win8SL_CP" } else { "New_Win8SL" }
                ));
            }
            None => warn.push("SLGetWindowsInformationDWORDWrapper không tìm thấy".into()),
        }
        return Ok(IniResult {
            version: ver,
            arch,
            ini: out,
            warnings: warn,
        });
    }

    // ---- LocalOnlyPatch (GetInstanceOfTSLicense + IsLicenseTypeLocalOnly) ----
    match syms.member("CEnforcementCore", "GetInstanceOfTSLicense") {
        Some(addr) if !arm64 => match syms.member("CSLQuery", "IsLicenseTypeLocalOnly") {
            Some(target) => match dec.local_only_patch(addr as u64, target as u64) {
                Some(lines) => out.push_str(&lines),
                None => warn.push("LocalOnlyPatch: không tìm thấy pattern".into()),
            },
            None => warn.push("IsLicenseTypeLocalOnly không tìm thấy".into()),
        },
        Some(_) => warn.push("LocalOnlyPatch: chưa hỗ trợ ARM64".into()),
        None => warn.push("GetInstanceOfTSLicense không tìm thấy".into()),
    }

    // ---- SLInitHook + section [ver-SLInit] với các trường dữ liệu ----
    match syms.member("CSLQuery", "Initialize") {
        Some(rva) => {
            out.push_str(&format!(
                "SLInitHook.{arch}=1\nSLInitOffset.{arch}={rva:X}\nSLInitFunc.{arch}=New_CSLQuery_Initialize\n"
            ));
            out.push_str(&format!("\n[{ver}-SLInit]\n"));
            let fields = [
                "bServerSku",
                "bRemoteConnAllowed",
                "bFUSEnabled",
                "bAppServerAllowed",
                "bMultimonAllowed",
                "lMaxUserSessions",
                "ulMaxDebugSessions",
                "bInitialized",
            ];
            for f in fields {
                match syms.member("CSLQuery", f) {
                    Some(r) => out.push_str(&format!("{f}.{arch}={r:X}\n")),
                    None => warn.push(format!("CSLQuery::{f} không tìm thấy")),
                }
            }
        }
        None => warn.push("CSLQuery::Initialize không tìm thấy".into()),
    }

    Ok(IniResult {
        version: ver,
        arch,
        ini: out,
        warnings: warn,
    })
}

// ───────────────────────── phần dịch ngược (iced-x86) ─────────────────────────

struct Disasm<'a> {
    bitness: u32,
    text_va: u32,
    text: &'a [u8],
}

impl<'a> Disasm<'a> {
    fn new(pe: &'a Pe) -> Self {
        Disasm {
            bitness: pe.bitness,
            text_va: pe.text_va,
            text: &pe.text,
        }
    }

    /// Tạo decoder đặt tại một RVA trong .text.
    fn at(&self, rva: u64) -> Option<Decoder<'a>> {
        let off = (rva as i64 - self.text_va as i64) as usize;
        if off >= self.text.len() {
            return None;
        }
        let mut d = Decoder::with_ip(self.bitness, &self.text[off..], rva, DecoderOptions::NONE);
        d.set_ip(rva);
        Some(d)
    }

    /// Byte đầu tiên của một RVA (để phân biệt Jcc short/near).
    fn byte_at(&self, rva: u64) -> Option<u8> {
        let off = (rva as i64 - self.text_va as i64) as usize;
        self.text.get(off).copied()
    }

    /// Hàm là lệnh CALL tương đối gần?
    fn is_near_call(i: &Instruction) -> bool {
        i.mnemonic() == Mnemonic::Call
            && matches!(
                i.op0_kind(),
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
            )
    }

    fn is_near_branch(i: &Instruction) -> bool {
        matches!(
            i.op0_kind(),
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
        )
    }

    /// LocalOnlyPatch: tìm sau call tới GetInstanceOfTSLicense (target) chuỗi mov*/test/js|jns/cmp/jz.
    fn local_only_patch(&self, rva: u64, target: u64) -> Option<String> {
        let mut d = self.at(rva)?;
        let mut instr = Instruction::default();
        while d.can_decode() {
            d.decode_out(&mut instr);
            if Self::is_near_call(&instr) && instr.near_branch_target() == target {
                // bỏ qua các lệnh MOV
                let mut ip = instr.next_ip();
                let mut cur = self.decode_one(ip)?;
                while cur.mnemonic() == Mnemonic::Mov {
                    ip = cur.next_ip();
                    cur = self.decode_one(ip)?;
                }
                if cur.mnemonic() != Mnemonic::Test {
                    return None;
                }
                ip = cur.next_ip();
                let br = self.decode_one(ip)?;
                if !Self::is_near_branch(&br) {
                    return None;
                }
                // JNS: target = sau lệnh; IP = nhánh. JS: IP = sau lệnh; target = nhánh.
                let (mut ip2, mut tgt) = match br.mnemonic() {
                    Mnemonic::Jns => (br.near_branch_target(), br.next_ip()),
                    Mnemonic::Js => (br.next_ip(), br.near_branch_target()),
                    _ => return None,
                };
                let cmp = self.decode_one(ip2)?;
                if cmp.mnemonic() != Mnemonic::Cmp {
                    return None;
                }
                ip2 = cmp.next_ip();
                let jz = self.decode_one(ip2)?;
                if jz.mnemonic() != Mnemonic::Je
                    || !Self::is_near_branch(&jz)
                    || jz.near_branch_target() != tgt
                {
                    return None;
                }
                let _ = &mut tgt;
                let jmp = if self.byte_at(ip2) == Some(0x0F) {
                    "nopjmp"
                } else {
                    "jmpshort"
                };
                let a = if self.bitness == 64 { "x64" } else { "x86" };
                return Some(format!(
                    "LocalOnlyPatch.{a}=1\nLocalOnlyOffset.{a}={:X}\nLocalOnlyCode.{a}={jmp}\n",
                    ip2
                ));
            }
        }
        None
    }

    fn decode_one(&self, rva: u64) -> Option<Instruction> {
        let mut d = self.at(rva)?;
        if !d.can_decode() {
            return None;
        }
        let i = d.decode();
        (!i.is_invalid()).then_some(i)
    }

    /// DefPolicyPatch: tìm lệnh CMP đặc trưng (disp 0x63c / 0x320, hoặc cặp mov 0x63c+0x638).
    fn def_policy_patch(&self, rva: u64) -> Option<String> {
        let mut d = self.at(rva)?;
        let mut instr = Instruction::default();
        let mut last_len: u64 = 0;
        let (mut mov_base, mut mov_target) = (Register::None, Register::None);
        let (mut mov_base2, mut mov_target2) = (Register::None, Register::None);
        let x64 = self.bitness == 64;

        while d.can_decode() {
            d.decode_out(&mut instr);
            let ilen = instr.len() as u64;
            let ip = instr.ip();
            if instr.mnemonic() == Mnemonic::Cmp {
                let (reg1, reg2, offset);
                if instr.op0_kind() == OpKind::Memory
                    && instr.memory_displacement64() == 0x63c
                    && instr.op1_kind() == OpKind::Register
                {
                    reg1 = reg_name(instr.op1_register());
                    reg2 = reg_name(instr.memory_base());
                    offset = 0;
                } else if instr.op1_kind() == OpKind::Memory
                    && instr.memory_displacement64() == 0x320
                    && instr.op0_kind() == OpKind::Register
                {
                    reg1 = reg_name(instr.op0_register());
                    reg2 = reg_name(instr.memory_base());
                    offset = 0;
                } else if mov_base != Register::None
                    && mov_base == mov_base2
                    && instr.op0_kind() == OpKind::Register
                    && instr.op1_kind() == OpKind::Register
                    && ((instr.op0_register() == mov_target && instr.op1_register() == mov_target2)
                        || (instr.op0_register() == mov_target2
                            && instr.op1_register() == mov_target))
                {
                    reg1 = reg_name(mov_target2);
                    reg2 = reg_name(mov_base2);
                    offset = last_len;
                } else {
                    last_len = ilen;
                    continue;
                }
                let next = self.decode_one(instr.next_ip())?;
                let (off, jmp) = match next.mnemonic() {
                    Mnemonic::Jne => (last_len, "_jmp"),
                    Mnemonic::Je | Mnemonic::Pop => (offset, ""),
                    _ => return None,
                };
                let a = if x64 { "x64" } else { "x86" };
                return Some(format!(
                    "DefPolicyPatch.{a}=1\nDefPolicyOffset.{a}={:X}\nDefPolicyCode.{a}=CDefPolicy_Query_{reg1}_{reg2}{jmp}\n",
                    ip - off
                ));
            } else if x64
                && instr.mnemonic() == Mnemonic::Mov
                && instr.op0_kind() == OpKind::Register
                && instr.op1_kind() == OpKind::Memory
                && instr.memory_displacement64() == 0x63c
            {
                mov_base = instr.memory_base();
                mov_target = instr.op0_register();
            } else if x64
                && instr.mnemonic() == Mnemonic::Mov
                && instr.op0_kind() == OpKind::Register
                && instr.op1_kind() == OpKind::Memory
                && instr.memory_displacement64() == 0x638
            {
                mov_base2 = instr.memory_base();
                mov_target2 = instr.op0_register();
            }
            last_len = ilen;
        }
        None
    }

    /// SingleUserPatch: sau call (qua thunk) tới memset, tìm call tới VerifyVersion (target2) hoặc cmp.
    fn single_user_patch(&self, rva: u64, target: u64, target2: u64) -> Option<String> {
        let mut d = self.at(rva)?;
        let mut instr = Instruction::default();
        let x64 = self.bitness == 64;
        while d.can_decode() {
            d.decode_out(&mut instr);
            if !Self::is_near_call(&instr) {
                continue;
            }
            // Giải nghĩa thunk: call → jmp [mem] → memset (target).
            let jmp_addr = instr.near_branch_target();
            let thunk = self.decode_one(jmp_addr)?;
            if thunk.mnemonic() != Mnemonic::Jmp || thunk.op0_kind() != OpKind::Memory {
                continue;
            }
            let ok = if x64 {
                thunk.memory_base() == Register::RIP && thunk.memory_displacement64() == target
            } else {
                thunk.memory_segment() == Register::DS && thunk.memory_displacement64() == target
            };
            if !ok {
                continue;
            }
            // Quét tiếp các lệnh tới khi gặp call VerifyVersion hoặc cmp [bp/sp], 1.
            let mut ip = instr.next_ip();
            while let Some(cur) = self.decode_one(ip) {
                let clen = cur.len();
                if x64 {
                    if cur.mnemonic() == Mnemonic::Call
                        && (5..=7).contains(&clen)
                        && cur.op0_kind() == OpKind::Memory
                        && cur.memory_base() == Register::RIP
                        && cur.memory_displacement64() == target2
                    {
                        return Some(format!(
                            "SingleUserPatch.x64=1\nSingleUserOffset.x64={:X}\nSingleUserCode.x64=mov_eax_1_nop_{}\n",
                            cur.ip(),
                            clen - 5
                        ));
                    }
                    if cur.mnemonic() == Mnemonic::Cmp
                        && clen <= 8
                        && cur.op0_kind() == OpKind::Memory
                        && matches!(cur.memory_base(), Register::RBP | Register::RSP)
                        && ((cur.op1_kind() == OpKind::Immediate8
                            || cur.op1_kind() == OpKind::Immediate8to32
                            || cur.op1_kind() == OpKind::Immediate8to64
                            || cur.op1_kind() == OpKind::Immediate32)
                            && cur.immediate(1) == 1
                            || cur.op1_kind() == OpKind::Register)
                    {
                        return Some(format!(
                            "SingleUserPatch.x64=1\nSingleUserOffset.x64={:X}\nSingleUserCode.x64=nop_{clen}\n",
                            cur.ip()
                        ));
                    }
                } else {
                    if cur.mnemonic() == Mnemonic::Call
                        && (5..=7).contains(&clen)
                        && cur.op0_kind() == OpKind::Memory
                        && cur.memory_segment() == Register::DS
                        && cur.memory_displacement64() == target2
                    {
                        return Some(format!(
                            "SingleUserPatch.x86=1\nSingleUserOffset.x86={:X}\nSingleUserCode.x86=pop_eax_add_esp_12_nop_{}\n",
                            cur.ip(),
                            clen - 4
                        ));
                    }
                    if cur.mnemonic() == Mnemonic::Cmp
                        && clen <= 8
                        && cur.op0_kind() == OpKind::Memory
                        && cur.memory_base() == Register::EBP
                        && matches!(
                            cur.op1_kind(),
                            OpKind::Immediate8
                                | OpKind::Immediate8to16
                                | OpKind::Immediate8to32
                                | OpKind::Immediate16
                                | OpKind::Immediate32
                        )
                        && cur.immediate(1) == 1
                    {
                        return Some(format!(
                            "SingleUserPatch.x86=1\nSingleUserOffset.x86={:X}\nSingleUserCode.x86=nop_{clen}\n",
                            cur.ip()
                        ));
                    }
                }
                ip = cur.next_ip();
            }
            break;
        }
        None
    }

    /// SLPolicyCP (chỉ Win8 x86): có mov reg, [ebp+disp>0] trước test không.
    fn sl_policy_cp(&self, rva: u64) -> bool {
        if self.bitness != 32 {
            return false;
        }
        let Some(mut d) = self.at(rva) else {
            return false;
        };
        let mut instr = Instruction::default();
        let mut count = 0;
        while d.can_decode() && count < 64 {
            d.decode_out(&mut instr);
            count += 1;
            if instr.mnemonic() == Mnemonic::Mov
                && instr.op1_kind() == OpKind::Memory
                && instr.memory_base() == Register::EBP
                && instr.memory_displacement64() as i64 > 0
                && instr.op0_kind() == OpKind::Register
            {
                return true;
            }
            if instr.mnemonic() == Mnemonic::Test {
                break;
            }
        }
        false
    }
}

/// Tên thanh ghi theo kiểu Zydis (chữ thường): rax, eax, r8, r8d...
fn reg_name(r: Register) -> String {
    format!("{r:?}").to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_split() {
        assert_eq!(
            version_ms_ls(&Some("10.0.19041.3636".into())),
            (0x000A0000, 0x4A61_0E34)
        );
        assert_eq!(
            version_ms_ls(&Some("6.2.9200.1".into())),
            (0x0006_0002, 0x23F00001)
        );
    }

    #[test]
    fn reg_names() {
        assert_eq!(reg_name(Register::RAX), "rax");
        assert_eq!(reg_name(Register::ECX), "ecx");
        assert_eq!(reg_name(Register::R8), "r8");
        assert_eq!(reg_name(Register::R9D), "r9d");
    }
}
