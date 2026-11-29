# winbin-dl

Công cụ dòng lệnh (Rust) để **tải các file hệ thống Windows (DLL / SYS / EXE…) đúng theo build**
trực tiếp từ máy chủ symbol của Microsoft (`msdl.microsoft.com`), dùng cơ sở dữ liệu mở của
[Winbindex](https://winbindex.m417z.com). Không cần trình duyệt, không qua trang trung gian, và
mọi file tải về đều được **kiểm tra SHA-256** với Winbindex.

## Dùng nhanh (đúng phiên bản Windows đang chạy)

1. Tạo `update.txt` cạnh `winbin-dl.exe`, mỗi dòng một tên file (xem `update.example.txt`).
2. Chạy:

```bat
winbin-dl.exe
```

Công cụ sẽ:

- đọc phiên bản Windows đang chạy từ registry
  (`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`: `CurrentBuildNumber` + `UBR`, đúng số
  mà `winver` hiển thị, vd. `19045.3803`), cùng kiến trúc gốc của hệ điều hành (x64/ARM64/x86);
- với mỗi file, chọn **đúng bản thuộc hệ điều hành này** (thứ tự ưu tiên bên dưới);
- tải **song song** (mặc định 8 luồng, `-j 16` để tăng), kiểm tra SHA-256;
- lưu vào `downloads\System32\`, `downloads\SysWOW64\`, `downloads\System32\drivers\` (file `.sys`),
  kèm báo cáo `downloads\report.csv`.

```bat
winbin-dl os                         :: xem phiên bản Windows phát hiện được
winbin-dl download --wow64 -j 16     :: tải cả bản 64-bit và 32-bit (SysWOW64), 16 luồng
winbin-dl download --only-missing    :: chỉ tải file chưa có trong System32
winbin-dl download -l D:\ds.txt -o D:\dll
```

### Định dạng `update.txt`

```text
--- 1. NHOM TEP LOI RDP SERVER (TermService & Listener) ---     ← tiêu đề nhóm: bỏ qua
System32\termsrv.dll                                            ← lưu vào downloads\System32\
System32\drivers\rdpwd.sys                                      ← lưu vào downloads\System32\drivers\
SysWOW64\mstscax.dll                                            ← chỉ tải bản 32-bit
C:\Windows\System32\mstsc.exe                                   ← bỏ "C:\Windows\"
qwinsta.exe   # ghi chú                                         ← chỉ tên file cũng được
```

Dòng bắt đầu bằng `---`, `#`, `;`, `//`, `::`, `[` là tiêu đề/chú thích. Ký tự ẩn khi chép từ
web/Word (zero-width space, BOM, NBSP) được loại bỏ; hỗ trợ file UTF-8 và UTF-16 (Notepad "Unicode").
Dòng không phải tên file sẽ được báo "bỏ qua dòng ...".

### Chọn đúng bản file của Windows đang chạy

Công cụ chỉ tải **từng file riêng lẻ** (vài trăm KB – vài MB mỗi file) từ msdl.microsoft.com,
không tải cả gói cập nhật. Với mỗi (tên file, kiến trúc), thử lần lượt:

0. **Tải theo PE header (kiểu symchk, không cần Winbindex):** lấy TimeDateStamp + SizeOfImage từ
   file đang có trên máy (theo đường dẫn trong danh sách), hoặc từ bản của thành phần đang cài trong
   kho `WinSxS` nếu file đã bị xóa khỏi System32, rồi tải **bản gốc của Microsoft** đúng bản đó.
   Nếu file trên máy đã bị sửa (vd. bị patch), công cụ báo "KHÁC file trên máy" và bản tải về là
   bản gốc. Cách này dùng được cả cho các file Winbindex **không lập chỉ mục**
   (vd. `rdpwd.sys`, `tdtcp.sys`, `tssecsrv.sys`, `icaapi.dll`, `aaclient.dll`, `rdpinput.dll`).
   Tắt bằng `--winbindex-first`; chỉ dùng cách này bằng `--no-winbindex` (không tải dữ liệu Winbindex).

1. **File cùng tên đang có trên máy** (System32 / SysWOW64 / drivers): nếu SHA-256 của nó có trong
   Winbindex thì lấy đúng bản đó.
2. **Kho thành phần WinSxS** (`%SystemRoot%\WinSxS\Manifests`): mỗi bản cập nhật cài một manifest
   cho từng thành phần, và Winbindex lưu đúng tên các manifest này cho từng bản file. Manifest nào
   đang có trên máy cho biết **chính xác** bản file nào thuộc hệ điều hành, kể cả khi file đã bị xóa
   khỏi System32. Nếu WinSxS còn giữ nhiều phiên bản (bản cũ chưa dọn), ưu tiên bản không mới hơn
   build đang chạy.
3. **Theo build + UBR**: bản nằm trong đúng bản cập nhật đó; nếu file không đổi ở bản cập nhật đó thì
   lấy bản gần nhất trước đó (vẫn là bản đang có trên máy ở build đó). `--exact` để tắt việc lùi.

Nếu bản cần lấy còn nguyên trong `WinSxS\<thành phần>\` thì công cụ **chép từ đó** (đối chiếu SHA-256),
không cần tải. Nếu máy đã cài bản cập nhật mới hơn dữ liệu Winbindex, công cụ báo rõ và chép bản mới
từ WinSxS vào `downloads\winsxs-newer\` (khi bản đó còn đầy đủ trong WinSxS).

## Cách hoạt động

1. Lấy dữ liệu của file từ Winbindex:
   `https://winbindex.m417z.com/data/by_filename_compressed/<tên_file>.json.gz`
   (dự phòng: `raw.githubusercontent.com/m417z/winbindex/gh-pages/data/...`;
   ARM64 lấy từ kho `m417z/winbindex-data-arm64`). Dữ liệu được cache 24 giờ trong `.winbindex-cache/`.
2. Chọn bản file khớp build bạn yêu cầu (theo KB / `releaseVersion`, kiến trúc x86/x64/arm64).
3. Ghép URL Symbol Server từ `timestamp` (TimeDateStamp) và `virtualSize` (SizeOfImage):

   ```
   https://msdl.microsoft.com/download/symbols/<tên_file>/<TimeDateStamp %08X><SizeOfImage %x>/<tên_file>
   ví dụ: https://msdl.microsoft.com/download/symbols/termsrv.dll/C91B6C2613c000/termsrv.dll
   ```

4. Tải về và so SHA-256 với khóa trong Winbindex. Nếu Winbindex chỉ có dữ liệu một phần
   (thiếu `virtualSize`), công cụ tự sinh các URL "ứng viên" (giống Winbindex/DeltaDownloader)
   và thử lần lượt cho đến khi gặp file có hash khớp.

### Quy tắc chọn bản theo build

| Bạn nhập | Kết quả |
|---|---|
| `--build 19045.3803` | Bản nằm trong đúng bản cập nhật đó. Nếu file **không thay đổi** ở bản cập nhật đó, lùi về bản mới nhất trước nó (đó chính là bản có trên máy ở build 19045.3803). Dùng `--exact` để tắt việc lùi này. |
| `--build 19045` | Bản mới nhất của build 19045. Thêm `--all` để lấy mọi bản. |
| (không có `--build`/`--winver`) hoặc `--build auto` | Lấy phiên bản Windows đang chạy (registry, dự phòng bằng lệnh `ver`) và dùng thêm file local + WinSxS như trên. |
| `--winver 22H2` / `--winver 11-24H2` | Lọc theo phiên bản Windows (khóa của Winbindex). |

Các build chỉ khác nhau bởi *enablement package* được coi là một vì dùng chung file và UBR:
19041–19045 (Win10 2004→22H2), 18362/18363, 22621/22631 (Win11 22H2/23H2), 26100/26200/26300
(Win11 24H2/25H2). Ví dụ `--build 22631.4460` sẽ lấy file của `22621.4460`.

## Biên dịch

```bash
cargo build --release
# file chạy: target/release/winbin-dl(.exe)

# Biên dịch chéo từ Linux sang Windows
rustup target add x86_64-pc-windows-gnu      # cần gói mingw-w64
cargo build --release --target x86_64-pc-windows-gnu
```

Biên dịch được trên Windows, Linux và macOS (dùng rustls + kho chứng chỉ của hệ điều hành).

## Cách dùng

```bash
# Xem các bản của termsrv.dll cho Windows 10 22H2
winbin-dl list termsrv.dll --build 19045 --arch x64

# Chỉ in URL (đưa vào aria2c / wget)
winbin-dl list termsrv.dll --winver 11-24H2 --urls

# Tải nhiều file cho đúng build 19045.3803
winbin-dl download termsrv.dll rdpwd.sys ntdll.dll --build 19045.3803 -o downloads

# Tải theo danh sách cho một build khác (máy khác), 16 luồng, cả x64 và x86
winbin-dl download -l update.txt --build 22631.4460 --arch x64,x86 -j 16 -o C:\dll

# Đối chiếu với một bộ Windows offline (ổ đĩa/ảnh đã mount)
winbin-dl download -l update.txt --build 19045.3803 --system-root E:\Windows

# Chỉ in URL, không tải; tải kèm PDB
winbin-dl download ntdll.dll --build 22631.4460 --dry-run
winbin-dl download ntdll.dll --build 22631.4460 --pdb

# Tìm DLL bị thiếu (đệ quy theo bảng import + delay-import) của một chương trình
winbin-dl missing app.exe --write thieu.txt
# ...và tải luôn chúng về đúng phiên bản Windows đang chạy
winbin-dl missing app.exe --download -o .\dll-thieu

# Kiểu symchk: đọc TimeDateStamp/SizeOfImage/PDB từ file có sẵn, tải lại bản gốc + PDB
winbin-dl pe C:\Windows\System32\termsrv.dll --lookup --download-bin --download-pdb

# Ghép URL thủ công
winbin-dl url rdpwd.sys 0x67123456 0x2a000
```

Cấu trúc thư mục khi tải: theo máy đích `<out>/System32|SysWOW64[/drivers]/<tên_file>`;
khi chỉ định build thủ công `<out>/<arch>/<tên_file>`; khi có nhiều bản (`--all`)
`<out>/<arch>/<version>_<sha8>/<tên_file>`; `--flat` → `<out>/<tên_file>`.
Báo cáo `report.csv` gồm: file, arch, trạng thái, version, căn cứ chọn, KB/build, SHA-256, nguồn, đường dẫn.

Mã thoát: `0` tất cả thành công, `1` có file không tải được / còn thiếu, `2` lỗi.

### Tùy chọn chung

| Tùy chọn | Ý nghĩa |
|---|---|
| `--cache-dir <dir>` / `--no-cache` / `--refresh` | Quản lý cache dữ liệu Winbindex |
| `--winbindex-url <url>` | Dùng nguồn dữ liệu khác (vd. bản sao nội bộ), lặp lại được |
| `--symbol-server <url>` | Symbol server khác (mặc định msdl.microsoft.com) |
| `--retries <n>` | Số lần thử lại khi lỗi mạng (mặc định 3) |

### Tùy chọn của `download`

| Tùy chọn | Ý nghĩa |
|---|---|
| `-l, --list <file>` | File danh sách (mặc định `update.txt` ở thư mục hiện tại hoặc cạnh file chạy) |
| `-j, --jobs <n>` | Số luồng tải song song (mặc định 8) |
| `-a, --arch x64,x86` | Kiến trúc (mặc định: kiến trúc của Windows đang chạy) |
| `--wow64` | Thêm bản 32-bit (SysWOW64) trên Windows 64-bit |
| `-b, --build <b>` / `-w, --winver <v>` | Tải cho build/phiên bản khác thay vì máy đang chạy |
| `--system-root <dir>` | Thư mục Windows để đối chiếu file local + WinSxS |
| `--no-winsxs` | Không đối chiếu WinSxS |
| `--exact` | Chỉ nhận bản nằm đúng trong bản cập nhật của build |
| `--only-missing` | Bỏ qua file đã có trên máy |
| `--no-winbindex` | Không dùng dữ liệu Winbindex, chỉ tải theo PE header của file trên máy / WinSxS |
| `--winbindex-first` | Dùng Winbindex (đối chiếu SHA-256) trước khi tải theo PE header |
| `--pdb`, `--dry-run`, `--force`, `--flat`, `-o <dir>` | PDB, chỉ in URL, ghi đè, lưu phẳng, thư mục lưu |
| `--rdpwrap-ini` | Sau khi tải, sinh `rdpwrap.ini` (tải kèm PDB, chạy offset finder) |
| `--offline` / `--online` | Ép xuất kế hoạch / ép tải thẳng (mặc định: tự phát hiện mất mạng) |
| `--plan <file>` / `--payload <dir>` | Vị trí file kế hoạch / thư mục payload cho luồng air-gap |

## Thư viện offline (thư mục `data/`)

Dựng sẵn một **thư viện** chứa phiên bản các file (trong `update.txt`) cho **nhiều build Windows
10/11** một lần ở máy có mạng, rồi mang `data/` sang các máy không mạng dùng mãi.

```bat
:: Dựng thư viện cho TẤT CẢ build Win10/11 mặc định (x64) vào thư mục data\
winbin-dl library

:: Chọn build và kiến trúc cụ thể
winbin-dl library --builds 19045,22631,26100,26200 --arch x64,x86 -j 16
winbin-dl library --builds-file builds.txt          :: mỗi dòng một build (chấp nhận 10.0.xxxxx)
winbin-dl library --dry-run                          :: chỉ xem sẽ tải gì
```

Build mặc định phủ Windows 10 (1507→22H2) và Windows 11 (21H2→25H2):
`10240, 10586, 14393, 15063, 16299, 17134, 17763, 18362, 18363, 19041, 19042, 19043, 19044, 19045,
22000, 22621, 22631, 26100, 26200, 26300`.

Bố cục thư viện (khử trùng lặp — mỗi phiên bản file chỉ lưu một lần):

```
data\pool\<sha256>      nội dung từng phiên bản file
data\library.tsv         manifest: build, arch, file, version, sha256, pool
```

**Dùng thư viện để tải offline** (không cần mạng, không cần Winbindex):

```bat
winbin-dl download --data data                       :: lấy đúng bản của Windows đang chạy từ data\
winbin-dl download --data data --build 22631.4460     :: hoặc cho build khác
```

Khi có `--data`, với mỗi file công cụ tra manifest theo (tên, kiến trúc, build) — chọn bản cùng "họ"
build và ≤ build yêu cầu (mới nhất) — chép từ `pool/` ra và **kiểm tra lại SHA-256**. File nào thư
viện không có thì mới dùng tới mạng/WinSxS như bình thường.

> Lưu ý: 6 file không có trong Winbindex (`icaapi.dll, rdpwd.sys, tdtcp.sys, tssecsrv.sys,
> aaclient.dll, rdpinput.dll`) **không** dựng được vào thư viện bằng số build (không có nguồn để
> tải theo build); chúng chỉ lấy được bằng phương pháp PE header trên máy chạy đúng build đó.
> `rdpudd.dll` cũng thiếu cho Win11 24H2/25H2 vì Winbindex chưa có.

## Máy không có mạng (air-gap): xuất kế hoạch → tải ở máy khác → chạy tiếp

Khi máy đích không có mạng, `winbin-dl` **tự phát hiện** và xuất một file kế hoạch để bạn mang
sang máy có mạng tải hộ, rồi đem file về chạy tiếp — không cần mạng ở máy đích.

```text
MÁY KHÔNG MẠNG                         MÁY CÓ MẠNG
──────────────                         ───────────
winbin-dl                              winbin-dl fetch winbin-dl-plan.txt
  → tự thấy mất mạng                     → tải tất cả vào winbin-dl-payload\
  → xuất winbin-dl-plan.txt
      (mang file này sang)  ───────────►
                            ◄───────────  (mang thư mục winbin-dl-payload\ về,
winbin-dl                                   đặt cạnh winbin-dl.exe)
  → thấy có plan + payload
  → xác minh & dựng lại downloads\, sinh rdpwrap.ini (không cần mạng)
winbin-dl install --system --from downloads
```

Chi tiết:

1. **Máy không mạng** — chạy `winbin-dl` (có `update.txt` cạnh nó). Nó kiểm tra kết nối; nếu mất
   mạng thì ghi `winbin-dl-plan.txt` gồm: build Windows đang chạy, và với mỗi file **URL tải thẳng
   từ msdl** tính được ngay tại chỗ (đọc TimeDateStamp + SizeOfImage của file trong System32/WinSxS,
   kèm SHA-256), cả URL của PDB `termsrv.dll`. File nào máy không tự tính được URL (không có sẵn)
   thì để trống — máy có mạng sẽ tự tra Winbindex theo build. Ép bằng `--offline` nếu muốn.
2. **Máy có mạng** — chép `winbin-dl-plan.txt` sang, chạy `winbin-dl fetch winbin-dl-plan.txt`. Nó
   tải song song mọi file vào thư mục `winbin-dl-payload\` (xác minh SHA-256 hoặc TimeDateStamp/
   SizeOfImage), gồm cả các file chỉ có build (tra Winbindex) và PDB.
3. **Máy không mạng** — chép `winbin-dl-payload\` về, đặt **cạnh `winbin-dl.exe`**, chạy lại
   `winbin-dl`. Nó thấy plan + payload, xác minh từng file, dựng lại bố cục `downloads\System32\…`
   và sinh `rdpwrap.ini` từ `termsrv.dll` + PDB trong payload — tất cả offline. Sau đó chạy
   `winbin-dl install --system --from downloads` để chép vào hệ thống.

> Mặc định file kế hoạch là `winbin-dl-plan.txt`, thư mục payload là `winbin-dl-payload` (đổi bằng
> `--plan` / `--payload`). Dùng `--online` để bỏ qua tự phát hiện mất mạng và tải thẳng.

## RDP Wrapper: sinh rdpwrap.ini và cài đặt

Sau khi tải `termsrv.dll`, công cụ có thể chạy phần việc của
[RDPWrapOffsetFinder](https://github.com/llccd/RDPWrapOffsetFinder) (đã port sang Rust) để sinh
`rdpwrap.ini` cho [RDP Wrapper](https://github.com/stascorp/rdpwrap).

Cơ chế (giống bản gốc, bản dùng symbol): đọc FileVersion + kiến trúc của `termsrv.dll`, **tải PDB**
tương ứng từ msdl, tra các symbol public (`CSLQuery::Initialize`, `CSLQuery::bServerSku`,
`CDefPolicy::Query`, `CEnforcementCore::GetInstanceOfTSLicense`,
`CSessionArbitrationHelper::IsSingleSessionPerUserEnabled`…) để lấy RVA, và **dịch ngược**
(iced-x86) vài hàm để tính offset vá (LocalOnlyPatch, DefPolicyPatch, SingleUserPatch). Kết quả là
section `[<version>]` và `[<version>-SLInit]`.

```bat
:: Tải đúng bản của Windows đang chạy rồi sinh luôn rdpwrap.ini (tải kèm PDB)
winbin-dl download termsrv.dll --rdpwrap-ini

:: Sinh ini từ termsrv.dll có sẵn (tự tải PDB theo GUID; hoặc chỉ định --pdb)
winbin-dl rdpwrap C:\Windows\System32	ermsrv.dll -o rdpwrap.ini
```

`rdpwrap.ini` ghi theo kiểu gộp: section trùng version sẽ được thay mới, các version khác giữ nguyên,
nên gộp được nhiều bản vào một file. x64 được port đầy đủ; x86 là thử nghiệm; ARM64 chỉ sinh phần
`[version-SLInit]` (ba patch dịch ngược chưa hỗ trợ ARM64).

> Phần offset finder cần PDB đúng của chính bản `termsrv.dll` đó và **nên được đối chiếu với
> RDPWrapOffsetFinder gốc trên máy Windows thật** trước khi dùng.

## Chép file tới đúng vị trí trên hệ thống (lệnh `install`)

```bat
:: Chép rdpwrap.ini vào thư mục RDP Wrapper (mặc định %ProgramFiles%\RDP Wrapper)
winbin-dl install --ini downloads\rdpwrap.ini --restart

:: Chép các file đã tải vào System32/SysWOW64/drivers (sao lưu bản cũ trước)
winbin-dl install --system --from downloads --dry-run
winbin-dl install --system --from downloads
```

Lệnh `install`:

- **Cần quyền Administrator** (tự kiểm tra bằng cách thử ghi vào System32).
- **Luôn sao lưu** file cũ thành `<tên>.bak-<thời gian>` trước khi ghi đè.
- `--ini` chép `rdpwrap.ini` vào thư mục RDP Wrapper — đây là "đúng vị trí" của nó; RDP Wrapper
  **không** thay file hệ thống.
- `--system` chép các file đã tải (theo bố cục `System32\…`, `SysWOW64\…` mà `download` tạo ra) vào
  thư mục hệ thống tương ứng. Dùng để **khôi phục file gốc của Microsoft** (vd. file bị hỏng/bị sửa).
- `--restart` dừng rồi khởi động lại dịch vụ Remote Desktop (`TermService`).

> **Về quyền ghi đè cao nhất:** file hệ thống lõi trong System32 do **TrustedInstaller** sở hữu.
> `install` ghi đè được những file mà Administrator có quyền ghi; với file được TrustedInstaller bảo
> vệ, nó **báo lỗi rõ ràng và dừng ở file đó chứ không tự chiếm quyền sở hữu hay tắt bảo vệ của
> Windows** — làm vậy dễ gây hỏng hệ điều hành và cũng không cần cho RDP Wrapper. Nếu thật sự cần
> thay một file gốc, hãy tự chiếm quyền thủ công (`takeown`/`icacls`) rồi chép từ thư mục tải về.
> Hãy thử `--dry-run` trước, và chỉ làm trên máy của chính bạn.

## Về kiểm tra SHA-256 khi tải

- **URL chính xác** (Winbindex có `SizeOfImage`): địa chỉ `(TimeDateStamp, SizeOfImage)` trỏ đúng
  một binary trên msdl. Công cụ **nhận file msdl phục vụ** và ghi lại SHA-256 **thực** của nó, kể cả
  khi lệch với bản ghi Winbindex — vì dữ liệu Winbindex lấy từ VirusTotal nên có thể lệch
  revision/chữ ký, hoặc nhiều bản dùng chung một id (hay gặp với các file nhỏ như `rwinsta.exe`,
  `tscon.exe`, `qwinsta.exe` mà nhiều build dùng chung bản RTM). Dòng log ghi rõ khi SHA khác.
- **URL ứng viên** (thiếu `SizeOfImage`): phải đối chiếu SHA-256 để chọn đúng trong nhiều ứng viên,
  nên vẫn bắt buộc khớp.

## Giới hạn

- Chỉ tải được file **PE** (exe, dll, sys, ocx, cpl, efi…) mà Microsoft đã đưa lên Symbol Server.
  File không phải PE (.mui, .xml, .cat…) không có trên msdl — hãy dùng
  [UUP dump](https://git.uupdump.net/uup-dump) hoặc
  [Microsoft Update Catalog](https://www.catalog.update.microsoft.com/) để lấy nguyên gói cập nhật.
- Winbindex chủ yếu lập chỉ mục Windows 10/11 client; bản Insider dùng nguồn dữ liệu riêng chưa được hỗ trợ.
- Không phải bản cập nhật nào cũng có trong Winbindex; khi không khớp đúng build, công cụ sẽ báo rõ
  là đang dùng bản gần nhất trước đó.
- Nếu không đọc được `WinSxS\Manifests` (thiếu quyền), công cụ báo và chỉ chọn theo build;
  chạy bằng quyền Administrator để dùng đầy đủ việc đối chiếu WinSxS.
- Nếu máy vừa cài bản cập nhật mà Winbindex chưa lập chỉ mục, công cụ cảnh báo; chạy lại với
  `--refresh` sau khi Winbindex cập nhật.
- DLL "API set" (`api-ms-win-*`, `ext-ms-*`) là tên ảo, lệnh `missing` bỏ qua chúng.

## Cấu trúc mã nguồn

| File | Nội dung |
|---|---|
| `src/winbindex.rs` | Tải/cache/parse JSON Winbindex, chọn bản theo build, sinh URL ứng viên |
| `src/msdl.rs` | Ghép URL file/PDB của Symbol Server, HTTP client có retry, kiểm tra SHA-256 |
| `src/pe.rs` | Đọc PE: TimeDateStamp, SizeOfImage, CodeView/PDB, import + delay-import |
| `src/build.rs` | Số hiệu build, họ build (enablement package), ánh xạ build ↔ phiên bản |
| `src/os.rs` | Đọc phiên bản Windows đang chạy từ registry (build, UBR, DisplayVersion, kiến trúc) |
| `src/list.rs` | Đọc update.txt (tiêu đề nhóm, chú thích, ký tự ẩn, đường dẫn System32\\drivers, UTF-16) |
| `src/winsxs.rs` | Đọc manifest WinSxS để biết bản thành phần nào đang được cài |
| `src/rdpwrap.rs` | Port RDPWrapOffsetFinder: đọc PDB (symbol RVA) + dịch ngược (iced-x86) → rdpwrap.ini |
| `src/install.rs` | Chép file tới hệ thống: sao lưu, cần Admin, không ép ghi đè file được bảo vệ |
| `src/library.rs` | Thư viện offline: dựng `data/` (tải trước nhiều build), và phục vụ lại khi `--data` |
| `src/offline.rs` | Luồng air-gap: định dạng file kế hoạch, `fetch` (máy có mạng), xác minh + dựng lại |
| `src/download.rs` | Pool luồng tải song song, chọn bản theo máy đích, chép từ WinSxS, report.csv |
| `src/main.rs` | Giao diện dòng lệnh (`download` mặc định, `os`, `list`, `missing`, `pe`, `url`) |
