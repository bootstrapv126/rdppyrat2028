# winbin-dl

Công cụ dòng lệnh (Rust) để **tải các file hệ thống Windows (DLL / SYS / EXE…) đúng theo build**
trực tiếp từ máy chủ symbol của Microsoft (`msdl.microsoft.com`), dùng cơ sở dữ liệu mở của
[Winbindex](https://winbindex.m417z.com). Không cần trình duyệt, không qua trang trung gian, và
mọi file tải về đều được **kiểm tra SHA-256** với Winbindex.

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
| `--build auto` | (Trên Windows) Lấy build của chính máy đang chạy qua lệnh `ver`. |
| `--winver 22H2` / `--winver 11-24H2` | Lọc theo phiên bản Windows (khóa của Winbindex). |

Các build chỉ khác nhau bởi *enablement package* được coi là một vì dùng chung file và UBR:
19041–19045 (Win10 2004→22H2), 18362/18363, 22621/22631 (Win11 22H2/23H2), 26100/26200/26300
(Win11 24H2/25H2). Ví dụ `--build 22631.4460` sẽ lấy file của `22621.4460`.

## Biên dịch

```bash
cargo build --release
# file chạy: target/release/winbin-dl(.exe)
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

# Tải theo danh sách (mỗi dòng một tên file, dòng bắt đầu bằng # là chú thích)
winbin-dl download -l thieu.txt --build auto --arch x64 -o C:\dll

# Chỉ in URL, không tải; tải kèm PDB
winbin-dl download ntdll.dll --build 22631.4460 --dry-run
winbin-dl download ntdll.dll --build 22631.4460 --pdb

# Tìm DLL bị thiếu (đệ quy theo bảng import + delay-import) của một chương trình
winbin-dl missing app.exe --write thieu.txt
# ...và tải luôn chúng về theo build của máy
winbin-dl missing app.exe --download --build auto -o .\dll-thieu

# Kiểu symchk: đọc TimeDateStamp/SizeOfImage/PDB từ file có sẵn, tải lại bản gốc + PDB
winbin-dl pe C:\Windows\System32\termsrv.dll --lookup --download-bin --download-pdb

# Ghép URL thủ công
winbin-dl url rdpwd.sys 0x67123456 0x2a000
```

Cấu trúc thư mục khi tải: `<out>/<arch>/<tên_file>/<file_version>/<tên_file>`,
hoặc `<out>/<tên_file>` với `--flat`.

Mã thoát: `0` tất cả thành công, `1` có file không tải được / còn thiếu, `2` lỗi.

### Tùy chọn chung

| Tùy chọn | Ý nghĩa |
|---|---|
| `--cache-dir <dir>` / `--no-cache` / `--refresh` | Quản lý cache dữ liệu Winbindex |
| `--winbindex-url <url>` | Dùng nguồn dữ liệu khác (vd. bản sao nội bộ), lặp lại được |
| `--symbol-server <url>` | Symbol server khác (mặc định msdl.microsoft.com) |
| `--retries <n>` | Số lần thử lại khi lỗi mạng (mặc định 3) |

## Giới hạn

- Chỉ tải được file **PE** (exe, dll, sys, ocx, cpl, efi…) mà Microsoft đã đưa lên Symbol Server.
  File không phải PE (.mui, .xml, .cat…) không có trên msdl — hãy dùng
  [UUP dump](https://git.uupdump.net/uup-dump) hoặc
  [Microsoft Update Catalog](https://www.catalog.update.microsoft.com/) để lấy nguyên gói cập nhật.
- Winbindex chủ yếu lập chỉ mục Windows 10/11 client; bản Insider dùng nguồn dữ liệu riêng chưa được hỗ trợ.
- Không phải bản cập nhật nào cũng có trong Winbindex; khi không khớp đúng build, công cụ sẽ báo rõ
  là đang dùng bản gần nhất trước đó.
- DLL "API set" (`api-ms-win-*`, `ext-ms-*`) là tên ảo, lệnh `missing` bỏ qua chúng.

## Cấu trúc mã nguồn

| File | Nội dung |
|---|---|
| `src/winbindex.rs` | Tải/cache/parse JSON Winbindex, chọn bản theo build, sinh URL ứng viên |
| `src/msdl.rs` | Ghép URL file/PDB của Symbol Server, HTTP client có retry, kiểm tra SHA-256 |
| `src/pe.rs` | Đọc PE: TimeDateStamp, SizeOfImage, CodeView/PDB, import + delay-import |
| `src/build.rs` | Số hiệu build, họ build (enablement package), phát hiện build của máy |
| `src/main.rs` | Giao diện dòng lệnh (`list`, `download`, `missing`, `pe`, `url`) |
