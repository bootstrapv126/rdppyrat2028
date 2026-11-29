@echo off
setlocal enabledelayedexpansion
chcp 65001 >nul
title winbin-dl - Menu

rem ====== Tu xin quyen Administrator (UAC) ======
net session >nul 2>&1
if errorlevel 1 (
    echo Dang yeu cau quyen Administrator...
    powershell -NoProfile -Command "Start-Process -Verb RunAs -FilePath '%~f0'" >nul 2>&1
    exit /b
)

rem ====== Lam viec tai thu muc chua file .bat nay ======
cd /d "%~dp0"
set "EXE=%~dp0winbin-dl.exe"
set "LIST=%~dp0update.txt"

if not exist "%EXE%" (
    echo [LOI] Khong tim thay winbin-dl.exe canh file nay:
    echo        %EXE%
    echo Hay dat winbin-dl.exe cung thu muc voi file .bat.
    pause
    exit /b 1
)

:menu
cls
echo ===============================================================
echo                    winbin-dl  -  MENU  (Administrator)
echo ===============================================================
echo   Thu muc   : %~dp0
echo   winbin-dl : %EXE%
if exist "%LIST%" (echo   update.txt: CO) else (echo   update.txt: KHONG CO ^(can tao de dung muc 3-6^))
echo ---------------------------------------------------------------
echo   1. Xem phien ban Windows dang chay            ^(os^)
echo   2. Xem truoc URL se tai, KHONG tai            ^(download --dry-run^)
echo   3. TAI dung phien ban dang chay               ^(download^)
echo   4. TAI + sinh rdpwrap.ini                     ^(download --rdpwrap-ini^)
echo   5. Chi tai file con THIEU tren may            ^(--only-missing^)
echo   6. TAI theo build cu the ^(nhap build^)
echo   7. Sinh rdpwrap.ini tu termsrv.dll tren may   ^(rdpwrap^)
echo ---------------------------------------------------------------
echo   8. OFFLINE: xuat file ke hoach                ^(--offline^)
echo   9. ^(May CO mang^) fetch tu file ke hoach       ^(fetch^)
echo ---------------------------------------------------------------
echo  10. Cai rdpwrap.ini vao thu muc RDP Wrapper    ^(install --ini^)
echo  11. Chep file da tai vao System32 ^(CAN THAN^)   ^(install --system^)
echo ---------------------------------------------------------------
echo  14. DUNG THU VIEN offline ^(tai nhieu build vao data\^)
echo  15. TAI tu thu vien offline ^(download --data data^)
echo ---------------------------------------------------------------
echo  12. CHAY LENH THU CONG ^(tu nhap tham so^)
echo  13. Mo thu muc ket qua ^(downloads^)
echo   0. Thoat
echo ===============================================================
set "sel="
set /p "sel=Chon so roi Enter: "

if "%sel%"=="1"  ( "%EXE%" os & goto done )
if "%sel%"=="2"  ( "%EXE%" download --dry-run & goto done )
if "%sel%"=="3"  ( "%EXE%" download & goto done )
if "%sel%"=="4"  ( "%EXE%" download --rdpwrap-ini & goto done )
if "%sel%"=="5"  ( "%EXE%" download --only-missing & goto done )
if "%sel%"=="6"  goto build
if "%sel%"=="7"  ( "%EXE%" rdpwrap -o "%~dp0rdpwrap.ini" & goto done )
if "%sel%"=="8"  ( "%EXE%" download --offline --rdpwrap-ini & goto done )
if "%sel%"=="9"  goto fetch
if "%sel%"=="10" goto instini
if "%sel%"=="11" goto instsys
if "%sel%"=="14" goto lib
if "%sel%"=="15" goto uselib
if "%sel%"=="12" goto manual
if "%sel%"=="13" goto openx
if "%sel%"=="0"  goto end
echo Lua chon khong hop le.
goto done

:openx
if exist "%~dp0downloads" (
    start "" "%~dp0downloads"
) else (
    echo Chua co thu muc downloads. Hay tai truoc ^(muc 3/4^).
)
goto done

:build
set "b="
set /p "b=Nhap build (vd 19045.3803 hoac 22631.4460): "
if "!b!"=="" ( echo Bo trong, huy. & goto done )
set "wow="
set /p "wow=Tai them ban 32-bit SysWOW64? (y/N): "
if /i "!wow!"=="y" ( "%EXE%" download --build !b! --wow64 ) else ( "%EXE%" download --build !b! )
goto done

:fetch
set "pf=winbin-dl-plan.txt"
set /p "pf=Duong dan file ke hoach [winbin-dl-plan.txt]: "
if "!pf!"=="" set "pf=winbin-dl-plan.txt"
"%EXE%" fetch "!pf!"
goto done

:instini
set "ini=%~dp0downloads\rdpwrap.ini"
if not exist "!ini!" set "ini=%~dp0rdpwrap.ini"
echo Se chep: !ini!
if not exist "!ini!" ( echo [LOI] Chua co rdpwrap.ini. Chay muc 4 hoac 7 truoc. & goto done )
set "rs="
set /p "rs=Khoi dong lai dich vu Remote Desktop sau khi chep? (y/N): "
if /i "!rs!"=="y" ( "%EXE%" install --ini "!ini!" --restart ) else ( "%EXE%" install --ini "!ini!" )
goto done

:instsys
echo.
echo *** CANH BAO ***
echo  Muc nay chep cac file da tai vao C:\Windows\System32 (va SysWOW64, drivers).
echo  No LUON sao luu file cu (*.bak-...) truoc khi ghi de, va KHONG ep ghi de file
echo  do TrustedInstaller bao ve. Chi lam tren may cua chinh ban.
echo.
set "ok="
set /p "ok=Go chinh xac YES de tiep tuc: "
if /i not "!ok!"=="YES" ( echo Da huy. & goto done )
echo Chay thu (dry-run) truoc:
"%EXE%" install --system --from "%~dp0downloads" --dry-run
echo.
set "ok2="
set /p "ok2=Thuc hien chep that? Go YES: "
if /i not "!ok2!"=="YES" ( echo Da huy. & goto done )
"%EXE%" install --system --from "%~dp0downloads"
goto done

:lib
echo.
echo Dung thu vien offline vao thu muc data\ (tai tu msdl cho nhieu build).
set "lb="
set /p "lb=Nhap danh sach build, cach nhau dau phay (de trong = TAT CA Win10/11): "
if "!lb!"=="" ( "%EXE%" library -j 16 ) else ( "%EXE%" library --builds !lb! -j 16 )
goto done

:uselib
if not exist "%~dp0data\library.tsv" ( echo [LOI] Chua co thu vien. Chay muc 14 truoc. & goto done )
"%EXE%" download --data "%~dp0data"
goto done

:manual
echo.
echo Nhap tham so cho winbin-dl (khong can go "winbin-dl").
echo Vi du:  download --build 19045.3803 -j 16
echo         list termsrv.dll --build 22631.4460
echo         rdpwrap "C:\Windows\System32\termsrv.dll" -o rdpwrap.ini
echo Go "help" de xem tro giup, de trong de huy.
echo.
set "args="
set /p "args=winbin-dl "
if "!args!"=="" ( echo Da huy. & goto done )
if /i "!args!"=="help" ( "%EXE%" --help & goto done )
"%EXE%" !args!
goto done

:done
echo.
echo ---------------------------------------------------------------
pause
goto menu

:end
endlocal
exit /b 0
