@echo off
chcp 65001 >nul
setlocal EnableDelayedExpansion
title ATSis Ag Tarama Sistemi - Baslatici

:: Calisma dizinini betigin bulundugu klasore sabitle (Win32 Unicode API uzerinden)
pushd "%~dp0"

set "REL_EXE=.\bin\x64\Debug\net8.0-windows\ATSisNetworkScanningSystem.exe"

:: Uygulama zaten calisiyorsa derleme dosya kilidi hatasi vermemek icin kontrol et
tasklist /FI "IMAGENAME eq ATSisNetworkScanningSystem.exe" 2>nul | find /I "ATSisNetworkScanningSystem.exe" >nul
if !errorlevel! equ 0 (
    echo [BILGI] ATSis Ag Tarama Sistemi zaten acik durumda.
    popd
    exit /b 0
)

where dotnet >nul 2>&1
if !errorlevel! neq 0 (
    if exist "%REL_EXE%" goto :LAUNCH_APP
    echo [HATA] .NET 8 SDK bulunamadi. Lutfen .NET 8 SDK ^(x64^) yukleyin.
    pause
    popd
    exit /b 1
)

echo [1/2] Proje derleniyor...
dotnet build "ATSisNetworkScanningSystem.sln" -c Debug --nologo -v q
if !errorlevel! neq 0 (
    echo.
    echo [HATA] Derleme basarisiz oldu! Yukaridaki hata mesajlarini kontrol edin.
    pause
    popd
    exit /b 1
)

:LAUNCH_APP
if not exist "%REL_EXE%" (
    echo [HATA] Cikti dosyasi bulunamadi: "%REL_EXE%"
    pause
    popd
    exit /b 1
)

echo [2/2] ATSis Ag Tarama Sistemi baslatiliyor...

:: Zaten Yonetici ise dogrudan baslat; degilse goreceli yol ile UAC iste, reddedilirse L3 modda baslat
net session >nul 2>&1
if !errorlevel! equ 0 (
    start "" "%REL_EXE%"
) else (
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%REL_EXE%' -Verb RunAs" >nul 2>&1
    if !errorlevel! neq 0 (
        echo [UYARI] Yonetici yetkisi verilmedi; Layer 3 korumali modda aciliyor...
        start "" "%REL_EXE%"
    )
)

popd
exit /b 0
