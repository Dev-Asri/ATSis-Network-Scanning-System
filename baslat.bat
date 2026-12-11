@echo off
chcp 65001 >nul
setlocal EnableDelayedExpansion
pushd "%~dp0"
title ATSis Ag Tarama Sistemi - Baslatici

set "APP_EXE_NAME=ATSisNetworkScanningSystem.exe"
set "REL_EXE=.\bin\x64\Release\net8.0-windows\ATSisNetworkScanningSystem.exe"

:: Acik kalan onceki ornek varsa (tasklist /FO CSV 25-karakter kesmesini onler) kapat ki derleme dosya kilidi vermesin
tasklist /FO CSV /NH /FI "IMAGENAME eq %APP_EXE_NAME%" 2>nul | find /I "%APP_EXE_NAME%" >nul
if !errorlevel! equ 0 (
    echo [BILGI] Acik olan %APP_EXE_NAME% kapatiliyor...
    taskkill /IM "%APP_EXE_NAME%" /T >nul 2>&1
    timeout /t 1 /nobreak >nul
    tasklist /FO CSV /NH /FI "IMAGENAME eq %APP_EXE_NAME%" 2>nul | find /I "%APP_EXE_NAME%" >nul
    if !errorlevel! equ 0 (
        taskkill /F /IM "%APP_EXE_NAME%" /T >nul 2>&1
        timeout /t 1 /nobreak >nul
    )
)

where dotnet >nul 2>&1
if !errorlevel! neq 0 (
    if exist "%REL_EXE%" goto :LAUNCH_APP
    echo [HATA] .NET 8 SDK bulunamadi. Lutfen .NET 8 SDK ^(x64^) yukleyin.
    pause
    popd
    exit /b 1
)

echo [1/2] Proje derleniyor ^(Release x64^)...
dotnet build "ATSisNetworkScanningSystem.csproj" -c Release -p:Platform=x64 --nologo -v q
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
