@echo off
chcp 65001 >nul
title Android Trojan Defender & Cleaner (ADB)
echo =====================================================================
echo   ANDROID TROJAN DEFENDER ^& CLEANER (Stage 1 Dropper + Stage 2 RAT)
echo =====================================================================
echo.
echo   Перед подключением телефона:
echo   1. Включите на телефоне АВИАРЕЖИМ.
echo   2. Включите "Отладка по USB" (Настройки -^> Для разработчиков).
echo   3. Подключите кабель в режиме "Только зарядка / Без передачи данных".
echo   4. Подтвердите "Разрешить отладку по USB" на экране телефона.
echo.
echo   [1] Только сканирование (безопасно, ничего не удаляет)
echo   [2] Полное сканирование + глубокая очистка (с подтверждением)
echo   [3] Выход
echo.
set /p choice=Выберите режим (1/2/3): 

if "%choice%"=="1" (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0TrojanCleaner.ps1" -ScanOnly
    pause
    exit /b
)
if "%choice%"=="2" (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0TrojanCleaner.ps1"
    pause
    exit /b
)
exit /b
