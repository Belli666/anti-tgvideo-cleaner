<#
.SYNOPSIS
    Android Polymorphic Dropper & Hidden-VNC RAT Detector / Cleaner (ADB)
.DESCRIPTION
    Defensive incident-response utility for detecting and completely removing
    the 2-stage Telegram APK trojan family (Stage 1 dropper com.sftunsibx.bswz
    + polymorphic Stage 2 hidden-VNC/SMS RAT with randomized package names).

    Safe by default: always performs a full forensic scan first and asks for
    explicit confirmation before modifying or uninstalling anything.
.PARAMETER ScanOnly
    Run strictly in read-only audit mode (never modifies or deletes anything).
.PARAMETER DeviceSerial
    Optional ADB device serial if multiple Android devices are connected.
.EXAMPLE
    .\TrojanCleaner.ps1 -ScanOnly
    .\TrojanCleaner.ps1
#>
[CmdletBinding()]
param(
    [switch]$ScanOnly,
    [string]$DeviceSerial = ""
)

$ErrorActionPreference = "Continue"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$LogDir    = Join-Path $ScriptDir "logs"
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
$Timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$LogFile   = Join-Path $LogDir "report_$Timestamp.txt"

function Write-Log {
    param([string]$Text, [ConsoleColor]$Color = "White")
    Write-Host $Text -ForegroundColor $Color
    Add-Content -Path $LogFile -Value $Text -Encoding UTF8
}

function Find-Or-Install-Adb {
    $candidates = @(
        (Join-Path $ScriptDir "platform-tools\adb.exe"),
        (Join-Path $env:LOCALAPPDATA "Android\Sdk\platform-tools\adb.exe"),
        "C:\platform-tools\adb.exe",
        "C:\adb\adb.exe"
    )
    $inPath = Get-Command adb -ErrorAction SilentlyContinue
    if ($inPath) { return $inPath.Source }
    foreach ($c in $candidates) {
        if (Test-Path -LiteralPath $c) { return $c }
    }

    Write-Log "[!] adb.exe не найден на ПК." Yellow
    $ans = Read-Host "Скачать официальный Google Android Platform Tools (ADB) в папку скрипта? (Y/N)"
    if ($ans -notmatch '^[YyДд]') {
        Write-Log "Отменено. Скачайте platform-tools с developer.android.com и положите рядом со скриптом." Red
        exit 1
    }
    $zipPath = Join-Path $ScriptDir "platform-tools.zip"
    Write-Log "[*] Скачивание официального platform-tools-latest-windows.zip от Google..." Cyan
    Invoke-WebRequest -Uri "https://dl.google.com/android/repository/platform-tools-latest-windows.zip" -OutFile $zipPath
    Expand-Archive -Path $zipPath -DestinationPath $ScriptDir -Force
    Remove-Item -LiteralPath $zipPath -Force
    $adbExe = Join-Path $ScriptDir "platform-tools\adb.exe"
    if (-not (Test-Path -LiteralPath $adbExe)) {
        Write-Log "[!] Не удалось распаковать adb.exe." Red
        exit 1
    }
    return $adbExe
}

function Invoke-Adb {
    param([string[]]$Arguments)
    if ($script:SelectedSerial) {
        & $script:AdbPath -s $script:SelectedSerial @Arguments 2>&1
    } else {
        & $script:AdbPath @Arguments 2>&1
    }
}

# ==============================================================================
# KNOWN SIGNATURES FOR STAGE 1 (DROPPER) AND STAGE 2 (POLYMORPHIC RAT/VNC)
# ==============================================================================
$Stage1Packages = @(
    "com.sftunsibx.bswz"
)

$Stage1Signatures = @(
    "com\.sync\.media\.hub\.MIUI_WAKE",
    "com\.sftunsibx\.bswz",
    "ladonujugx\.bin",
    "android\.net\.VpnService.*Mink",
    "MediaSync"
)

$Stage2InvariantSignatures = @(
    "8ddb5115",
    "\.vnc_provider",
    "\.qpfnrapt",
    "\.permission\.INTERNAL_WAKEUP",
    "CraneService",
    "VideoCaptureFgs",
    "KeepAliveAudioService",
    "WakeScreenActivity",
    "VideoProjectionActivity",
    "a\.vmoussfy\.viqv",
    "a\.kbrkatzf\.hxwe",
    "a\.zefvuqec\.jaym",
    "a\.qbigeetm\.nqzp",
    "a\.nrmkbrwg\.vovj",
    "ACTION_SEND_TO_SERVER",
    "com\.pihuci\.dubade",
    "DujafuwevaquApp",
    "XaqoqabuwuteFactory",
    "ZicucikeyukiwuService",
    "SumonodebicivatuReceiver",
    "MelezuhamuziActivity",
    "DayigibiqaActivity",
    "ZazimimetijebaService",
    "JamamaxoviveweteService",
    "GudifosuyeService",
    "com\.example\.metamask",
    "com\.yourcompany\.core\.jni"
)

$NativeLibSignatures = @(
    "libreality_transport\.so",
    "liblibsvdlzb\.so",
    "libldslfxi\.so"
)

$TrustedInstallers = @(
    "com.android.vending",
    "com.xiaomi.discover",
    "com.sec.android.app.samsungapps",
    "com.huawei.appmarket",
    "com.heytap.market",
    "com.bbk.appstore",
    "android"
)

$TrustedSystemPrefixes = @(
    "com.android.", "android.", "com.google.android.", "com.miui.", "com.xiaomi.",
    "com.samsung.", "com.sec.", "com.qualcomm.", "com.mediatek.", "com.huawei.",
    "com.coloros.", "com.oplus.", "com.vivo.", "com.oneplus.", "com.motorola."
)

# ==============================================================================
# MAIN BANNER & CONNECTION
# ==============================================================================
Write-Log "=====================================================================" Cyan
Write-Log "  ANDROID TROJAN DEFENDER & CLEANER (Stage 1 Dropper + Stage 2 RAT)  " Cyan
Write-Log "  Лог проверки: $LogFile" DarkGray
Write-Log "=====================================================================" Cyan
if ($ScanOnly) {
    Write-Log "[РЕЖИМ] ТОЛЬКО СКАНИРОВАНИЕ (-ScanOnly): никаких изменений на телефоне." Green
}

$script:AdbPath = Find-Or-Install-Adb
Write-Log "[*] Используется ADB: $($script:AdbPath)" DarkGray

& $script:AdbPath start-server | Out-Null
$rawDevices = & $script:AdbPath devices -l | Where-Object { $_ -and $_ -notmatch '^List of devices' -and $_ -notmatch '^\*' }

if (-not $rawDevices) {
    Write-Log "`n[!] Android-устройство не обнаружено по USB." Red
    Write-Log "    1. Включите на телефоне АВИАРЕЖИМ (чтобы отрезать связь с сервером вируса)." Yellow
    Write-Log "    2. Включите 'Отладка по USB' в меню 'Для разработчиков'." Yellow
    Write-Log "    3. Подключите кабель в режиме 'Только зарядка / Без передачи данных'." Yellow
    Write-Log "    4. Подтвердите на экране телефона 'Разрешить отладку по USB' и перезапустите скрипт." Yellow
    exit 1
}

$authorized = @()
foreach ($d in $rawDevices) {
    Write-Log "  Найдено устройство: $d" Gray
    if ($d -match '^(\S+)\s+unauthorized') {
        Write-Log "  [!] Устройство $($Matches[1]) в статусе UNAUTHORIZED — разблокируйте экран и нажмите 'Разрешить отладку по USB'!" Yellow
    } elseif ($d -match '^(\S+)\s+device\b') {
        $authorized += $Matches[1]
    }
}

if ($authorized.Count -eq 0) {
    Write-Log "[!] Нет авторизованных ADB-устройств. Подтвердите запрос на экране телефона и запустите снова." Red
    exit 1
}

if ($DeviceSerial) {
    $script:SelectedSerial = $DeviceSerial
} else {
    $script:SelectedSerial = $authorized[0]
}

$model    = (Invoke-Adb @("shell", "getprop", "ro.product.model") | Out-String).Trim()
$brand    = (Invoke-Adb @("shell", "getprop", "ro.product.brand") | Out-String).Trim()
$androidV = (Invoke-Adb @("shell", "getprop", "ro.build.version.release") | Out-String).Trim()
$patch    = (Invoke-Adb @("shell", "getprop", "ro.build.version.security_patch") | Out-String).Trim()
$airplane = (Invoke-Adb @("shell", "settings", "get", "global", "airplane_mode_on") | Out-String).Trim()

Write-Log "`n[+] Подключено: $brand $model (Serial: $($script:SelectedSerial), Android $androidV, патч $patch)" Green
if ($airplane -ne "1") {
    Write-Log "[!] ВНИМАНИЕ: АВИАРЕЖИМ ВЫКЛЮЧЕН! Рекомендуется включить Авиарежим прямо сейчас, чтобы заблокировать связь вируса с C2!" Red
} else {
    Write-Log "[+] Авиарежим включён — сеть изолирована." Green
}

# ==============================================================================
# PHASE 1: ENUMERATE USERS, PACKAGES, RUNNING PROCESSES & SYSTEM HOOKS
# ==============================================================================
Write-Log "`n[*] Этап 1/4: Сбор данных об установленных пакетах, процессах и правах..." Cyan

# Users (including Xiaomi XSpace 999, Work Profile 10, etc.)
$userLines = Invoke-Adb @("shell", "pm", "list", "users")
$userIds = @()
foreach ($ul in $userLines) {
    if ($ul -match 'UserInfo\{(\d+):([^:]+):') {
        $userIds += $Matches[1]
        Write-Log "  Профиль Android: User $($Matches[1]) ($($Matches[2]))" DarkGray
    }
}
if ($userIds.Count -eq 0) { $userIds = @("0") }

# 3rd-party packages across all users
$thirdPartyMap = @{}
foreach ($uid in $userIds) {
    $plines = Invoke-Adb @("shell", "pm", "list", "packages", "--user", $uid, "-3", "-f", "-i")
    foreach ($pl in $plines) {
        if ($pl -match '^package:(.+?)=([^\s]+)\s+installer=(.*)$') {
            $apkPath = $Matches[1].Trim()
            $pkg     = $Matches[2].Trim()
            $inst    = $Matches[3].Trim()
            if (-not $thirdPartyMap.ContainsKey($pkg)) {
                $thirdPartyMap[$pkg] = [PSCustomObject]@{
                    Package   = $pkg
                    ApkPath   = $apkPath
                    Installer = $inst
                    Users     = @($uid)
                }
            } elseif ($thirdPartyMap[$pkg].Users -notcontains $uid) {
                $thirdPartyMap[$pkg].Users += $uid
            }
        }
    }
}
Write-Log "  Всего сторонних приложений (по всем профилям): $($thirdPartyMap.Count)" DarkGray

# Full dumpsys package (parsed locally — zero Android shell quoting issues)
Write-Log "  Сканирование манифестов, служб, провайдеров и нативных библиотек..." DarkGray
$pkgDump   = Invoke-Adb @("shell", "dumpsys", "package")
$psDump    = Invoke-Adb @("shell", "ps", "-A")
$accDump   = Invoke-Adb @("shell", "dumpsys", "accessibility")
$dpmDump   = Invoke-Adb @("shell", "dumpsys", "device_policy")
$accEnabled = (Invoke-Adb @("shell", "settings", "get", "secure", "accessibility_enabled") | Out-String).Trim()
$accList    = (Invoke-Adb @("shell", "settings", "get", "secure", "enabled_accessibility_services") | Out-String).Trim()
$smsDefault = (Invoke-Adb @("shell", "cmd", "role", "get-role-holders", "android.app.role.SMS") | Out-String).Trim()
$vpnAlways  = (Invoke-Adb @("shell", "settings", "get", "secure", "always_on_vpn_app") | Out-String).Trim()
$reqInst    = Invoke-Adb @("shell", "cmd", "appops", "query-op", "--user", "0", "REQUEST_INSTALL_PACKAGES", "allow")
$projMedia  = Invoke-Adb @("shell", "cmd", "appops", "query-op", "--user", "0", "PROJECT_MEDIA", "allow")
$overlayOp  = Invoke-Adb @("shell", "cmd", "appops", "query-op", "--user", "0", "SYSTEM_ALERT_WINDOW", "allow")

# Parse active Device Admins (ComponentInfo: pkg/cls)
$activeAdmins = @{} # pkg -> list of component strings
$inAdmins = $false
$adminUser = "0"
foreach ($line in $dpmDump) {
    if ($line -match 'Enabled Device Admins \(User (\d+)') {
        $inAdmins = $true
        $adminUser = $Matches[1]
        continue
    }
    if ($inAdmins -and $line -match '^\s*mPasswordOwner=') {
        $inAdmins = $false
        continue
    }
    if ($inAdmins -and $line -match '([a-zA-Z0-9_.]+/[a-zA-Z0-9_.$]+)') {
        $comp = $Matches[1]
        $apkg = ($comp -split '/')[0]
        if (-not $activeAdmins.ContainsKey($apkg)) { $activeAdmins[$apkg] = @() }
        $activeAdmins[$apkg] += "$adminUser|$comp"
    }
}

# Parse active Accessibility Services
$activeAccPkgs = @{}
if ($accList -and $accList -ne "null") {
    foreach ($svc in ($accList -split ':')) {
        $svc = $svc.Trim()
        if ($svc -match '^([^/]+)/') {
            $apkg = $Matches[1]
            if (-not $activeAccPkgs.ContainsKey($apkg)) { $activeAccPkgs[$apkg] = @() }
            $activeAccPkgs[$apkg] += $svc
        }
    }
}

# ==============================================================================
# PHASE 2: DEEP SIGNATURE & HEURISTIC CLASSIFICATION
# ==============================================================================
Write-Log "`n[*] Этап 2/4: Поиск совпадений с сигнатурами Stage 1, Stage 2 и поведенческий анализ..." Cyan

$s1Regex  = ($Stage1Signatures -join '|')
$s2Regex  = ($Stage2InvariantSignatures -join '|')
$libRegex = ($NativeLibSignatures -join '|')

# Map package -> findings
$confirmedMalware = @{}   # pkg -> List[string] reasons
$suspiciousApps   = @{}   # pkg -> List[string] reasons

function Add-Finding {
    param([hashtable]$Map, [string]$Pkg, [string]$Reason)
    if (-not $Map.ContainsKey($Pkg)) { $Map[$Pkg] = New-Object System.Collections.Generic.List[string] }
    if (-not $Map[$Pkg].Contains($Reason)) { $Map[$Pkg].Add($Reason) }
}

# 2.1 Check known Stage 1 package names
foreach ($p in $Stage1Packages) {
    if ($thirdPartyMap.ContainsKey($p)) {
        Add-Finding $confirmedMalware $p "Известное имя пакета Stage 1 дроппера ($p)"
    }
}

# 2.2 Scan dumpsys package block-by-block (associates every signature hit with the EXACT randomized package!)
$currentPkg = $null
$pkgPerms   = @{}
$pkgMeta    = @{} # pkg -> hashtable of flags

foreach ($line in $pkgDump) {
    if ($line -match '^\s*Package \[([^\]]+)\]') {
        $currentPkg = $Matches[1].Trim()
        if (-not $pkgPerms.ContainsKey($currentPkg)) {
            $pkgPerms[$currentPkg] = New-Object System.Collections.Generic.HashSet[string]
            $pkgMeta[$currentPkg]  = @{ HasSms = $false; HasAcc = $false; HasAdmin = $false; HasVpn = $false; HasInstall = $false; HasOverlay = $false; HasLeanback = $false; HasLauncher = $false; FirstInstall = ""; LastUpdate = "" }
        }
        continue
    }
    if (-not $currentPkg) { continue }

    if ($line -match 'firstInstallTime=(.+)$') { $pkgMeta[$currentPkg].FirstInstall = $Matches[1].Trim() }
    if ($line -match 'lastUpdateTime=(.+)$')   { $pkgMeta[$currentPkg].LastUpdate   = $Matches[1].Trim() }

    # Exact Stage 1 / Stage 2 signature hits inside this package block!
    if ($thirdPartyMap.ContainsKey($currentPkg)) {
        if ($line -match $s1Regex) {
            Add-Finding $confirmedMalware $currentPkg "Сигнатура Stage 1 дроппера в манифесте: $($Matches[0])"
        }
        if ($line -match $s2Regex) {
            Add-Finding $confirmedMalware $currentPkg "Сигнатура Stage 2 RAT/VNC в манифесте: $($Matches[0])"
        }
    }

    if ($line -match 'android\.permission\.(READ_SMS|RECEIVE_SMS|SEND_SMS)') { $pkgMeta[$currentPkg].HasSms = $true }
    if ($line -match 'BIND_ACCESSIBILITY_SERVICE|AccessibilityService')      { $pkgMeta[$currentPkg].HasAcc = $true }
    if ($line -match 'BIND_DEVICE_ADMIN|DEVICE_ADMIN_ENABLED')               { $pkgMeta[$currentPkg].HasAdmin = $true }
    if ($line -match 'BIND_VPN_SERVICE|VpnService')                          { $pkgMeta[$currentPkg].HasVpn = $true }
    if ($line -match 'REQUEST_INSTALL_PACKAGES')                             { $pkgMeta[$currentPkg].HasInstall = $true }
    if ($line -match 'SYSTEM_ALERT_WINDOW')                                  { $pkgMeta[$currentPkg].HasOverlay = $true }
    if ($line -match 'LEANBACK_LAUNCHER')                                    { $pkgMeta[$currentPkg].HasLeanback = $true }
    if ($line -match 'android\.intent\.category\.LAUNCHER')                  { $pkgMeta[$currentPkg].HasLauncher = $true }
}

# 2.3 Check native libraries inside /data/app for every 3rd-party package (catches Stage 2 even if manifest strings change!)
foreach ($pkg in $thirdPartyMap.Keys) {
    $apkDir = Split-Path -Parent $thirdPartyMap[$pkg].ApkPath
    if ($apkDir -and $apkDir.StartsWith("/data/app/")) {
        $libs = Invoke-Adb @("shell", "ls", "$apkDir/lib/arm64", "$apkDir/lib/arm", "$apkDir/lib/arm64-v8a", "$apkDir/lib/armeabi-v7a")
        foreach ($ll in $libs) {
            if ($ll -match $libRegex) {
                Add-Finding $confirmedMalware $pkg "Обнаружена вредоносная нативная библиотека Stage 2: $($Matches[0])"
            }
        }
    }
}

# 2.4 Check running processes for Stage 1 / Stage 2 indicators
$procMatches = $psDump | Select-String -Pattern 'sftunsibx|pihuci|8ddb5115|vnc_Svc|core_Svc|net_Svc|fcm_Svc|CraneService|KeepAliveAudio|MediaSync'
if ($procMatches) {
    foreach ($pm in $procMatches) {
        Write-Log "  [!!!] АКТИВНЫЙ ВРЕДОНОСНЫЙ ПРОЦЕСС: $($pm.Line)" Red
        if ($pm.Line -match '\s([a-zA-Z0-9_]+\.[a-zA-Z0-9_.]+)(?::|\s|$)') {
            $ppkg = $Matches[1]
            if ($thirdPartyMap.ContainsKey($ppkg)) {
                Add-Finding $confirmedMalware $ppkg "Активный вредоносный процесс: $($pm.Line.Trim())"
            }
        }
    }
}

# 2.5 Check if any 3rd-party package was installed BY a confirmed Stage 1 package!
foreach ($pkg in $thirdPartyMap.Keys) {
    $inst = $thirdPartyMap[$pkg].Installer
    if ($Stage1Packages -contains $inst -or $confirmedMalware.ContainsKey($inst)) {
        Add-Finding $confirmedMalware $pkg "Установлен непосредственно дроппером ($inst)!"
    }
}

# 2.6 Heuristic detection for mutated / unknown future variants of this RAT family
foreach ($pkg in $thirdPartyMap.Keys) {
    if ($confirmedMalware.ContainsKey($pkg)) { continue }
    $info = $thirdPartyMap[$pkg]
    $isSideloaded = ($TrustedInstallers -notcontains $info.Installer)
    $meta = $pkgMeta[$pkg]
    if (-not $meta) { continue }

    $score = 0
    $reasons = @()

    if ($isSideloaded) { $score += 1; $reasons += "Установлен вне Google Play (installer=$($info.Installer))" }
    if ($activeAccPkgs.ContainsKey($pkg)) { $score += 3; $reasons += "АКТИВЕН в Специальных возможностях (Accessibility)" }
    if ($activeAdmins.ContainsKey($pkg))  { $score += 3; $reasons += "АКТИВЕН как Администратор устройства (Device Admin)" }
    if ($projMedia -contains $pkg)        { $score += 3; $reasons += "Разрешена запись экрана (PROJECT_MEDIA)" }
    if ($smsDefault -match [regex]::Escape($pkg)) { $score += 3; $reasons += "Установлен как SMS-приложение по умолчанию" }
    if ($meta.HasAcc -and $meta.HasSms)   { $score += 3; $reasons += "Опасная связка прав: Accessibility + SMS" }
    if ($meta.HasAdmin -and $meta.HasAcc) { $score += 2; $reasons += "Опасная связка прав: Device Admin + Accessibility" }
    if ($meta.HasLeanback -and -not $meta.HasLauncher -and $isSideloaded) {
        $score += 3; $reasons += "Скрытая иконка (только LEANBACK_LAUNCHER, вне Play Store)"
    }
    if ($pkg -match '^com\.[a-z]{5,10}\.[a-z]{4,8}$' -and $isSideloaded -and ($meta.HasSms -or $meta.HasAcc -or $meta.HasInstall)) {
        $score += 2; $reasons += "Похоже на случайное сгенерированное имя пакета ($pkg)"
    }

    if ($score -ge 5) {
        foreach ($r in $reasons) { Add-Finding $suspiciousApps $pkg $r }
    }
}

# 2.7 Scan /sdcard for leftover malicious / suspicious APK files
Write-Log "  Поиск остаточных .apk файлов в Download и папках Telegram..." DarkGray
$foundApks = @()
$apkSearchDirs = @(
    "/sdcard/Download/",
    "/sdcard/Download/Telegram/",
    "/sdcard/Telegram/",
    "/sdcard/Android/data/org.telegram.messenger/files/Telegram/"
)
foreach ($dir in $apkSearchDirs) {
    $res = Invoke-Adb @("shell", "find", $dir, "-maxdepth", "4", "-iname", "*.apk")
    foreach ($f in $res) {
        $f = $f.Trim()
        if ($f -and $f -notmatch 'No such file|Permission denied' -and $f -match '\.apk$') {
            $foundApks += $f
        }
    }
}
$foundApks = $foundApks | Select-Object -Unique

# 2.8 Historical trace check in dumpsys package (was this trojan recently installed/uninstalled?)
$historyHits = $pkgDump | Select-String -Pattern 'com\.sftunsibx\.bswz|Uninstall pkg:|Session .*com\.sftunsibx' | Select-Object -Last 15

# ==============================================================================
# REPORT SUMMARY
# ==============================================================================
Write-Log "`n=====================================================================" Cyan
Write-Log "                     РЕЗУЛЬТАТЫ ПРОВЕРКИ ТЕЛЕФОНА                    " Cyan
Write-Log "=====================================================================" Cyan

Write-Log "`n[Системные хуки]:" White
Write-Log "  Accessibility включён : $accEnabled" $(if ($accEnabled -eq "1") { "Yellow" } else { "Green" })
Write-Log "  Активные Accessibility: $(if ($accList) { $accList } else { '(пусто)' })" $(if ($accList) { "Yellow" } else { "Green" })
Write-Log "  Активные Device Admins: $(if ($activeAdmins.Count -gt 0) { ($activeAdmins.Keys -join ', ') } else { '(пусто)' })" $(if ($activeAdmins.Count -gt 0) { "Yellow" } else { "Green" })
Write-Log "  SMS по умолчанию      : $(if ($smsDefault) { $smsDefault } else { '(не задано)' })" Gray
Write-Log "  Always-on VPN         : $(if ($vpnAlways -and $vpnAlways -ne 'null') { $vpnAlways } else { '(нет)' })" Gray

if ($confirmedMalware.Count -gt 0) {
    Write-Log "`n[!!!] ОБНАРУЖЕН ПОДТВЕРЖДЁННЫЙ ВИРУС ($($confirmedMalware.Count)):" Red
    foreach ($pkg in $confirmedMalware.Keys) {
        $uStr = ($thirdPartyMap[$pkg].Users -join ", ")
        Write-Log "  >>> ПАКЕТ: $pkg (Профили: $uStr | Installer: $($thirdPartyMap[$pkg].Installer))" Red
        foreach ($r in $confirmedMalware[$pkg]) {
            Write-Log "      - $r" Yellow
        }
    }
} else {
    Write-Log "`n[+] Подтверждённых пакетов Stage 1 / Stage 2 НЕ обнаружено." Green
}

if ($suspiciousApps.Count -gt 0) {
    Write-Log "`n[!] ПОДОЗРИТЕЛЬНЫЕ ПРИЛОЖЕНИЯ ПО ЭВРИСТИКЕ ($($suspiciousApps.Count)):" Yellow
    foreach ($pkg in $suspiciousApps.Keys) {
        Write-Log "  >>> ПАКЕТ: $pkg (Installer: $($thirdPartyMap[$pkg].Installer))" Yellow
        foreach ($r in $suspiciousApps[$pkg]) {
            Write-Log "      - $r" Gray
        }
    }
}

if ($foundApks.Count -gt 0) {
    Write-Log "`n[!] Найдены .apk файлы в памяти телефона (Download / Telegram):" Yellow
    foreach ($a in $foundApks) { Write-Log "      - $a" Yellow }
} else {
    Write-Log "`n[+] Остаточных .apk файлов в Download / Telegram не найдено." Green
}

$riskyInstallers = $reqInst | Where-Object { $_ -match 'telegram|whatsapp|viber|chrome|browser|estrongs' }
if ($riskyInstallers) {
    Write-Log "`n[!] Разрешена 'Установка неизвестных приложений' для мессенджеров/браузеров:" Yellow
    foreach ($ri in $riskyInstallers) { Write-Log "      - $ri" Yellow }
}

if ($historyHits) {
    Write-Log "`n[*] Последние следы установок/удалений в журнале системы:" DarkGray
    foreach ($h in $historyHits) { Write-Log "      $($h.Line.Trim())" DarkGray }
}

if ($ScanOnly) {
    Write-Log "`n[*] Готово (режим -ScanOnly). Полный отчёт сохранён в: $LogFile" Green
    exit 0
}

# ==============================================================================
# PHASE 3: SURGICAL MULTI-LAYER ERADICATION (ONLY WITH USER CONFIRMATION)
# ==============================================================================
$targets = @($confirmedMalware.Keys)

if ($suspiciousApps.Count -gt 0) {
    Write-Log "`nОбнаружены подозрительные приложения по эвристике." Yellow
    foreach ($sp in $suspiciousApps.Keys) {
        $ans = Read-Host "Добавить '$sp' в список на удаление? (Y/N)"
        if ($ans -match '^[YyДд]') { $targets += $sp }
    }
}

function Remove-MalwarePackageDeep {
    param([string]$Pkg)

    Write-Log "`n---------------------------------------------------------------------" Red
    Write-Log "[*] ГЛУБОКАЯ ЛИКВИДАЦИЯ ПАКЕТА: $Pkg" Red
    Write-Log "---------------------------------------------------------------------" Red

    # Step 1: Strip Accessibility Service FIRST (kills anti-uninstall auto-clicks & overlays!)
    if ($activeAccPkgs.ContainsKey($Pkg)) {
        Write-Log "  [1/6] Отключение Accessibility Service вируса..." Cyan
        $curr = (Invoke-Adb @("shell", "settings", "get", "secure", "enabled_accessibility_services") | Out-String).Trim()
        if ($curr -and $curr -ne "null") {
            $kept = ($curr -split ':') | Where-Object { $_ -and ($_ -notlike "$Pkg/*") }
            if ($kept.Count -gt 0) {
                $newVal = ($kept -join ':')
                Invoke-Adb @("shell", "settings", "put", "secure", "enabled_accessibility_services", $newVal) | Out-Null
            } else {
                Invoke-Adb @("shell", "settings", "put", "secure", "enabled_accessibility_services", "null") | Out-Null
                Invoke-Adb @("shell", "settings", "put", "secure", "accessibility_enabled", "0") | Out-Null
            }
            Write-Log "        [+] Accessibility Service отключён." Green
        }
    }

    # Step 2: Revoke dangerous AppOps (Overlay, Screen Capture, SMS, Install, Background, WakeLock)
    Write-Log "  [2/6] Отзыв опасных AppOps (Overlay, MediaProjection, SMS, Install, Background)..." Cyan
    $opsToKill = @(
        "SYSTEM_ALERT_WINDOW",
        "PROJECT_MEDIA",
        "REQUEST_INSTALL_PACKAGES",
        "READ_SMS",
        "SEND_SMS",
        "RECEIVE_SMS",
        "WRITE_SMS",
        "RUN_IN_BACKGROUND",
        "RUN_ANY_IN_BACKGROUND",
        "WAKE_LOCK",
        "WRITE_SETTINGS"
    )
    foreach ($uid in $userIds) {
        foreach ($op in $opsToKill) {
            Invoke-Adb @("shell", "cmd", "appops", "set", "--user", $uid, $Pkg, $op, "ignore") | Out-Null
        }
    }

    # Step 3: Remove from Battery Optimization whitelist & Freeze/Disable before uninstall
    Write-Log "  [3/6] Заморозка служб, ресиверов, SyncAdapter и остановка процессов..." Cyan
    Invoke-Adb @("shell", "dumpsys", "deviceidle", "whitelist", "-$Pkg") | Out-Null
    foreach ($uid in $userIds) {
        Invoke-Adb @("shell", "am", "force-stop", "--user", $uid, $Pkg) | Out-Null
        Invoke-Adb @("shell", "pm", "disable-user", "--user", $uid, $Pkg) | Out-Null
    }
    Invoke-Adb @("shell", "am", "force-stop", $Pkg) | Out-Null

    # Step 4: Restore Default SMS app if hijacked
    if ($smsDefault -match [regex]::Escape($Pkg)) {
        Write-Log "  [4/6] Восстановление стандартного SMS-приложения..." Cyan
        $defaultSmsCandidates = @("com.google.android.apps.messaging", "com.android.mms", "com.samsung.android.messaging")
        foreach ($cand in $defaultSmsCandidates) {
            $exists = Invoke-Adb @("shell", "pm", "path", $cand)
            if ($exists -match '^package:') {
                Invoke-Adb @("shell", "cmd", "role", "add-role-holder", "--user", "0", "android.app.role.SMS", $cand) | Out-Null
                Invoke-Adb @("shell", "settings", "put", "secure", "sms_default_application", $cand) | Out-Null
                Write-Log "        [+] Восстановлено SMS-приложение: $cand" Green
                break
            }
        }
    }

    # Step 5: Remove Active Device Admin if present
    if ($activeAdmins.ContainsKey($Pkg)) {
        Write-Log "  [5/6] Снятие прав Администратора устройства (Device Admin)..." Cyan
        $adminRemoved = $true
        foreach ($entry in $activeAdmins[$Pkg]) {
            $parts = $entry -split '\|', 2
            $auid  = $parts[0]
            $acomp = $parts[1]
            $dpmRes = (Invoke-Adb @("shell", "dpm", "remove-active-admin", "--user", $auid, $acomp) | Out-String).Trim()
            Write-Log "        dpm remove-active-admin ($acomp): $dpmRes" DarkGray
            if ($dpmRes -match 'SecurityException|Exception|Error|not a test') {
                $adminRemoved = $false
            }
        }
        if (-not $adminRemoved) {
            Write-Log "  [!] Android не дал снять Device Admin автоматически через dpm (защита ОС)." Yellow
            Write-Log "      НО Accessibility и наложения вируса УЖЕ ОТКЛЮЧЕНЫ — он больше не сможет вам мешать!" Green
            Write-Log "      Сейчас открою на телефоне экран 'Администраторы устройства' — снимите галочку с '$Pkg' вручную." Yellow
            Invoke-Adb @("shell", "am", "start", "-a", "android.settings.SECURITY_SETTINGS") | Out-Null
            Read-Host "      Нажмите Enter здесь ПОСЛЕ того как отключите администратора устройства на телефоне"
        }
    }

    # Step 6: Clear data & Uninstall across ALL users (without -k!)
    Write-Log "  [6/6] Полная очистка данных и удаление пакета во всех профилях..." Cyan
    foreach ($uid in $userIds) {
        Invoke-Adb @("shell", "pm", "clear", "--user", $uid, $Pkg) | Out-Null
        $uOut = (Invoke-Adb @("shell", "pm", "uninstall", "--user", $uid, $Pkg) | Out-String).Trim()
        Write-Log "        pm uninstall --user $uid $Pkg => $uOut" Gray
    }
    $uGlobal = (Invoke-Adb @("shell", "pm", "uninstall", $Pkg) | Out-String).Trim()
    Write-Log "        pm uninstall $Pkg => $uGlobal" DarkGray

    # Clean residual /sdcard/Android/data/<pkg> & /sdcard/Android/media/<pkg>
    Invoke-Adb @("shell", "rm", "-rf", "/sdcard/Android/data/$Pkg", "/sdcard/Android/media/$Pkg") | Out-Null
}

if ($targets.Count -gt 0) {
    Write-Log "`nГотовы к удалению следующие пакеты: $($targets -join ', ')" Red
    $confirm = Read-Host "Подтвердить ГЛУБОКУЮ ОЧИСТКУ и удаление этих пакетов? (YES для запуска)"
    if ($confirm -eq "YES") {
        foreach ($t in $targets) {
            Remove-MalwarePackageDeep -Pkg $t
        }
    } else {
        Write-Log "[*] Удаление пакетов отменено пользователем." Yellow
    }
}

# Offer to remove leftover APK files on /sdcard
if ($foundApks.Count -gt 0) {
    Write-Log "`nНайдены .apk файлы в памяти телефона:" Yellow
    for ($i = 0; $i -lt $foundApks.Count; $i++) {
        Write-Log "  [$i] $($foundApks[$i])" Yellow
    }
    $delApk = Read-Host "Удалить ВСЕ перечисленные .apk файлы с телефона? (Y/N)"
    if ($delApk -match '^[YyДд]') {
        foreach ($af in $foundApks) {
            $escaped = $af -replace ' ', '\ '
            $rmOut = (Invoke-Adb @("shell", "rm", "-fv", $escaped) | Out-String).Trim()
            Write-Log "  Удалено: $rmOut" Green
        }
    }
}

# Offer to harden Telegram / WhatsApp unknown-sources install permission
$msgRisky = $reqInst | Where-Object { $_ -match '^org\.telegram\.messenger$|^com\.whatsapp$' }
if ($msgRisky) {
    $harden = Read-Host "`nОтозвать право 'Установка неизвестных приложений' у ($($msgRisky -join ', ')) для защиты от повторного заражения? (Y/N)"
    if ($harden -match '^[YyДд]') {
        foreach ($mp in $msgRisky) {
            Invoke-Adb @("shell", "cmd", "appops", "set", "--user", "0", $mp, "REQUEST_INSTALL_PACKAGES", "default") | Out-Null
            Write-Log "  [+] Отозвано REQUEST_INSTALL_PACKAGES у $mp" Green
        }
    }
}

# ==============================================================================
# PHASE 4: POST-CLEANUP VERIFICATION
# ==============================================================================
if ($targets.Count -gt 0) {
    Write-Log "`n[*] Этап 4/4: Контрольная проверка после очистки..." Cyan
    $stillPresent = @()
    foreach ($t in $targets) {
        $chk = Invoke-Adb @("shell", "pm", "list", "packages", "-a", "-u") | Where-Object { $_ -match ([regex]::Escape($t) + '$') }
        if ($chk) { $stillPresent += $t }
    }
    if ($stillPresent.Count -eq 0) {
        Write-Log "[+] УСПЕШНО: Все целевые вредоносные пакеты полностью удалены и отсутствуют в системе!" Green
    } else {
        Write-Log "[!] ВНИМАНИЕ: Следующие пакеты всё ещё числятся в системе: $($stillPresent -join ', ')" Red
        Write-Log "    Перезагрузите телефон в Безопасный режим (Safe Mode) или выполните Factory Reset." Red
    }
}

Write-Log "`n=====================================================================" Cyan
Write-Log "  Работа завершена. Полный отчёт сохранён: $LogFile" Green
Write-Log "  После отключения кабеля выключите 'Отладку по USB' и проверьте:" Yellow
Write-Log "    1. Telegram -> Настройки -> Устройства (завершить чужие сеансы)" Yellow
Write-Log "    2. Банковские приложения и SMS-уведомления" Yellow
Write-Log "=====================================================================" Cyan
