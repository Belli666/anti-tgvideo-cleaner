package io.antitgvideo.cleaner.engine;

import io.antitgvideo.cleaner.model.AppInspectionData;
import io.antitgvideo.cleaner.model.DetectionMatch;
import io.antitgvideo.cleaner.model.ScanResult;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Offline signature and behavioral detection engine for the 2-stage Telegram "Video_*.apk"
 * Android RAT campaign (Stage 1 s-sdk dropper + polymorphic Stage 2 CraneRAT / VLESS-REALITY).
 *
 * Pure Java, 100% offline, deterministic, zero network calls.
 */
public final class SignatureEngine {

    public static final String SELF_PACKAGE = "io.antitgvideo.cleaner";

    /** Stage 1 dropper X.509 signing certificate SHA-256 (s-sdk, Guangzhou) */
    public static final String STAGE1_CERT_SHA256 =
            "AD7D095D668C394C6132C3476B5456212DAB5235FF4E6B1F8FD3D0E1494EC96B";

    public static final Set<String> KNOWN_MALICIOUS_PACKAGES = new HashSet<>(Arrays.asList(
            "com.sftunsibx.bswz",
            "com.pihuci.dubade"
    ));

    public static final Set<String> STAGE2_NATIVE_LIBS = new HashSet<>(Arrays.asList(
            "libldslfxi.so",
            "liblibsvdlzb.so",
            "libreality_transport.so"
    ));

    public static final List<String> STAGE2_COMPONENT_MARKERS = Arrays.asList(
            "CraneService",
            "KeepAliveAudioService",
            "VideoCaptureFgs",
            "VideoProjectionActivity",
            "WakeScreenActivity",
            "SystemActionCallback"
    );

    public static final List<String> STAGE2_ASSET_MARKERS = Arrays.asList(
            "assets/vdnakc/",
            "krfrzcor.bin",
            "rehksmdg.tmp",
            "pubgsovm.bin"
    );

    public static final int THRESHOLD_CONFIRMED = 100;
    public static final int THRESHOLD_SUSPICIOUS = 50;

    private SignatureEngine() {
    }

    public static ScanResult evaluate(AppInspectionData app) {
        if (app == null || SELF_PACKAGE.equals(app.packageName)) {
            return new ScanResult(
                    app == null ? "" : app.packageName,
                    app == null ? "" : app.appLabel,
                    ScanResult.Verdict.SAFE,
                    0,
                    false,
                    false,
                    false,
                    false,
                    new ArrayList<>());
        }

        List<DetectionMatch> matches = new ArrayList<>();

        // 1. Known static package names (Stage 1 dropper / Stage 2 template)
        if (KNOWN_MALICIOUS_PACKAGES.contains(app.packageName)) {
            matches.add(new DetectionMatch(
                    "KNOWN_PACKAGE",
                    100,
                    "Точное совпадение известного пакета трояна (" + app.packageName + ")"));
        }

        // 2. Known Stage 1 signing certificate (s-sdk)
        for (String certHex : app.certSha256HexList) {
            String normalized = normalizeHex(certHex);
            if (STAGE1_CERT_SHA256.equals(normalized)) {
                matches.add(new DetectionMatch(
                        "STAGE1_CERT",
                        100,
                        "Сертификат подписи Stage 1 дроппера (s-sdk)"));
                break;
            }
        }

        // 3. Stage 2 native libraries (packer / C2 / VLESS-REALITY transport)
        Set<String> matchedLibs = new HashSet<>();
        for (String lib : app.nativeLibNames) {
            String lower = lib.toLowerCase(Locale.ROOT);
            for (String badLib : STAGE2_NATIVE_LIBS) {
                if (lower.equals(badLib) || lower.endsWith("/" + badLib)) {
                    matchedLibs.add(badLib);
                }
            }
        }
        for (String entry : app.apkAssetEntries) {
            String lower = entry.toLowerCase(Locale.ROOT);
            if (lower.startsWith("lib/")) {
                for (String badLib : STAGE2_NATIVE_LIBS) {
                    if (lower.endsWith("/" + badLib)) {
                        matchedLibs.add(badLib);
                    }
                }
            }
        }
        if (!matchedLibs.isEmpty()) {
            matches.add(new DetectionMatch(
                    "STAGE2_NATIVE_LIB",
                    100,
                    "Нативная библиотека Stage 2 трояна: " + joinSorted(matchedLibs)));
        }

        // 4. Encrypted Stage 1 & Stage 2 payload assets inside APK
        boolean foundDropperBin = false;
        boolean foundBloomHtml = false;
        boolean foundStage2Asset = false;
        for (String entry : app.apkAssetEntries) {
            String lower = entry.toLowerCase(Locale.ROOT);
            if (lower.equals("assets/ladonujugx.bin") || lower.endsWith("/ladonujugx.bin")) {
                foundDropperBin = true;
            }
            if (lower.equals("assets/bloom.html") || lower.endsWith("/bloom.html")) {
                foundBloomHtml = true;
            }
            for (String marker : STAGE2_ASSET_MARKERS) {
                if (lower.contains(marker)) {
                    foundStage2Asset = true;
                }
            }
        }
        if (foundDropperBin) {
            matches.add(new DetectionMatch(
                    "STAGE1_PAYLOAD_ASSET",
                    100,
                    "Зашифрованный Stage 2 контейнер (assets/ladonujugx.bin)"));
        }
        if (foundStage2Asset) {
            matches.add(new DetectionMatch(
                    "STAGE2_ENCRYPTED_DEX",
                    100,
                    "Зашифрованный DEX-контейнер Stage 2 (assets/vdnakc/*)"));
        }
        if (foundBloomHtml && !app.isSystemApp) {
            matches.add(new DetectionMatch(
                    "STAGE1_FAKE_UPDATE_HTML",
                    60,
                    "Фейковая страница обновления Google Play/RuStore (assets/bloom.html)"));
        }

        // 5. Stage 2 distinctive component class names (CraneService, KeepAliveAudioService, etc.)
        Set<String> matchedComponents = new HashSet<>();
        for (String cls : app.componentClassNames) {
            for (String marker : STAGE2_COMPONENT_MARKERS) {
                if (cls.endsWith("." + marker) || cls.equals(marker) || cls.contains("$" + marker)) {
                    matchedComponents.add(marker);
                }
            }
        }
        if (!matchedComponents.isEmpty()) {
            matches.add(new DetectionMatch(
                    "STAGE2_COMPONENT",
                    100,
                    "Компоненты Stage 2 RAT: " + joinSorted(matchedComponents)));
        }

        // 6. Stage 2 persistence sync provider authority (*.qpfnrapt)
        for (String auth : app.providerAuthorities) {
            if (auth.toLowerCase(Locale.ROOT).endsWith(".qpfnrapt")) {
                matches.add(new DetectionMatch(
                        "STAGE2_SYNC_AUTHORITY",
                        100,
                        "Скрытый SyncAdapter автовоскрешения (" + auth + ")"));
                break;
            }
        }

        // 7. Stage 1 fake VPN service ("Mink") blocking Play Protect
        if (app.hasVpnServiceNamedMink && !app.isSystemApp) {
            matches.add(new DetectionMatch(
                    "STAGE1_MINK_VPN",
                    70,
                    "Фейковый локальный VPN-сервис (Mink), блокирующий Play Protect"));
        }

        // 8. Behavioral / structural heuristics for future re-packed non-system variants
        if (!app.isSystemApp) {
            if ("Mi Video-Short Video Download.".equals(app.appLabel)) {
                matches.add(new DetectionMatch(
                        "IMPERSONATION_LABEL_MIVIDEO",
                        55,
                        "Поддельное имя дроппера «Mi Video-Short Video Download.»"));
            } else if ("System Tools".equals(app.appLabel)
                    && (app.accessibilityActive || app.deviceAdminActive || !app.hasNormalLauncher)) {
                matches.add(new DetectionMatch(
                        "IMPERSONATION_LABEL_SYSTOOLS",
                        50,
                        "Стороннее приложение маскируется под «System Tools»"));
            }

            if (app.accessibilityActive && app.hasLeanbackLauncher && !app.hasNormalLauncher) {
                matches.add(new DetectionMatch(
                        "HIDDEN_LEANBACK_ACCESSIBILITY",
                        65,
                        "Скрыто с рабочего стола (только LEANBACK_LAUNCHER) + активны Спецвозможности"));
            } else if (app.accessibilityActive && !app.hasNormalLauncher) {
                matches.add(new DetectionMatch(
                        "HIDDEN_NO_ICON_ACCESSIBILITY",
                        50,
                        "Приложение без иконки в меню имеет доступ к Спецвозможностям"));
            }

            if (app.accessibilityActive && app.deviceAdminActive) {
                matches.add(new DetectionMatch(
                        "ACCESSIBILITY_PLUS_ADMIN",
                        55,
                        "Опасное сочетание: Спецвозможности + Администратор устройства"));
            }

            if (app.accessibilityActive && app.isDefaultSmsApp) {
                matches.add(new DetectionMatch(
                        "ACCESSIBILITY_PLUS_SMS",
                        65,
                        "Опасное сочетание: Спецвозможности + перехват SMS по умолчанию"));
            }

            if (app.accessibilityActive && app.declaresVpnService) {
                matches.add(new DetectionMatch(
                        "ACCESSIBILITY_PLUS_VPN",
                        45,
                        "Опасное сочетание: Спецвозможности + собственный VPN-сервис"));
            }
        }

        int totalScore = 0;
        for (DetectionMatch m : matches) {
            totalScore += m.weight;
        }

        ScanResult.Verdict verdict;
        if (totalScore >= THRESHOLD_CONFIRMED) {
            verdict = ScanResult.Verdict.CONFIRMED_THREAT;
        } else if (totalScore >= THRESHOLD_SUSPICIOUS) {
            verdict = ScanResult.Verdict.SUSPICIOUS;
        } else {
            verdict = ScanResult.Verdict.SAFE;
        }

        boolean requiresSafeMode = (verdict != ScanResult.Verdict.SAFE)
                && (app.accessibilityActive || app.deviceAdminActive);

        return new ScanResult(
                app.packageName,
                app.appLabel,
                verdict,
                totalScore,
                requiresSafeMode,
                app.accessibilityActive,
                app.deviceAdminActive,
                app.isDefaultSmsApp,
                matches);
    }

    private static String normalizeHex(String raw) {
        return raw.replace(":", "").replace(" ", "").trim().toUpperCase(Locale.ROOT);
    }

    private static String joinSorted(Set<String> items) {
        List<String> sorted = new ArrayList<>(items);
        java.util.Collections.sort(sorted);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < sorted.size(); i++) {
            if (i > 0) sb.append(", ");
            sb.append(sorted.get(i));
        }
        return sb.toString();
    }
}
