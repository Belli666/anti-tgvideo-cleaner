package io.antitgvideo.cleaner.scanner;

import android.content.Context;
import android.content.pm.ActivityInfo;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ProviderInfo;
import android.content.pm.ServiceInfo;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;
import android.os.Build;

import io.antitgvideo.cleaner.engine.SignatureEngine;
import io.antitgvideo.cleaner.model.AppInspectionData;
import io.antitgvideo.cleaner.model.ScanResult;

import java.io.File;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Enumeration;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Locally inspects installed packages using PackageManager and read-only APK entry enumeration.
 * Performs ZERO network calls and modifies ZERO files or settings.
 */
public final class AndroidPackageScanner {

    public static final class DeviceScanReport {
        public final int totalPackagesScanned;
        public final int userPackagesScanned;
        public final DeviceSecuritySnapshot snapshot;
        public final List<ScanResult> findings;

        public DeviceScanReport(
                int totalPackagesScanned,
                int userPackagesScanned,
                DeviceSecuritySnapshot snapshot,
                List<ScanResult> findings) {
            this.totalPackagesScanned = totalPackagesScanned;
            this.userPackagesScanned = userPackagesScanned;
            this.snapshot = snapshot;
            this.findings = Collections.unmodifiableList(findings);
        }
    }

    private AndroidPackageScanner() {
    }

    @SuppressWarnings("deprecation")
    public static DeviceScanReport scanDevice(Context context) {
        PackageManager pm = context.getPackageManager();
        DeviceSecuritySnapshot snapshot = DeviceSecuritySnapshot.capture(context);

        List<ApplicationInfo> apps;
        try {
            apps = pm.getInstalledApplications(0);
        } catch (Exception e) {
            apps = new ArrayList<>();
        }

        List<ScanResult> findings = new ArrayList<>();
        int total = 0;
        int userApps = 0;

        for (ApplicationInfo appInfo : apps) {
            if (appInfo == null || appInfo.packageName == null) {
                continue;
            }
            if (SignatureEngine.SELF_PACKAGE.equals(appInfo.packageName)) {
                continue;
            }

            total++;
            boolean isPureSystem = (appInfo.flags & ApplicationInfo.FLAG_SYSTEM) != 0
                    && (appInfo.flags & ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0;
            if (!isPureSystem) {
                userApps++;
            }

            AppInspectionData data = collectPackageData(pm, appInfo, isPureSystem, snapshot);
            ScanResult result = SignatureEngine.evaluate(data);
            if (result.verdict != ScanResult.Verdict.SAFE) {
                findings.add(result);
            }
        }

        Collections.sort(findings, new Comparator<ScanResult>() {
            @Override
            public int compare(ScanResult a, ScanResult b) {
                int cmp = Integer.compare(b.totalScore, a.totalScore);
                if (cmp != 0) return cmp;
                return a.packageName.compareTo(b.packageName);
            }
        });

        return new DeviceScanReport(total, userApps, snapshot, findings);
    }

    @SuppressWarnings("deprecation")
    private static AppInspectionData collectPackageData(
            PackageManager pm,
            ApplicationInfo appInfo,
            boolean isPureSystem,
            DeviceSecuritySnapshot snapshot) {

        String pkg = appInfo.packageName;
        String label = pkg;
        try {
            CharSequence cs = pm.getApplicationLabel(appInfo);
            if (cs != null && cs.length() > 0) {
                label = cs.toString();
            }
        } catch (Exception ignored) {
        }

        AppInspectionData.Builder builder = new AppInspectionData.Builder()
                .packageName(pkg)
                .appLabel(label)
                .systemApp(isPureSystem)
                .hasNormalLauncher(snapshot.normalLauncherPackages.contains(pkg))
                .hasLeanbackLauncher(snapshot.leanbackLauncherPackages.contains(pkg))
                .accessibilityActive(snapshot.activeAccessibilityPackages.contains(pkg))
                .deviceAdminActive(snapshot.activeDeviceAdminPackages.contains(pkg))
                .isDefaultSmsApp(pkg.equals(snapshot.defaultSmsPackage));

        // 1. Inspect declared components per package (avoids Binder TransactionTooLargeException)
        int componentFlags = PackageManager.GET_SERVICES
                | PackageManager.GET_RECEIVERS
                | PackageManager.GET_ACTIVITIES
                | PackageManager.GET_PROVIDERS;
        try {
            PackageInfo pkgInfo = pm.getPackageInfo(pkg, componentFlags);
            if (pkgInfo != null) {
                if (pkgInfo.services != null) {
                    for (ServiceInfo si : pkgInfo.services) {
                        if (si == null) continue;
                        if (si.name != null) {
                            builder.addComponent(si.name);
                        }
                        if ("android.permission.BIND_VPN_SERVICE".equals(si.permission)) {
                            builder.declaresVpnService(true);
                            if (si.name != null && (si.name.endsWith(".Mink") || si.name.equals("Mink"))) {
                                builder.hasVpnServiceNamedMink(true);
                            }
                        }
                    }
                }
                if (pkgInfo.receivers != null) {
                    for (ActivityInfo ri : pkgInfo.receivers) {
                        if (ri != null && ri.name != null) {
                            builder.addComponent(ri.name);
                        }
                    }
                }
                if (pkgInfo.activities != null) {
                    for (ActivityInfo ai : pkgInfo.activities) {
                        if (ai != null && ai.name != null) {
                            builder.addComponent(ai.name);
                        }
                    }
                }
                if (pkgInfo.providers != null) {
                    for (ProviderInfo pi : pkgInfo.providers) {
                        if (pi == null) continue;
                        if (pi.name != null) {
                            builder.addComponent(pi.name);
                        }
                        if (pi.authority != null) {
                            String[] parts = pi.authority.split(";");
                            for (String part : parts) {
                                if (!part.trim().isEmpty()) {
                                    builder.addProviderAuthority(part.trim());
                                }
                            }
                        }
                    }
                }
            }
        } catch (Exception ignored) {
        }

        // 2. Inspect signing certificate SHA-256 (for non-system apps and updated system apps)
        if (!isPureSystem) {
            collectSigningCertificates(pm, pkg, builder);
        }

        // 3. Inspect unpacked native library directory
        if (appInfo.nativeLibraryDir != null) {
            try {
                File dir = new File(appInfo.nativeLibraryDir);
                String[] libs = dir.list();
                if (libs != null) {
                    for (String lib : libs) {
                        builder.addNativeLib(lib);
                    }
                }
            } catch (Exception ignored) {
            }
        }

        // 4. Read-only APK ZIP table inspection for user-installed apps (finds encrypted payload assets & .so libs)
        if (!isPureSystem && appInfo.sourceDir != null) {
            collectRelevantApkEntries(appInfo.sourceDir, builder);
        }

        return builder.build();
    }

    @SuppressWarnings("deprecation")
    private static void collectSigningCertificates(
            PackageManager pm, String pkg, AppInspectionData.Builder builder) {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                PackageInfo pi = pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES);
                if (pi != null && pi.signingInfo != null) {
                    SigningInfo si = pi.signingInfo;
                    Signature[] sigs = si.hasMultipleSigners()
                            ? si.getApkContentsSigners()
                            : si.getSigningCertificateHistory();
                    if (sigs != null) {
                        for (Signature s : sigs) {
                            String hex = sha256Hex(s.toByteArray());
                            if (hex != null) builder.addCertSha256(hex);
                        }
                    }
                }
            } else {
                PackageInfo pi = pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES);
                if (pi != null && pi.signatures != null) {
                    for (Signature s : pi.signatures) {
                        String hex = sha256Hex(s.toByteArray());
                        if (hex != null) builder.addCertSha256(hex);
                    }
                }
            }
        } catch (Exception ignored) {
        }
    }

    private static void collectRelevantApkEntries(String sourceDir, AppInspectionData.Builder builder) {
        ZipFile zipFile = null;
        try {
            zipFile = new ZipFile(sourceDir);
            Enumeration<? extends ZipEntry> entries = zipFile.entries();
            int count = 0;
            while (entries.hasMoreElements() && count < 4000) {
                count++;
                ZipEntry entry = entries.nextElement();
                String name = entry.getName();
                if (name == null) continue;
                if (name.startsWith("assets/") || name.startsWith("lib/")) {
                    builder.addApkEntry(name);
                }
            }
        } catch (Exception ignored) {
        } finally {
            if (zipFile != null) {
                try {
                    zipFile.close();
                } catch (Exception ignored) {
                }
            }
        }
    }

    private static String sha256Hex(byte[] bytes) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(bytes);
            StringBuilder sb = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                sb.append(String.format("%02X", b));
            }
            return sb.toString();
        } catch (Exception e) {
            return null;
        }
    }
}
