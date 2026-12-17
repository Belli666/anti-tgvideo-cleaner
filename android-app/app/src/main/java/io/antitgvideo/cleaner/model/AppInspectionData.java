package io.antitgvideo.cleaner.model;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Pure Java snapshot of an installed application's metadata and active privileges.
 * Contains zero Android framework dependencies so the detection engine can be
 * audited and unit-tested on any JVM.
 */
public final class AppInspectionData {
    public final String packageName;
    public final String appLabel;
    public final boolean isSystemApp;
    public final List<String> certSha256HexList;
    public final List<String> nativeLibNames;
    public final List<String> apkAssetEntries;
    public final List<String> componentClassNames;
    public final List<String> providerAuthorities;
    public final boolean declaresVpnService;
    public final boolean hasVpnServiceNamedMink;
    public final boolean hasNormalLauncher;
    public final boolean hasLeanbackLauncher;
    public final boolean accessibilityActive;
    public final boolean deviceAdminActive;
    public final boolean isDefaultSmsApp;

    private AppInspectionData(Builder b) {
        this.packageName = b.packageName == null ? "" : b.packageName;
        this.appLabel = b.appLabel == null ? "" : b.appLabel;
        this.isSystemApp = b.isSystemApp;
        this.certSha256HexList = Collections.unmodifiableList(new ArrayList<>(b.certSha256HexList));
        this.nativeLibNames = Collections.unmodifiableList(new ArrayList<>(b.nativeLibNames));
        this.apkAssetEntries = Collections.unmodifiableList(new ArrayList<>(b.apkAssetEntries));
        this.componentClassNames = Collections.unmodifiableList(new ArrayList<>(b.componentClassNames));
        this.providerAuthorities = Collections.unmodifiableList(new ArrayList<>(b.providerAuthorities));
        this.declaresVpnService = b.declaresVpnService;
        this.hasVpnServiceNamedMink = b.hasVpnServiceNamedMink;
        this.hasNormalLauncher = b.hasNormalLauncher;
        this.hasLeanbackLauncher = b.hasLeanbackLauncher;
        this.accessibilityActive = b.accessibilityActive;
        this.deviceAdminActive = b.deviceAdminActive;
        this.isDefaultSmsApp = b.isDefaultSmsApp;
    }

    public static final class Builder {
        private String packageName = "";
        private String appLabel = "";
        private boolean isSystemApp = false;
        private final List<String> certSha256HexList = new ArrayList<>();
        private final List<String> nativeLibNames = new ArrayList<>();
        private final List<String> apkAssetEntries = new ArrayList<>();
        private final List<String> componentClassNames = new ArrayList<>();
        private final List<String> providerAuthorities = new ArrayList<>();
        private boolean declaresVpnService = false;
        private boolean hasVpnServiceNamedMink = false;
        private boolean hasNormalLauncher = true;
        private boolean hasLeanbackLauncher = false;
        private boolean accessibilityActive = false;
        private boolean deviceAdminActive = false;
        private boolean isDefaultSmsApp = false;

        public Builder packageName(String v) { this.packageName = v; return this; }
        public Builder appLabel(String v) { this.appLabel = v; return this; }
        public Builder systemApp(boolean v) { this.isSystemApp = v; return this; }
        public Builder addCertSha256(String hex) { if (hex != null) this.certSha256HexList.add(hex); return this; }
        public Builder addNativeLib(String name) { if (name != null) this.nativeLibNames.add(name); return this; }
        public Builder addApkEntry(String entry) { if (entry != null) this.apkAssetEntries.add(entry); return this; }
        public Builder addComponent(String cls) { if (cls != null) this.componentClassNames.add(cls); return this; }
        public Builder addProviderAuthority(String auth) { if (auth != null) this.providerAuthorities.add(auth); return this; }
        public Builder declaresVpnService(boolean v) { this.declaresVpnService = v; return this; }
        public Builder hasVpnServiceNamedMink(boolean v) { this.hasVpnServiceNamedMink = v; return this; }
        public Builder hasNormalLauncher(boolean v) { this.hasNormalLauncher = v; return this; }
        public Builder hasLeanbackLauncher(boolean v) { this.hasLeanbackLauncher = v; return this; }
        public Builder accessibilityActive(boolean v) { this.accessibilityActive = v; return this; }
        public Builder deviceAdminActive(boolean v) { this.deviceAdminActive = v; return this; }
        public Builder isDefaultSmsApp(boolean v) { this.isDefaultSmsApp = v; return this; }

        public AppInspectionData build() {
            return new AppInspectionData(this);
        }
    }
}
