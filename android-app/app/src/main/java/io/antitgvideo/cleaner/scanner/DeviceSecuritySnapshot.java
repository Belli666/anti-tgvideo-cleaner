package io.antitgvideo.cleaner.scanner;

import android.accessibilityservice.AccessibilityServiceInfo;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.provider.Telephony;
import android.view.accessibility.AccessibilityManager;

import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Collects active privileged states on the device without requiring any elevated or network permissions.
 */
public final class DeviceSecuritySnapshot {

    public final Set<String> activeAccessibilityPackages;
    public final Set<String> activeDeviceAdminPackages;
    public final String defaultSmsPackage;
    public final Set<String> normalLauncherPackages;
    public final Set<String> leanbackLauncherPackages;

    private DeviceSecuritySnapshot(
            Set<String> activeAccessibilityPackages,
            Set<String> activeDeviceAdminPackages,
            String defaultSmsPackage,
            Set<String> normalLauncherPackages,
            Set<String> leanbackLauncherPackages) {
        this.activeAccessibilityPackages = Collections.unmodifiableSet(activeAccessibilityPackages);
        this.activeDeviceAdminPackages = Collections.unmodifiableSet(activeDeviceAdminPackages);
        this.defaultSmsPackage = defaultSmsPackage == null ? "" : defaultSmsPackage;
        this.normalLauncherPackages = Collections.unmodifiableSet(normalLauncherPackages);
        this.leanbackLauncherPackages = Collections.unmodifiableSet(leanbackLauncherPackages);
    }

    public static DeviceSecuritySnapshot capture(Context context) {
        Set<String> a11yPkgs = new HashSet<>();
        try {
            AccessibilityManager am = (AccessibilityManager) context.getSystemService(Context.ACCESSIBILITY_SERVICE);
            if (am != null) {
                List<AccessibilityServiceInfo> enabled =
                        am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK);
                if (enabled != null) {
                    for (AccessibilityServiceInfo info : enabled) {
                        if (info != null && info.getResolveInfo() != null
                                && info.getResolveInfo().serviceInfo != null
                                && info.getResolveInfo().serviceInfo.packageName != null) {
                            a11yPkgs.add(info.getResolveInfo().serviceInfo.packageName);
                        }
                    }
                }
            }
        } catch (Exception ignored) {
        }

        Set<String> adminPkgs = new HashSet<>();
        try {
            DevicePolicyManager dpm = (DevicePolicyManager) context.getSystemService(Context.DEVICE_POLICY_SERVICE);
            if (dpm != null) {
                List<ComponentName> admins = dpm.getActiveAdmins();
                if (admins != null) {
                    for (ComponentName cn : admins) {
                        if (cn != null && cn.getPackageName() != null) {
                            adminPkgs.add(cn.getPackageName());
                        }
                    }
                }
            }
        } catch (Exception ignored) {
        }

        String defaultSms = "";
        try {
            String sms = Telephony.Sms.getDefaultSmsPackage(context);
            if (sms != null) {
                defaultSms = sms;
            }
        } catch (Exception ignored) {
        }

        PackageManager pm = context.getPackageManager();
        Set<String> normalLaunchers = queryLauncherPackages(pm, Intent.CATEGORY_LAUNCHER);
        Set<String> leanbackLaunchers = queryLauncherPackages(pm, Intent.CATEGORY_LEANBACK_LAUNCHER);

        return new DeviceSecuritySnapshot(
                a11yPkgs,
                adminPkgs,
                defaultSms,
                normalLaunchers,
                leanbackLaunchers);
    }

    @SuppressWarnings("deprecation")
    private static Set<String> queryLauncherPackages(PackageManager pm, String category) {
        Set<String> pkgs = new HashSet<>();
        try {
            Intent intent = new Intent(Intent.ACTION_MAIN);
            intent.addCategory(category);
            List<ResolveInfo> list = pm.queryIntentActivities(intent, 0);
            if (list != null) {
                for (ResolveInfo ri : list) {
                    if (ri != null && ri.activityInfo != null && ri.activityInfo.packageName != null) {
                        pkgs.add(ri.activityInfo.packageName);
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return pkgs;
    }
}
