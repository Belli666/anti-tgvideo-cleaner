package io.antitgvideo.cleaner.ui;

import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.view.LayoutInflater;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;
import androidx.cardview.widget.CardView;
import androidx.core.content.ContextCompat;

import com.google.android.material.button.MaterialButton;

import io.antitgvideo.cleaner.R;
import io.antitgvideo.cleaner.model.DetectionMatch;
import io.antitgvideo.cleaner.model.ScanResult;
import io.antitgvideo.cleaner.scanner.AndroidPackageScanner;
import io.antitgvideo.cleaner.scanner.DeviceSecuritySnapshot;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class MainActivity extends AppCompatActivity {

    private CardView cardStatus;
    private TextView tvStatusTitle;
    private TextView tvStatusDetail;
    private ProgressBar progressScan;
    private MaterialButton btnScan;

    private CardView cardSnapshot;
    private TextView tvSnapshotBody;

    private TextView tvFindingsHeader;
    private LinearLayout containerFindings;

    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private boolean scanning = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        cardStatus = findViewById(R.id.cardStatus);
        tvStatusTitle = findViewById(R.id.tvStatusTitle);
        tvStatusDetail = findViewById(R.id.tvStatusDetail);
        progressScan = findViewById(R.id.progressScan);
        btnScan = findViewById(R.id.btnScan);

        cardSnapshot = findViewById(R.id.cardSnapshot);
        tvSnapshotBody = findViewById(R.id.tvSnapshotBody);

        tvFindingsHeader = findViewById(R.id.tvFindingsHeader);
        containerFindings = findViewById(R.id.containerFindings);

        btnScan.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                startScan();
            }
        });

        findViewById(R.id.btnSafeMode).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                SafeModeDialogHelper.show(MainActivity.this, "", "");
            }
        });

        findViewById(R.id.btnFixTelegram).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                openUnknownSourcesFor("org.telegram.messenger", "Telegram");
            }
        });

        findViewById(R.id.btnFixWhatsapp).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                openUnknownSourcesFor("com.whatsapp", "WhatsApp");
            }
        });

        findViewById(R.id.btnOpenAccessibility).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                safeStartActivity(new Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS),
                        "Не удалось открыть Спецвозможности");
            }
        });

        findViewById(R.id.btnOpenVpn).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                safeStartActivity(new Intent(Settings.ACTION_VPN_SETTINGS),
                        "Не удалось открыть настройки VPN");
            }
        });

        findViewById(R.id.btnOpenAdmins).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                openDeviceAdminSettings();
            }
        });

        findViewById(R.id.btnTransparency).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                DisclaimerHelper.showTransparencyDialog(MainActivity.this);
            }
        });

        findViewById(R.id.tvOfflineBadge).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                DisclaimerHelper.showTransparencyDialog(MainActivity.this);
            }
        });

        DisclaimerHelper.ensureAccepted(this);
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        executor.shutdownNow();
    }

    private void startScan() {
        if (scanning) return;
        scanning = true;

        btnScan.setEnabled(false);
        btnScan.setText(R.string.btn_scanning);
        progressScan.setVisibility(View.VISIBLE);
        tvStatusTitle.setText("Сканирование приложений…");
        tvStatusDetail.setText("Проверяем пакеты, сертификаты, нативные библиотеки и активные права локально на устройстве.");
        cardStatus.setCardBackgroundColor(ContextCompat.getColor(this, R.color.card_dark));
        containerFindings.removeAllViews();
        tvFindingsHeader.setVisibility(View.GONE);

        final Context appContext = getApplicationContext();
        executor.execute(new Runnable() {
            @Override
            public void run() {
                final AndroidPackageScanner.DeviceScanReport report =
                        AndroidPackageScanner.scanDevice(appContext);
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        if (!isFinishing()) {
                            renderReport(report);
                        }
                    }
                });
            }
        });
    }

    private void renderReport(AndroidPackageScanner.DeviceScanReport report) {
        scanning = false;
        btnScan.setEnabled(true);
        btnScan.setText("Проверить повторно");
        progressScan.setVisibility(View.GONE);

        int confirmedCount = 0;
        int suspiciousCount = 0;
        for (ScanResult r : report.findings) {
            if (r.verdict == ScanResult.Verdict.CONFIRMED_THREAT) {
                confirmedCount++;
            } else if (r.verdict == ScanResult.Verdict.SUSPICIOUS) {
                suspiciousCount++;
            }
        }

        if (confirmedCount > 0) {
            cardStatus.setCardBackgroundColor(ContextCompat.getColor(this, R.color.danger_bg));
            tvStatusTitle.setText("ОБНАРУЖЕН ТРОЯН: " + confirmedCount);
            tvStatusDetail.setText("Проверено пакетов: " + report.totalPackagesScanned
                    + " (сторонних: " + report.userPackagesScanned + "). "
                    + "Удалите найденные пакеты ниже. Если система не даёт удалить — используйте Безопасный режим.");
        } else if (suspiciousCount > 0) {
            cardStatus.setCardBackgroundColor(ContextCompat.getColor(this, R.color.warn_bg));
            tvStatusTitle.setText("Найдены подозрительные пакеты: " + suspiciousCount);
            tvStatusDetail.setText("Проверено пакетов: " + report.totalPackagesScanned
                    + ". Проверьте список ниже — если вы не устанавливали эти программы, удалите их.");
        } else {
            cardStatus.setCardBackgroundColor(ContextCompat.getColor(this, R.color.safe_bg));
            tvStatusTitle.setText("Признаки трояна не обнаружены");
            tvStatusDetail.setText("Проверено пакетов: " + report.totalPackagesScanned
                    + " (сторонних: " + report.userPackagesScanned + "). "
                    + "Рекомендуем также запретить установку APK из Telegram/WhatsApp ниже и удалить старые .apk файлы из Загрузок.");
        }

        renderSnapshot(report.snapshot);

        containerFindings.removeAllViews();
        if (!report.findings.isEmpty()) {
            tvFindingsHeader.setVisibility(View.VISIBLE);
            LayoutInflater inflater = LayoutInflater.from(this);
            for (ScanResult r : report.findings) {
                addFindingCard(inflater, r);
            }
        } else {
            tvFindingsHeader.setVisibility(View.GONE);
        }
    }

    private void renderSnapshot(DeviceSecuritySnapshot snapshot) {
        cardSnapshot.setVisibility(View.VISIBLE);
        StringBuilder sb = new StringBuilder();
        sb.append("Активные Спецвозможности (Accessibility): ");
        if (snapshot.activeAccessibilityPackages.isEmpty()) {
            sb.append("нет\n");
        } else {
            sb.append("\n");
            for (String p : snapshot.activeAccessibilityPackages) {
                sb.append("  • ").append(p).append("\n");
            }
        }

        sb.append("Активные Администраторы устройства: ");
        if (snapshot.activeDeviceAdminPackages.isEmpty()) {
            sb.append("нет\n");
        } else {
            sb.append("\n");
            for (String p : snapshot.activeDeviceAdminPackages) {
                sb.append("  • ").append(p).append("\n");
            }
        }

        sb.append("SMS-приложение по умолчанию: ")
                .append(snapshot.defaultSmsPackage.isEmpty() ? "(не определено)" : snapshot.defaultSmsPackage);

        tvSnapshotBody.setText(sb.toString());
    }

    private void addFindingCard(LayoutInflater inflater, final ScanResult r) {
        View card = inflater.inflate(R.layout.item_threat_card, containerFindings, false);

        CardView root = card.findViewById(R.id.cardThreatRoot);
        TextView tvBadge = card.findViewById(R.id.tvThreatBadge);
        TextView tvScore = card.findViewById(R.id.tvThreatScore);
        TextView tvLabel = card.findViewById(R.id.tvThreatAppLabel);
        TextView tvPkg = card.findViewById(R.id.tvThreatPackage);
        TextView tvReasons = card.findViewById(R.id.tvThreatReasons);
        TextView tvHardNotice = card.findViewById(R.id.tvHardBlockNotice);

        if (r.verdict == ScanResult.Verdict.CONFIRMED_THREAT) {
            root.setCardBackgroundColor(ContextCompat.getColor(this, R.color.danger_bg));
            tvBadge.setBackgroundResource(R.drawable.bg_badge_danger);
            tvBadge.setText("ПОДТВЕРЖДЁННЫЙ ТРОЯН");
        } else {
            root.setCardBackgroundColor(ContextCompat.getColor(this, R.color.warn_bg));
            tvBadge.setBackgroundResource(R.drawable.bg_badge_warn);
            tvBadge.setText("ПОДОЗРИТЕЛЬНО");
        }

        tvScore.setText("Риск: " + r.totalScore);
        tvLabel.setText(r.appLabel);
        tvPkg.setText(r.packageName);

        StringBuilder reasons = new StringBuilder();
        for (DetectionMatch m : r.matches) {
            reasons.append("• ").append(m.descriptionRu).append("\n");
        }
        if (r.accessibilityActive) {
            reasons.append("• [!] СЕЙЧАС ВКЛЮЧЕНЫ Спецвозможности (Accessibility)\n");
        }
        if (r.deviceAdminActive) {
            reasons.append("• [!] СЕЙЧАС ВКЛЮЧЁН Администратор устройства\n");
        }
        if (r.isDefaultSmsApp) {
            reasons.append("• [!] СЕЙЧАС перехватывает SMS по умолчанию\n");
        }
        tvReasons.setText(reasons.toString().trim());

        if (r.requiresSafeMode) {
            tvHardNotice.setVisibility(View.VISIBLE);
            tvHardNotice.setText("ВНИМАНИЕ: У угрозы активна самозащита (Accessibility/Admin). "
                    + "Если обычная кнопка «Удалить» не сработает — используйте Безопасный режим ниже!");
        } else {
            tvHardNotice.setVisibility(View.GONE);
        }

        card.findViewById(R.id.btnThreatUninstall).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                requestSystemUninstall(r.packageName);
            }
        });

        card.findViewById(R.id.btnThreatCopy).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                copyToClipboard(r.packageName);
            }
        });

        card.findViewById(R.id.btnThreatSafeMode).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                SafeModeDialogHelper.show(MainActivity.this, r.appLabel, r.packageName);
            }
        });

        containerFindings.addView(card);
    }

    private void requestSystemUninstall(String packageName) {
        Intent intent = new Intent(Intent.ACTION_DELETE, Uri.parse("package:" + packageName));
        safeStartActivity(intent, "Не удалось открыть системное окно удаления");
    }

    private void copyToClipboard(String text) {
        try {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText("Package ID", text));
                Toast.makeText(this, "Скопировано: " + text, Toast.LENGTH_SHORT).show();
            }
        } catch (Exception ignored) {
        }
    }

    private void openUnknownSourcesFor(String targetPkg, String friendlyName) {
        try {
            getPackageManager().getPackageInfo(targetPkg, 0);
        } catch (Exception e) {
            Toast.makeText(this, friendlyName + " не установлен на устройстве", Toast.LENGTH_SHORT).show();
            return;
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Intent intent = new Intent(
                    Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                    Uri.parse("package:" + targetPkg));
            try {
                startActivity(intent);
                return;
            } catch (ActivityNotFoundException ignored) {
            }
        }

        Intent fallback = new Intent(
                Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                Uri.parse("package:" + targetPkg));
        safeStartActivity(fallback, "Откройте Настройки → Приложения → " + friendlyName);
    }

    private void openDeviceAdminSettings() {
        Intent direct = new Intent();
        direct.setComponent(new ComponentName(
                "com.android.settings",
                "com.android.settings.DeviceAdminSettings"));
        try {
            startActivity(direct);
        } catch (Exception e) {
            safeStartActivity(new Intent(Settings.ACTION_SECURITY_SETTINGS),
                    "Откройте Настройки → Безопасность → Администраторы устройства");
        }
    }

    private void safeStartActivity(Intent intent, String errorToast) {
        try {
            startActivity(intent);
        } catch (Exception e) {
            Toast.makeText(this, errorToast, Toast.LENGTH_LONG).show();
        }
    }
}
