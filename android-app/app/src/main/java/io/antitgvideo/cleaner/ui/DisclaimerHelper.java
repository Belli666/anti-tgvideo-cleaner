package io.antitgvideo.cleaner.ui;

import android.app.Activity;
import android.content.Context;
import android.content.DialogInterface;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;

import androidx.appcompat.app.AlertDialog;

import io.antitgvideo.cleaner.BuildConfig;
import io.antitgvideo.cleaner.R;

/**
 * Handles mandatory first-launch AS-IS disclaimer acceptance and the live
 * self-transparency permission audit dialog.
 */
public final class DisclaimerHelper {

    private static final String PREFS_NAME = "anti_tgvideo_prefs";
    private static final String KEY_ACCEPTED = "disclaimer_accepted_v1";

    private DisclaimerHelper() {
    }

    public static void ensureAccepted(final Activity activity) {
        final SharedPreferences prefs = activity.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        if (prefs.getBoolean(KEY_ACCEPTED, false)) {
            return;
        }

        new AlertDialog.Builder(activity)
                .setTitle(R.string.disclaimer_title)
                .setMessage(R.string.disclaimer_body)
                .setCancelable(false)
                .setPositiveButton(R.string.disclaimer_accept, new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        prefs.edit().putBoolean(KEY_ACCEPTED, true).apply();
                    }
                })
                .setNegativeButton(R.string.disclaimer_exit, new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        activity.finish();
                    }
                })
                .show();
    }

    @SuppressWarnings("deprecation")
    public static void showTransparencyDialog(Context context) {
        StringBuilder sb = new StringBuilder();
        sb.append("Версия: ").append(BuildConfig.VERSION_NAME).append("\n");
        sb.append("Пакет: ").append(context.getPackageName()).append("\n");
        sb.append("Лицензия: MIT (Open Source)\n\n");

        boolean hasInternet = false;
        sb.append("Фактические права этого приложения (из системы Android):\n");
        try {
            PackageInfo pi = context.getPackageManager()
                    .getPackageInfo(context.getPackageName(), PackageManager.GET_PERMISSIONS);
            if (pi != null && pi.requestedPermissions != null && pi.requestedPermissions.length > 0) {
                for (String perm : pi.requestedPermissions) {
                    sb.append("• ").append(perm).append("\n");
                    if ("android.permission.INTERNET".equals(perm)) {
                        hasInternet = true;
                    }
                }
            } else {
                sb.append("• (нет разрешений)\n");
            }
        } catch (Exception e) {
            sb.append("• Не удалось прочитать список прав\n");
        }

        sb.append("\nДоступ к интернету (INTERNET): ");
        sb.append(hasInternet ? "ОБНАРУЖЕН (!)" : "ОТСУТСТВУЕТ (100% ОФЛАЙН)");

        sb.append("\n\nОтказ от ответственности:\n");
        sb.append("Программа предоставляется «КАК ЕСТЬ» (AS IS) исключительно для локальной диагностики. ")
                .append("Использование осуществляется на ваш страх и риск. ")
                .append("Автор не несёт никакой ответственности за возможные сбои, потерю данных или действия пользователя.");

        new AlertDialog.Builder(context)
                .setTitle("Прозрачность и права")
                .setMessage(sb.toString())
                .setPositiveButton("Понятно", null)
                .show();
    }
}
