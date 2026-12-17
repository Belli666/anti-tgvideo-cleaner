package io.antitgvideo.cleaner.ui;

import android.content.Context;
import android.os.Build;

import androidx.appcompat.app.AlertDialog;

/**
 * Displays step-by-step Safe Mode removal instructions tailored to the phone brand,
 * pre-filled with the exact hidden threat label and package ID.
 */
public final class SafeModeDialogHelper {

    private SafeModeDialogHelper() {
    }

    public static void show(Context context, String appLabel, String packageName) {
        String manufacturer = Build.MANUFACTURER == null ? "" : Build.MANUFACTURER.toLowerCase();

        StringBuilder sb = new StringBuilder();
        if (packageName != null && !packageName.isEmpty()) {
            sb.append("ЗАПИШИТЕ ИЛИ СДЕЛАЙТЕ СКРИНШОТ:\n");
            sb.append("Имя приложения: ").append(appLabel).append("\n");
            sb.append("ID пакета: ").append(packageName).append("\n\n");
        }

        sb.append("ЗАЧЕМ НУЖЕН БЕЗОПАСНЫЙ РЕЖИМ:\n")
                .append("Когда троян получил Спецвозможности, он сам нажимает «Назад» и мешает удалению. ")
                .append("В Безопасном режиме Android полностью замораживает ВСЕ сторонние вирусы.\n\n");

        sb.append("ШАГ 1 — ВОЙТИ В БЕЗОПАСНЫЙ РЕЖИМ:\n");
        if (manufacturer.contains("xiaomi") || manufacturer.contains("redmi") || manufacturer.contains("poco")) {
            sb.append("Для Xiaomi / Redmi / POCO:\n")
                    .append("1. Перезагрузите телефон.\n")
                    .append("2. Как только появится логотип MIUI / HyperOS / Redmi — зажмите и держите кнопку «Громкость ВНИЗ» до самой загрузки рабочего стола.\n")
                    .append("3. Внизу слева появится надпись «Безопасный режим».\n\n");
        } else if (manufacturer.contains("samsung")) {
            sb.append("Для Samsung:\n")
                    .append("1. Зажмите кнопку питания → нажмите и УДЕРЖИВАЙТЕ значок «Выключение» на экране 2 секунды.\n")
                    .append("2. Появится зелёная кнопка «Безопасный режим» — нажмите её.\n\n");
        } else {
            sb.append("Для Android (Samsung / Pixel / Honor / др.):\n")
                    .append("• Способ А: зажмите кнопку питания → удерживайте на экране пункт «Выключить» 2–3 сек → подтвердите «Безопасный режим».\n")
                    .append("• Способ Б (Xiaomi/Redmi): перезагрузите и держите «Громкость ВНИЗ» при появлении логотипа.\n\n");
        }

        sb.append("ШАГ 2 — УДАЛИТЬ ТРОЯН В БЕЗОПАСНОМ РЕЖИМЕ:\n")
                .append("1. Настройки → Безопасность / Пароли → Администраторы устройства → снимите галочку с этого приложения (если включена).\n")
                .append("2. Настройки → Приложения → Все приложения → найдите приложение (часто без иконки, в самом низу списка, либо «System Tools» / «Mi Video-Short Video Download.»).\n")
                .append("3. Нажмите «Удалить».\n\n");

        sb.append("ШАГ 3 — ВЫЙТИ И СМЕНИТЬ ПАРОЛИ:\n")
                .append("1. Обычная перезагрузка вернёт нормальный режим.\n")
                .append("2. Запретите «Установку неизвестных приложений» для Telegram и WhatsApp.\n")
                .append("3. Если троян успел поработать с правами — срочно проверьте банковские приложения и завершите чужие сессии в Telegram.");

        new AlertDialog.Builder(context)
                .setTitle("Удаление через Безопасный режим")
                .setMessage(sb.toString())
                .setPositiveButton("Понятно", null)
                .show();
    }
}
