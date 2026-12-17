# Anti-TgVideo Cleaner

**Открытый (Open Source) офлайн-инструмент диагностики и пошаговой очистки Android-смартфонов от 2-этапного Telegram-трояна «Видео .apk»** (файлы-приманки вида `Video_09.04.2022.apk`, дроппер `s-sdk` / `Mi Video-Short Video Download.` + полиморфный скрытый Stage 2 троян `CraneRAT` / `System Tools` / `VLESS+REALITY`).

> ### ⚠️ ВАЖНЫЙ ОТКАЗ ОТ ОТВЕТСТВЕННОСТИ (DISCLAIMER)
> Данный проект распространяется бесплатно по лицензии [MIT](LICENSE) **исключительно «КАК ЕСТЬ» (AS IS)**, без каких-либо гарантий.  
> **Вы скачиваете и используете любые файлы, APK и инструкции полностью на свой страх и риск.**  
> Автор **не несёт никакой ответственности** за возможные сбои, потерю данных, ложные срабатывания или любые последствия использования. Подробнее см. [DISCLAIMER.md](DISCLAIMER.md).

---

## Что есть в этом репозитории (выберите удобный способ)

### 1. Мобильный веб-помощник (вообще БЕЗ установки программ)
Файл [`docs/index.html`](docs/index.html) (открывается через GitHub Pages по адресу `https://belli666.github.io/anti-tgvideo-cleaner/` прямо в браузере телефона).
- Не нужно ничего скачивать или устанавливать на телефон.
- Выбираете марку телефона (Xiaomi/Redmi/POCO, Samsung, Honor/Huawei, OPPO/Realme/Vivo и др.) и получаете пошаговый чеклист удаления трояна через **Безопасный режим Android**.

### 2. Офлайн Android-сканер (`Anti-TgVideo Cleaner` APK — [скачать в Releases](https://github.com/Belli666/anti-tgvideo-cleaner/releases))
Исходный код в [`android-app/`](android-app/).
- **100% ОФЛАЙН — НЕТ права `android.permission.INTERNET`!** Приложение физически не способно отправлять данные в сеть.
- **Находит любой случайный Stage 2 пакет** (троян генерирует уникальное имя пакета вроде `com.xxxxxx.yyyyyy` на каждом телефоне и скрывает иконку) по сигнатурам:
  - Stage 1: пакет `com.sftunsibx.bswz`, сертификат `s-sdk`, `assets/ladonujugx.bin`, `assets/bloom.html`, фейковый VPN `Mink`;
  - Stage 2: нативные библиотеки `libldslfxi.so`, `liblibsvdlzb.so`, `libreality_transport.so`, компоненты `CraneService` / `KeepAliveAudioService` / `VideoCaptureFgs` / `SystemActionCallback`, скрытый SyncAdapter `*.qpfnrapt`, шифрованные ассеты `assets/vdnakc/*`, а также поведенческие эвристики.
- Показывает активные опасные права (**Спецвозможности / Accessibility**, **Администратор устройства**, **SMS по умолчанию**).
- Если троян ещё не получил самозащиту — открывает **штатное системное окно удаления Android** в 1 нажатие.
- Если троян уже получил Accessibility и сам закрывает настройки — показывает **точную карточку для удаления через Безопасный режим** (с именем и ID скрытого пакета).
- Быстрые кнопки для отзыва права «Установка неизвестных приложений» у Telegram и WhatsApp.

### 3. ПК-утилита глубокой очистки по USB/ADB ([`pc-adb-cleaner/`](pc-adb-cleaner/))
Если телефон сильно заблокирован трояном (поверх экрана висит чёрный оверлей, закрываются настройки) и под рукой есть компьютер с Windows — скрипт [`TrojanCleaner.ps1`](pc-adb-cleaner/TrojanCleaner.ps1) через ADB отключает Accessibility, оверлеи, фейковый VPN, Device Admin и удаляет оба этапа трояна в правильном порядке.

---

## Как убедиться, что наш APK — НЕ вирус?

После заражения через `.apk` из Telegram недоверие к любым файлам абсолютно правильно. Поэтому:
1. **Нет права на интернет (`NO INTERNET`):** в манифесте явно вырезаны `INTERNET`, `ACCESS_NETWORK_STATE`, `ACCESS_WIFI_STATE`.
2. **Публичная сборка в GitHub Actions:** APK в *Releases* собирается серверами GitHub прямо из этого открытого кода. Вместе с APK публикуется автоматический отчёт `PERMISSIONS_AUDIT.txt` (если вдруг появится право `INTERNET`, сборка автоматически падает) и хеш `SHA256SUMS.txt`.
3. **Нет обфускации (`minifyEnabled false`):** любой специалист может декомпилировать APK в JADX и сверить с исходным кодом.
4. Подробнее — в [SECURITY.md](SECURITY.md).

---

## Как опубликовать на своём GitHub и автоматически получить готовый релиз APK

1. Создайте новый публичный репозиторий на GitHub (например, `anti-tgvideo-cleaner`).
2. Залейте эту папку в репозиторий и создайте первый тег релиза:
   ```bash
   git init
   git add .
   git commit -m "Initial release: Anti-TgVideo Cleaner"
   git branch -M main
   git remote add origin https://github.com/Belli666/anti-tgvideo-cleaner.git
   git push -u origin main
   git tag v1.0.0
   git push origin v1.0.0
   ```
3. Через 1–2 минуты во вкладке **Actions** автоматически пройдёт сборка, юнит-тесты и аудит прав, а во вкладке **Releases** появится готовый релиз **`v1.0.0`** с файлами `Anti-TgVideo-Cleaner-v1.0.0.apk`, `PERMISSIONS_AUDIT.txt`, `SHA256SUMS.txt` и ПК-скриптами!
4. *(Опционально — включить веб-помощник без скачивания APK)*: в настройках репозитория откройте **Settings → Pages → Build and deployment → Source: Deploy from a branch → Branch: `main` / `/docs` → Save**. Страница откроется по адресу `https://belli666.github.io/anti-tgvideo-cleaner/`.
5. *(Опционально — постоянный ключ подписи для будущих обновлений APK)*: добавьте в **Settings → Secrets and variables → Actions** секреты `KEYSTORE_BASE64`, `KEYSTORE_PASSWORD`, `KEY_ALIAS`, `KEY_PASSWORD`. Без них сборка всё равно работает и подписывает APK автоматически, просто при обновлении на следующую версию старую нужно будет сначала удалить.

---

## Лицензия
Распространяется под лицензией [MIT License](LICENSE).
