# Enigma для Android

Требуется Android 10 или новее. Enigma использует встроенный Tor и принимает ссылку Enigma v2.

## Сборка

Установите JDK 17 и Android SDK Platform 35. Укажите путь к SDK через `ANDROID_HOME` или откройте каталог `android` в Android Studio. Из этого каталога запустите:

```powershell
.\gradlew.bat :app:assembleDebug :app:lintDebug
```

На Linux и macOS используйте `./gradlew`. APK появится в `app/build/outputs/apk/debug/app-debug.apk`. Сборка для публикации требует ключа, управляемого владельцем дистрибутива.

Уведомления о лицензиях библиотек включены в ресурсы APK.
