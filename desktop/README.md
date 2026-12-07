# Enigma для Windows

В готовом архиве находятся `EnigmaClient.exe`, библиотеки в `_internal`, ресурсы в `assets` и Tor с Lyrebird в `Plug`. Распакуйте архив полностью и запустите EXE из распакованной папки.

## Сборка

В Windows x64 установите Python 3.14. Скачайте из [архива Tor Project](https://archive.torproject.org/tor-package-archive/torbrowser/15.0.24/) Windows x64 Tor Expert Bundle 15.0.24. Поместите `tor/tor.exe` и `tor/pluggable_transports/lyrebird.exe` в папку `Plug` внутри `desktop`. Enigma проверяет контрольные суммы этих файлов при запуске.

Из каталога `desktop` выполните в PowerShell:

```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\build_client.ps1
```

Сборка находится в `release/EnigmaClient`. Тесты запускаются командой `.\.venv\Scripts\python.exe -m unittest discover`.
