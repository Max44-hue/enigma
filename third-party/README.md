# Сторонние компоненты

Лицензия Enigma распространяется на код Enigma. Сторонние компоненты сохраняют свои лицензии. Ниже указаны версии и места, где доступны их исходники. Исходники Enigma и скрипты сборки доступны под тегом соответствующего [релиза](https://github.com/Max44-hue/enigma/releases).

## Windows

| Компонент | Версия и исходники |
| --- | --- |
| Tor Expert Bundle | [15.0.24, оригинальный архив и подписи](https://archive.torproject.org/tor-package-archive/torbrowser/15.0.24/), [система сборки Tor Project](https://gitlab.torproject.org/tpo/applications/tor-browser-build) |
| Tor | [0.4.9.13](https://dist.torproject.org/tor-0.4.9.13.tar.gz) |
| Lyrebird | [0.8.1](https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird/-/tree/lyrebird-0.8.1) |
| CPython | [3.14.4](https://www.python.org/downloads/release/python-3144/) |
| PyInstaller | [6.22.3](https://pypi.org/project/pyinstaller/6.22.3/#files), GPL с исключением для сгенерированных приложений |
| PyQt5 и SIP | [PyQt5 5.15.11](https://pypi.org/project/PyQt5/5.15.11/#files), [PyQt5-sip 12.20.1](https://pypi.org/project/PyQt5-sip/12.20.1/#files) |
| Qt | [5.15.2](https://download.qt.io/archive/qt/5.15/5.15.2/single/). Библиотеки Qt поставляются отдельными DLL в `_internal/PyQt5/Qt5`. |
| Pillow | [12.3.0](https://pypi.org/project/Pillow/12.3.0/#files), [библиотеки из пакета Pillow](https://pillow.readthedocs.io/en/stable/about.html#third-party-libraries) |
| PyNaCl и libsodium | [PyNaCl 1.6.2 с исходниками libsodium](https://pypi.org/project/PyNaCl/1.6.2/#files) |
| cffi | [2.1.1](https://pypi.org/project/cffi/2.1.1/#files) |
| PySocks | [1.7.1](https://pypi.org/project/PySocks/1.7.1/#files) |
| Stem | [1.8.2](https://pypi.org/project/stem/1.8.2/#files) |

Уведомления из оригинального Tor Expert Bundle собраны в [tor-expert](tor-expert). Лицензии среды исполнения Windows находятся в [windows](windows). Эти материалы включены в архив клиента.

## Android

Версии зависимостей закреплены в [Gradle](../android/app/build.gradle.kts). [Лицензии и ссылки на исходники APK](../android/app/src/main/assets/licenses/SOURCE.txt) также включены в сам APK.
