# Сервер Enigma

Сервер запускается на Linux и публикует onion-сервис. Пример ниже рассчитан на Debian и Armbian с systemd. Настройте SMTP для регистрации и восстановления паролей.

## Установка

Из каталога `server` выполните:

```sh
sudo apt install python3 python3-venv tor obfs4proxy
getent group enigma-server >/dev/null || sudo groupadd --system enigma-server
id -u enigma-server >/dev/null 2>&1 || sudo useradd --system --gid enigma-server --no-create-home --shell /usr/sbin/nologin enigma-server
sudo install -d -m 755 /opt/enigma-server
sudo cp -r enigma run_server_headless.py configure_smtp.py requirements.txt /opt/enigma-server/
sudo python3 -m venv /opt/enigma-server/.venv
sudo /opt/enigma-server/.venv/bin/python -m pip install -r /opt/enigma-server/requirements.txt
sudo install -d -m 750 -o root -g enigma-server /etc/enigma
sudo install -m 640 -o root -g enigma-server /dev/null /etc/enigma/bridges.txt
sudo install -m 600 server.env.template /etc/enigma/server.env
```

Заполните `/etc/enigma/server.env` параметрами своего SMTP. Enigma использует TLS для SMTP. Чтобы использовать мосты, укажите по одному мосту obfs4 на строку в `/etc/enigma/bridges.txt`. Пустой файл означает прямое подключение Tor. Команды установки выше рассчитаны на чистый сервер.

```sh
sudo install -m 644 enigma-server.service /etc/systemd/system/enigma-server.service
sudo systemctl daemon-reload
sudo systemctl enable --now enigma-server.service
sudo journalctl --namespace=enigma -u enigma-server.service -n 40 --no-pager
sudo cat /var/lib/enigma-server/connection_link.txt
```

Ссылка создаётся после запуска Tor. Она содержит сертификат, по которому клиенты проверяют сервер. Передавайте ссылку через доверенный канал. Каталог `/var/lib/enigma-server` хранит SQLite, вложения, сертификат и постоянный адрес onion-сервиса. Для переноса действующего сервера сохраните согласованную резервную копию всего каталога после остановки службы.

Порядок обновления, резервного копирования и проверки ошибок описан в [руководстве по эксплуатации](../docs/server-operations.md).

## Тесты

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m unittest discover
```

Для проверки обмена с Windows-клиентом нужен соседний каталог `desktop`. Установите `ENIGMA_REQUIRE_TCP_TEST=1`, чтобы тест считал невозможность открыть локальное соединение ошибкой.
