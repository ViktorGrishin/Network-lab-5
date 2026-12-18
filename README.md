# Network lab 5

Учебный SOCKS5-прокси на Python. Поддерживает команду CONNECT к IPv4-адресу или доменному имени.

## Установка и запуск

Команды для Linux с Python 3.12. Выполните их из каталога проекта.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python main.py 1080
```

Прокси слушает `127.0.0.1:1080`. Первый аргумент задаёт порт. Вторым можно указать DNS-резолвер в формате `IPv4:порт`, например `python main.py 1080 1.1.1.1:53`. По умолчанию используется первый IPv4-резолвер из `/etc/resolv.conf`.

## Проверка

В другом терминале выполните команду. Флаг `--socks5-hostname` передаёт имя сайта прокси для разрешения через DNS.

```bash
curl --socks5-hostname 127.0.0.1:1080 https://example.org/
```
