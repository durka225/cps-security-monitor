# CPS Security Monitor

Мониторинг системных и аппаратных событий Linux. Модули ядра передают события через UAPI.
Демон C++ применяет правила и сохраняет события в SQLite. Интерфейс React подключается к API или
запускается как автономное демо.

## QEMU

Из корня репозитория запустите `docker compose up --build` и дождитесь сообщения
`CPS guest ready`. Гостевой Debian ARM64 собирает и загружает модули ядра.
Журнал открывается по адресу `http://127.0.0.1:8080/#/events`.

Чтобы увидеть живое событие, подключите виртуальное USB-устройство:

```bash
docker compose exec -T qemu python3 /src/qemu/qmp.py usb-add
```

В журнале появится строка подключения USB с источником «Ядро». Удалить устройство можно
командой `docker compose exec -T qemu python3 /src/qemu/qmp.py usb-del`.

## Автономное демо

Онлайн-демо доступно на GitHub Pages: https://durka225.github.io/cps-security-monitor/

Для локального запуска требуется Node.js 22.22.0 или совместимая более новая версия.

```bash
cd frontend
npm ci
npm run build:demo
npm run preview -- --port 4173
```

## Сборка для Linux

На Debian 13 установите CMake, GCC, Make, заголовки запущенного ядра, pahole и библиотеки разработки:

```bash
sudo apt install cmake make g++ "linux-headers-$(uname -r)" kmod pahole \
  libdrogon-dev libjsoncpp-dev libyaml-cpp-dev libyaml-dev libsqlite3-dev \
  libssl-dev libpq-dev libmariadb-dev libhiredis-dev uuid-dev zlib1g-dev libbrotli-dev
make -C kernel
cmake -S userspace -B build/cpp -DCMAKE_BUILD_TYPE=Release
cmake --build build/cpp -j2
(cd frontend && npm ci && npm run build)
```

На поддерживаемой системе с systemd команда `sudo bash deploy/install.sh pi5` устанавливает
собранные компоненты и запускает демон. Для ручной установки на Raspberry Pi нужны ARM64 и заголовки
именно запущенного ядра.

Профили находятся в `profiles/`, каталог и схема в `shared/`, спецификация API в
[`docs/openapi.yaml`](docs/openapi.yaml). Физические сенсоры, интерфейсы Raspberry Pi и
состояния Secure Boot и LUKS зависят от окружения.
