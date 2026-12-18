# CPS SecMon — Система мониторинга ИБ кибер-физической системы

Программный комплекс мониторинга информационной безопасности для встраиваемых Linux-контроллеров на базе **Raspberry Pi 5 (ARM64 / Debian)**.

Живая демо-панель (режим симуляции событий): https://durka225.github.io/cps-security-monitor/

## Структура исходного кода

- `shared/` — общий бинарный протокол обмена `cps_protocol.h` (`struct cps_kernel_event`) между ядром и пользовательским пространством.
- `kernel/` — загружаемый модуль ядра Linux (`cps_secmon.ko`, C):
  - `ring_buffer.c` — потокобезопасный кольцевой буфер (`spin_lock_irqsave`, `wait_queue_head_t`).
  - `chardev.c` — символьное устройство `/dev/cps_secmon` (`read`, `poll`).
  - `proc_monitor.c` — tracepoints `sched_process_exec` и `sched_process_exit`.
  - `device_monitor.c` — уведомители USB, сетевых интерфейсов, PCI и platform-шины.
  - `integrity_monitor.c` — отслеживание загрузки/выгрузки модулей ядра и флагов `taints`.
- `daemon/` — служба пользовательского пространства (`cps-secmon-daemon`, C++20, `cpp-httplib`, `nlohmann/json`):
  - `domain/` — доменные модели данных.
  - `infrastructure/` — чтение `/dev/cps_secmon`, проверка Secure Boot / Lockdown / `sig_enforce`, срезы `/proc` и `/sys`, хранилище событий.
  - `application/` — движок правил ИБ (`PROC-*`, `DEV-*`, `KRN-*`, `BOOT-*`) и оркестрация потоков.
  - `presentation/` — JSON-сериализация, REST API (`/api/v1/*`) и поток Server-Sent Events (`/api/v1/events/stream`).
- `web/` — веб-панель оператора (React 18, TypeScript, Vite) с поддержкой реального бэкенда и автономного режима симуляции (`VITE_DEMO_MODE=true`).

## Сборка и запуск на Raspberry Pi 5 (Debian ARM64)

```bash
# Зависимости
sudo apt update && sudo apt install -y \
  "linux-headers-$(uname -r)" build-essential cmake nlohmann-json3-dev nodejs npm

# 1. Модуль ядра
make -C kernel
sudo insmod kernel/cps_secmon.ko

# 2. Userspace-демон
cmake -S daemon -B daemon/build -DCMAKE_BUILD_TYPE=Release
cmake --build daemon/build -j"$(nproc)"

# 3. Веб-панель
(cd web && npm install && npm run build)

# 4. Запуск
sudo ./daemon/build/cps-secmon-daemon \
  --host 0.0.0.0 --port 8080 --device /dev/cps_secmon --web-root ./web/dist
```

После запуска панель доступна на `http://<IP_RPI5>:8080`.
