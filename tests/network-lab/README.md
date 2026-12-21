# Изолированные проверки Windows

Только в одноразовой Windows Sandbox. Скрипт sandbox_routes.py меняет правила Windows Firewall, поднимает тестовый TUN и перезапускает Ethernet гостевой системы. Не запускать на рабочем компьютере. Не подключать каталоги пользователя и рабочие профили.

Для проверок в гостевой системе нужны Python 3.12 в C:\Runtime с psutil и websocket-client, Edge и папка C:\Evidence. В C:\Tools поместите fixture_gate.exe из cargo build --locked --manifest-path core/Cargo.toml --example fixture_gate, Xray, sing-box и wintun.dll. В C:\Code1\defs.ps1 сохраните firewall.SYNC_FUNCTIONS с кодировкой UTF-8 с BOM. Задайте YG_ISOLATED_LAB=1 только внутри VM.

- sandbox_routes.py wan проверяет запреты для двух одноимённых копий curl с внешней HTTPS-целью.
- sandbox_routes.py tun проверяет локальный приёмник через TUN, IPv4, IPv6, UDP, новые и ранее открытые TCP. Контрольные адреса стенда дополнительно закрыты на Ethernet.
- sandbox_https.py loss проверяет потерю Xray. Режимы sites и sites-headless открывают Ozon и ChatGPT в разных вкладках чистого профиля Edge. Режим shop-control открывает только Ozon без локального прокси. Режим exits сравнивает IP по трём HTTPS-сервисам без вывода адресов.
- Для sandbox_https.py, кроме shop-control, подготовьте в госте C:\YG\first.json с одним тестовым HTTP-входом 127.0.0.1 на порту 19081 и выходами vless и blackhole в формате xray_config.build. Не добавляйте конфигурацию и журналы в Git.
- browser.py и firewall.ps1 предназначены для отдельного автономного прогона без сети. Для browser.py поместите fixture_gate.exe рядом со скриптом. Для firewall.ps1 нужен defs.ps1 рядом со скриптом.

Проверяйте главный документ, состояние интерфейса и фактическую доставку трафика. Успешный запуск браузера ещё не подтверждает доступ к сайту. Завершив проверку, закройте одноразовую VM.
