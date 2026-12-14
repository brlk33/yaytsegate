"""Windows for the read-only checks and the file encryption (spec items 16, 19, 31-33, 56-62, 70).

Each tool runs its work off the interface thread and shows the result in the shared friendly dialog. Nothing here
changes Windows: the checks only read, and encryption always writes a new file next to the original.
"""
from pathlib import Path

from PySide6.QtWidgets import QFileDialog, QLabel, QScrollArea, QVBoxLayout, QWidget

from i18n import tr
from interface import C, px
from widgets import alert, ask_text, label, run_task, show_dialog, wrapped

TONE = {"found": "red", "possible": "orange", "unchecked": "text3", "clear": "green",
        "problem": "red", "attention": "orange", "checked": "green"}
WORD = {"found": ("Найдено", "Found"), "possible": ("Возможно", "Possible"), "unchecked": ("Не проверено", "Not checked"),
        "clear": ("Не найдено", "Not found")}


def _list(rows, height=360):
    """A scrolling column of (state word, tone, title, details) rows for the dialog."""
    body = QWidget(objectName="list")
    column = QVBoxLayout(body)
    column.setContentsMargins(0, 0, px(6), 0)
    column.setSpacing(px(10))
    for word, tone, title, details in rows:
        if word is None:
            column.addWidget(label(title, "section"))
            if details:
                column.addWidget(wrapped(details, "desc"))
            continue
        head = QLabel(f"<b>{title}</b>" + (f" &nbsp;<span style='color:{C.get(tone, C['text3'])}'>{word}</span>"
                                           if word else ""))
        head.setWordWrap(True)
        column.addWidget(head)
        if details:
            text = wrapped(details, "desc")
            text.setTextInteractionFlags(text.textInteractionFlags() | text.textInteractionFlags().TextSelectableByMouse)
            column.addWidget(text)
    column.addStretch()
    scroll = QScrollArea(widgetResizable=True)
    scroll.setMinimumHeight(px(min(height, 120 + 46 * len(rows))))
    scroll.setMaximumHeight(px(height))
    scroll.setWidget(body)
    return scroll


def _working(window, text):
    notify = getattr(window, "notify", None)
    if notify:
        notify(text)


def hardware(window):
    """What this computer tells programs about itself (spec 31-33)."""
    import hardware_audit
    _working(window, tr("Читаю сведения о компьютере…", "Reading what the computer reports…"))

    def shown(report, error):
        if error:
            alert(window, tr("Компьютер", "Computer"), str(error))
            return
        rows = [(None, "", tr("Общие характеристики", "General characteristics"),
                 tr("Есть у тысяч таких же компьютеров.", "Shared by thousands of similar computers."))]
        for trait in report.traits:
            rows.append(("", "", trait.title, ", ".join(str(value) for value in trait.values) or "—"))
        rows.append((None, "", tr("Идентификаторы", "Identifiers"),
                     tr("Номера, по которым программу или компьютер можно узнать снова. Показаны частично.",
                        "Numbers that let a program recognise this computer again. Shown partly hidden.")))
        for item in report.identifiers:
            levels = "; ".join(f"{tr(*hardware_audit.LEVELS[level])}: {tr(*hardware_audit.READABLE[state]).lower()}"
                               for level, state in item.readable.items() if level in hardware_audit.LEVELS)
            value = ", ".join(item.shown) if item.shown else (tr("нет или пусто", "none or empty")
                                                               if item.present is False else tr("не прочитано",
                                                                                                "not read"))
            details = f"{item.category_title}. {value}." + (f"\n{levels}." if levels else "") + \
                (f"\n{item.note}" if item.note else "")
            rows.append(("", "", item.title, details))
        if not report.probe_ok:
            rows.insert(0, ("", "orange", tr("Часть сведений не прочитана", "Some details could not be read"),
                            tr("PowerShell не ответил: список неполный.", "PowerShell did not answer: the list is "
                               "incomplete.")))
        extra = QWidget()
        box = QVBoxLayout(extra)
        box.setContentsMargins(0, 0, 0, 0)
        box.addWidget(_list(rows, 420))
        show_dialog(window, tr("Компьютер", "Computer"), tr("Что компьютер сообщает о себе",
                                                           "What this computer tells about itself"),
                    report.note, extra=extra)
    run_task(window, hardware_audit.run, shown)


def disks(window):
    """Drive encryption (spec 59-60). Never switches BitLocker on or off."""
    import disk_encryption
    _working(window, tr("Проверяю шифрование дисков…", "Checking drive encryption…"))

    def work():
        drives = disk_encryption.report()
        return drives, disk_encryption.summary_text(drives)

    def shown(result, error):
        if error:
            alert(window, tr("Шифрование дисков", "Drive encryption"), str(error))
            return
        drives, summary = result
        rows = [("", "green" if drive.protected else "orange" if drive.state == "off" else "text3",
                 f"{drive.letter}  {drive.title}", drive.advice) for drive in drives]
        show_dialog(window, tr("Шифрование дисков", "Drive encryption"), summary,
                    tr("Только проверка: Яйцегейт не включает и не выключает BitLocker.",
                       "Check only: Yaytsegate never turns BitLocker on or off."), extra=_list(rows, 320))
    run_task(window, work, shown)


def network(window):
    """DNS (spec 16) and the local network (spec 19): read-only, nothing leaves the computer."""
    import dns_audit
    import lan_audit
    _working(window, tr("Проверяю DNS и локальную сеть…", "Checking DNS and the local network…"))

    def work():
        return dns_audit.audit(), lan_audit.audit()

    def shown(result, error):
        if error:
            alert(window, tr("Сеть", "Network"), str(error))
            return
        dns, lan = result
        rows = [(None, "", "DNS", tr("Кто узнаёт, какие сайты ты открываешь.", "Who learns which sites you open."))]
        rows += [(tr(*WORD.get(check.state, ("", ""))), TONE.get(check.state, "text3"), check.title,
                  "\n".join(part for part in (check.detail, check.advice) if part)) for check in dns]
        rows.append((None, "", tr("Локальная сеть", "Local network"),
                     tr("Wi-Fi, профиль сети, удалённый доступ, открытые порты и общие папки.",
                        "Wi-Fi, network profile, remote access, open ports and shared folders.")))
        rows += [(tr(*WORD.get(check.state, ("", ""))), TONE.get(check.state, "text3"), check.title,
                  "\n".join(part for part in (check.detail, check.advice) if part)) for check in lan]
        problems = sum(check.state == "found" for check in dns + lan)
        head = tr("Замечаний нет", "No findings") if not problems else tr(f"Замечаний: {problems}",
                                                                           f"Findings: {problems}")
        show_dialog(window, tr("DNS и локальная сеть", "DNS and local network"), head,
                    tr("Читались только настройки этого компьютера, в интернет ничего не отправлялось. Другие "
                       "устройства в сети не сканировались.",
                       "Only this computer's settings were read; nothing was sent online. Other devices on the "
                       "network were not scanned."), extra=_list(rows, 420))
    run_task(window, work, shown)


def link(window):
    """Check a link before opening it (spec 70). The link is never visited."""
    import link_check
    text = ask_text(window, tr("Проверить ссылку", "Check a link"),
                    tr("Вставь ссылку. Яйцегейт не открывает её и никуда не отправляет.",
                       "Paste a link. Yaytsegate does not open it or send it anywhere."), "https://…")
    if not text:
        return
    report = link_check.check_url(text)
    head = {"problem": tr("Похоже на обман", "Looks like a trick"),
            "attention": tr("Есть подозрительные признаки", "Some suspicious signs")}.get(
        report.state, tr("Явных признаков обмана нет", "No obvious signs of a trick"))
    rows = [("", "", tr("Сайт", "Site"), report.readable_host or report.host or "—")]
    rows += [("", "red" if signal.level == link_check.HIGH else "orange", signal.text, "") for signal in report.signals]
    show_dialog(window, tr("Проверить ссылку", "Check a link"), head,
                report.shown + "\n\n" + tr("Это проверка по виду ссылки, а не гарантия: сайт без признаков тоже "
                                           "может быть опасным.",
                                           "This judges how the link looks, not a guarantee: a site without signs "
                                           "can still be dangerous."), extra=_list(rows, 260))


def file_keys(window):
    import user_keys
    title = tr("Мой ключ для файлов", "My file key")
    ring = user_keys.default()
    try:
        active = ring.active("files")
        hybrid = active and active.public.startswith("age1pq1")
        action = show_dialog(window, title, tr("Получить файл без пароля", "Receive a file without a password"),
            tr("Отдай отправителю открытый ключ. Сохрани защищённую копию личного ключа до переустановки Windows. "
               "Старые ключи останутся для чтения файлов.",
               "Share your public key. Back up your private key before reinstalling Windows. Old keys can still open files."),
            actions=(("public", tr("Сохранить открытый ключ", "Save public key") if hybrid else
                      tr("Создать гибридный ключ age", "Create hybrid age key")),
                     ("export", tr("Копия личного ключа", "Back up private key")),
                     ("import", tr("Восстановить из копии", "Restore backup")),
                     ("cancel", tr("Отмена", "Cancel"))), default="public")
        if action == "public":
            path, _ = QFileDialog.getSaveFileName(window, title, "age-public.txt")
            if path:
                if not hybrid:
                    ring.generate("files")
                ring.export_public("files", path)
                alert(window, title, tr("Открытый ключ сохранён. Этот файл можно отправить.",
                                        "Public key saved. You can share this file."))
            return
        if action not in ("import", "export"):
            return
        if action == "export" and not active:
            alert(window, title, tr("Сначала создай ключ.", "Create a key first."))
            return
        path, _ = (QFileDialog.getOpenFileName(window, title) if action == "import" else
                   QFileDialog.getSaveFileName(window, title, "my-private-key.age"))
        if not path:
            return
        secret = ask_text(window, title, tr("Пароль от копии", "Backup passphrase"), secret=True)
        if not secret:
            return
        if action == "export":
            if len(secret) < 12 or ask_text(window, title, tr("Повтори пароль", "Repeat passphrase"), secret=True) != secret:
                alert(window, title, tr("Нужно от 12 знаков и два одинаковых ввода.", "Enter 12 or more characters twice."))
                return
            work = lambda: ring.export_secret(active.id, path, secret)
        else:
            work = lambda: ring.import_secret(path, secret, "files", active=active is None)
        def done(result, error):
            if error:
                alert(window, title, tr("Проверь файл и пароль.", "Check the file and passphrase."))
            elif action == "export":
                alert(window, title, tr("Копия сохранена. Никому её не отправляй.", "Backup saved. Keep it private."))
            else:
                alert(window, title, tr(f"Добавлено ключей — {len(result)}", f"Keys added — {len(result)}"))
        run_task(window, work, done)
    except (ValueError, OSError, RuntimeError) as error:
        alert(window, title, str(error))


def encrypt(window):
    """Encrypt a file with a passphrase into "<name>.age", or open such a file (spec 56-58)."""
    import file_crypto
    path, _ = QFileDialog.getOpenFileName(window, tr("Файл для шифрования или расшифровки",
                                                    "File to encrypt or decrypt"))
    if not path:
        return
    opening = file_crypto.is_age(path)
    by_key = False
    if opening:
        try:
            by_key = not file_crypto.inspect(path)["passphrase"]
        except (OSError, file_crypto.CryptoError):
            alert(window, "age", tr("Проверь формат файла.", "Check the file format."))
            return
    else:
        choice = show_dialog(window, "age", tr("Как закрыть файл?", "How to encrypt?"),
            tr("Для гибридного шифрования попроси у получателя открытый ключ age1pq1. Сверь его по другому каналу.",
               "For hybrid encryption get the recipient’s age1pq1 public key. Verify it via another channel."),
            actions=(("pass", tr("Паролем", "Passphrase")), ("key", tr("Ключом", "Public key")),
                     ("cancel", tr("Отмена", "Cancel"))), default="pass")
        if choice not in ("pass", "key"):
            return
        by_key = choice == "key"
    if by_key and opening:
        import user_keys
        work = lambda: file_crypto.decrypt_file(path, identities=user_keys.default().identities("files"))
    elif by_key:
        key_path, _ = QFileDialog.getOpenFileName(window, tr("Открытый ключ получателя", "Recipient public key"))
        if not key_path:
            return
        try:
            with Path(key_path).open("rb") as source:
                raw = source.read(16385)
            if len(raw) > 16384:
                raise ValueError()
            key, = [line.strip() for line in raw.decode("utf-8-sig").splitlines()
                    if line.strip() and not line.strip().startswith("#")]
            if not key.startswith("age1pq1") or not file_crypto.is_recipient(key):
                raise ValueError()
        except (ValueError, OSError):
            alert(window, "age", tr("Выбери текстовый файл с одним открытым ключом age1pq1.",
                                    "Choose a text file containing one age1pq1 public key."))
            return
        work = lambda: file_crypto.encrypt_file(path, recipients=[key])
    elif opening:
        secret = ask_text(window, tr("Расшифровать", "Decrypt"), tr("Пароль от файла", "The file's passphrase"),
                          secret=True)
        if not secret:
            return
        work = lambda: file_crypto.decrypt_file(path, passphrase=secret)   # noqa: E731
    else:
        secret = ask_text(window, tr("Зашифровать", "Encrypt"), tr(
            "Придумай пароль. Без него файл не открыть — восстановить пароль нельзя.",
            "Choose a passphrase. The file can't be opened without it, and it can't be recovered."), secret=True)
        if not secret:
            return
        again = ask_text(window, tr("Зашифровать", "Encrypt"), tr("Повтори пароль", "Repeat the passphrase"),
                         secret=True)
        if again != secret:
            alert(window, tr("Зашифровать", "Encrypt"), tr("Пароли не совпали. Файл не зашифрован.",
                                                          "The passphrases differ. Nothing was encrypted."))
            return
        if len(secret) < 10:
            alert(window, tr("Зашифровать", "Encrypt"), tr(
                "Пароль короче 10 знаков легко подобрать. Возьми фразу из нескольких слов.",
                "A passphrase under 10 characters is easy to guess. Use a phrase of several words."))
            return
        work = lambda: file_crypto.encrypt_file(path, passphrase=secret)   # noqa: E731
    _working(window, tr("Работаю с файлом…", "Working on the file…"))

    def shown(target, error):
        if error:
            alert(window, tr("Шифрование", "Encryption"), {
                "WrongKey": tr("Восстанови личный ключ из копии.", "Restore your private key.") if by_key else
                            tr("Пароль не подходит.", "Wrong passphrase."),
                "Damaged": tr("Файл повреждён.", "The file is damaged.")}.get(type(error).__name__, str(error)))
            return
        if opening:
            show_dialog(window, tr("Расшифровать", "Decrypt"), tr("Файл расшифрован", "File decrypted"), str(target))
        else:
            show_dialog(window, tr("Зашифровать", "Encrypt"), tr("Файл зашифрован", "File encrypted"),
                        f"{target}\n\n" + file_crypto.instructions(not by_key) + "\n\n" +
                        tr("Оригинал остался на месте.", "The original stays where it was."))
    run_task(window, work, shown)

def connection_security(window, rule_id=None):
    """No packet capture. Only open a fixed test page after a click. Never send the saved URL to a test service."""
    import link_router
    import routing_rules
    import browser_roles
    import global_mode
    import site_access
    title = tr("Шифрование соединения", "Connection encryption")
    rule = next((r for r in window.rules if r.id == rule_id and r.kind == "site"), None)
    if rule_id and not rule:
        return
    browser = (browser_roles.private_exe() if rule and rule.private_only else
               (rule.browser if rule else None) or link_router.fallback())
    data = window.data
    selected = data.get("selected")
    requested = global_mode.rule_profile(rule, data.get("approved")) if rule else None
    server = next((s for s in data.get("servers", []) if s.id == (requested or selected)), None)
    rows = []
    if rule:
        secure = rule.target.casefold().startswith("https://")
        rows.append(("", "", tr("Адрес с HTTPS", "HTTPS address") if secure else
                     tr("Адрес без HTTPS", "HTTP address"),
                     tr("В Chrome или Brave открой сайт, нажми F12 и выбери «Безопасность». "
                        "X25519MLKEM768 означает гибридный обмен ключами для этого соединения. "
                        "Не игнорируй предупреждение о сертификате.",
                        "In Chrome or Brave open the site, press F12 and select Security. "
                        "X25519MLKEM768 means hybrid key exchange on this connection. Never ignore certificate warnings.")
                     if secure else tr("Не вводи пароли. Проверь, есть ли у сайта HTTPS.",
                                       "Avoid entering passwords. Check if the site offers HTTPS.")))
    if rule and rule.route == "direct":
        vpn = tr("Для этого сайта выбран выход без VPN.", "This site is set to connect without VPN.")
    elif not data.get("vpn_port") or not selected:
        vpn = tr("VPN недоступен. Сначала проверь подключение.", "VPN unavailable. Check your connection first.")
    elif not server:
        vpn = tr("Сервер не найден.", "Server unavailable.")
    else:
        vpn = (server.risk + ". " if server.risk else "") + tr(
            "По настройкам сервера нельзя подтвердить гибридное шифрование. "
            "Проверь его в приложении и у провайдера VPN. Одного названия протокола недостаточно.",
            "Settings cannot confirm hybrid encryption. Check your VPN app and provider. Protocol names alone do not prove it.")
    rows.extend([("", "", "VPN", vpn),
                 ("", "", tr("Браузер", "Browser"),
                  tr("Тест Cloudflare покажет обмен ключами только с тестовой страницей. "
                     "Ищи X25519MLKEM768. Сайт увидит обычные данные подключения.",
                     "The Cloudflare test covers only that page. Look for X25519MLKEM768. It receives connection data.")),
                 ("", "", tr("Вход без пароля", "Passkeys"),
                  tr("Новый ключ входа должны поддерживать и сайт, и менеджер паролей. "
                     "Сохрани старый до проверки нового. На webauthn.io используй вымышленное имя.",
                     "Both site and password manager must support the new key. Keep your old one until tested. "
                     "Use a made-up name on webauthn.io.")),
                 ("", "", tr("Сообщения и файлы", "Messages and files"),
                  tr("Обнови мессенджер и сверяй код собеседника по другому каналу. "
                     "Для файлов есть гибридные ключи age в разделе «Отправка».",
                     "Update your messenger and verify safety numbers separately. Use hybrid age keys under Sending."))])
    actions = [("cloud", tr("Тест Cloudflare", "Cloudflare test")), ("keys", tr("Тест на webauthn.io", "Test on webauthn.io"))]
    if rule:
        actions.append(("site", tr("Открыть свой сайт", "Open my site")))
    actions.append(("close", tr("Закрыть", "Close")))
    answer = show_dialog(window, title, tr("Что можно проверить", "What you can check"),
                         tr("Браузер для теста — ", "Test browser — ") + (Path(browser).stem if browser else "—"),
                         extra=_list(rows, 280), actions=actions)
    if answer == "site" and rule:
        window.catalog.launch.emit(rule.id)
        return
    url = {"cloud": "https://pq.cloudflareresearch.com/", "keys": "https://webauthn.io/"}.get(answer)
    if not url:
        return

    def open_test():
        if not browser or not Path(browser).is_file():
            raise OSError(tr("Выбери браузер.", "Choose a browser."))
        # A more restrictive rule on the test host must not be bypassed.
        if link_router.rule_for(url, routing_rules.load()):
            return link_router.open_url(url)
        test_rule = routing_rules.make_rule("site", "", url, browser=browser)
        site_access.require_route(test_rule, browser, url)
        import subprocess
        import site_profiles
        args = site_profiles.command(browser, url, rule) if rule and rule.isolated else [browser, url]
        subprocess.Popen(args, close_fds=True)
    run_task(window, open_test, lambda _v, error: alert(window, title, str(error)) if error else None)
