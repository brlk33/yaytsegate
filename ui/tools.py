"""Windows for the read-only checks and the file encryption (spec items 16, 19, 31-33, 56-62, 70).

Each tool runs its work off the interface thread and shows the result in the shared friendly dialog. Nothing here
changes Windows: the checks only read, and encryption always writes a new file next to the original.
"""
from pathlib import Path

from PySide6.QtWidgets import QFileDialog, QLabel, QScrollArea, QVBoxLayout, QWidget

from i18n import tr
from interface import C, px
from widgets import alert, ask_text, label, run_task, show_dialog, wrapped
from ui.text import Paragraph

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
        head = Paragraph(f"<b>{title}</b>" + (f" &nbsp;<span style='color:{C.get(tone, C['text3'])}'>{word}</span>"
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
                 tr("Такие же у тысяч других компьютеров. По ним вас не узнать.", "Thousands of other computers have the same. They can't be "
                                                          "used to recognise you."))]
        for trait in report.traits:
            rows.append(("", "", trait.title, ", ".join(str(value) for value in trait.values) or "—"))
        rows.append((None, "", tr("Идентификаторы", "Identifiers"),
                     tr("По этим номерам программа узнает именно ваш компьютер. Здесь они показаны не полностью.",
                        "By these numbers a program recognises this very computer. They're shown in part here.")))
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
                            tr("Windows ответила не на всё, поэтому список неполный.", "Windows didn't answer everything, so the "
                                                                          "list is incomplete.")))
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
                    tr("Яйцегейт только проверяет. Включить BitLocker можно в настройках Windows.",
                       "Yaytsegate only checks. You can turn BitLocker on in Windows settings."), extra=_list(rows, 320))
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
        rows = [(None, "", "DNS", tr("Кто узнаёт, какие сайты вы открываете.", "Who learns which sites you open."))]
        rows += [(tr(*WORD.get(check.state, ("", ""))), TONE.get(check.state, "text3"), check.title,
                  "\n".join(part for part in (check.detail, check.advice) if part)) for check in dns]
        rows.append((None, "", tr("Локальная сеть", "Local network"),
                     tr("Может ли кто-то подключиться к вашему компьютеру.",
                        "Whether someone can connect to your computer.")))
        rows += [(tr(*WORD.get(check.state, ("", ""))), TONE.get(check.state, "text3"), check.title,
                  "\n".join(part for part in (check.detail, check.advice) if part)) for check in lan]
        problems = sum(check.state == "found" for check in dns + lan)
        head = tr("Замечаний нет", "No findings") if not problems else tr(f"Замечаний: {problems}",
                                                                           f"Findings: {problems}")
        show_dialog(window, tr("DNS и локальная сеть", "DNS and local network"), head,
                    tr("Яйцегейт прочитал настройки этого компьютера. Другие устройства он не трогал и ничего никуда "
                       "не отправлял.",
                       "Yaytsegate read this computer's settings. It didn't touch other devices or send anything "
                       "anywhere."), extra=_list(rows, 420))
    run_task(window, work, shown)


def link(window):
    """Check a link before opening it (spec 70). The link is never visited."""
    import link_check
    text = ask_text(window, tr("Проверить ссылку", "Check a link"),
                    tr("Вставьте ссылку. Яйцегейт проверит её, но открывать не станет.",
                       "Paste a link. Yaytsegate checks it without opening it."), "https://…")
    if not text:
        return
    report = link_check.check_url(text)
    head = {"problem": tr("Похоже на обман", "Looks like a trick"),
            "attention": tr("Есть подозрительные признаки", "Some suspicious signs")}.get(
        report.state, tr("Явных признаков обмана нет", "No obvious signs of a trick"))
    rows = [("", "", tr("Сайт", "Site"), report.readable_host or report.host or "—")]
    rows += [("", "red" if signal.level == link_check.HIGH else "orange", signal.text, "") for signal in report.signals]
    show_dialog(window, tr("Проверить ссылку", "Check a link"), head,
                report.shown + "\n\n" + tr("Яйцегейт смотрит только на саму ссылку. Обманный сайт может прятаться и "
                                           "за обычным адресом.",
                                           "Yaytsegate looks only at the link itself. A fake site can hide behind an "
                                           "ordinary address too."), extra=_list(rows, 260))


def file_keys(window):
    import user_keys
    title = tr("Мой ключ для файлов", "My file key")
    ring = user_keys.default()
    try:
        active = ring.active("files")
        hybrid = active and active.public.startswith("age1pq1")
        action = show_dialog(window, title, tr("Получить файл без пароля", "Receive a file without a password"),
            tr("Дайте открытый ключ тому, кто пришлёт файл. Личный ключ останется у вас: без него файл не открыть. "
               "Сохраните его копию, иначе после переустановки Windows он пропадёт.",
               "Give the public key to whoever sends the file. The private key stays with you: the file can't be "
               "opened without it. Save a copy, or it's lost when you reinstall Windows."),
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
                alert(window, title, tr("Открытый ключ сохранён. Его можно отправлять кому угодно.",
                                        "The public key is saved. You can send it to anyone."))
            return
        if action not in ("import", "export"):
            return
        if action == "export" and not active:
            alert(window, title, tr("Сначала создайте ключ.", "Create a key first."))
            return
        path, _ = (QFileDialog.getOpenFileName(window, title) if action == "import" else
                   QFileDialog.getSaveFileName(window, title, "my-private-key.age"))
        if not path:
            return
        secret = ask_text(window, title, tr("Пароль от копии", "Backup passphrase"), secret=True)
        if not secret:
            return
        if action == "export":
            if len(secret) < 12 or ask_text(window, title, tr("Повторите пароль", "Repeat passphrase"), secret=True) != secret:
                alert(window, title, tr("Пароль должен быть от 12 знаков. Введите его дважды одинаково.", "The password needs at least "
                                                                                      "12 characters. Type it the "
                                                                                      "same way twice."))
                return
            work = lambda: ring.export_secret(active.id, path, secret)
        else:
            work = lambda: ring.import_secret(path, secret, "files", active=active is None)
        def done(result, error):
            if error:
                alert(window, title, tr("Не получилось. Проверьте пароль и тот ли это файл.", "It didn't work. Check the password and whether "
                                                                  "it's the right file."))
            elif action == "export":
                alert(window, title, tr("Копия сохранена. Никому её не отправляйте.", "Backup saved. Keep it private."))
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
            alert(window, "age", tr("Проверьте формат файла.", "Check the file format."))
            return
    else:
        choice = show_dialog(window, "age", tr("Как закрыть файл?", "How to encrypt?"),
            tr("Если шифруете для другого человека, попросите у него открытый ключ, он начинается с age1pq1. Потом "
               "сверьте ключ голосом или в другом мессенджере: его могли подменить по дороге.",
               "If you encrypt for someone else, ask for their public key, it starts with age1pq1. Then compare it "
               "by voice or in another messenger: it may have been swapped on the way."),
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
            alert(window, "age", tr("В файле должен быть один открытый ключ, он начинается с age1pq1.",
                                    "The file must have one public key starting with age1pq1."))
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
            "Придумайте пароль и запишите. Забудете — файл не открыть никому, даже нам.",
            "Choose a password and write it down. Forget it and no one can open the file, not even us."), secret=True)
        if not secret:
            return
        again = ask_text(window, tr("Зашифровать", "Encrypt"), tr("Повторите пароль", "Repeat the passphrase"),
                         secret=True)
        if again != secret:
            alert(window, tr("Зашифровать", "Encrypt"), tr("Пароли не совпали. Файл не зашифрован.",
                                                          "The passphrases differ. Nothing was encrypted."))
            return
        if len(secret) < 10:
            alert(window, tr("Зашифровать", "Encrypt"), tr(
                "Пароль короче 10 знаков легко подобрать. Возьмите фразу из нескольких слов.",
                "A passphrase under 10 characters is easy to guess. Use a phrase of several words."))
            return
        work = lambda: file_crypto.encrypt_file(path, passphrase=secret)   # noqa: E731
    _working(window, tr("Работаю с файлом…", "Working on the file…"))

    def shown(target, error):
        if error:
            alert(window, tr("Шифрование", "Encryption"), {
                "WrongKey": tr("Файл зашифрован для ключа, которого здесь нет. Восстановите личный ключ из копии.", "The file is encrypted for a key that isn't here. "
                                                                   "Restore the private key from its copy.") if by_key else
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
                     tr("Откройте сайт в Chrome или Brave, нажмите F12 и выберите «Безопасность». Если там написано "
                        "X25519MLKEM768, соединение не расшифруют даже будущие квантовые компьютеры. Если браузер "
                        "ругается на сертификат, уйдите с сайта.",
                        "Open the site in Chrome or Brave, press F12 and choose Security. If it says X25519MLKEM768, "
                        "even future quantum computers can't decrypt the connection. If the browser complains about "
                        "the certificate, leave the site.")
                     if secure else tr("Сайт открыт без HTTPS: пароль могут прочитать по дороге. Не вводите его.",
                                       "The site is open without HTTPS: a password can be read on the way. Don't "
                                       "enter it.")))
    if rule and rule.route == "direct":
        vpn = tr("Этот сайт открывается без VPN. Так выбрано в его карточке.", "This site opens without the VPN. That's set in its card.")
    elif not data.get("vpn_port") or not selected:
        vpn = tr("VPN не работает. Запустите его и проверьте ещё раз.", "The VPN is down. Start it and check again.")
    elif not server:
        vpn = tr("Сервер не найден.", "Server unavailable.")
    else:
        vpn = (server.risk + ". " if server.risk else "") + tr(
            "По настройкам сервера не видно, защитит ли он от квантовых компьютеров. Спросите у своего VPN, включён ли "
            "обмен ключами ML-KEM.",
            "The server's settings don't show whether it protects against quantum computers. Ask your VPN whether "
            "ML-KEM key exchange is on.")
    rows.extend([("", "", "VPN", vpn),
                 ("", "", tr("Браузер", "Browser"),
                  tr("Откроется страница Cloudflare. Найдите на ней X25519MLKEM768: значит, ваш браузер умеет "
                     "современное шифрование. Другие сайты она не проверяет.",
                     "A Cloudflare page opens. Look for X25519MLKEM768: it means your browser has modern encryption. "
                     "It doesn't check other sites.")),
                 ("", "", tr("Вход без пароля", "Passkeys"),
                  tr("Вход без пароля работает, если его поддерживают и сайт, и менеджер паролей. Не удаляйте старый "
                     "ключ, пока не войдёте с новым. Попробовать можно на webauthn.io, имя там укажите вымышленное.",
                     "Signing in without a password works when both the site and the password manager support it. "
                     "Don't delete the old key until you've signed in with the new one. You can try it on "
                     "webauthn.io; use a made-up name.")),
                 ("", "", tr("Сообщения и файлы", "Messages and files"),
                  tr("В мессенджере сверьте с собеседником код безопасности голосом: так вы убедитесь, что вас никто "
                     "не читает. Файлы можно зашифровать в разделе «Мои данные» → «Перед отправкой».",
                     "In a messenger, compare the security code with the other person by voice: that way you know no "
                     "one reads you. Files can be encrypted in My data → Before sending."))])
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
            raise OSError(tr("Выберите браузер.", "Choose a browser."))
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
