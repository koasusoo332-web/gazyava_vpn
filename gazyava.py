#!/usr/bin/env python3
"""Газява ВПН: подключение к VPN по файлам .conf / .ovpn (WireGuard, AmneziaWG, OpenVPN)."""
import ctypes, os, queue, re, shutil, subprocess, sys, tempfile, threading, time
import psutil
import faulthandler, traceback
from functools import partial
import ipaddress
from functools import lru_cache
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from PySide6.QtGui import QColor, QIcon
from PySide6.QtCore import QEvent, Qt, QTimer
from PySide6.QtWidgets import (QApplication, QComboBox, QDialog, QFileDialog, QFrame, QHBoxLayout, QInputDialog,
    QLabel, QLineEdit, QListWidget, QListWidgetItem, QMainWindow, QMenu, QMessageBox, QPlainTextEdit, QPushButton, QVBoxLayout, QWidget)

WIN = os.name == "nt"
STORE = Path(os.getenv("APPDATA") or Path.home() / ".config") / "BubiVPN"
FLAGS = 0x08000000 if WIN else 0  # без всплывающих консольных окон

TOOLS = {  # тип: (программа, папка в Program Files)
    "WireGuard": ("wireguard" if WIN else "wg-quick", "WireGuard"),
    "AmneziaWG": ("amneziawg" if WIN else "awg-quick", "AmneziaWG"),
    "OpenVPN": ("openvpn", r"OpenVPN\bin"),
}

def find_tool(kind):
    exe, folder = TOOLS[kind]
    path = shutil.which(exe)
    if not path and WIN:
        p = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / folder / f"{exe}.exe"
        path = str(p) if p.exists() else None
    if not path:
        raise RuntimeError(f"Не найдена программа {exe}. Установите {kind} и повторите.")
    return path

def kind_of(path):
    text = path.read_text(errors="replace")
    if "[Interface]" in text:
        return "AmneziaWG" if re.search(r"(?mi)^\s*(Jc|Jmin|S1|H1)\s*=", text) else "WireGuard"
    return "OpenVPN"

def run(args):
    r = subprocess.run(args, capture_output=True, text=True, errors="replace",
                       creationflags=FLAGS, timeout=60)
    if r.returncode:
        raise RuntimeError((r.stderr or r.stdout).strip() or f"Код ошибки {r.returncode}")
    return r.stdout

def is_up(path):
    kind, name = kind_of(path), path.stem
    if kind == "OpenVPN":
        return False
    if WIN:
        r = subprocess.run(["sc", "query", f"{kind}Tunnel${name}"], capture_output=True,
                           text=True, errors="replace", creationflags=FLAGS)
        return "RUNNING" in r.stdout
    base = "amneziawg" if kind == "AmneziaWG" else "wireguard"
    return Path(f"/sys/class/net/{name}").exists() or Path(f"/var/run/{base}/{name}.name").exists()


LAN = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
       "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/3", "0.0.0.0/8")]

def lists_of(path):
    """Возвращает (режим, подсети): белый список идёт через VPN, чёрный мимо него."""
    text = path.read_text(errors="replace")
    if kind_of(path) == "OpenVPN":
        routes = re.findall(r"(?m)^\s*route\s+(\S+)(?:[ \t]+(\S+))?(.*)$", text)
        skip = [f"{a} {m}" for a, m, rest in routes if "net_gateway" in f"{m} {rest}"]
        if re.search(r"(?m)^\s*redirect-gateway", text):
            return ("чёрный", skip) if skip else ("всё", [])
        only = [f"{a} {m}" for a, m, rest in routes if "net_gateway" not in f"{m} {rest}"]
        return ("белый", only) if only else ("задаёт сервер", [])
    nets = []
    for line in re.findall(r"(?mi)^\s*AllowedIPs\s*=([^#\n]*)", text):
        for item in line.split(","):
            try:
                net = ipaddress.ip_network(item.strip(), strict=False)
            except ValueError:
                continue
            if net.version == 4:
                nets.append(net)
    if not nets:
        return "нет IPv4", []
    nets = list(ipaddress.collapse_addresses(nets))
    gaps, start = [], 0
    for net in nets + [None]:
        end = int(net.network_address) if net else 2 ** 32
        if end > start:
            gaps += ipaddress.summarize_address_range(
                ipaddress.IPv4Address(start), ipaddress.IPv4Address(end - 1))
        if net:
            start = int(net.broadcast_address) + 1
    if all(any(g.subnet_of(n) for n in LAN) for g in gaps):
        return "всё", [str(g) for g in gaps]
    if sum(n.num_addresses for n in nets) > 2 ** 31:
        return "чёрный", [str(g) for g in gaps]
    return "белый", [str(n) for n in nets]

@lru_cache(maxsize=256)
def cached_lists(path, mtime):
    return lists_of(path)

def server_of(path):
    text = path.read_text(errors="replace")
    m = (re.search(r"(?mi)^\s*Endpoint\s*=\s*\[?([^\]\s]+?)\]?:\d+\s*$", text)
         or re.search(r"(?m)^\s*remote\s+(\S+)", text))
    return m and m.group(1)

def ping(host):
    args = ["ping", "-n" if WIN else "-c", "3", host]
    try:
        out = subprocess.run(args, capture_output=True, text=True, errors="replace",
                             stdin=subprocess.DEVNULL, creationflags=FLAGS, timeout=20).stdout
    except (OSError, subprocess.TimeoutExpired):
        return "нет ответа"
    pattern = r"[=<](\d+)\S{0,4}\s+TTL" if WIN else r"time=([\d.]+)"
    times = [float(t) for t in re.findall(pattern, out, re.I)]
    return f"{sum(times) / len(times):.0f} мс" if times else "нет ответа"


G = "qlineargradient(x1:0,y1:0,x2:0,y2:1,stop:0 %s,stop:1 %s)"
# шрифт, фон, карточка, текст, приглушённый, акцент, рамка, скругление
THEMES = {
    "Тёмная": ("Segoe UI", "#141416", "#202024", "#ffffff", "#8b8b93", "#7c6cf0", "#2c2c31", 14),
    "Светлая": ("Segoe UI", "#f2f2f7", "#ffffff", "#17171a", "#77777f", "#6355e0", "#dedee5", 14),
    "Океан": ("Segoe UI", "#0b1d2a", "#12303f", "#e8f6ff", "#7fa6b8", "#0fa3b1", "#1d4456", 14),
    "Windows 11": ("Segoe UI Variable Text", "#f3f3f3", "#ffffff", "#1b1b1b", "#6b6b6b", "#0067c0", "#d6d6d6", 8),
    "Windows 10": ("Segoe UI", "#ffffff", "#e6e6e6", "#000000", "#555555", "#0078d7", "#adadad", 0),
    "Windows Vista": ("Segoe UI", "#1f3a57", G % ("#f8fbff", "#c4d8ee"), "#10233f", "#3f5873", "#2f7fc1", "#7fa3c8", 5),
    "Windows XP": ("Tahoma", "#ece9d8", G % ("#ffffff", "#ddd9cc"), "#000000", "#55534a", "#316ac5", "#003c74", 4),
}

RES = Path(getattr(sys, "_MEIPASS", Path(__file__).parent))  # картинки

def style(name):
    font, bg, card, fg, dim, accent, border, r = THEMES[name]
    title = "white" if name == "Windows Vista" else dim
    rgb = QColor("#dce8f5" if name == "Windows Vista" else bg)
    return f"""
    QWidget {{ font-family: "{font}"; font-size: 10pt; color: {fg}; }}
    QMainWindow, QDialog, QMessageBox {{ background: {bg}; }}
    #root {{ border-image: url("{(RES / "background.jpg").as_posix()}") 0 0 0 0 stretch stretch; }}
    QMessageBox QLabel, QDialog QLabel {{ color: {title if name == "Windows Vista" else fg}; }}
    #card {{ background: {card}; border: 1px solid {border}; border-radius: {r}px; }}
    #dim {{ color: {dim}; font-size: 9pt; }}
    #time {{ font-size: 28pt; font-weight: bold; }}
    #brand {{ background: rgba(0,0,0,150); padding: 5px 10px; border-radius: {r}px; }}
    #big {{ font-size: 15pt; font-weight: bold; }}
    #brand {{ color: white; font-size: 15pt; font-weight: bold; }}
    QListWidget, QPlainTextEdit, QComboBox, QLineEdit, QMenu {{ background: {card};
        border: 1px solid {border}; border-radius: {r}px; padding: 4px; }}
    QListWidget::item {{ border-bottom: 1px solid {border}; }}
    QListWidget::item:selected {{ background: rgba(128,128,160,60); }}
    QMenu::item {{ padding: 5px 18px; }}
    QMenu::item:selected {{ background: {accent}; color: white; }}
    QPushButton {{ background: {card}; border: 1px solid {border}; border-radius: {r}px; padding: 8px 14px; }}
    QPushButton:hover {{ border-color: {accent}; }}
    #round {{ border-radius: {min(r, 21)}px; min-width: 42px; max-width: 42px; min-height: 42px;
        max-height: 42px; padding: 0; font-size: 15pt; }}
    #flat {{ background: transparent; border: none; padding: 2px 5px; font-size: 13pt; }}
    #main {{ background: {accent}; color: white; font-weight: bold; padding: 12px; }}
    QListWidget {{ background: rgba({rgb.red()},{rgb.green()},{rgb.blue()},125); }}
    """

def label(text="", name="", center=True):
    w = QLabel(text, objectName=name)
    w.setAttribute(Qt.WA_TransparentForMouseEvents)
    if center:
        w.setAlignment(Qt.AlignCenter)
    return w

def button(text, name, slot, tip=""):
    b = QPushButton(text, objectName=name)
    b.setToolTip(tip)
    b.setCursor(Qt.PointingHandCursor)
    b.clicked.connect(lambda _=False: slot())
    return b


class App(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Газява ВПН")
        self.resize(400, 720)
        STORE.mkdir(parents=True, exist_ok=True)
        self.events = queue.Queue()
        self.active = self.proc = self.auth = self.since = self.base = self.last = None
        self.busy = self.pinging = self.auto = False
        self.pings = {}
        self.pins = set(self.load("pins.txt").split())

        root = QWidget(objectName="root")
        self.setCentralWidget(root)
        layout = QVBoxLayout(root)
        def card(*widgets):
            frame = QFrame(objectName="card")
            box = QVBoxLayout(frame)
            for w in widgets:
                box.addWidget(w)
            return frame
        themes = QComboBox()
        themes.addItems(THEMES)
        top = QHBoxLayout()
        top.addWidget(label("Газява ВПН", "brand"))
        top.addStretch()
        top.addWidget(themes)
        layout.addLayout(top)
        self.status, self.clock = label(name="dim"), label("00:00:00", "time")
        layout.addWidget(card(self.status, self.clock))
        stats = QHBoxLayout()
        self.down, self.up = label(name="big"), label(name="big")
        self.down_total, self.up_total = label(name="dim"), label(name="dim")
        stats.addWidget(card(label("↓ Загрузка", "dim"), self.down, self.down_total))
        stats.addWidget(card(label("↑ Отдача", "dim"), self.up, self.up_total))
        layout.addLayout(stats)
        bar = QHBoxLayout()
        bar.addStretch()
        for text, slot, tip in (("✓", self.auto_connect, "Автовыбор"), ("⚡", self.check_ping, "Пинг"),
                                ("+", self.add, "Добавить конфиги")):
            bar.addWidget(button(text, "round", slot, tip))
        layout.addLayout(bar)
        self.list = QListWidget()
        self.list.itemDoubleClicked.connect(lambda _: self.toggle())
        layout.addWidget(self.list, 1)
        self.button = button("", "main", self.toggle)
        layout.addWidget(self.button)
        self.log = QPlainTextEdit(readOnly=True)
        self.log.setFixedHeight(64)
        layout.addWidget(self.log)

        themes.currentTextChanged.connect(self.set_theme)
        saved = self.load("theme.txt")
        themes.setCurrentText(saved if saved in THEMES else "Тёмная")
        self.set_theme(themes.currentText())
        self.files = []
        self.refresh()
        self.active = next((p for p in self.files if is_up(p)), None)
        self.show_state("on" if self.active else "off")
        self.timer = QTimer(self, timeout=self.poll)
        self.timer.start(200)
        self.meter = QTimer(self, timeout=self.tick)
        self.meter.start(1000)
        self.tick()

    def load(self, name):
        p = STORE / name
        return p.read_text(encoding="utf-8").strip() if p.exists() else ""

    def set_theme(self, name):
        QApplication.instance().setStyleSheet(style(name))
        (STORE / "theme.txt").write_text(name, encoding="utf-8")

    def refresh(self):
        chosen = self.selected()
        scroll = self.list.verticalScrollBar().value()
        self.files = sorted((p for p in STORE.iterdir() if p.suffix in (".conf", ".ovpn")),
                            key=lambda p: (p.name not in self.pins, p))
        self.list.clear()
        for p in self.files:
            row = QWidget()
            box = QHBoxLayout(row)
            box.setContentsMargins(8, 6, 4, 6)
            badge = label(p.stem[-2:].upper())
            badge.setFixedSize(32, 32)
            badge.setStyleSheet(f"background: hsl({sum(p.stem.encode()) * 37 % 360},140,110);"
                                "color:white; border-radius:16px; font-weight:bold;")
            box.addWidget(badge)
            box.addWidget(label(p.stem, center=False))
            box.addWidget(label(self.pings.get(p, ""), "dim", False))
            mode = cached_lists(p, p.stat().st_mtime)[0]
            box.addWidget(label(mode, "dim", False))
            box.addStretch()
            if p == self.active:
                box.addWidget(label("✔"))
            box.addWidget(button("★" if p.name in self.pins else "☆", "flat",
                                 lambda p=p: self.pin(p), "Закрепить"))
            more = button("⋯", "flat", lambda: None)
            more.clicked.connect(lambda _=False, p=p, b=more: QTimer.singleShot(
                0, partial(self.menu, p, b.mapToGlobal(b.rect().bottomLeft()))))
            box.addWidget(more)
            item = QListWidgetItem()
            item.setSizeHint(row.sizeHint())
            item.setToolTip(kind_of(p))
            self.list.addItem(item)
            self.list.setItemWidget(item, row)
        if chosen in self.files:
            self.list.setCurrentRow(self.files.index(chosen))
        self.list.verticalScrollBar().setValue(scroll)

    def pin(self, path):
        self.pins ^= {path.name}
        self.save_pins()
        QTimer.singleShot(0, self.refresh)  # после обработки нажатия

    def menu(self, path, position):
        if path not in self.files:
            return
        self.list.setCurrentRow(self.files.index(path))
        m = QMenu(self)
        connect = m.addAction("Отключить" if path == self.active else "Подключить")
        show = m.addAction("Списки адресов")
        delete = m.addAction("Удалить")
        delete.setEnabled(path != self.active)
        chosen = m.exec(position)
        if chosen == show:
            self.show_lists(path)
        elif chosen == delete:
            QTimer.singleShot(0, self.remove)
        elif chosen == connect:
            if self.active and path != self.active:
                return self.say("Сначала отключите текущий туннель")
            QTimer.singleShot(0, self.toggle)

    def show_lists(self, path):
        mode, nets = cached_lists(path, path.stat().st_mtime)
        title = {"белый": "Белый список: через VPN идут только эти адреса",
                 "чёрный": "Чёрный список: эти адреса идут мимо VPN",
                 "всё": "Весь трафик через VPN, кроме локальных адресов ниже"}.get(mode, mode)
        dialog = QDialog(self)
        dialog.setWindowTitle(path.stem)
        dialog.resize(340, 420)
        box = QVBoxLayout(dialog)
        head = QLabel(f"{title}\nПодсетей: {len(nets)}")
        head.setWordWrap(True)
        box.addWidget(head)
        box.addWidget(QPlainTextEdit("\n".join(nets), readOnly=True))
        dialog.exec()

    def save_pins(self):
        (STORE / "pins.txt").write_text("\n".join(sorted(self.pins)), encoding="utf-8")

    def selected(self):
        i = self.list.currentRow()
        return self.files[i] if 0 <= i < len(self.files) else None

    def say(self, text):
        self.log.appendPlainText(text.rstrip())

    def show_state(self, state):
        name = self.active.stem if self.active else ""
        self.status.setText({"off": "Не подключено", "wait": f"Подключаюсь: {name}",
                             "on": f"Подключено: {name}"}[state])
        self.button.setText("Отключить" if self.active else "Подключить")
        if state == "on":
            saved = self.load("since.txt").split()
            if len(saved) == 2 and saved[0] == name:
                self.since = float(saved[1])
            else:
                self.since = time.time()
                (STORE / "since.txt").write_text(f"{name} {self.since}", encoding="utf-8")
            self.base = self.last = None
        else:
            self.since = self.base = self.last = None
            if state == "off":
                (STORE / "since.txt").unlink(missing_ok=True)
        QTimer.singleShot(0, self.refresh)

    def tick(self):
        rx = tx = down = up = 0
        seconds = 0
        if self.since:
            seconds = int(time.time() - self.since)
            try:
                nic = psutil.net_io_counters(pernic=True).get(self.active.stem)
                io = nic or psutil.net_io_counters()  # OpenVPN и macOS: общий трафик
            except (OSError, AttributeError):
                return
            now = (io.bytes_recv, io.bytes_sent, time.monotonic())
            self.base = self.base or now
            if self.last:
                dt = now[2] - self.last[2] or 1
                down, up = (max(now[i] - self.last[i], 0) * 8 / 1e6 / dt for i in (0, 1))
            rx, tx = (max(now[i] - self.base[i], 0) / 1e6 for i in (0, 1))
            self.last = now
        self.clock.setText(f"{seconds // 3600:02}:{seconds // 60 % 60:02}:{seconds % 60:02}")
        self.down.setText(f"{down:.1f} Мбит/с")
        self.up.setText(f"{up:.1f} Мбит/с")
        self.down_total.setText(f"всего {rx:.1f} МБ")
        self.up_total.setText(f"всего {tx:.1f} МБ")

    def ask(self, title, text):
        return QMessageBox.question(self, title, text, QMessageBox.Yes | QMessageBox.No,
                                    QMessageBox.No) == QMessageBox.Yes

    def add(self):
        names, _ = QFileDialog.getOpenFileNames(self, "Конфиги", "", "VPN-конфиги (*.conf *.ovpn)")
        for src in map(Path, names):
            text = src.read_text(errors="replace")
            if re.search(r"(?mi)^\s*(PreUp|PostUp|PreDown|PostDown|up|down|plugin|route-up|tls-verify)\b", text):
                if not self.ask("Осторожно", f"{src.name} может запускать команды с правами "
                                "администратора. Добавить, только если доверяете источнику?"):
                    continue
            stem = re.sub(r"[^A-Za-z0-9_-]", "", src.stem)[:12] or "tunnel"
            name, n = stem, 1
            while any(p.stem == name for p in STORE.iterdir()):
                n += 1
                name = f"{stem}-{n}"
            dst = STORE / (name + src.suffix.lower())
            shutil.copyfile(src, dst)
            dst.chmod(0o600)
        self.refresh()

    def remove(self):
        p = self.selected()
        if p and p != self.active and self.ask("Удалить", f"Удалить {p.stem}?"):
            p.unlink()
            self.pins.discard(p.name)
            self.save_pins()
            self.refresh()

    def auto_connect(self):
        if self.active:
            return self.say("Для автовыбора сначала отключитесь")
        self.auto = True
        self.check_ping()

    def connect_best(self):
        times = {p: int(v.split()[0]) for p, v in self.pings.items()
                 if p in self.files and v.endswith(" мс")}
        if not times:
            return self.say("Автовыбор: ни один сервер не ответил на пинг")
        best = min((p for p in self.files if p in times), key=times.get)
        self.say(f"Автовыбор: {best.stem}, {times[best]} мс")
        self.list.setCurrentRow(self.files.index(best))
        self.toggle()

    def check_ping(self):
        if self.pinging:
            return
        self.pinging = True
        if self.active:  # дополнительно проверяем интернет через туннель
            threading.Thread(target=lambda: self.events.put(
                ("msg", None, f"Пинг 1.1.1.1: {ping('1.1.1.1')}")), daemon=True).start()
        self.say("Пингую серверы из конфигов...")
        self.pings = {p: "..." for p in self.files}
        self.refresh()
        def job(files):
            try:
                hosts = {p: server_of(p) for p in files}
                with ThreadPoolExecutor(8) as pool:  # серверы пингуются одновременно
                    tasks = {pool.submit(ping, h): h for h in set(hosts.values()) if h}
                    for task in as_completed(tasks):
                        for p in files:
                            if hosts[p] == tasks[task]:
                                self.events.put(("ping", p, task.result()))
                for p in files:
                    if not hosts[p]:
                        self.events.put(("ping", p, "нет адреса"))
                self.events.put(("done", None, "Пинг завершён"))
            except Exception as e:
                self.events.put(("done", None, f"Ошибка пинга: {e}"))
        threading.Thread(target=job, args=(list(self.files),), daemon=True).start()

    def toggle(self):
        if self.busy:
            return
        if self.active:
            return self.stop_tunnel()
        path = self.selected()
        if not path:
            return self.say("Выберите туннель в списке")
        try:
            kind = kind_of(path)
            tool = find_tool(kind)
            self.active = path
            self.show_state("wait")
            if kind == "OpenVPN":
                self.start_openvpn(tool, path)
            else:
                self.work([tool, "/installtunnelservice" if WIN else "up", str(path)], "on")
        except Exception as e:
            self.fail(e)

    def start_openvpn(self, tool, path):
        args = [tool, "--config", str(path)]
        if re.search(r"(?m)^\s*auth-user-pass\s*$", path.read_text(errors="replace")):
            user = QInputDialog.getText(self, "Вход", "Логин:")[0]
            password = user and QInputDialog.getText(self, "Вход", "Пароль:", QLineEdit.Password)[0]
            if not password:
                self.active = None
                return self.show_state("off")
            fd, self.auth = tempfile.mkstemp()
            with os.fdopen(fd, "w") as f:
                f.write(f"{user}\n{password}\n")
            args += ["--auth-user-pass", self.auth]
        self.proc = subprocess.Popen(args, cwd=STORE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                     text=True, errors="replace", creationflags=FLAGS)
        def read(proc):
            for line in proc.stdout:
                self.events.put(("log", proc, line))
            self.events.put(("exit", proc, ""))
        threading.Thread(target=read, args=(self.proc,), daemon=True).start()

    def work(self, args, result):
        self.busy = True
        def job():
            try:
                run(args)
                self.events.put((result, None, ""))
            except Exception as e:
                self.events.put(("error", None, str(e)))
        threading.Thread(target=job, daemon=True).start()

    def stop_tunnel(self):
        kind = kind_of(self.active)
        if kind == "OpenVPN":
            self.stop_openvpn()
            return self.off()
        try:
            tool = find_tool(kind)
            args = [tool, "/uninstalltunnelservice", self.active.stem] if WIN else [tool, "down", str(self.active)]
            self.work(args, "off")
        except Exception as e:
            self.say(str(e))

    def stop_openvpn(self):
        proc, self.proc = self.proc, None
        if proc:
            proc.terminate()
        if self.auth:
            Path(self.auth).unlink(missing_ok=True)
            self.auth = None

    def off(self):
        self.active = None
        self.show_state("off")
        self.say("Отключено")

    def fail(self, error):
        self.say(f"Ошибка: {error}")
        self.stop_openvpn()
        # если отключить не удалось, туннель всё ещё работает
        if self.active and is_up(self.active):
            return self.show_state("on")
        self.active = None
        self.show_state("off")

    def poll(self):
        while not self.events.empty():
            event, proc, text = self.events.get()
            if event == "done":
                self.pinging = False
                self.say(text)
                if self.auto and not self.active:
                    self.connect_best()
                self.auto = False
                continue
            if event == "msg":
                self.say(text)
                continue
            if event == "ping":
                self.pings[proc] = text
                self.refresh()
                continue
            if event in ("log", "exit"):
                if proc is not self.proc:
                    continue
                if event == "exit":
                    self.fail("OpenVPN завершил работу, подробности выше")
                    continue
                self.say(text)
                if "Initialization Sequence Completed" in text:
                    self.show_state("on")
                continue
            self.busy = False
            if event == "on":
                self.show_state("on")
                self.say("Туннель запущен")
            elif event == "off":
                self.off()
            else:
                self.fail(text)

    def closeEvent(self, event):
        if self.proc:
            if not self.ask("Выход", "OpenVPN отключится. Выйти?"):
                return event.ignore()
            self.stop_openvpn()
            (STORE / "since.txt").unlink(missing_ok=True)
        event.accept()  # WireGuard и AmneziaWG продолжают работать


if __name__ == "__main__":
    if WIN and not ctypes.windll.shell32.IsUserAnAdmin():
        params = subprocess.list2cmdline([os.path.abspath(sys.argv[0])])
        if not getattr(sys, "frozen", False):
            ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1)
        else:
            ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, "", None, 1)
        sys.exit()
    if not WIN and os.geteuid() != 0:
        sys.exit("Запустите с правами root: sudo -E python3 gazyava.py")
    old = STORE.with_name("TunnelBox")  # переносим настройки из прежней папки
    if old.exists() and not STORE.exists():
        if any(is_up(p) for p in old.glob("*.conf")):
            STORE = old  # пока туннель работает, его файл не трогаем
        else:
            old.rename(STORE)
    STORE.mkdir(parents=True, exist_ok=True)
    crash = open(STORE / "crash.log", "a", encoding="utf-8")
    faulthandler.enable(crash)  # падения внутри Qt и системных библиотек
    def log_error(*info):
        traceback.print_exception(*info, file=crash)
        crash.flush()
    sys.excepthook = log_error
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setWindowIcon(QIcon(str(RES / "gazyava.ico")))
    window = App()
    window.show()
    sys.exit(app.exec())
