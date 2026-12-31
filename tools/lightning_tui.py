#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 LightningOS
# SPDX-License-Identifier: Apache-2.0

import base64
import collections
import curses
import fcntl
import getpass
import glob
import hashlib
import json
import locale
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unicodedata

KEYS = ["releasekey", "platform", "shared", "media", "networkstack", "sdk_sandbox", "bluetooth", "nfc"]
FIELDS = [["Country (2 letters)", "Country", "C", "US", 2], ["State", "State", "ST", "", 30],
          ["City", "City", "L", "", 30], ["Organization", "Organization", "O", "LightningOS", 30],
          ["Unit", "Unit", "OU", "LightningOS", 30], ["Common name", "Common name", "CN", "LightningOS", 30],
          ["Email", "Email", "emailAddress", "", 40], ["Password", "Password", None, "", 30],
          ["Password again", "Again", None, "", 30]]
TYPES = ["userdebug", "user", "eng"]
VARIANTS = ["GApps", "Vanilla"]
OUTPUTS = [("OTA zip", "b"), ("Fastboot", "fb"), ("Signed OTA", "sb")]
CLEANS = ["no", "installclean", "full clean"]
BANNER = """  ██╗     ██╗ ██████╗ ██╗  ██╗████████╗███╗   ██╗██╗███╗   ██╗ ██████╗
  ██║     ██║██╔════╝ ██║  ██║╚══██╔══╝████╗  ██║██║████╗  ██║██╔════╝
  ██║     ██║██║  ███╗███████║   ██║   ██╔██╗ ██║██║██╔██╗ ██║██║  ███╗
  ██║     ██║██║   ██║██╔══██║   ██║   ██║╚██╗██║██║██║╚██╗██║██║   ██║
  ███████╗██║╚██████╔╝██║  ██║   ██║   ██║ ╚████║██║██║ ╚████║╚██████╔╝
  ╚══════╝╚═╝ ╚═════╝ ╚═╝  ╚═╝   ╚═╝   ╚═╝  ╚═══╝╚═╝╚═╝  ╚═══╝ ╚═════╝""".split("\n")
STAGES = [("Analyze", r"analyz|soong bootstrap|including .*Android\.mk|out/soong|kati"),
          ("Native", r"clang|\bC\+\+|\brustc\b|//\S+ (C\+\+|C |link|ar |rustc)"),
          ("Java/Kotlin", r"javac|kotlinc|metalava|turbine"),
          ("Dex", r"\bd8\b|\br8\b|dex2oat|dexpreopt"),
          ("Images", r"\.img\b|system image|vendor image|super image"),
          ("Zip", r"target.files|ota package|otapackage|Package OTA|\.zip\b")]
PROGRESS = re.compile(r"^\[\s*(\d+)%\s+(\d+)/(\d+)[^\]]*\]\s*(.*)")
ANSI = re.compile(r"\x1b(\][^\x07]*\x07|\[[0-?]*[ -/]*[@-~]|[@-_])")
ERROR = re.compile(r"\berror:|^FAILED:|\*\*\*.*Stop\b|^Invalid |Don't have a product spec")

RUNNER = r"""
cd "$1" || exit 1
state=$2 device=$3 type=$4 clean=$5 mode=$6
[ "$7" = pw ] && IFS= read -r LIGHTNING_KEY_PASSWORD
set --
trap 'echo "$? $(date +%s)" > "$state/rc"' EXIT
source build/envsetup.sh
strike "$device" "$type" || exit
echo "$ANDROID_PRODUCT_OUT" > "$state/out"
case $clean in
    installclean) m installclean || exit ;;
    "full clean") m clean || exit ;;
esac
lightning "$mode"
"""


def top():
    return os.environ.get("ANDROID_BUILD_TOP") or os.path.realpath(__file__).rsplit("/", 4)[0]


def key_dir():
    return os.path.abspath(os.path.expanduser(os.environ.get("ANDROID_KEY_PATH") or "~/.android-certs"))


def have_key(name, where=None):
    base = os.path.join(where or key_dir(), name)
    return os.path.isfile(base + ".pk8") and os.path.isfile(base + ".x509.pem")


def missing_keys():
    return [k for k in KEYS if not have_key(k)]


def openssl_reads(path, password=None):
    env = dict(os.environ)
    args = ["openssl", "pkcs8", "-inform", "DER", "-in", path]
    if password is None:
        args.append("-nocrypt")
    else:
        env["LTK_PASSWORD"] = password
        args += ["-passin", "env:LTK_PASSWORD"]
    return subprocess.run(args, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL).returncode == 0


def encrypted_keys():
    return [k for k in KEYS if have_key(k) and not openssl_reads(os.path.join(key_dir(), k + ".pk8"))]


def password_problem(password):
    if password != password.strip() or "\\" in password or "]]]" in password:
        return "Password cannot start or end with a space, or contain \\ or ]]]"
    if password and len(password) < 4:
        return "Password needs at least 4 characters"
    return None


def subject_of(values):
    out = ""
    for field, value in zip(FIELDS, values):
        if field[2] and value:
            out += "/%s=%s" % (field[2], re.sub(r"([\\/+])", r"\\\1", value))
    return out or "/CN=LightningOS"


def prepare_key_dir():
    where = key_dir()
    if re.search(r"\s", where):
        raise RuntimeError("Key folder path cannot contain spaces: " + where)
    os.makedirs(where, mode=0o700, exist_ok=True)
    os.chmod(where, 0o700)
    return where


def make_key(name, subject, password):
    where = prepare_key_dir()
    if have_key(name):
        return
    base = os.path.join(where, name)
    for path in (base + ".pk8", base + ".x509.pem"):
        if os.path.lexists(path):
            raise RuntimeError(path + " exists without its pair, not overwriting it")
    proc = subprocess.Popen([os.path.join(top(), "development/tools/make_key"), base, subject],
                            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                            text=True, start_new_session=True, umask=0o077)
    try:
        err = proc.communicate(password + "\n", timeout=120)[1]
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        err = proc.communicate()[1]
    good = all(os.path.isfile(p) and os.path.getsize(p) for p in (base + ".pk8", base + ".x509.pem"))
    if not good:
        for path in (base + ".pk8", base + ".x509.pem"):
            if os.path.exists(path):
                os.remove(path)
        raise RuntimeError("make_key failed for %s: %s" % (name, err.strip()[-200:]))


def cli_gk():
    missing = missing_keys()
    if not missing:
        return 0
    if not sys.stdin.isatty():
        print("Missing keys: %s. Run 'gk' in a terminal." % " ".join(missing))
        return 1
    print("Creating %s in %s" % (" ".join(missing), key_dir()))
    values = []
    for field in FIELDS[:7]:
        value = input("%s [%s]: " % (field[0], field[3])).strip() or field[3]
        values.append(value[:field[4]])
    locked = encrypted_keys()
    while True:
        password = getpass.getpass("Password of your existing keys: " if locked
                                   else "Password (empty for none): ")
        if locked:
            if openssl_reads(os.path.join(key_dir(), locked[0] + ".pk8"), password):
                break
            print("Wrong password")
        elif password_problem(password):
            print(password_problem(password))
        elif not password or getpass.getpass("Password again: ") == password:
            break
        else:
            print("Passwords differ")
    for name in missing:
        make_key(name, subject_of(values), password)
        print("created " + name)
    print("Back up %s now." % key_dir())
    return 0


def read_props(path):
    props = {}
    with open(path) as f:
        for line in f:
            if "=" in line and not line.startswith("#"):
                key, value = line.rstrip("\n").split("=", 1)
                props[key] = value
    return props


def cli_sign(password):
    keys = key_dir()
    out = os.environ["ANDROID_PRODUCT_OUT"]
    tools = os.path.join(os.environ["ANDROID_HOST_OUT"], "bin")
    if missing_keys():
        print("Missing keys: %s. Run 'gk'." % " ".join(missing_keys()))
        return 1
    found = glob.glob(os.path.join(out, "obj/PACKAGING/target_files_intermediates/*-target_files*.zip"))
    if not found:
        print("No target files package in " + out)
        return 1
    target = max(found, key=os.path.getmtime)
    props = read_props(os.path.join(out, "product/etc/build.prop"))
    name = props["ro.lightning.version"] + "-signed"
    signed = os.path.join(out, name + "-target_files.zip")
    package = os.path.join(out, name + ".zip")
    env = dict(os.environ)
    pwfile = None
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    try:
        if password:
            fd, pwfile = tempfile.mkstemp(prefix="lightning-pw-")
            with os.fdopen(fd, "w") as f:
                for key in KEYS:
                    f.write("[[[  %s  ]]] %s\n" % (password, os.path.join(keys, key)))
            env["ANDROID_PW_FILE"] = pwfile
            env.pop("EDITOR", None)
        sign = [os.path.join(tools, "sign_target_files_apks"), "-o", "-d", keys]
        nfc = "build/make/target/product/security/nfc"
        sign += ["-k", "%s=%s" % (nfc, os.path.join(keys, "nfc"))]
        subprocess.run(sign + [target, signed], cwd=top(), env=env, check=True)
        subprocess.run([os.path.join(tools, "ota_from_target_files"), "-k", os.path.join(keys, "releasekey"),
                        "--block", signed, package], cwd=top(), env=env, check=True)
    except subprocess.CalledProcessError as e:
        print("error: signing failed: %s exited with %d" % (os.path.basename(e.cmd[0]), e.returncode))
        return 1
    finally:
        if pwfile:
            os.remove(pwfile)
    digest = hashlib.sha256()
    with open(package, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    with open(package + ".sha256sum", "w") as f:
        f.write("%s  %s\n" % (digest.hexdigest(), os.path.basename(package)))
    subprocess.run(["./vendor/lineage/build/tools/createjson.sh", os.path.basename(out), out,
                    os.path.basename(package), props["ro.lightning.version.base"],
                    props["ro.lightning.codename"], props["ro.lightning.packagetype"],
                    props.get("ro.lightningos.maintainer", "")], cwd=top(), check=True)
    print("Signed package: " + package)
    return 0


def read_text(path):
    try:
        with open(path, errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def make_value(name, texts):
    value = None
    for text in texts:
        for match in re.finditer(r"^[ \t]*%s[ \t]*[:?]?=(.*)$" % name, text, re.M):
            value = match.group(1).split("#")[0].strip()
    return value


def devices():
    found = {}
    for path in sorted(glob.glob(os.path.join(top(), "device/*/*/lineage_*.mk"))):
        if os.path.relpath(path, top()).startswith("device/lineage/"):
            continue
        found[os.path.basename(path)[len("lineage_"):-3]] = path
    return found


def device_info(path):
    texts = [read_text(path)]
    maintainer = make_value("LIGHTNINGOS_MAINTAINER", texts)
    if maintainer is None:
        maintainer = os.environ.get("LIGHTNINGOS_MAINTAINER", "N/A")
    gms = make_value("WITH_GMS", texts)
    return maintainer, gms == "true"


def official(device, maintainer):
    listed = read_text(os.path.join(top(), "lightning-maintainers/lightning.devices")).split()
    people = read_text(os.path.join(top(), "lightning-maintainers/lightning.maintainers")).split()
    if device not in listed:
        return False, "device is not in lightning.devices"
    if len(maintainer.split()) != 1 or maintainer not in people:
        return False, "maintainer is not in lightning.maintainers"
    return True, "device and maintainer are both listed"


def proc_start(pid):
    text = read_text("/proc/%d/stat" % pid)
    if not text:
        return None
    parts = text.rsplit(")", 1)[1].split()
    return None if parts[0] == "Z" else parts[19]


def soong_running():
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            if os.stat("/proc/" + entry).st_uid != os.getuid():
                continue
            with open("/proc/%s/cmdline" % entry, "rb") as f:
                args = f.read().split(b"\0")[:2]
        except OSError:
            continue
        if any(os.path.basename(a) in (b"soong_ui", b"soong_ui.bash") for a in args):
            return int(entry)
    return None


class Job:
    def __init__(self):
        name = hashlib.sha1(top().encode()).hexdigest()[:12]
        self.dir = os.path.join(os.path.expanduser("~/.cache/lightning-tui"), name)
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        self.proc = None
        self.info = self.load()
        self.reset_log()

    def path(self, name):
        return os.path.join(self.dir, name)

    def load(self):
        try:
            return json.loads(read_text(self.path("job.json")))
        except ValueError:
            return None

    def save(self):
        with open(self.path("job.tmp"), "w") as f:
            json.dump(self.info, f)
        os.replace(self.path("job.tmp"), self.path("job.json"))

    def reset_log(self):
        self.offset = 0
        self.partial = b""
        self.lines = collections.deque(maxlen=400)
        self.warnings = self.errors = 0
        self.step = None
        self.seen = []
        self.first_error = None
        self.context = 0

    def running(self):
        if self.proc:
            self.proc.poll()
        return bool(self.info) and proc_start(self.info["pid"]) == self.info["start"]

    def result(self):
        parts = read_text(self.path("rc")).split()
        if len(parts) == 2:
            return int(parts[0]), int(parts[1])
        return None

    def start(self, info, env, password):
        with open(self.path("lock"), "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.info = self.load()
            if self.running():
                return "A build started by this TUI is already running"
            pid = soong_running()
            if pid:
                return "soong_ui is already running (pid %d), not starting another build" % pid
            for name in ("rc", "out"):
                if os.path.exists(self.path(name)):
                    os.remove(self.path(name))
            with open(self.path("runner.sh"), "w") as f:
                f.write(RUNNER)
            args = ["bash", "--noprofile", "--norc", self.path("runner.sh"), top(), self.dir,
                    info["device"], info["type"], info["clean"], info["mode"], "pw" if password else ""]
            with open(self.path("log"), "wb") as log:
                self.proc = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=log, stderr=log,
                                             env=env, cwd=top(), start_new_session=True)
            if password:
                self.proc.stdin.write((password + "\n").encode())
            self.proc.stdin.close()
            self.info = dict(info, pid=self.proc.pid, start=proc_start(self.proc.pid), began=int(time.time()))
            self.save()
            self.reset_log()
        return None

    def cancel(self):
        if not self.running():
            return
        group = self.info["pid"]
        self.info["cancelled"] = True
        self.save()
        try:
            os.killpg(group, signal.SIGTERM)
            for _ in range(150):
                if self.proc:
                    self.proc.poll()
                os.killpg(group, 0)
                time.sleep(0.1)
            os.killpg(group, signal.SIGKILL)
        except ProcessLookupError:
            pass

    def poll_log(self):
        try:
            with open(self.path("log"), "rb") as f:
                f.seek(self.offset)
                while True:
                    chunk = f.read(1 << 20)
                    if not chunk:
                        break
                    self.offset += len(chunk)
                    pieces = re.split(rb"[\r\n]+", self.partial + chunk)
                    self.partial = pieces.pop()
                    for piece in pieces:
                        self.add_line(piece.decode(errors="replace"))
        except OSError:
            pass

    def add_line(self, raw):
        line = ANSI.sub("", raw).expandtabs(4)
        line = "".join(c for c in line if c.isprintable())
        if not line:
            return
        self.lines.append(line)
        match = PROGRESS.match(line)
        if "warning:" in line:
            self.warnings += 1
        if ERROR.search(line):
            self.errors += 1
            if self.first_error is None:
                module = self.step[2] if self.step else ""
                self.first_error = {"step": self.step, "module": module, "lines": []}
                self.context = 6
        if self.context:
            self.first_error["lines"].append(line)
            self.context -= 1
        if match:
            self.step = (int(match.group(2)), int(match.group(3)), match.group(4))
        if match or line.startswith("["):
            for index, (_, pattern) in enumerate(STAGES):
                if re.search(pattern, line, re.I):
                    if index in self.seen:
                        self.seen.remove(index)
                    self.seen.append(index)
                    break


def cell_width(text):
    return sum(0 if unicodedata.combining(c) else 2 if unicodedata.east_asian_width(c) in "WF" else 1
               for c in text)


def span(text, style="", key=None):
    return (text, style, key)


def line_width(line):
    return sum(cell_width(s[0]) for s in line)


def wrap(line, limit):
    cells = [(c, s[1], s[2]) for s in line for c in s[0]]
    out = []
    while True:
        used = 0
        cut = len(cells)
        for i, cell in enumerate(cells):
            used += cell_width(cell[0])
            if used > limit:
                cut = i
                break
        if cut < len(cells):
            for i in range(cut, cut // 2, -1):
                if cells[i][0] == " ":
                    cut = i + 1
                    break
        joined = []
        for char, style, key in cells[:max(cut, 1)]:
            if joined and joined[-1][1] == style and joined[-1][2] == key:
                joined[-1] = (joined[-1][0] + char, style, key)
            else:
                joined.append((char, style, key))
        out.append(joined)
        cells = cells[max(cut, 1):]
        if not cells:
            return out


def box(title, rows, color, width):
    while cell_width(title) > width - 6:
        title = title[:-1]
    out = [[span("╭─ ", color), span(title, "w"), span(" " + "─" * (width - 5 - cell_width(title)) + "╮", color)]]
    for row in rows:
        for part in wrap(row, width - 4):
            pad = " " * (width - 3 - line_width(part))
            out.append([span("│ ", color)] + part + [span(pad), span("│", color)])
    out.append([span("╰" + "─" * (width - 2) + "╯", color)])
    return out


def gradient(text):
    count = max(len(text) - 1, 1)
    return [span(c, "g%d" % min(4, i * 5 // count)) for i, c in enumerate(text)]


def bar(part, size):
    size = max(size, 4)
    filled = round(min(max(part, 0), 1) * size)
    return gradient("━" * size)[:filled] + [span("─" * (size - filled), "d")]


def buttons(pairs, width):
    line = []
    out = []
    for key, label, action in pairs:
        item = [span(" %s " % key, "s", action), span(" %s   " % label, "", action)]
        if line and line_width(line + item) > width:
            out.append(line)
            line = []
        line += item
    return out + [line]


def clock(seconds):
    return "%02d:%02d:%02d" % (seconds // 3600, seconds // 60 % 60, seconds % 60)


def memory():
    values = dict(re.findall(r"^(\w+):\s+(\d+)", read_text("/proc/meminfo"), re.M))
    total = int(values.get("MemTotal", 1))
    return total / 1048576, int(values.get("MemAvailable", 0)) / 1048576


def cpu_times():
    values = [int(v) for v in read_text("/proc/stat").split("\n")[0].split()[1:9]]
    return sum(values), values[3] + values[4]


class App:
    def __init__(self, screen):
        self.screen = screen
        self.job = Job()
        self.devices = devices()
        names = list(self.devices)
        current = os.environ.get("TARGET_PRODUCT", "").replace("lineage_", "", 1)
        self.values = [names.index(current) if current in names else 0, 0, 0, 0, 0]
        if os.environ.get("TARGET_BUILD_VARIANT") in TYPES and current in names:
            self.values[1] = TYPES.index(os.environ["TARGET_BUILD_VARIANT"])
        self.default_variant()
        self.cursor = 0
        self.scroll = 0
        self.view = "setup"
        self.message = ""
        self.text = ""
        self.password = ""
        self.fields = []
        self.field = 0
        self.done = 0
        self.clicks = []
        self.cpu = cpu_times()
        self.load_avg = 0
        self.quit = False
        self.farewell = ""
        if self.job.info and not self.job.info.get("seen"):
            self.view = "building"

    def default_variant(self):
        if self.devices:
            gms = device_info(list(self.devices.values())[self.values[0]])[1]
            self.values[2] = 0 if gms else 1

    def go(self, view):
        self.view = view
        self.scroll = 0
        self.message = ""
        self.text = ""

    def choices(self):
        return [list(self.devices) or ["none found"], TYPES, VARIANTS, [o[0] for o in OUTPUTS], CLEANS]

    def selection(self):
        row = [c[v] for c, v in zip(self.choices(), self.values)]
        return dict(device=row[0], type=row[1], variant=row[2], output=row[3],
                    mode=OUTPUTS[self.values[3]][1], clean=row[4])

    def command(self, sel):
        clean = {"no": "", "installclean": "m installclean && ", "full clean": "m clean && "}[sel["clean"]]
        return "strike %s %s && %slightning %s" % (sel["device"], sel["type"], clean, sel["mode"])

    def size(self):
        rows, cols = self.screen.getmaxyx()
        return rows, cols, 76 if cols >= 76 else 58 if cols >= 58 else min(cols, 40)

    def setup_view(self, rows, width):
        slim = width < 66
        if slim:
            out = [[span("⚡ ", "y")] + gradient("LightningOS") + [span(" Surge 17.0", "d")], []]
        else:
            out = [gradient(text) for text in BANNER]
            out += [[span("  ⚡ Surge 17.0", "y"), span("  ·  build environment", "d")], []]
        body = []
        labels = ["📱 Device", "🔧 Build type", "📦 Variant", "🚀 Output", "🧹 Clean first"]
        for index, label in enumerate(labels):
            value = self.choices()[index][self.values[index]]
            selected = index == self.cursor
            style = "s" if selected else ""
            pad = " " * (16 - cell_width(label))
            row = [span(" ▶ " if selected else "   ", style, "row%d" % index),
                   span(label + pad, style, "row%d" % index),
                   span("‹ ", style, "prev%d" % index),
                   span(value, style, "next%d" % index),
                   span(" ›", style, "next%d" % index)]
            body.append(row)
        sel = self.selection()
        maintainer, gms = device_info(self.devices[sel["device"]]) if self.devices else ("N/A", False)
        if self.devices and (sel["variant"] == "GApps") != gms:
            body.append([span("Overrides the device tree (%s)" % ("GApps" if gms else "Vanilla"), "y")])
        out += box("Build setup", body, "m", width)
        good, reason = official(sel["device"], maintainer)
        out += box("Release", [
            [span("Maintainer  "), span(maintainer, "w")],
            [span("Status      "), span("★ OFFICIAL" if good else "UNOFFICIAL", "g" if good else "y")],
            [span(reason, "d")]], "g", width)
        command = self.command(sel)
        out += box("Will run", [[span("❯ ", "g"), span(command)],
                                [span("LIGHTNING_WITH_GMS=%s" % ("true" if sel["variant"] == "GApps" else "false"), "d")]],
                   "c", width)
        total, free = memory()
        pid = soong_running()
        out += box("Server", [
            [span("RAM free   ")] + bar(free / total, min(30, width - 26)) + [span(" %d GB" % free)],
            [span("Disk free  %d GB" % (shutil.disk_usage(top()).free >> 30))],
            [span("Builds     "), span("● soong_ui running (pid %d)" % pid, "y") if pid
             else span("● none running", "g")]], "bl", width)
        footer = buttons([("Enter", "build", "enter"), ("l", "last log", "l"), ("q", "quit", "q")], width)
        return out, footer

    def building_view(self, rows, width):
        job = self.job
        info = job.info
        slim = width < 66
        title = "⠋⠙⠹⠸⠼⠴⠦⠧"[int(time.time() * 2) % 8] + " Building " + info["device"]
        if not slim:
            title += " · %s · %s · %s" % (info["type"], info["variant"], info["status"])
        step = job.step
        part = step[0] / step[1] if step and step[1] else 0
        elapsed = int(time.time()) - info["began"]
        stages = []
        for index, (name, _) in enumerate(STAGES):
            if job.seen and job.seen[-1] == index:
                stages.append(span("● %s  " % name, "y"))
            elif index in job.seen:
                stages.append(span("✔ %s  " % name, "g"))
            else:
                stages.append(span("○ %s  " % name, "d"))
        out = box(title, [
            bar(part, min(60, width - 12)) + [span("  %d%%" % int(part * 100), "w")],
            [span("%s steps   ⏱ %s" % ("%d / %d" % step[:2] if step else "starting", clock(elapsed)))],
            stages], "m", width)
        total, free = memory()
        size = min(40, width - 30)
        res = [[span("RAM  ")] + bar(1 - free / total, size) + [span("  %d / %d GB" % (total - free, total))],
               [span("CPU  ")] + bar(self.load_avg, size) + [span("  %d%%" % int(self.load_avg * 100))],
               [span("Warnings "), span(str(job.warnings), "y"), span("     Errors "),
                span(str(job.errors), "r" if job.errors else "g")]]
        if rows >= 24:
            out += box("Resources", res, "c", width)
        footer = buttons([("v", "full log", "v"), ("d", "detach, keeps building", "d"),
                          ("x", "cancel", "x")], width)
        room = max(3, rows - len(out) - len(footer) - 3)
        return out + box("Live log", self.log_rows(room, width), "bl", width), footer

    def log_rows(self, count, width):
        rows = []
        for line in list(self.job.lines)[-count:]:
            match = PROGRESS.match(line)
            if match:
                head = "[%3s%%] " % match.group(1)
                if width >= 66:
                    head = "[%3s%% %s/%s] " % match.group(1, 2, 3)
                row = [span(head, "g"), span(match.group(4))]
            else:
                row = [span(line, "r" if ERROR.search(line) else "")]
            rows.append(wrap(row, width - 4)[0])
        return rows or [[span("waiting for output", "d")]]

    def package(self):
        out = read_text(self.job.path("out")).strip()
        if not out:
            return None, None, None
        if not out.startswith("/"):
            out = os.path.join(top(), out)
        pattern = "*-img*.zip" if self.job.info["mode"] == "fb" else "LightningOS-*.zip"
        found = [p for p in glob.glob(os.path.join(out, pattern))
                 if os.path.getmtime(p) >= self.job.info["began"] and not p.endswith("-target_files.zip")]
        data = os.path.join(out, os.path.basename(out) + ".json")
        if not (os.path.isfile(data) and os.path.getmtime(data) >= self.job.info["began"]):
            data = None
        return out, max(found, key=os.path.getmtime) if found else None, data

    def finished_view(self, rows, width):
        info = self.job.info
        ended = (self.job.result() or (0, info["began"]))[1]
        out_dir, package, data = self.package()
        good = info["status"] == "OFFICIAL"
        body = [[span("Status      "), span("★ OFFICIAL" if good else "UNOFFICIAL", "g" if good else "y")],
                [span("Maintainer  " + info["maintainer"])]]
        if package:
            body += [[span("Zip   " + os.path.relpath(os.path.dirname(package), top()) + "/")],
                     [span("      "), span(os.path.basename(package), "c")],
                     [span("Size  %.2f GB" % (os.path.getsize(package) / 2 ** 30))]]
        else:
            body.append([span("No new package in " + (out_dir or "the output folder"), "y")])
        out = box("✔ Build finished in " + clock(ended - info["began"]), body, "g", width)
        keys = []
        if data:
            content = []
            for line in read_text(data).rstrip().split("\n"):
                row = []
                for piece in re.split(r'("[^"]*"\s*:?|\b\d+\b)', line.expandtabs(2)):
                    style = ""
                    if piece.startswith('"'):
                        style = "c" if piece.endswith(":") else "g"
                    elif piece.isdigit():
                        style = "y"
                    if piece:
                        row.append(span(piece, style))
                content.append(row or [span("")])
            out += box("OTA JSON · " + os.path.relpath(data, top()), content, "m", width)
            out.append([span(data, "d")])
            keys.append(("c", "copy JSON", "c"))
        keys += [("o", "open folder", "o"), ("v", "full log", "v"), ("Enter", "back", "enter")]
        footer = buttons(keys, width)
        if self.message:
            footer.append([span(self.message, "g")])
        return out + [[]] + box("Log", self.log_rows(4, width), "bl", width), footer

    def failed_view(self, rows, width):
        info = self.job.info
        result = self.job.result()
        error = self.job.first_error
        if info.get("cancelled"):
            title = "✘ Build cancelled"
        elif result:
            title = "✘ Build failed"
        else:
            title = "✘ Build interrupted"
        body = []
        step = error["step"] if error else self.job.step
        after = " after " + clock(result[1] - info["began"]) if result else ""
        if step:
            body.append([span("Step %d / %d%s" % (step[0], step[1], after))])
        elif after:
            body.append([span("Stopped" + after)])
        if error:
            if error["module"]:
                body.append([span("Module  "), span(error["module"], "y")])
            body.append([])
            body += [[span(line, "r" if ERROR.search(line) else "")] for line in error["lines"]]
        out = box(title, body or [[span("No error line found, see the log", "d")]], "r", width)
        out += box("Log", self.log_rows(6, width), "bl", width)
        footer = buttons([("v", "full log", "v"), ("r", "retry", "r"), ("Enter", "back", "enter")], width)
        return out, footer

    def warning_box(self, width):
        return box("⚠ If the signature does not match", [
            [span("• Updating over a build signed with other keys is "), span("rejected", "r"), span(" by recovery.")],
            [span("• Forcing it can "), span("bootloop", "r"), span("; system apps and their data break.")],
            [span("• Users must "), span("format data", "r"), span(" to move to the new keys.")],
            [span("• Lose your keys and you can no longer update existing users.")],
            [span("• Keep private keys "), span("backed up", "y"), span(" and never in a public repo.")]], "r", width)

    def nokeys_view(self, rows, width):
        missing = missing_keys()
        body = [[span("Signed OTA needs "), span(" ".join(missing), "c")],
                [span("Looked in "), span(key_dir(), "c")], []]
        body += [[span("Generate new keys now?")],
                 [span(" y ", "s", "y"), span(" yes    ", "", "y"), span(" n ", "s", "n"),
                  span(" no, I have keys", "", "n")]]
        out = box("🔑 Signing keys not found", body, "y", width) + self.warning_box(width)
        return out, buttons([("Esc", "back", "esc")], width)

    def form_view(self, rows, width):
        slim = width < 66
        body = [[span("These go into every certificate.", "d")], []]
        for index in range(self.field_count()):
            field = FIELDS[index]
            value = self.fields[index]
            shown = "•" * len(value) if index >= 7 else value
            selected = index == self.field
            label = field[1] if slim else field[0]
            row = [span("▶ " if selected else "  ", "y", "field%d" % index),
                   span(label.ljust(14 if slim else 21), "", "field%d" % index)]
            if selected:
                row += [span(shown), span(" ", "s")]
            elif shown:
                row.append(span(shown, "", "field%d" % index))
            else:
                row.append(span("empty = no password" if index == 7 else "–", "d", "field%d" % index))
            body.append(row)
        body += [[], [span(subject_of(self.fields), "c")]]
        out = box("🔑 Key details", body, "y", width)
        if self.message:
            out.append([span(self.message, "r")])
        return out, buttons([("↑↓", "field", "down"), ("Enter", "next, generate on the last one", "enter"),
                             ("Esc", "back", "esc")], width)

    def keys_view(self, rows, width):
        finished = not missing_keys()
        body = [bar(sum(have_key(k) for k in KEYS) / len(KEYS), min(60, width - 6)), []]
        for key in KEYS:
            body.append([span("✔ ", "g") if have_key(key) else span("○ ", "d"), span(key)])
        body.append([])
        body.append([span("Back up %s now." % key_dir(), "y") if finished else span("into " + key_dir(), "d")])
        out = box("✔ Keys created" if finished else "Generating keys", body, "g", width)
        if self.message:
            out.append([span(self.message, "r")])
        keys = [("Enter", "start signed build", "enter")] if finished else []
        return out, buttons(keys + [("Esc", "back", "esc")], width)

    def clone_view(self, rows, width):
        body = [[span("Type the address of your "), span("private", "y"), span(" key repository, then Enter.")], [],
                [span("❯ ", "g"), span("git clone "), span(self.text, "c"), span(" ", "s"),
                 span(" " + key_dir())], [],
                [span("Or copy the folder there yourself, then press Enter.", "d")]]
        out = box("Clone your keys", body, "c", width)
        if self.message:
            out.append([span(self.message, "r")])
        return out + self.warning_box(width), buttons([("Enter", "clone", "enter"), ("Esc", "back", "esc")], width)

    def password_view(self, rows, width):
        out = box("🔑 Key password", [
            [span("Your signing keys are password protected.")], [],
            [span("❯ ", "g"), span("•" * len(self.text)), span(" ", "s")]], "y", width)
        if self.message:
            out.append([span(self.message, "r")])
        return out, buttons([("Enter", "build", "enter"), ("Esc", "back", "esc")], width)

    def clean_view(self, rows, width):
        out = box("🧹 Full clean", [
            [span("This deletes the whole out folder. The next build starts from zero.")], [],
            [span("Type "), span("clean", "y"), span(" and press Enter.")],
            [span("❯ ", "g"), span(self.text), span(" ", "s")]], "r", width)
        if self.message:
            out.append([span(self.message, "r")])
        return out, buttons([("Enter", "continue", "enter"), ("Esc", "back", "esc")], width)

    def cancel_view(self, rows, width):
        out = box("Cancel the build?", [[span("It stops the build started here.")]], "r", width)
        return out, buttons([("y", "cancel build", "y"), ("n", "keep building", "n")], width)

    def style(self, name):
        attr = self.styles.get(name, 0)
        return attr | curses.A_BOLD if name in ("w", "s") else attr

    def draw(self):
        rows, cols, width = self.size()
        self.screen.erase()
        self.clicks = []
        if cols < 24 or rows < 8:
            self.screen.addnstr(0, 0, "Terminal too small", max(cols, 1))
            self.screen.refresh()
            return
        body, footer = getattr(self, self.view + "_view")(rows, width)
        lines = [part for line in body for part in wrap(line, cols)]
        footer = [[]] + [part for line in footer for part in wrap(line, cols)]
        room = max(1, rows - len(footer))
        if self.view in ("setup", "form"):
            for number, line in enumerate(lines):
                if any(s[0] in (" ▶ ", "▶ ") for s in line):
                    if number < self.scroll:
                        self.scroll = number
                    elif number >= self.scroll + room:
                        self.scroll = number - room + 1
        self.scroll = max(0, min(self.scroll, len(lines) - room))
        visible = lines[self.scroll:self.scroll + room] + footer
        for y, line in enumerate(visible[:rows]):
            x = max(0, (cols - width) // 2)
            for text, style, key in line:
                size = cell_width(text)
                try:
                    self.screen.addstr(y, x, text, self.style(style))
                except curses.error:
                    pass
                if key:
                    self.clicks.append((y, x, x + size, key))
                x += size
        self.screen.refresh()

    def outside(self, args, cwd=None, note=""):
        curses.def_prog_mode()
        curses.endwin()
        previous = signal.signal(signal.SIGINT, signal.SIG_IGN)
        if note:
            print(note)
        try:
            code = subprocess.run(args, cwd=cwd,
                                  preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL)).returncode
        except OSError:
            code = 127
        finally:
            signal.signal(signal.SIGINT, previous)
            curses.reset_prog_mode()
            self.screen.clear()
        return code

    def show_log(self):
        if os.path.isfile(self.job.path("log")):
            self.outside(["less", "-R", "+G", self.job.path("log")])
        else:
            self.message = "No log yet"

    def build(self):
        sel = self.selection()
        if not self.devices:
            self.message = "No device/*/*/lineage_*.mk found"
            return
        if sel["variant"] == "GApps" and not os.path.isdir(os.path.join(top(), "vendor/gms")):
            self.message = "vendor/gms is missing, pick Vanilla"
            return
        if sel["clean"] == "full clean":
            self.go("clean")
            return
        self.check_keys()

    def check_keys(self):
        self.password = ""
        if self.selection()["mode"] != "sb":
            self.launch()
        elif missing_keys():
            self.go("nokeys")
        elif encrypted_keys():
            self.go("password")
        else:
            self.launch()

    def launch(self, sel=None):
        sel = sel or self.selection()
        maintainer = device_info(self.devices[sel["device"]])[0]
        status = "OFFICIAL" if official(sel["device"], maintainer)[0] else "UNOFFICIAL"
        env = dict(os.environ, ANDROID_KEY_PATH=key_dir(),
                   LIGHTNING_WITH_GMS="true" if sel["variant"] == "GApps" else "false")
        keep = {k: sel[k] for k in ("device", "type", "variant", "output", "mode", "clean")}
        problem = self.job.start(dict(keep, maintainer=maintainer, status=status), env, self.password)
        self.password = ""
        if problem:
            self.go("setup")
            self.message = problem
        else:
            self.go("building")

    def tick(self):
        if self.view in ("building", "cancel"):
            now = cpu_times()
            total = now[0] - self.cpu[0]
            if total > 50:
                self.load_avg = 1 - (now[1] - self.cpu[1]) / total
                self.cpu = now
            alive = self.job.running()
            self.job.poll_log()
            if not alive:
                result = self.job.result()
                ok = result and result[0] == 0 and not self.job.info.get("cancelled")
                self.go("finished" if ok else "failed")

    def leave_result(self):
        self.job.info["seen"] = True
        self.job.save()
        self.go("setup")

    def start_form(self):
        self.fields = [f[3] for f in FIELDS]
        self.field = 0
        self.go("form")

    def field_count(self):
        return 9 if self.fields[7] and not encrypted_keys() else 8

    def generate(self):
        password = self.fields[7]
        locked = encrypted_keys()
        if self.fields[0] and not re.fullmatch("[A-Za-z]{2}", self.fields[0]):
            self.message = "Country is 2 letters or empty"
        elif locked and not openssl_reads(os.path.join(key_dir(), locked[0] + ".pk8"), password):
            self.message = "Enter the password of your existing keys"
        elif not locked and password_problem(password):
            self.message = password_problem(password)
        elif not locked and password and self.fields[8] != password:
            self.message = "Passwords differ"
        else:
            subject = subject_of(self.fields)
            self.go("keys")
            self.draw()
            try:
                for name in missing_keys():
                    make_key(name, subject, password)
                    self.draw()
                self.password = password
            except (RuntimeError, OSError) as e:
                self.message = str(e)
            self.fields = []

    def clone(self):
        url = self.text.strip()
        if url:
            code = self.outside(["git", "clone", "--", url, key_dir()])
            if code:
                self.message = "git clone failed (%d), check the address and that the folder is empty" % code
                return
        if os.path.isdir(key_dir()):
            os.chmod(key_dir(), 0o700)
        if missing_keys():
            self.message = "Still missing: " + " ".join(missing_keys())
        else:
            self.check_keys()

    def change(self, index, step):
        self.cursor = index
        self.values[index] = (self.values[index] + step) % len(self.choices()[index])
        if index == 0:
            self.default_variant()

    def edit(self, key, value, limit):
        if key == "backspace":
            return value[:-1]
        if len(key) == 1 and key.isprintable() and len(value) < limit:
            return value + key
        return value

    def handle(self, key):
        view = self.view
        if view == "setup":
            self.message = ""
            if key.startswith("row"):
                index = int(key[3:])
                if index == self.cursor:
                    self.change(index, 1)
                self.cursor = index
            elif key.startswith(("prev", "next")):
                self.change(int(key[4:]), -1 if key.startswith("prev") else 1)
            elif key in ("up", "k"):
                self.cursor = (self.cursor - 1) % 5
            elif key in ("down", "j"):
                self.cursor = (self.cursor + 1) % 5
            elif key == "left":
                self.change(self.cursor, -1)
            elif key in ("right", " "):
                self.change(self.cursor, 1)
            elif key == "enter":
                self.build()
            elif key == "l":
                self.show_log()
            elif key == "q":
                self.quit = True
        elif view in ("building", "finished", "failed") and key in ("up", "k", "down", "j", "pageup", "pagedown"):
            self.scroll += {"up": -1, "k": -1, "down": 1, "j": 1, "pageup": -10, "pagedown": 10}[key]
        elif view == "building":
            if key == "v":
                self.show_log()
            elif key in ("d", "q"):
                self.quit = True
                self.farewell = "Build keeps running. Run 'lightning tui' to reattach."
            elif key == "x":
                self.go("cancel")
        elif view == "cancel":
            if key == "y":
                self.job.cancel()
                self.go("building")
            elif key in ("n", "esc"):
                self.go("building")
        elif view == "finished":
            self.message = ""
            data = self.package()[2]
            if key == "enter":
                self.leave_result()
            elif key == "c" and data:
                encoded = base64.b64encode(read_text(data).encode())
                os.write(sys.stdout.fileno(), b"\033]52;c;" + encoded + b"\a")
                self.message = "✔ Copied. If paste is empty, copy from the file."
            elif key == "o":
                folder = self.package()[0]
                if folder and os.path.isdir(folder):
                    self.outside([os.environ.get("SHELL") or "bash"], folder, "Type exit to return.")
            elif key == "v":
                self.show_log()
            elif key == "q":
                self.quit = True
        elif view == "failed":
            if key == "v":
                self.show_log()
            elif key == "r":
                info = dict(self.job.info)
                self.leave_result()
                if info["device"] not in self.devices:
                    return
                self.values = [list(self.devices).index(info["device"]), TYPES.index(info["type"]),
                               VARIANTS.index(info["variant"]), [o[0] for o in OUTPUTS].index(info["output"]),
                               CLEANS.index(info["clean"])]
                self.build()
            elif key == "enter":
                self.leave_result()
            elif key == "q":
                self.quit = True
        elif key == "esc":
            self.password = ""
            self.fields = []
            self.go("setup")
        elif view == "nokeys":
            if key == "y":
                self.start_form()
            elif key == "n":
                self.go("clone")
        elif view == "form":
            self.message = ""
            count = self.field_count()
            if key.startswith("field"):
                self.field = int(key[5:])
            elif key == "up":
                self.field = (self.field - 1) % count
            elif key in ("down", "tab"):
                self.field = (self.field + 1) % count
            elif key == "enter":
                if self.field >= count - 1:
                    self.generate()
                else:
                    self.field += 1
            else:
                self.fields[self.field] = self.edit(key, self.fields[self.field], FIELDS[self.field][4])
        elif view == "keys":
            if key == "enter" and not missing_keys():
                if not self.password and encrypted_keys():
                    self.go("password")
                else:
                    self.launch()
        elif view == "clone":
            if key == "enter":
                self.clone()
            else:
                self.text = self.edit(key, self.text, 200)
                self.message = ""
        elif view == "password":
            if key == "enter":
                locked = encrypted_keys()
                if all(openssl_reads(os.path.join(key_dir(), k + ".pk8"), self.text) for k in locked):
                    self.password = self.text
                    self.launch()
                else:
                    self.text = ""
                    self.message = "Wrong password"
            else:
                self.text = self.edit(key, self.text, 60)
        elif view == "clean":
            if key == "enter":
                if self.text == "clean":
                    self.check_keys()
                else:
                    self.message = "Type the word clean, or press Esc"
            else:
                self.text = self.edit(key, self.text, 10)

    def read_key(self):
        try:
            key = self.screen.get_wch()
        except curses.error:
            return None
        names = {curses.KEY_UP: "up", curses.KEY_DOWN: "down", curses.KEY_LEFT: "left",
                 curses.KEY_RIGHT: "right", curses.KEY_ENTER: "enter", curses.KEY_BACKSPACE: "backspace",
                 curses.KEY_PPAGE: "pageup", curses.KEY_NPAGE: "pagedown"}
        if key == curses.KEY_MOUSE:
            try:
                _, x, y, _, state = curses.getmouse()
            except curses.error:
                return None
            if state & curses.BUTTON4_PRESSED:
                return "pageup"
            if state & getattr(curses, "BUTTON5_PRESSED", 0):
                return "pagedown"
            if state & (curses.BUTTON1_CLICKED | curses.BUTTON1_PRESSED):
                for row, start, end, action in self.clicks:
                    if row == y and start <= x < end:
                        return action
            return None
        if isinstance(key, int):
            return names.get(key)
        return {"\n": "enter", "\r": "enter", "\x1b": "esc", "\x7f": "backspace", "\b": "backspace",
                "\t": "tab"}.get(key, key)

    def run(self):
        curses.curs_set(0)
        curses.mousemask(curses.BUTTON1_CLICKED | curses.BUTTON1_PRESSED | curses.BUTTON4_PRESSED
                         | getattr(curses, "BUTTON5_PRESSED", 0))
        curses.mouseinterval(0)
        curses.start_color()
        curses.use_default_colors()
        rich = curses.COLORS >= 256
        colors = dict(d=244, g=114, r=210, y=221, c=87, m=183, bl=111, w=15,
                      g0=75, g1=111, g2=147, g3=183, g4=177) if rich else dict(
                      d=7, g=2, r=1, y=3, c=6, m=5, bl=4, w=7, g0=4, g1=4, g2=5, g3=5, g4=5)
        self.styles = {}
        for number, (name, color) in enumerate(colors.items(), 1):
            curses.init_pair(number, color, -1)
            self.styles[name] = curses.color_pair(number)
        curses.init_pair(len(colors) + 1, 234 if rich else 0, 147 if rich else 6)
        self.styles["s"] = curses.color_pair(len(colors) + 1)
        self.screen.timeout(500)
        while not self.quit:
            self.tick()
            self.draw()
            key = self.read_key()
            if key:
                self.handle(key)


def main(argv):
    if argv[:1] == ["gk"]:
        return cli_gk()
    if argv[:1] == ["sign"]:
        password = sys.stdin.readline().rstrip("\n") if "--password-stdin" in argv else ""
        return cli_sign(password)
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        print("lightning tui needs a terminal")
        return 1
    try:
        locale.setlocale(locale.LC_ALL, "")
        if locale.nl_langinfo(locale.CODESET) != "UTF-8":
            locale.setlocale(locale.LC_CTYPE, "C.UTF-8")
    except locale.Error:
        locale.setlocale(locale.LC_CTYPE, "C.UTF-8")
    os.environ.setdefault("ESCDELAY", "25")
    farewell = []

    def session(screen):
        app = App(screen)
        app.run()
        farewell.append(app.farewell)

    try:
        curses.wrapper(session)
    except KeyboardInterrupt:
        return 130
    if farewell and farewell[0]:
        print(farewell[0])
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (KeyboardInterrupt, EOFError):
        sys.exit(130)
    except RuntimeError as e:
        print("error: %s" % e)
        sys.exit(1)
