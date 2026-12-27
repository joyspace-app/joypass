import ipaddress
import itertools
import json
import os
import re
import shlex
import socket
import subprocess
import sys
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

BASE = ["-F", "/dev/null", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
        "-o", "LogLevel=ERROR"]
KEY = BASE + ["-i", "/keys/id", "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes"]
NUMBERS = itertools.count(1)
READY = deque()
SECOND = "ml-dsa-65:2"
CONSENT = "Y: agree and start"
SHOW = os.environ.get("SHOW")


class Failed(Exception):
    pass


def need(value, text):
    if not value:
        raise Failed(text)


def new_address():
    try:
        return READY.popleft()
    except IndexError:
        return add_address()


def add_address():
    own = ipaddress.ip_interface(subprocess.run(["ip", "-4", "-o", "addr", "show", "eth0"], capture_output=True,
                                                text=True, check=True).stdout.split()[3])
    address = own.network.broadcast_address - 256 - next(NUMBERS)
    subprocess.run(["ip", "addr", "add", f"{address}/{own.network.prefixlen}", "dev", "eth0"], check=True)
    return str(address)


class Window:
    def __init__(self, host, command, size=(80, 24), term="xterm-256color"):
        self.name = f"{host.name}-{next(NUMBERS)}"
        ssh = shlex.join(["ssh", "-tt", *KEY, f"capybara@{host.name}", command])
        subprocess.run(["tmux", "-L", host.name, "new-session", "-d", "-s", self.name, "-x", str(size[0]), "-y",
                        str(size[1]), f"TERM={term} {ssh}; echo EXIT:$?; sleep 60"], check=True)
        self.socket = host.name

    def tmux(self, *args):
        return subprocess.run(["tmux", "-L", self.socket, *args], capture_output=True, text=True, check=True).stdout

    def text(self):
        return self.tmux("capture-pane", "-p", "-J", "-t", self.name)

    def wait(self, pattern, timeout=15):
        end = time.time() + timeout
        while time.time() < end:
            text = self.text()
            if re.search(pattern, text):
                return text
            time.sleep(0.1)
        raise Failed(f"no {pattern!r} on the screen:\n{self.text()}")

    def press(self, *keys):
        for key in keys:
            self.tmux("send-keys", "-t", self.name, key)
            time.sleep(0.15)

    def close(self):
        self.tmux("kill-session", "-t", self.name)


class Host:
    def __init__(self, name):
        self.name = name
        self.master = f"/tmp/master-{name}"
        subprocess.run(["ssh", *KEY, "-M", "-S", self.master, "-f", "-N", f"capybara@{name}"], check=True)
        self.owner = subprocess.run(["/stand/joypass-stand", "id", "1"], capture_output=True, text=True).stdout.strip()
        self.second = subprocess.run(["/stand/joypass-stand", "id", SECOND], capture_output=True, text=True).stdout.strip()

    def root(self, script, check=True):
        p = subprocess.run(["ssh", *BASE, "-S", self.master, f"capybara@{self.name}", "sudo sh -c " + shlex.quote(script)],
                           stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
        if check:
            need(p.returncode == 0, f"{script}: {p.stdout}{p.stderr}")
        return p

    def joypass(self, *options):
        return self.root(shlex.join(["joypass", *options]), check=False)

    def snapshot(self):
        return self.root("/stand/snapshot").stdout

    def password(self, user):
        env = {**os.environ, "SSH_ASKPASS": "/tmp/askpass", "SSH_ASKPASS_REQUIRE": "force", "DISPLAY": ":0"}
        p = subprocess.run(["ssh", "-b", new_address(), *BASE, "-o", "PubkeyAuthentication=no", "-o",
                            "PreferredAuthentications=password", "-o", "NumberOfPasswordPrompts=1",
                            f"{user}@{self.name}", "echo IN"], stdin=subprocess.DEVNULL, capture_output=True, text=True,
                           env=env, timeout=30)
        return p.stdout == "IN\n"

    def key(self, user="quokka"):
        p = subprocess.run(["ssh", *KEY, f"{user}@{self.name}", "echo IN"], stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, timeout=30)
        return p.stdout == "IN\n"

    def code(self, device):
        return subprocess.run(["/stand/joypass-stand", "code", device], capture_output=True, text=True, check=True).stdout.strip()

    def restart(self):
        self.root("systemctl restart joypass-agent.service; until [ -S /run/joypass/agent.sock ]; do sleep 0.1; done; sleep 0.3")

    def passkey(self, user, *how):
        p = subprocess.Popen(["ssh", "-b", new_address(), *BASE, "-o", "PubkeyAuthentication=no", f"{user}@{self.name}",
                              "echo IN"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True)
        self.root("/stand/approve " + shlex.join(how or ("1",)), check=False)
        try:
            return p.communicate(timeout=5)[0] == "IN\n"
        except subprocess.TimeoutExpired:
            p.kill()
            p.communicate()
            return False

    def connect(self, window, device="1", *used):
        text = window.wait("Waiting for your passkey")
        link = re.search(r"https://pass\.joyspace\.app/#\w{22}", text)
        need(link, f"no link:\n{text}")
        answer = subprocess.run(["/stand/joypass-stand", "connect", device, link[0], *used], capture_output=True, text=True,
                                check=True).stdout.strip()
        self.root("cd /run/joypass/courier/setup && for f in *.request; do echo " + shlex.quote(answer) +
                  ' > "${f%.request}.answer"; done')
        return window.wait("Who can sign in over SSH")

    def config(self):
        return json.loads(self.root("cat /etc/joypass/config.json").stdout)


def working(h, users=("capybara",)):
    need(not h.password("deploy"), "password sign-in still works")
    need(h.key(), "key sign-in is broken")
    for user in users:
        need(h.passkey(user), f"JoyPass sign-in does not work for {user}")


def untouched(h, before, where):
    after = h.snapshot()
    need(after == before, f"files differ after {where}:\n" + "\n".join(set(after.splitlines()) ^ set(before.splitlines())))
    need(h.password("deploy"), f"password sign-in is broken after {where}")
    need(h.key(), f"key sign-in is broken after {where}")


def cancel(h):
    before = h.snapshot()
    for step in ("consent", "enter", "link", "choose", "interrupt"):
        w = Window(h, "sudo joypass")
        w.wait(CONSENT)
        if step == "enter":
            w.press("Enter")
            time.sleep(0.3)
            need("Waiting" not in w.text(), "Enter counted as consent")
        if step in ("link", "choose", "interrupt"):
            w.press("y")
            w.wait("Waiting for your passkey")
        if step == "choose":
            h.connect(w)
        w.press("C-c" if step == "interrupt" else "Escape")
        w.wait(r"Canceled\. SSH was not changed\.[\s\S]*EXIT:0")
        w.close()
        need(h.snapshot() == before, f"files differ after cancel at {step}")
    untouched(h, before, "cancel")


def details(h):
    w = Window(h, "sudo joypass")
    first = w.wait(CONSENT)
    for line in ("JoyPass for SSH", f"Server: {h.name}", "turn off SSH password sign-in", "D: details and risks"):
        need(line in first, f"no {line!r}:\n{first}")
    w.press("d")
    seen = w.wait("F: files and values")
    for _ in range(40):
        w.press("Down")
    seen += w.text()
    need("What changes" in seen and "legal rights" in seen, f"details are cut:\n{seen}")
    w.press("f")
    files = w.wait("sshd_config.d")
    w.press("Escape")
    w.wait("F: files and values")
    w.press("Escape")
    w.wait(CONSENT)
    w.press("Escape")
    w.wait("EXIT:0")
    w.close()
    preview = h.joypass("--dry-run")
    need(preview.returncode == 0 and "PasswordAuthentication: yes -> no" in preview.stdout, preview.stdout + preview.stderr)
    if SHOW == h.name:
        print(first, seen, files, preview.stdout, sep="\n=====\n")


def accounts(h):
    def rows():
        w = Window(h, "sudo joypass")
        w.wait(CONSENT)
        w.press("y")
        text = h.connect(w)
        w.press("Escape")
        w.wait("EXIT:0")
        w.close()
        if SHOW == h.name:
            print(text)
        return re.findall(r"\[(.)\] (\S+) *(.*)", text)

    usual = [("x", "capybara", "signed in now"), (" ", "quokka", ""), (" ", "deploy", "password only, will lose SSH access")]
    found = rows()
    need(found[0] == usual[0] and sorted(found) == sorted(usual), f"accounts {found}")
    h.root("printf 'PermitRootLogin yes\\nDenyUsers quok*\\n' > /etc/ssh/sshd_config.d/01-stand.conf")
    found = rows()
    h.root("rm /etc/ssh/sshd_config.d/01-stand.conf")
    names = {name: mark for mark, name, _ in found}
    need(names == {"capybara": "x", "deploy": " ", "root": " "}, f"accounts with root allowed {found}")


def full(h):
    before = h.snapshot()
    w = Window(h, "sudo joypass")
    w.wait(CONSENT)
    w.press("y")
    h.connect(w)
    order = re.findall(r"\[.\] (\S+)", w.text())
    w.press(*["Down"] * order.index("deploy"), "Space")
    need("[x] deploy" in w.text() and "will lose" not in w.text(), w.text())
    w.press("Enter")
    done = w.wait(r"Done\.[\s\S]*EXIT:0", 25)
    need(h.owner in done and "--yes" in done, done)
    w.close()
    working(h, ("capybara", "deploy"))
    need(not h.passkey("deploy", SECOND), "a stranger's passkey works")
    if SHOW == h.name:
        print(done, h.root("head -6 /etc/pam.d/sshd; cat /etc/ssh/sshd_config.d/00-joypass.conf").stdout)
    w = Window(h, "sudo joypass remove")
    text = w.wait("Y: remove")
    need("turn SSH password sign-in back on" in text, text)
    w.press("Escape")
    w.wait("Canceled")
    w.close()
    working(h)
    w = Window(h, "sudo joypass remove")
    w.wait("Y: remove")
    w.press("y")
    w.wait(r"JoyPass was removed[\s\S]*EXIT:0")
    w.close()
    untouched(h, before, "removal")


def silent(h):
    before = h.snapshot()
    setup = lambda owner, users: h.joypass("--owner", owner, "--users", users, "--yes")
    p = setup(h.owner, "capybara")
    need(p.returncode == 0, p.stdout + p.stderr)
    first = h.root("sha256sum /etc/pam.d/sshd /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*").stdout
    server = h.config()["server_id"]
    for _ in range(2):
        p = setup(h.second, "capybara,quokka")
        need(p.returncode == 0, p.stdout + p.stderr)
    need(first == h.root("sha256sum /etc/pam.d/sshd /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*").stdout,
         "a repeated setup changed SSH files")
    config = h.config()
    need(config["users"] == {"capybara": [h.owner, h.second], "quokka": [h.second]} and config["server_id"] == server,
         f"{config}")
    working(h)
    need(h.passkey("quokka", SECOND), "the second person cannot sign in")
    p = h.joypass("remove", "--yes")
    need(p.returncode == 0, p.stdout + p.stderr)
    untouched(h, before, "silent removal")


def override(h):
    h.root("printf 'PasswordAuthentication yes\\n' > /etc/ssh/sshd_config.d/00-hardening.conf")
    before = h.snapshot()
    p = h.joypass("--owner", h.owner, "--users", "capybara", "--yes")
    need(p.returncode == 0, p.stdout + p.stderr)
    need(h.root("head -1 /etc/ssh/sshd_config").stdout == "# JoyPass start\n", "the main file was not used")
    working(h)
    p = h.joypass("remove", "--yes")
    need(p.returncode == 0, p.stdout + p.stderr)
    untouched(h, before, "removal from the main file")
    h.root("rm /etc/ssh/sshd_config.d/00-hardening.conf")


def refuse(h):
    install = lambda *more: h.joypass("--owner", h.owner, "--users", "capybara", "--yes", *more)
    cases = [
        ("Match rule", "printf '\\nMatch User deploy\\n  PasswordAuthentication yes\\n' >> /etc/ssh/sshd_config",
         "previous SSH settings are back"),
        ("no PAM", "sed -i '1i UsePAM no' /etc/ssh/sshd_config", "does not use PAM"),
        ("broken settings", "sed -i '1i NoSuchOption yes' /etc/ssh/sshd_config", "have an error"),
        ("foreign rule", "echo 'auth optional pam_joypass.so foreign' >> /etc/pam.d/sshd", "previous SSH settings are back"),
        ("failed reload", "touch /stand/fail-reload", "previous SSH settings are back"),
    ]
    for name, change, message in cases:
        h.root("cp -a /etc/ssh/sshd_config /root/ssh; cp -a /etc/pam.d/sshd /root/pam")
        h.root(change)
        before = h.snapshot()
        p = install()
        need(p.returncode == 1 and message in p.stderr, f"{name}: {p.returncode} {p.stdout}{p.stderr}")
        need(h.snapshot() == before, f"{name}: files differ")
        h.root("cp -a /root/ssh /etc/ssh/sshd_config; cp -a /root/pam /etc/pam.d/sshd; rm -f /stand/fail-reload")
    before = h.snapshot()
    for options in (["--owner", "joypass-wrong", "--users", "capybara", "--yes"], ["--yes"], ["--what"],
                    ["--owner", h.owner, "--users", "root", "--yes"], ["--owner", h.owner, "--users", "nobody1", "--yes"],
                    [], ["remove", "--yes"]):
        p = h.joypass(*options)
        need(p.returncode == 1 and p.stderr, f"{options}: {p.returncode} {p.stdout}{p.stderr}")
    untouched(h, before, "refusals")


def killed(h):
    before = h.snapshot()
    for step in ("agent", "reload"):
        h.root(f"touch /stand/kill-at-{step}")
        h.joypass("--owner", h.owner, "--users", "capybara", "--yes")
        need(h.snapshot() != before, f"setup was not killed at {step}")
        need(h.key(), f"key sign-in is broken after a kill at {step}")
        p = h.joypass("--dry-run")
        need("previous setup did not finish" in p.stdout, p.stdout + p.stderr)
        h.root("rm -rf /run/joypass-setup.*")
        untouched(h, before, f"recovery from a kill at {step}")
    h.root("touch /stand/kill-at-reload")
    h.joypass("--owner", h.owner, "--users", "capybara", "--yes")
    p = h.joypass("--owner", h.owner, "--users", "capybara", "--yes")
    need(p.returncode == 0, p.stdout + p.stderr)
    h.root("rm -rf /run/joypass-setup.*")
    working(h)
    h.joypass("remove", "--yes")
    untouched(h, before, "removal after recovery")


def small(h):
    before = h.snapshot()
    for size in ((40, 12), (30, 10), (120, 40)):
        w = Window(h, "sudo joypass", size)
        text = w.wait("Y: agree")
        need("Esc: cancel" in re.sub(r"\s+", " ", text), text)
        for _ in range(8):
            w.press("Down")
        end = w.text()
        need("SSH keys" in re.sub(r"\s+", " ", text + end), end)
        w.press("y")
        chosen = h.connect(w) if size[0] != 30 else None
        if SHOW == h.name:
            print(size, text, end, chosen, sep="\n")
        w.press("Escape")
        w.wait("EXIT:0|Canceled")
        w.close()
    w = Window(h, "sudo joypass", term="dumb")
    w.wait(r"needs an interactive terminal[\s\S]*EXIT:1")
    w.close()
    w = Window(h, "sudo joypass; stty -a", term="vt100")
    w.wait(CONSENT)
    w.press("Escape")
    text = w.wait(r"EXIT:0")
    need(re.search(r"(?<!-)icanon", text) and re.search(r"(?<!-)\becho\b", text), f"terminal was not restored:\n{text}")
    w.close()
    untouched(h, before, "small windows")


def no_systemd(h):
    before = h.snapshot()
    h.root("mv $(command -v systemctl) /root/systemctl.saved")
    p = h.joypass("--owner", h.owner, "--users", "capybara", "--yes")
    h.root("mv /root/systemctl.saved /usr/bin/systemctl")
    need(p.returncode == 1 and "needs systemd" in p.stderr, p.stdout + p.stderr)
    untouched(h, before, "a refusal without systemd")


def short(code):
    return "-".join((code[:4], code[4:8], code[8:12]))


def with_list(h, steps, device):
    return h.passkey("capybara", "list", "1", steps, device)


def installed(h, *more):
    p = h.joypass("--owner", h.owner, *more, "--users", "capybara", "--yes")
    need(p.returncode == 0, p.stdout + p.stderr)
    return p.stdout


def removed(h, before, where):
    p = h.joypass("remove", "--yes")
    need(p.returncode == 0, p.stdout + p.stderr)
    untouched(h, before, where)


def confirm(h, *answers):
    w = Window(h, "sudo joypass")
    for text, key in answers:
        w.wait(text)
        if key is None:
            w.close()
            time.sleep(3)
            return ""
        w.press(key)
    text = w.wait("EXIT:")
    w.close()
    return text


def new_passkey(h):
    before = h.snapshot()
    installed(h)
    need(with_list(h, "", "1"), "the first passkey does not work")
    need(not with_list(h, "1+2", "2"), "a new passkey works without a confirmation")
    code = f"Code: {short(h.code('2'))}"
    for answers in ([(code, "Escape")], [(code, "C-c")], [(code, "Enter"), (code, "Space"), (code, "Escape")],
                    [(code, "n"), (CONSENT, "Escape")]):
        need("Canceled" in confirm(h, *answers), f"no cancel after {answers}")
        need(not with_list(h, "1+2", "2"), f"the passkey works after {answers}")
    confirm(h, (code, None))
    need(not with_list(h, "1+2", "2"), "the passkey works after a lost connection")
    text = confirm(h, (code, "y"))
    need("Confirmed: " + short(h.code("2")) in text, "no confirmation")
    command = f"sudo joypass --owner {h.owner} --passkey {h.code('2')} --yes"
    need(command in " ".join(text.split()), f"no command for other servers:\n{text}")
    need(with_list(h, "1+2", "2") and with_list(h, "1+2", "1"), "a confirmed passkey does not work")
    confirm(h, ("No new passkey is waiting", "Escape"))
    need(with_list(h, "1+2,1+3,1+4", "1"), "the longer list was refused")
    three, four = (f"Code: {short(h.code(one))}" for one in "34")
    order = [(three, "y"), (four, "n")]
    first = Window(h, "sudo joypass")
    if four in first.wait("Code: "):
        order.reverse()
    first.close()
    time.sleep(3)
    confirm(h, *order)
    need(with_list(h, "1+2,1+3,1+4", "3"), "the confirmed one of two does not work")
    need(not with_list(h, "1+2,1+3,1+4", "4"), "the other one of two works")
    removed(h, before, "new passkeys")
    short_command = command.split()[2:]
    p = h.joypass(*short_command)
    need(p.returncode == 1 and "Add --users" in p.stderr, p.stdout + p.stderr)
    untouched(h, before, "a passkey without a setup")
    installed(h, "--server-name", "web-7")
    old = h.config()
    p = h.joypass("--owner", f"joypass-{h.code('3')}", *short_command[2:])
    need(p.returncode == 1 and "Add --users" in p.stderr, p.stdout + p.stderr)
    need(not with_list(h, "1+2", "2"), "a command with another ID confirmed a passkey")
    p = h.joypass(*short_command)
    need(p.returncode == 0 and "Confirmed: " + short(h.code("2")) in p.stdout, p.stdout + p.stderr)
    need(h.config() == old, "the printed command changed the accounts or the name")
    need(with_list(h, "1+2", "2") and with_list(h, "1+2", "1"), "the printed command did not add the passkey")
    removed(h, before, "the printed command")


def lost_passkey(h):
    before = h.snapshot()
    installed(h, "--passkey", h.code("1"), "--passkey", h.code("2"))
    need(with_list(h, "1+2", "2"), "a passkey from the command does not work")
    need(with_list(h, "1+2,2-1", "2"), "the passkey that removed another one does not work")
    for steps in ("1+2,2-1", "1+2", ""):
        need(not with_list(h, steps, "1"), f"a removed passkey works with the list {steps!r}")
    removed(h, before, "a removed passkey")
    installed(h)
    need(with_list(h, "1+5,5-1", "1"), "an unconfirmed passkey removed a confirmed one")
    need(not with_list(h, "1+5,5-1", "5"), "an unconfirmed passkey works after a removal")
    w = Window(h, "sudo joypass")
    text = w.wait("Code: ")
    need(f"stops removed passkeys: {short(h.code('1'))}" in text, text)
    w.press("y")
    w.wait("Confirmed: ")
    w.close()
    need(with_list(h, "1+5,5-1", "5") and not with_list(h, "1+5,5-1", "1"), "the confirmed removal does not count")
    removed(h, before, "a disputed removal")


def lost_everything(h):
    before = h.snapshot()
    both = ("--passkey", h.code("1"), "--passkey", h.code("2"))
    p = h.joypass("--owner", h.owner, *both, "--users", "capybara,quokka", "--yes")
    need(p.returncode == 0, p.stdout + p.stderr)
    need(with_list(h, "1+2", "1"), "the first passkey does not work")

    def again(*answers, device="3"):
        w = Window(h, "sudo joypass")
        w.wait(CONSENT)
        w.press("y")
        h.connect(w, device)
        w.press("Enter")
        for text, key in answers:
            w.wait(text)
            w.press(key)
        text = w.wait("EXIT:")
        w.close()
        return text

    new, question = f"joypass-{h.code('3')}", re.escape(f"[x] {h.owner}")
    old = h.config()
    for key in ("Escape", "C-c"):
        need("Canceled" in again((question, key)), "no cancel")
        need(h.config() == old, f"{key} changed the accounts")
    text = again((question, "Space"), ("No passkey will open: quokka", "Space"), ("Enter: keep all", "Enter"))
    need("Removed" not in text and h.config()["users"] == {"capybara": [h.owner, new], "quokka": [h.owner]}, text)
    need(with_list(h, "1+2", "1") and h.passkey("capybara", "3"), "one of two people cannot sign in")
    need("Who else can" not in again(device="3"), "a known ID is asked about the others")
    removed(h, before, "two people")

    installed(h, *both)
    need(with_list(h, "1+2", "1"), "the first passkey does not work")
    late = subprocess.Popen(["ssh", "-b", new_address(), *BASE, "-o", "PubkeyAuthentication=no", f"capybara@{h.name}", "echo IN"],
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    h.root("cd /run/joypass/courier; until ls outbox/*.continue; do sleep 0.1; done; "
           "for f in outbox/*.continue; do echo '\"continue\"' > inbox/${f#outbox/}; done; until ls outbox/*.passkey; do sleep 0.1; done")
    text = again((question, "Space"), ("Enter: remove", "Enter"))
    need(f"Removed: {h.owner}" in text and h.config()["users"] == {"capybara": [new]}, text)
    need(f"--owner {new} --remove-owner {h.owner}" in " ".join(text.split()), text)
    h.root("/stand/approve list 1 1+2 1", check=False)
    need(late.communicate(timeout=10)[0] != "IN\n", "a waiting sign-in used the removed access")
    need(h.root(f"ls /var/lib/joypass/{h.owner}.json", check=False).returncode != 0, "the old list is left")
    confirmed = h.root("cat /var/lib/joypass/confirmed.json").stdout
    need(h.code("1") not in confirmed and h.code("2") not in confirmed, "an old passkey is still confirmed")
    need(h.passkey("capybara", "3") and not with_list(h, "1+2", "1"), "the old access still works or the new one does not")
    need(h.key(), "the key sign-in is broken")
    for _ in range(2):
        p = h.joypass("--owner", h.owner, "--remove-owner", new, "--users", "capybara", "--yes")
        need(p.returncode == 0 and h.config()["users"] == {"capybara": [h.owner]}, p.stdout + p.stderr)
    need(with_list(h, "1+2", "1") and not h.passkey("capybara", "3"), "the command did not replace the access")
    p = h.joypass("--owner", h.owner, "--remove-owner", h.owner, "--users", "capybara", "--yes")
    need(p.returncode == 1 and h.config()["users"] == {"capybara": [h.owner]}, "the connected ID removed itself")
    removed(h, before, "a replaced access")


def commands(h):
    before = h.snapshot()
    text = installed(h, "--passkey", h.code("2"))
    need(f"--passkey {h.code('2')}" in text, text)
    need(not with_list(h, "1+2", "1") and with_list(h, "1+2", "2"), "the command confirmed a wrong passkey")
    files = "sha256sum /var/lib/joypass/* /etc/joypass/*"
    old = h.root(files).stdout
    installed(h, "--passkey", h.code("2"))
    need(h.root(files).stdout == old, "a repeated command changed the state")
    for bad in ("short", h.code("3")[:-1], h.code("3") + "1", h.owner):
        p = h.joypass("--owner", h.owner, "--passkey", bad, "--users", "capybara", "--yes")
        need(p.returncode == 1 and "invalid passkey code" in p.stderr, f"{bad}: {p.stdout}{p.stderr}")
    need(h.root(files).stdout == old, "a wrong command changed the state")
    text = installed(h, "--passkey", h.code("6"))
    need(f"has not seen passkey {short(h.code('6'))}" in text, text)
    removed(h, before, "commands")
    w = Window(h, "sudo joypass")
    w.wait(CONSENT)
    w.press("y")
    h.connect(w, "1", "2")
    w.press("Enter")
    need(f"--passkey {h.code('2')}" in w.wait(r"Done\.[\s\S]*EXIT:0", 25), w.text())
    w.close()
    need(with_list(h, "1+2", "2") and not with_list(h, "1+2", "1"), "the setup confirmed a passkey that was not used")
    removed(h, before, "a setup with the second passkey")


def faults(h):
    before = h.snapshot()
    state = "/var/lib/joypass"
    installed(h, "--passkey", h.code("1"), "--passkey", h.code("2"))
    need(with_list(h, "1+2", "2"), "the second passkey does not work")
    h.root(f"systemctl disable --now joypass-agent.service; cp -a {state} /dev/shm/joypass; mv {state} {state}.old; "
           f"ln -s /dev/shm/joypass {state}; : > /stand/agent.log")
    h.restart()
    h.root("dd if=/dev/zero of=/dev/shm/full bs=4k 2>/dev/null; true")
    need(with_list(h, "1+2,2-1", "2"), "a full disk closed the server")
    need(not with_list(h, "1+2", "1"), "a removed passkey works while the disk is full")
    log = h.root("cat /stand/agent.log").stdout
    need("cannot save the passkey list, will try again" in log, log)
    h.root("rm /dev/shm/full; sleep 7")
    need("the passkey list is saved" in h.root("cat /stand/agent.log").stdout, "the list was not saved again")
    h.restart()
    need(not with_list(h, "1+2", "1"), "a removed passkey works after a restart")
    h.root(f"systemctl disable --now joypass-agent.service; rm {state}; rm -r /dev/shm/joypass; mv {state}.old {state}")
    for content in ("broken", "", '{"passkeys":["short"]}'):
        h.root(f"printf %s {shlex.quote(content)} > {state}/confirmed.json")
        h.restart()
        need(not with_list(h, "1+2", "1"), f"a passkey works with a damaged file {content!r}")
        need(h.key(), "a damaged file broke the key sign-in")
    p = h.joypass("--owner", h.owner, "--users", "capybara", "--yes")
    need(p.returncode == 1 and "is damaged" in p.stderr, p.stdout + p.stderr)
    h.root(f"rm {state}/confirmed.json")
    h.restart()
    need(with_list(h, "1+2", "1") and with_list(h, "1+2", "2"), "known passkeys do not work after an update")
    need(not with_list(h, "1+2,1+3", "3"), "an update confirmed a passkey that came later")
    h.root(f"rm {state}/confirmed.json {state}/joypass-* {state}/seen.json")
    h.restart()
    need(with_list(h, "", "1") and not with_list(h, "1+2", "2"), "an update without a list confirmed a wrong passkey")
    removed(h, before, "faults")


CHECKS = [no_systemd, cancel, details, accounts, full, silent, new_passkey, lost_passkey, lost_everything, commands, faults, override, refuse, killed, small]


ONLY = os.environ.get("ONLY", "").split()
CHECKS = [check for check in CHECKS if not ONLY or check.__name__ in ONLY]


def run(name):
    h = Host(name)
    results = []
    for check in CHECKS:
        start = time.time()
        try:
            check(h)
            error = None
        except Exception as e:
            error = f"{type(e).__name__}: {e}"
        results.append((check.__name__, error, time.time() - start))
        if error:
            break
    return results


def main():
    if not Path("/keys/id").exists():
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", "/keys/id"], check=True)
    Path("/tmp/askpass").write_text("#!/bin/sh\necho StandPw-1\n")
    Path("/tmp/askpass").chmod(0o755)
    names = os.environ["TARGETS"].split()
    for name in names:
        for _ in range(100):
            try:
                socket.create_connection((name, 22), 1).close()
                break
            except OSError:
                time.sleep(0.2)
    with ThreadPoolExecutor(len(names)) as pool:
        table = dict(zip(names, pool.map(run, names)))
    bad = 0
    for i, check in enumerate(CHECKS):
        cells = [table[n][i] if i < len(table[n]) else (None, "not run", 0) for n in names]
        print(f"{check.__name__:12}", " ".join(f"{'FAIL' if error else 'ok':>7} {spent:4.0f}s" for _, error, spent in cells))
        bad += sum(error is not None for _, error, _ in cells)
    for name in names:
        for title, error, _ in table[name]:
            if error:
                print(f"--- {name} {title}: {error}")
    print("failed:", bad)
    return bad > 0


if __name__ == "__main__":
    sys.exit(main())
