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
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

BASE = ["-F", "/dev/null", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
        "-o", "LogLevel=ERROR"]
KEY = BASE + ["-i", "/keys/id", "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes"]
NUMBERS = itertools.count(1)
SECOND = "ml-dsa-65:2"
CONSENT = "Y: agree and start"
SHOW = os.environ.get("SHOW")


class Failed(Exception):
    pass


def need(value, text):
    if not value:
        raise Failed(text)


def new_address():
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

    def passkey(self, user, device="1"):
        p = subprocess.Popen(["ssh", "-b", new_address(), *BASE, "-o", "PubkeyAuthentication=no", f"{user}@{self.name}",
                              "echo IN"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True)
        self.root(f"/stand/approve {device}", check=False)
        try:
            return p.communicate(timeout=5)[0] == "IN\n"
        except subprocess.TimeoutExpired:
            p.kill()
            p.communicate()
            return False

    def connect(self, window, device="1"):
        text = window.wait("Waiting for your passkey")
        link = re.search(r"https://pass\.joyspace\.app/#\w{22}", text)
        need(link, f"no link:\n{text}")
        answer = subprocess.run(["/stand/joypass-stand", "connect", device, link[0]], capture_output=True, text=True,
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


CHECKS = [no_systemd, cancel, details, accounts, full, silent, override, refuse, killed, small]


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
        print(f"{check.__name__:10}", " ".join(f"{'FAIL' if error else 'ok':>7} {spent:4.0f}s" for _, error, spent in cells))
        bad += sum(error is not None for _, error, _ in cells)
    for name in names:
        for title, error, _ in table[name]:
            if error:
                print(f"--- {name} {title}: {error}")
    print("failed:", bad)
    return bad > 0


if __name__ == "__main__":
    sys.exit(main())
