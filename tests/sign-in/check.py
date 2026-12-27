import ipaddress
import itertools
import json
import os
import socket
import subprocess
import sys
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

BASE = ["-F", "/dev/null", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
        "-o", "LogLevel=ERROR"]
NOKEY = BASE + ["-o", "PubkeyAuthentication=no"]
KEY = BASE + ["-i", "/keys/id", "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes"]


READY = {}
ADDRESSES = itertools.count(1)


def new_address():
    own = ipaddress.ip_interface(subprocess.run(["ip", "-4", "-o", "addr", "show", "eth0"], capture_output=True,
                                                text=True, check=True).stdout.split()[3])
    address = own.network.broadcast_address - 256 - next(ADDRESSES)
    subprocess.run(["ip", "addr", "add", f"{address}/{own.network.prefixlen}", "dev", "eth0"], check=True)
    return str(address)


class Failed(Exception):
    pass


def need(value, text):
    if not value:
        raise Failed(text)


class Host:
    def __init__(self, name, users):
        self.users = users
        self.name = name
        self.outbox = Path("/courier") / name / "outbox"
        self.inbox = Path("/courier") / name / "inbox"
        self.proof = Path("/proof") / name
        self.seen = set()
        self.notes = []
        self.source = None

    def ssh(self, *args, user="capybara", options=NOKEY):
        return subprocess.Popen(["ssh", "-b", self.source, *options, *args[:-1], f"{user}@{self.name}", *args[-1:]],
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    def pending(self, stage=None):
        found = {}
        for path in self.outbox.glob("*.*"):
            if path.name.startswith("."):
                continue
            try:
                message = json.loads(path.read_text())
            except FileNotFoundError:
                continue
            if message["request"]["user"] in self.users and stage in (None, message["step"]):
                found[path.name] = message
        return found

    def wait(self, stage, count=1, timeout=8):
        end = time.time() + timeout
        while time.time() < end:
            fresh = {k: v for k, v in self.pending(stage).items() if (stage, k) not in self.seen}
            if len(fresh) >= count:
                self.seen.update((stage, k) for k in fresh)
                return list(fresh)
            time.sleep(0.05)
        raise Failed(f"{len(fresh)} of {count} requests at step {stage}")

    def send(self, one, text):
        draft = self.inbox / f".{one}"
        draft.write_text(text)
        draft.rename(self.inbox / one)

    def sign(self, one, *how):
        message = (self.outbox / one).read_text()
        return subprocess.run(["/stand/joypass-stand", *how], input=message, capture_output=True, text=True,
                              check=True).stdout

    def answer(self, ids, value="ok"):
        for one in ids:
            if value == "no":
                self.send(one, '"cancel"')
            elif one.endswith(".continue"):
                self.send(one, '"continue"')
            else:
                self.send(one, self.sign(one, "sign", "1"))

    def marker(self):
        name = uuid.uuid4().hex
        return self.proof / name, f"touch /proof/{name}; echo IN"

    def quiet(self):
        end = time.time() + 6
        while self.pending() and time.time() < end:
            time.sleep(0.05)
        need(not self.pending(), "a request is left behind")


def finish(process, timeout=20):
    try:
        return process.communicate(timeout=timeout)[0], process.returncode
    except subprocess.TimeoutExpired:
        process.kill()
        return process.communicate()[0], None


def normal(h):
    mark, command = h.marker()
    p = h.ssh(command)
    h.answer(h.wait("continue"))
    ids = h.wait("passkey")
    time.sleep(1)
    need(not mark.exists(), "command ran before the passkey")
    need(p.poll() is None, "connection closed before the passkey")
    h.answer(ids)
    out, code = finish(p)
    need(code == 0 and out == "IN\n" and mark.exists(), f"code {code} output {out!r}")


def terminal(h):
    mark, command = h.marker()
    p = h.ssh("-tt", command)
    h.answer(h.wait("continue"))
    h.answer(h.wait("passkey"))
    out, code = finish(p)
    need(code == 0 and out.strip() == "IN" and mark.exists(), f"code {code} output {out!r}")


def stopped(h, p, mark, limit):
    start = time.time()
    out, code = finish(p, limit)
    need(code == 255, f"code {code} after {time.time() - start:.1f}s output {out!r}")
    need(not mark.exists(), "command ran")
    h.quiet()
    time.sleep(1)
    need(not h.pending(), "a second request was created")


def refuse_continue(h):
    mark, command = h.marker()
    p = h.ssh(command)
    h.answer(h.wait("continue"), "no")
    stopped(h, p, mark, 4)


def refuse_passkey(h):
    mark, command = h.marker()
    p = h.ssh(command)
    h.answer(h.wait("continue"))
    h.answer(h.wait("passkey"), "no")
    stopped(h, p, mark, 4)


def timeout_continue(h):
    mark, command = h.marker()
    p = h.ssh(command, user="late1")
    h.wait("continue")
    stopped(h, p, mark, 28)


def timeout_passkey(h):
    mark, command = h.marker()
    p = h.ssh(command, user="late2")
    h.answer(h.wait("continue"))
    h.wait("passkey")
    stopped(h, p, mark, 36)


def gone(h):
    for stage in ("continue", "passkey"):
        mark, command = h.marker()
        p = h.ssh(command)
        ids = h.wait("continue")
        if stage == "passkey":
            h.answer(ids)
            ids = h.wait("passkey")
        p.kill()
        p.communicate()
        h.quiet()
        need(not mark.exists(), f"command ran after the client left at step {stage}")


def unknown(h):
    def attempt(user):
        start = time.time()
        p = h.ssh("echo IN", user=user)
        while p.poll() is None and time.time() < start + 31:
            need(not h.pending(), f"{user} created a request")
            time.sleep(0.1)
        out, code = finish(p, 1)
        need(code == 255 and "IN" not in out, f"{user}: code {code} output {out!r}")
        return time.time() - start

    with ThreadPoolExecutor(2) as pool:
        spent = list(pool.map(attempt, ["nobodyhere", "other"]))
    need(min(spent) > 24, f"times {spent}")
    need(max(spent) - min(spent) < 1, f"times differ {spent}")


def key(h):
    mark, command = h.marker()
    p = h.ssh(command, options=KEY)
    out, code = finish(p, 8)
    need(code == 0 and mark.exists() and not h.pending(), f"code {code} output {out!r}")


def copy(h):
    name = uuid.uuid4().hex
    source = Path("/tmp") / name
    source.write_text(name)
    p = subprocess.Popen(["scp", "-o", f"BindAddress={h.source}", *NOKEY, str(source), f"capybara@{h.name}:/proof/{name}"], stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    h.answer(h.wait("continue"))
    ids = h.wait("passkey")
    time.sleep(1)
    need(not (h.proof / name).exists(), "file copied before the passkey")
    h.answer(ids)
    out, code = finish(p)
    need(code == 0 and (h.proof / name).read_text() == name, f"code {code} output {out!r}")


def tunnels(h):
    name = uuid.uuid4().hex[:8]
    remote = h.proof / name
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    p = h.ssh("-N", "-L", f"127.0.0.1:{port}:127.0.0.1:22", "-R", f"/proof/{name}:127.0.0.1:9", "-T")
    try:
        h.answer(h.wait("continue"))
        ids = h.wait("passkey")
        time.sleep(1)
        need(not remote.exists(), "remote tunnel opened before the passkey")
        try:
            with socket.create_connection(("127.0.0.1", port), 1) as c:
                c.settimeout(1)
                need(not c.recv(10), "local tunnel worked before the passkey")
        except OSError:
            pass
        h.answer(ids)
        time.sleep(1.5)
        with socket.create_connection(("127.0.0.1", port), 3) as c:
            c.settimeout(3)
            need(c.recv(4) == b"SSH-", "local tunnel does not work after the passkey")
        need(remote.exists(), "remote tunnel does not work after the passkey")
    finally:
        p.kill()
        p.communicate()


def parallel(h):
    marks = [h.marker() for _ in range(10)]
    ps = [h.ssh(command) for _, command in marks]
    h.answer(h.wait("continue", 10, 9))
    h.answer(h.wait("passkey", 10, 9))
    results = [finish(p) for p in ps]
    need(all(code == 0 for _, code in results), f"{results}")
    need(all(mark.exists() for mark, _ in marks), "a command did not run")


def one_of_two(h):
    marks = [h.marker() for _ in range(2)]
    ps = [h.ssh(command) for _, command in marks]
    h.answer(h.wait("continue", 2))
    ids = h.wait("passkey", 2)
    h.answer(ids[:1])
    time.sleep(2)
    need(sum(mark.exists() for mark, _ in marks) == 1, "one passkey opened a wrong number of sessions")
    h.answer(ids[1:], "no")
    for p in ps:
        finish(p, 5)
    need(sum(mark.exists() for mark, _ in marks) == 1, "refused session ran its command")


def crossed(h):
    users = ("left", "right")
    marks = [h.marker() for _ in range(8)]
    ps = [h.ssh(command, user=users[number % 2]) for number, (_, command) in enumerate(marks)]
    h.answer(h.wait("continue", 8, 15))
    ids = h.wait("passkey", 8, 15)
    waiting = h.pending("passkey")
    left = [one for one in ids if waiting[one]["request"]["user"] == "left"]
    right = [one for one in ids if one not in left]
    need(len(left) == len(right) == 4, "requests are mixed")
    for one, other in zip(left, right):
        h.send(other, h.sign(one, "sign", "1"))
    time.sleep(1.5)
    need(not any(mark.exists() for mark, _ in marks), "an answer opened the connection of another user")
    h.answer(left)
    end = time.time() + 8
    while time.time() < end and sum(mark.exists() for mark, _ in marks) < 4:
        time.sleep(0.05)
    time.sleep(1)
    opened = [mark.exists() for mark, _ in marks]
    need(opened == [True, False] * 4, f"wrong connections are open: {opened}")
    h.answer(right[:2])
    h.answer(right[2:], "no")
    for p in ps:
        finish(p)
    opened = [mark.exists() for mark, _ in marks]
    need(all(opened[::2]) and sum(opened[1::2]) == 2, f"wrong connections are open at the end: {opened}")


def slow(h):
    mark, command = h.marker()
    p = h.ssh(command, user="slow")
    ids = h.wait("continue")
    time.sleep(20)
    h.answer(ids)
    ids = h.wait("passkey", timeout=2)
    time.sleep(28)
    need(not mark.exists(), "command ran before the passkey")
    h.answer(ids)
    out, code = finish(p)
    need(code == 0 and mark.exists(), f"code {code} output {out!r}")


def early(h):
    mark, command = h.marker()
    p = h.ssh(command, user="early")
    ids = h.wait("continue")
    time.sleep(20)
    h.answer(ids)
    start = time.time()
    h.answer(h.wait("passkey", timeout=2))
    ready_at = time.time() - start
    out, code = finish(p, 30)
    need(code == 0 and mark.exists(), f"code {code} output {out!r}")
    h.notes.append(f"passkey asked after {ready_at:.1f}s, session opened after {time.time() - start:.1f}s")


def password(h):
    env = {**os.environ, "SSH_ASKPASS": "/tmp/askpass", "SSH_ASKPASS_REQUIRE": "force", "DISPLAY": ":0"}
    for passkey in ("no", "ok"):
        mark, command = h.marker()
        p = subprocess.Popen(["ssh", "-b", h.source, *NOKEY, "-o", "PreferredAuthentications=password",
                              f"password@{h.name}", command], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True, env=env)
        h.answer(h.wait("continue"))
        ids = h.wait("passkey")
        time.sleep(1)
        need(not mark.exists(), "a password opened the session without a passkey")
        h.answer(ids, passkey)
        out, code = finish(p)
        need(code == 255 and not mark.exists(), f"a password sign-in passed: {passkey} code {code} output {out!r}")


def penalty(h):
    refused = 0
    for _ in range(6):
        p = h.ssh("echo IN", user="penalty")
        try:
            h.answer(h.wait("continue", timeout=2), "no")
        except Failed:
            break
        finish(p, 5)
        refused += 1
    finish(p, 5)
    blocked = refused < 6
    version = float(READY[h.name].split("OpenSSH_")[1][:4].split("p")[0])
    need(blocked == (version >= 9.8), f"OpenSSH {version}: {refused} refusals, blocked {blocked}")
    if blocked:
        start = time.time()
        while True:
            need(time.time() - start < 60, "the address stays blocked")
            p = h.ssh("echo IN", user="penalty")
            try:
                h.answer(h.wait("continue", timeout=1.5))
                break
            except Failed:
                finish(p, 5)
                time.sleep(1.5)
        h.answer(h.wait("passkey"))
        need(finish(p)[1] == 0, "sign-in after the block failed")
        h.notes.append(f"sshd blocked the address after {refused} refusals for {time.time() - start:.0f}s")


def early_ten(h):
    marks = [h.marker() for _ in range(10)]
    ps, ids = [], []
    for _, command in marks:
        ps.append(h.ssh(command))
        ids += h.wait("continue")
    time.sleep(3)
    h.answer(ids)
    h.wait("passkey", 10, 2)
    asked = [one.replace(".continue", ".passkey") for one in ids]
    need(not any(mark.exists() for mark, _ in marks), "a command ran before the passkey")
    h.answer(asked[::2])
    h.answer(asked[1::2], "no")
    codes = [finish(p)[1] for p in ps]
    opened = [mark.exists() for mark, _ in marks]
    need(opened == [True, False] * 5, f"an answer reached a wrong connection {opened}")
    need(codes == [0, 255] * 5, f"codes {codes}")
    h.quiet()


def stale(h):
    p = h.ssh("echo IN")
    ids = h.wait("continue")
    time.sleep(3)
    h.answer(ids)
    old = h.wait("passkey", timeout=2)
    signed = h.sign(old[0], "sign", "1")
    p.kill()
    p.communicate()
    h.quiet()
    mark, command = h.marker()
    p = h.ssh(command)
    h.answer(h.wait("continue"))
    fresh = h.wait("passkey")
    h.send(fresh[0], signed)
    time.sleep(2)
    need(not mark.exists() and p.poll() is None, "an old answer opened a new connection")
    h.answer(fresh)
    out, code = finish(p)
    need(code == 0 and mark.exists(), f"code {code} output {out!r}")


def forged(h):
    mark, command = h.marker()
    p = h.ssh(command)
    ids = h.wait("continue")
    h.answer(ids)
    one = h.wait("passkey")[0]
    for bad in (h.sign(one, "forge", "1", "2"), h.sign(one, "sign", "2"), '"continue"', "broken", "x" * 5000000):
        h.send(one, bad)
        time.sleep(0.6)
        need(not mark.exists() and p.poll() is None, f"a wrong answer was accepted: {bad[:40]}")
    h.answer([one])
    out, code = finish(p)
    need(code == 0 and mark.exists(), f"code {code} output {out!r}")


def moved(h):
    def attempt(*how):
        mark, command = h.marker()
        p = h.ssh(command, user="slow")
        h.answer(h.wait("continue"))
        one = h.wait("passkey")[0]
        h.send(one, h.sign(one, *how))
        time.sleep(1.5)
        return one, p, mark

    new = "ml-dsa-44:3"
    _, p, mark = attempt("list", "1", f"1+{new}", new)
    need(finish(p)[1] == 255 and not mark.exists(), "a new passkey worked without a confirmation")
    one, p, mark = attempt("sign", "1")
    need(not mark.exists() and p.poll() is None, "an old passkey list was accepted")
    h.send(one, h.sign(one, "list", "1", f"1+{new}", "1"))
    need(finish(p)[1] == 0 and mark.exists(), "the old passkey does not work with the new list")
    _, p, mark = attempt("list", "1", f"1+{new},{new}-1", "1")
    need(finish(p)[1] == 0 and mark.exists(), "an unconfirmed passkey removed a confirmed one")


FIRST = [(["capybara"], [parallel, early_ten]), (["left", "right"], [crossed])]
LANES = [
    (["capybara"], [normal, terminal, key, copy, tunnels, one_of_two, gone, stale, forged, refuse_continue, refuse_passkey,
                normal]),
    (["slow"], [slow]),
    (["penalty"], [penalty]),
    (["password"], [password]),
    (["late1"], [timeout_continue]),
    (["late2"], [timeout_passkey]),
    (["early"], [early]),
    (["nobodyhere", "other"], [unknown]),
]
LAST = [moved]
ONLY = os.environ.get("ONLY")
if ONLY:
    LANES = [(users, checks) for users, checks in FIRST + LANES if checks[0].__name__ == ONLY]
    FIRST, LAST = [], []
CHECKS = [check for _, checks in FIRST + LANES for check in checks] + LAST


def host(name):
    results = [result for users, checks in FIRST for result in lane(name, users, checks)]
    with ThreadPoolExecutor(len(LANES)) as pool:
        for part in pool.map(lambda x: lane(name, *x), LANES):
            results += part
    return results + lane(name, ["slow"], LAST)


def lane(name, users, checks):
    h = Host(name, users)
    results = []
    for check in checks:
        h.source = new_address()
        start = time.time()
        try:
            check(h)
            error = None
        except Exception as e:
            error = f"{type(e).__name__}: {e}"
        results.append((check.__name__, error, time.time() - start, h.notes))
        h.notes = []
        for one in h.pending():
            h.answer([one], "no")
        time.sleep(0.5)
    return results


def ready(name):
    end = time.time() + 30
    while time.time() < end:
        try:
            with socket.create_connection((name, 22), 2) as c:
                return c.recv(100).decode().strip()
        except OSError:
            time.sleep(0.3)
    sys.exit(f"{name} does not answer")


def main():
    Path("/tmp/askpass").write_text("#!/bin/sh\necho StandPw-1\n")
    Path("/tmp/askpass").chmod(0o755)
    if not Path("/keys/id").exists():
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", "/keys/id"], check=True)
    names = os.environ["TARGETS"].split()
    for name in names:
        READY[name] = ready(name)
        print(name, READY[name])
    with ThreadPoolExecutor(len(names)) as pool:
        table = dict(zip(names, pool.map(host, names)))
    bad = 0
    for i, check in enumerate(CHECKS):
        print(f"{check.__name__:18}", " ".join(f"{'FAIL' if table[n][i][1] else 'ok':>10}" for n in names))
    for name in names:
        for title, error, spent, notes in table[name]:
            for note in notes:
                print(name, title, note)
            if error:
                bad += 1
                print(f"{name} {title} {spent:.1f}s {error}")
    print("failed:", bad)
    return bad > 0


if __name__ == "__main__":
    sys.exit(main())
