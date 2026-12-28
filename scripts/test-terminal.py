"""Linux PTY test driven by test-vault-actions.mjs, using its local fixture."""
import json
import os
import pty
import select
import subprocess
import sys
import tempfile
import time

values = json.load(sys.stdin)
binary, base = sys.argv[1:]
if not base.startswith("http://127.0.0.1:"):
    raise ValueError("local test server required")


def run(args, prompts, expected):
    master, slave = pty.openpty()
    try:
        with subprocess.Popen([binary, "-base", base, *args], stdin=slave, stdout=slave,
                              stderr=slave, env={"HOME": home, "XDG_CONFIG_HOME": home}) as child:
            output = b""
            deadline = time.monotonic() + 8
            try:
                while True:
                    if time.monotonic() > deadline:
                        raise TimeoutError("terminal test timeout")
                    if select.select([master], [], [], 0.1)[0]:
                        output += os.read(master, 4096)
                        if prompts and prompts[0][0] in output:
                            _, value = prompts.pop(0)
                            os.write(master, value.encode() + b"\n")
                    elif child.poll() is not None:
                        break
                if child.returncode or prompts or expected not in output:
                    raise RuntimeError("unexpected terminal response")
                if any(value.encode() in output for value in values.values()):
                    raise RuntimeError("unexpected secret in terminal output")
            finally:
                if child.poll() is None:
                    child.kill()
    finally:
        os.close(slave)
        os.close(master)


with tempfile.TemporaryDirectory() as home:
    run(["login", "-tenant", "muster", "-user", "demokonto"],
        [(b"Login password: ", values["pw"]), (b"TOTP (optional): ", "")], b"logged in")
    run(["secrets", "list"], [(b"Master password: ", values["mpw"])], b"Pruefobjekt")
    run(["logout"], [], b"logged out")
