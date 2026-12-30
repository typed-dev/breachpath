"""Drives the CLI on a real terminal: a wrong sudo password, then the right one."""
import os, pty, select, sys, time

pid, fd = pty.fork()
if pid == 0:
    os.execvp("node", ["node", "bin/breachpath.mjs", "--no-probe", "--no-save", "ops@lab"])
answers, out, end = ["wrong-one", "lab-password"], b"", time.time() + 45
seen = 0
while time.time() < end:
    if not select.select([fd], [], [], 1)[0]:
        continue
    try:
        chunk = os.read(fd, 65536)
    except OSError:
        break
    if not chunk:
        break
    out += chunk
    if answers and out.count(b"without it): ") > seen:
        seen += 1
        os.write(fd, answers.pop(0).encode() + b"\r")
text = out.decode("utf8", "replace")
ok = "sudo refused" in text and "Grade: " in text and "incomplete" not in text.split("Grade: ", 1)[-1][:60]
leaked = "lab-password" in text or "wrong-one" in text
print(text if not ok or leaked else "sudo ok")
sys.exit(not ok or leaked)
