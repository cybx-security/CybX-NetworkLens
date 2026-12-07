"""
Real nmap: every way the app can end must take a running nmap with it.

Each case runs the GUI in its own process, starts a long scan, ends the app
one way, then checks from outside that nmap is gone and its temp XML removed.
"""
import os
import platform
import signal
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent

CHILD = r"""
import sys, os
sys.path.insert(0, sys.argv[1])
from _harness import make_pump, stub_dialogs
import tkinter as tk, gui
how, out = sys.argv[2], sys.argv[3]
stub_dialogs()
root = tk.Tk(); app = gui.ScannerGUI(root); app.output_dir = __import__("pathlib").Path(out)
pump = make_pump(root)
app.target_var.set("127.0.0.1"); app.ports_var.set("1-65535"); app.max_rate_var.set("20")
app.mode_var.set("quick"); app._apply_mode()
app.start_scan()
assert pump(lambda: app.proc is not None and app.proc.poll() is None, 20), "nmap did not start"
print(app.proc.pid, app.xml_tmp_path, flush=True)
if how == "close_button":
    root.after(100, app.on_close)
elif how == "mac_quit":          # Cmd+Q, Dock > Quit, logout
    def quit_event():
        # Tk calls this from native code on a real Quit. Called from Python,
        # the call returns into an interpreter whose window is already gone.
        try:
            root.tk.call("::tk::mac::Quit")
        except tk.TclError:
            pass
    root.after(100, quit_event)
elif how == "tcl_exit":          # what Quit ran before it was handled
    def tcl_exit():
        try:
            root.tk.eval("exit")     # raises SystemExit; mainloop re-raises it
        except tk.TclError:
            pass
    root.after(100, tcl_exit)
root.mainloop()
"""


def alive(pid: int) -> bool:
    if platform.system() == "Windows":
        out = subprocess.run(["tasklist", "/FI", f"PID eq {pid}"], capture_output=True, text=True).stdout
        return str(pid) in out
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    st = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()
    return bool(st) and not st.startswith("Z")


cases = ["close_button", "tcl_exit"]
if platform.system() == "Darwin":
    cases.append("mac_quit")
if platform.system() == "Windows":
    cases.append("end_task")
else:
    cases.append("sigterm")

out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__import__("tempfile").mkdtemp(prefix="networklens-"))
out.mkdir(parents=True, exist_ok=True)
env = dict(os.environ, CYBX_NO_ELEVATE="1")
for how in cases:
    app = subprocess.Popen([sys.executable, "-c", CHILD, str(HERE), how, str(out)],
                           stdout=subprocess.PIPE, text=True, env=env, cwd=str(HERE))
    pid_s, xml = app.stdout.readline().split(maxsplit=1)
    nmap_pid, xml = int(pid_s), xml.strip()
    if how == "sigterm":
        app.send_signal(signal.SIGTERM)
    elif how == "end_task":
        app.kill()  # TerminateProcess, as Task Manager does
    app.wait(timeout=30)
    end = time.time() + 10
    while alive(nmap_pid) and time.time() < end:
        time.sleep(0.2)
    if alive(nmap_pid):
        os.kill(nmap_pid, signal.SIGKILL if hasattr(signal, "SIGKILL") else signal.SIGTERM)
        raise AssertionError(f"{how}: nmap (pid {nmap_pid}) left running after the app ended")
    # A hard kill runs no cleanup code; only nmap itself is guaranteed to go.
    if how != "end_task":
        assert not os.path.exists(xml), f"{how}: temp XML left behind: {xml}"
    print(f"{how}: app exit {app.returncode}, nmap stopped")
print("gui_quit OK")
