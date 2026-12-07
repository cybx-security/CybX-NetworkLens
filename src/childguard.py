"""
Make sure nmap never outlives the app.

A scan can run for hours, and on the release builds nmap runs with
administrator rights. If the app goes away without stopping it, nmap keeps
probing the network and holding memory with nothing left to stop it, and an
unprivileged user cannot even end it from Activity Monitor.

The close button already stops nmap (ScannerGUI.on_close). This module covers
every other way the app can end:

  - Python exits without going through on_close: Tk's "exit" command (what
    macOS Quit runs if nothing else handles it), an unhandled exception,
    sys.exit. An atexit hook kills whatever is still tracked.
  - A termination signal on macOS/Linux (logout, shutdown, `kill`): turned
    into the same clean exit, so the atexit hook runs.
  - The process is killed outright on Windows (Task Manager "End task", a
    crash): no Python code runs at all, so nmap is put in a Windows job
    object that kills its members when the app's handle to it closes - which
    the OS does whenever the app's process ends, however it ends.

macOS and Linux have no equivalent of the job object, so a hard kill (-9) of
the app still leaves nmap behind there.
"""

import atexit
import platform
import signal
import subprocess
import threading
from typing import Optional, Set

try:
    from scanner import NO_WINDOW_FLAGS
except ImportError:
    from .scanner import NO_WINDOW_FLAGS


_lock = threading.Lock()
_tracked: Set[subprocess.Popen] = set()
_installed = False
_job = None  # Windows job handle; deliberately never closed - see module docstring.


def _is_windows() -> bool:
    return platform.system() == "Windows"


# ---------- Windows job object ----------

def _kernel32():
    import ctypes
    from ctypes import wintypes

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateJobObjectW.restype = wintypes.HANDLE
    k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    k32.SetInformationJobObject.restype = wintypes.BOOL
    k32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    k32.AssignProcessToJobObject.restype = wintypes.BOOL
    k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    return k32


def _new_kill_on_close_job():
    """A job object whose processes are killed when its last handle closes."""
    import ctypes
    from ctypes import wintypes

    class IO_COUNTERS(ctypes.Structure):
        _fields_ = [(name, ctypes.c_ulonglong) for name in (
            "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
            "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

    class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    JobObjectExtendedLimitInformation = 9
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000

    k32 = _kernel32()
    job = k32.CreateJobObjectW(None, None)
    if not job:
        raise OSError(ctypes.get_last_error(), "CreateJobObject failed")
    info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if not k32.SetInformationJobObject(job, JobObjectExtendedLimitInformation,
                                       ctypes.byref(info), ctypes.sizeof(info)):
        err = ctypes.get_last_error()
        k32.CloseHandle(job)
        raise OSError(err, "SetInformationJobObject failed")
    return job


def _assign_to_job(job, proc: subprocess.Popen) -> None:
    import ctypes

    # Popen keeps the process handle it was given by CreateProcess.
    if not _kernel32().AssignProcessToJobObject(job, int(proc._handle)):
        raise OSError(ctypes.get_last_error(), "AssignProcessToJobObject failed")


def _close_job(job) -> None:
    _kernel32().CloseHandle(job)


# ---------- Tracking ----------

def track(proc: subprocess.Popen) -> Optional[str]:
    """
    Register a child that must die with the app.

    Returns None, or a warning when the Windows job could not be set up (the
    atexit hook still covers a normal exit; only a hard kill is unprotected).
    """
    global _job
    with _lock:
        _tracked.add(proc)
    if not _is_windows():
        return None
    try:
        with _lock:
            if _job is None:
                _job = _new_kill_on_close_job()
            job = _job
        _assign_to_job(job, proc)
    except Exception as e:
        return f"nmap may keep running if the app is force-closed ({e})"
    return None


def untrack(proc: subprocess.Popen) -> None:
    with _lock:
        _tracked.discard(proc)


def kill_all(grace: float = 2.0) -> None:
    """Stop every tracked child that is still running: terminate, then kill."""
    with _lock:
        procs = list(_tracked)
        _tracked.clear()
    alive = [p for p in procs if p.poll() is None]
    for p in alive:
        try:
            p.terminate()
        except Exception:
            pass
    for p in alive:
        try:
            p.wait(timeout=grace)
        except subprocess.TimeoutExpired:
            try:
                p.kill()
                p.wait(timeout=grace)
            except Exception:
                pass
        except Exception:
            pass


def _on_signal(signum, _frame) -> None:
    kill_all()
    raise SystemExit(128 + signum)


def install() -> None:
    """Hook process exit and termination signals. Safe to call more than once."""
    global _installed
    if _installed:
        return
    _installed = True
    atexit.register(kill_all)
    if _is_windows() or threading.current_thread() is not threading.main_thread():
        return
    for name in ("SIGTERM", "SIGHUP"):
        sig = getattr(signal, name, None)
        # Leave alone a handler someone else set on purpose (or SIG_IGN, as
        # under nohup).
        if sig is not None and signal.getsignal(sig) is signal.SIG_DFL:
            signal.signal(sig, _on_signal)


# ---------- Build self-test ----------

def windows_job_self_check(timeout: float = 10.0) -> Optional[str]:
    """
    Prove the job object really kills its members on this Windows build.

    Starts a long-running ping, puts it in a fresh kill-on-close job, closes
    the job and checks the ping is gone. Returns None on success or a failure
    description. Closing the handle by hand is the same event the OS triggers
    when the app's process ends, so this tests what End task relies on.
    """
    if not _is_windows():
        return None
    try:
        proc = subprocess.Popen(["ping", "-n", "60", "127.0.0.1"],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, creationflags=NO_WINDOW_FLAGS)
    except OSError as e:
        return f"could not start a test process: {e}"
    try:
        job = _new_kill_on_close_job()
        try:
            _assign_to_job(job, proc)
        finally:
            _close_job(job)
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            return "a process in the job survived the job being closed"
        return None
    except Exception as e:
        return str(e)
    finally:
        if proc.poll() is None:
            proc.kill()
