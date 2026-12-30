"""Cooperative cancellation and subprocess tracking for desktop assessment tasks."""
import subprocess
import threading

_cancel = threading.Event()
_lock = threading.Lock()
_processes = set()

def reset_cancel():
    _cancel.clear()

def cancel_requested():
    return _cancel.is_set()

def register_process(process):
    with _lock:
        _processes.add(process)
    if cancel_requested() and process.poll() is None:
        terminate_process(process)

def unregister_process(process):
    with _lock:
        _processes.discard(process)

def terminate_process(process):
    if process.poll() is None:
        try:
            process.terminate()
            process.wait(timeout=2)
        except (subprocess.TimeoutExpired, OSError):
            try: process.kill()
            except OSError: pass

def request_cancel():
    _cancel.set()
    with _lock:
        processes = list(_processes)
    for process in processes:
        terminate_process(process)
