"""Run the DLP agent as a real Windows service (Services app, sc.exe, auto-start at boot).

Install / remove from an ADMINISTRATOR PowerShell (the scripts do this for you):
    powershell -ExecutionPolicy Bypass -File scripts\\install_service.ps1
    powershell -ExecutionPolicy Bypass -File scripts\\uninstall_service.ps1

Manual commands (from the project folder, admin):
    .venv\\Scripts\\python.exe -m agent.winservice --startup auto install
    .venv\\Scripts\\python.exe -m agent.winservice start | stop | remove
    .venv\\Scripts\\python.exe -m agent.winservice debug     # run in this console, Ctrl+C to stop

How it is hosted: Windows starts the base python.exe (not the venv launcher, which
would start a second process the service manager does not know about) with this
file as the script. The script then adds the project's .venv packages itself.
"""

import os
import site
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_VENV_SITE = ROOT / ".venv" / "Lib" / "site-packages"
if _VENV_SITE.is_dir():
    site.addsitedir(str(_VENV_SITE))          # also runs pywin32.pth (finds pywin32 DLLs)
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import servicemanager      # noqa: E402  (pywin32, Windows only)
import win32service        # noqa: E402
import win32serviceutil    # noqa: E402

SERVICE_NAME = "DLPAgent"


def _base_python() -> str:
    exe = Path(getattr(sys, "_base_executable", sys.executable))
    return str(exe.with_name("python.exe")) if exe.name.lower() == "pythonw.exe" else str(exe)


class DlpAgentService(win32serviceutil.ServiceFramework):
    _svc_name_ = SERVICE_NAME
    _svc_display_name_ = "DLP Agent"
    _svc_description_ = ("Endpoint monitoring and DLP agent: sends process, app, USB, user and "
                         "sensitive-file events to the Collector.")
    _exe_name_ = _base_python()
    _exe_args_ = f'"{Path(__file__).resolve()}"'

    def __init__(self, args):
        super().__init__(args)
        self._stop_event = threading.Event()

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING, waitHint=30000)
        self._stop_event.set()

    def SvcDoRun(self):
        servicemanager.LogInfoMsg(f"{SERVICE_NAME}: starting")
        if sys.stdout is None:                   # no console under the service manager
            sys.stdout = sys.stderr = open(os.devnull, "w")
        os.chdir(ROOT)
        code = 1
        try:
            from agent.main import run_service
            code = run_service(ROOT / "config.yaml", self._stop_event)
        except Exception as e:                   # visible in Event Viewer -> Windows Logs -> Application
            servicemanager.LogErrorMsg(f"{SERVICE_NAME} crashed: {e!r}")
            raise
        finally:
            servicemanager.LogInfoMsg(f"{SERVICE_NAME}: stopped (exit {code})")
        if code != 0 and not self._stop_event.is_set():
            # Non-zero exit (e.g. no token) -> report failure so the recovery settings restart us.
            raise SystemExit(code)


def main() -> None:
    if len(sys.argv) == 1:                       # started by the service manager
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(DlpAgentService)
        servicemanager.StartServiceCtrlDispatcher()
    else:
        win32serviceutil.HandleCommandLine(DlpAgentService)


if __name__ == "__main__":
    main()
