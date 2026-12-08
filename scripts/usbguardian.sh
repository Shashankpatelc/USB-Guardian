#!/usr/bin/env bash
# USB Guardian one-click launcher for Linux (Ubuntu, Debian, Kali).
#
#   ./scripts/usbguardian.sh start     create venv if needed, start, open browser
#   ./scripts/usbguardian.sh stop      stop dashboard and monitor
#   ./scripts/usbguardian.sh status    show whether it is running
#   ./scripts/usbguardian.sh restart
#   ./scripts/usbguardian.sh setup     create the administrator account (CLI prompt)
#   ./scripts/usbguardian.sh check     print capability diagnostics
#   ./scripts/usbguardian.sh restore   explain how to restore normal USB behaviour
#
# The dashboard always runs as *your* user. Privileged setup is never silent:
# every escalation is explained and requires an explicit "yes".
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd)"
VENV_DIR="$ROOT_DIR/.venv"
DATA_DIR="${USBG_DATA_DIR:-$ROOT_DIR/data}"
RUN_DIR="$DATA_DIR/run"
PID_FILE="$RUN_DIR/usbguardian.pid"
LOG_FILE="$DATA_DIR/logs/usbguardian.log"
PYTHON_BIN="${PYTHON_BIN:-python3}"
CONFIG_FILE="$ROOT_DIR/config.toml"
REQUIREMENTS="$ROOT_DIR/requirements.txt"

c_reset=""; c_bold=""; c_green=""; c_yellow=""; c_red=""; c_blue=""
if [ -t 1 ]; then
  c_reset=$'\033[0m'; c_bold=$'\033[1m'; c_green=$'\033[32m'
  c_yellow=$'\033[33m'; c_red=$'\033[31m'; c_blue=$'\033[34m'
fi

info()  { printf '%s\n' "${c_blue}==>${c_reset} $*"; }
ok()    { printf '%s\n' "${c_green}ok${c_reset}  $*"; }
warn()  { printf '%s\n' "${c_yellow}warning${c_reset} $*"; }
fail()  { printf '%s\n' "${c_red}error${c_reset} $*" >&2; }

die() { fail "$*"; exit 1; }

confirm() {
  # confirm "<question>" -> returns 0 on yes
  local answer
  printf '%s [y/N] ' "$1"
  read -r answer || true
  case "${answer,,}" in y|yes) return 0 ;; *) return 1 ;; esac
}

check_platform() {
  [ -r /etc/os-release ] || return 0
  local id=""
  # shellcheck disable=SC1091
  id="$(. /etc/os-release && printf '%s %s' "${ID:-}" "${ID_LIKE:-}")"
  case "${id,,}" in
    *ubuntu*|*debian*|*kali*) ok "Detected supported platform: ${id}" ;;
    *) warn "This platform ('${id}') is not one of the tested targets (Ubuntu, Debian, Kali)." ;;
  esac
}

ensure_python() {
  command -v "$PYTHON_BIN" >/dev/null 2>&1 || die "python3 not found. Install it with: sudo apt install python3 python3-venv"
  local version
  version="$("$PYTHON_BIN" -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
  case "$version" in
    3.1[0-9]|3.[2-9][0-9]) ok "Python $version" ;;
    3.[0-9]) warn "Python $version detected; 3.10 or newer is recommended." ;;
    *) die "Python 3.10+ is required (found $version)." ;;
  esac
}

venv_ready() {
  [ -x "$VENV_DIR/bin/python" ] && "$VENV_DIR/bin/python" -c 'import flask' >/dev/null 2>&1
}

create_venv() {
  info "Creating the virtual environment in .venv (your user only, nothing system-wide)"
  "$PYTHON_BIN" -m venv "$VENV_DIR" || die "Could not create a virtual environment. On Debian/Ubuntu: sudo apt install python3-venv"
  "$VENV_DIR/bin/python" -m pip install --quiet --upgrade pip
  info "Installing Python dependencies (Flask, pyudev)"
  "$VENV_DIR/bin/python" -m pip install --quiet -r "$REQUIREMENTS"
}

ensure_venv() {
  if venv_ready; then
    ok "Virtual environment ready"
  else
    create_venv
    ok "Dependencies installed"
  fi
}

ensure_config() {
  if [ -f "$CONFIG_FILE" ]; then
    ok "Configuration present: config.toml"
    return 0
  fi
  cp "$ROOT_DIR/config.example.toml" "$CONFIG_FILE"
  chmod 600 "$CONFIG_FILE"
  ok "Created config.toml from the example (mode 0600). Edit it to change ports, policies or paths."
}

ensure_admin() {
  local has_admin
  has_admin="$("$VENV_DIR/bin/python" - "$ROOT_DIR" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from usbguardian.core.config import load_config
from usbguardian.database.db import Database
from usbguardian.database.repositories import AdminRepository
cfg = load_config(base_dir=Path(sys.argv[1]))
db = Database(cfg.paths.db_path)
db.initialize()
print("yes" if AdminRepository(db).count() else "no")
PY
)"
  if [ "$has_admin" = "yes" ]; then
    ok "Administrator account exists"
    return 0
  fi
  warn "No administrator account exists yet."
  info "You can also create it later in the browser at /setup."
  if confirm "Create the administrator account now (a password prompt will follow)?"; then
    ( cd "$ROOT_DIR" && "$VENV_DIR/bin/python" -m usbguardian --base-dir "$ROOT_DIR" create-admin ) || true
  fi
}

maybe_install_helper() {
  # Privileged, optional, always explained and always explicit.
  local socket="/run/usbguardian/helper.sock"
  if [ -S "$socket" ]; then
    ok "Privileged helper already running"
    return 0
  fi
  if ! command -v usbguard >/dev/null 2>&1; then
    :
  fi
  info "Optional: install the privileged helper for sysfs-based enforcement."
  cat <<'TXT'
    The dashboard runs unprivileged. OS-level USB enforcement using sysfs needs
    a small root helper listening on /run/usbguardian/helper.sock.

    What it will do if you say yes:
      * create the system group 'usbguardian' and add you to it
      * install scripts/usbguardian_helper.py to /usr/local/lib/usbguardian/
      * install and start a systemd unit 'usbguardian-helper.service'
        running as root with no shell and no arguments

    What it will NOT do:
      * install USBGuard (that is a separate, explicit apt command)
      * change any USB device or policy
      * run as root as part of the dashboard

    Risks: any member of the 'usbguardian' group can authorize or deauthorize
    USB ports through the helper. Grant that group membership deliberately.
TXT
  if confirm "Install the privileged helper now (requires sudo)?"; then
    ( cd "$ROOT_DIR" && sudo bash scripts/install_helper.sh ) || warn "Helper installation did not complete."
  else
    warn "Skipped. Policy decisions will be database-only unless USBGuard is installed."
  fi
}

warn_input_lockout() {
  cat <<TXT

${c_yellow}${c_bold}Before you change system USB policy${c_reset}
  Denying USB devices can lock out your keyboard and mouse. USB Guardian protects
  input devices and hubs by default, and never applies a blocking policy to the OS
  on its own. Before enabling USBGuard or the sysfs helper, make sure you have:
    1. a second way to log in (SSH, serial console, or a non-USB keyboard),
    2. read docs/RECOVERY.md,
    3. tested the recovery steps on this machine.
  Run: ./scripts/usbguardian.sh restore   to see how to undo everything.
TXT
}

start_app() {
  check_platform
  ensure_python
  ensure_venv
  ensure_config
  # Exercise the installer on a throwaway data directory, so the real data
  # directory is never touched by an abortive check.
  local probe_dir
  probe_dir="$(mktemp -d "${TMPDIR:-/tmp}/usbg-probe.XXXXXX")"
  USBG_DATA_DIR="$probe_dir" "$VENV_DIR/bin/python" -m usbguardian --base-dir "$ROOT_DIR" check >/dev/null 2>&1 || true
  rm -rf "$probe_dir"
  ensure_admin
  mkdir -p "$RUN_DIR" "$DATA_DIR/logs"
  if [ -f "$PID_FILE" ] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
    ok "Already running (pid $(cat "$PID_FILE"))"
  else
    info "Starting USB Guardian (dashboard + monitor) as $(id -un)"
    (
      cd "$ROOT_DIR"
      if [ -n "${USBG_CONFIG:-}" ]; then
        USBG_CONFIG="$USBG_CONFIG" USBG_DATA_DIR="$DATA_DIR" nohup "$VENV_DIR/bin/python" -m usbguardian \
          --base-dir "$ROOT_DIR" serve --monitor >>"$LOG_FILE" 2>&1 &
      else
        USBG_DATA_DIR="$DATA_DIR" nohup "$VENV_DIR/bin/python" -m usbguardian \
          --base-dir "$ROOT_DIR" serve --monitor >>"$LOG_FILE" 2>&1 &
      fi
      echo $! >"$PID_FILE"
    )
    sleep 2
    if kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
      ok "Started (pid $(cat "$PID_FILE")). Log: $LOG_FILE"
    else
      fail "It exited immediately. Last log lines:"
      tail -n 25 "$LOG_FILE" >&2 || true
      rm -f "$PID_FILE"
      exit 1
    fi
  fi

  warn_input_lockout
  maybe_install_helper

  local url
  url="$("$VENV_DIR/bin/python" - "$ROOT_DIR" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from usbguardian.core.config import load_config
cfg = load_config(base_dir=Path(sys.argv[1]))
print(cfg.app.base_url)
PY
)"
  info "Dashboard: $url"
  if command -v xdg-open >/dev/null 2>&1 && [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
    xdg-open "$url" >/dev/null 2>&1 || warn "Could not open a browser automatically; visit $url"
  else
    warn "No graphical session detected; open $url in a browser yourself."
  fi
  printf '%s\n' "${c_green}USB Guardian is running.${c_reset} Stop it with: ./scripts/usbguardian.sh stop"
}

stop_app() {
  local stopped=0
  if [ -f "$PID_FILE" ]; then
    local pid
    pid="$(cat "$PID_FILE")"
    if kill -0 "$pid" 2>/dev/null; then
      info "Stopping USB Guardian (pid $pid)"
      kill -TERM "$pid" 2>/dev/null || true
      for _ in $(seq 1 20); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.25
      done
      if kill -0 "$pid" 2>/dev/null; then
        warn "It did not exit; sending SIGKILL"
        kill -KILL "$pid" 2>/dev/null || true
      fi
      stopped=1
    fi
    rm -f "$PID_FILE"
  fi
  # Also stop a stray monitor started from the CLI for this checkout.
  pkill -f "usbguardian.*monitor" 2>/dev/null || true
  if [ "$stopped" = "1" ]; then ok "Stopped"; else ok "Not running"; fi
  cat <<'TXT'

The dashboard and monitor are stopped. If you installed the privileged helper,
it only acts when asked, but you can disable it too:
    sudo systemctl disable --now usbguardian-helper.service

USBGuard, if you enabled it, keeps its own rules: USB Guardian does not remove
them automatically. See ./scripts/usbguardian.sh restore
TXT
}

status_app() {
  if [ -f "$PID_FILE" ] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
    ok "Running (pid $(cat "$PID_FILE"))"
    "$VENV_DIR/bin/python" - "$ROOT_DIR" <<'PY' || true
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from usbguardian.core.config import load_config
print("    " + load_config(base_dir=Path(sys.argv[1])).app.base_url)
PY
  else
    warn "Not running"
  fi
  if systemctl is-active --quiet usbguardian-helper.service 2>/dev/null; then
    ok "Privileged helper active"
  fi
  if systemctl is-active --quiet usbguard.service 2>/dev/null; then
    ok "USBGuard service active"
  fi
}

restore_app() {
  ( cd "$ROOT_DIR" && "$VENV_DIR/bin/python" -m usbguardian --base-dir "$ROOT_DIR" restore-enforcement )
}

case "${1:-start}" in
  start)    start_app ;;
  stop)     stop_app ;;
  restart)  stop_app; start_app ;;
  status)   status_app ;;
  setup)    ensure_venv; ensure_config; ( cd "$ROOT_DIR" && "$VENV_DIR/bin/python" -m usbguardian --base-dir "$ROOT_DIR" create-admin ) ;;
  check)    ensure_venv; ( cd "$ROOT_DIR" && "$VENV_DIR/bin/python" -m usbguardian --base-dir "$ROOT_DIR" check ) ;;
  simulate) ensure_venv; ( cd "$ROOT_DIR" && "$VENV_DIR/bin/python" -m usbguardian --base-dir "$ROOT_DIR" simulate ) ;;
  restore)  restore_app ;;
  test)     ensure_venv; ( cd "$ROOT_DIR" && USBG_TESTING=1 "$VENV_DIR/bin/python" -m pytest ) ;;
  *)
    cat >&2 <<USAGE
Usage: $0 {start|stop|restart|status|setup|check|simulate|restore|test}

  start     create the virtual environment if needed, start dashboard + monitor, open the browser
  stop      stop the dashboard and monitor (does not change USBGuard rules)
  restart   stop, then start
  status    report what is running
  setup     create the administrator account
  check     capability diagnostics (USBGuard, helper, ClamAV, udev, paths)
  simulate  inject simulated devices for a demo (needs detector.allow_simulation)
  restore   print how to restore normal USB behaviour (root steps, explained)
  test      run the pytest suite
USAGE
    exit 2
    ;;
esac
