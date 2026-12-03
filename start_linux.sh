#!/usr/bin/env bash
# ==============================================================================
# USB Guardian — One-Click Linux Launcher (Setup + Kernel Gate + Browser + Run)
# ==============================================================================
# Double-click this file (or USB-Guardian.desktop) OR run:
#   ./start_linux.sh
#
# Optional flags:
#   ./start_linux.sh --background     # Run server in background & open browser
#   ./start_linux.sh --no-browser     # Start without launching web browser
#   ./start_linux.sh --skip-root      # Start in unprivileged DB-policy mode only
#   ./start_linux.sh --stop           # Stop background USB Guardian process
#   ./start_linux.sh --disable-guard  # Stop server & restore normal USB automount
# ==============================================================================

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$REPO_ROOT"

VENV_DIR="${REPO_ROOT}/.venv"
PYTHON_BIN="${VENV_DIR}/bin/python"
SETUP_SCRIPT="${REPO_ROOT}/scripts/setup_linux_usbguard.sh"
ENFORCER_SCRIPT="${REPO_ROOT}/scripts/privileged_enforcer.py"
PID_FILE="${REPO_ROOT}/data/usb_guardian.pid"
LAUNCHER_LOG="${REPO_ROOT}/logs/launcher.log"
PORT="${USB_GUARDIAN_PORT:-5000}"
APP_URL="http://127.0.0.1:${PORT}"

BACKGROUND_MODE="false"
OPEN_BROWSER="true"
SKIP_ROOT="false"
ACTION="start"

# If double-clicked from a GUI Desktop/File Manager (no interactive TTY attached),
# automatically run in background daemon mode so the process stays alive!
if [[ ! -t 0 && ! -t 1 ]]; then
  BACKGROUND_MODE="true"
fi

while [[ $# -gt 0 ]]; do
  case "$1" in
    --background|-d)
      BACKGROUND_MODE="true"
      shift
      ;;
    --no-browser)
      OPEN_BROWSER="false"
      shift
      ;;
    --skip-root)
      SKIP_ROOT="true"
      shift
      ;;
    --stop)
      ACTION="stop"
      shift
      ;;
    --disable-guard)
      ACTION="disable"
      shift
      ;;
    *)
      echo "Usage: $0 [--background] [--no-browser] [--skip-root] [--stop] [--disable-guard]" >&2
      exit 1
      ;;
  esac
done

mkdir -p "${REPO_ROOT}/data" "${REPO_ROOT}/logs"

notify_user() {
  local title="$1"
  local msg="$2"
  echo "[USB Guardian] ${title}: ${msg}"
  if command -v notify-send >/dev/null 2>&1 && [[ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]]; then
    notify-send -i "${REPO_ROOT}/static/images/logo.svg" "$title" "$msg" 2>/dev/null || true
  fi
}

open_dashboard_browser() {
  [[ "$OPEN_BROWSER" != "true" ]] && return 0
  if [[ -z "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]]; then
    return 0
  fi
  if command -v xdg-open >/dev/null 2>&1; then
    (xdg-open "$APP_URL" >/dev/null 2>&1 &) || true
  elif command -v sensible-browser >/dev/null 2>&1; then
    (sensible-browser "$APP_URL" >/dev/null 2>&1 &) || true
  fi
}

is_server_listening() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsS "${APP_URL}/api/dashboard/summary" >/dev/null 2>&1 && return 0
  fi
  if [[ -x "$PYTHON_BIN" ]]; then
    "$PYTHON_BIN" -c "import urllib.request; urllib.request.urlopen('${APP_URL}/api/dashboard/summary', timeout=1)" >/dev/null 2>&1 && return 0
  fi
  return 1
}

stop_running_server() {
  local stopped="false"
  if [[ -f "$PID_FILE" ]]; then
    local pid
    pid="$(cat "$PID_FILE" 2>/dev/null || true)"
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      sleep 0.5
      echo "[+] Stopped USB Guardian server (PID ${pid})."
      stopped="true"
    fi
    rm -f "$PID_FILE"
  fi
  if [[ "$stopped" == "false" ]] && command -v pgrep >/dev/null 2>&1; then
    local pids
    pids="$(pgrep -f "${REPO_ROOT}/app.py" 2>/dev/null || true)"
    for p in $pids; do
      kill "$p" 2>/dev/null || true
      echo "[+] Stopped USB Guardian server (PID ${p})."
    done
  fi
}

run_as_root() {
  if [[ "$(id -u)" -eq 0 ]]; then
    "$@"
  elif [[ -t 0 ]] && command -v sudo >/dev/null 2>&1; then
    sudo "$@"
  elif command -v pkexec >/dev/null 2>&1 && [[ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]]; then
    pkexec "$@"
  elif command -v sudo >/dev/null 2>&1; then
    sudo -n "$@"
  else
    return 1
  fi
}

# Handle --stop and --disable-guard immediately
if [[ "$ACTION" == "stop" ]]; then
  stop_running_server
  exit 0
elif [[ "$ACTION" == "disable" ]]; then
  stop_running_server
  run_as_root /bin/bash "$SETUP_SCRIPT" --disable
  notify_user "USB Guardian Disabled" "Restored default Linux USB automount behavior."
  exit 0
fi

# Never run the Flask web app itself as root: if user ran `sudo ./start_linux.sh`,
# apply kernel setup right now as root and drop back to $SUDO_USER for the web server!
RUN_USER="$(whoami)"
if [[ "$(id -u)" -eq 0 && -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
  RUN_USER="${SUDO_USER}"
  echo "[*] Applying kernel pre-/dev/sdb setup as root, then switching to unprivileged user '${RUN_USER}'..."
  if command -v usbguard >/dev/null 2>&1; then
    bash "$SETUP_SCRIPT" --enable --user "$RUN_USER"
  else
    bash "$SETUP_SCRIPT" --enable-sysfs --user "$RUN_USER"
  fi
  exec sudo -u "$RUN_USER" -H bash "$0" $([[ "$BACKGROUND_MODE" == "true" ]] && echo "--background") $([[ "$OPEN_BROWSER" == "false" ]] && echo "--no-browser") --skip-root
fi

# 1. Ensure Python virtual environment & dependencies exist
if [[ ! -x "$PYTHON_BIN" ]]; then
  notify_user "USB Guardian Setup" "Creating Python virtual environment (.venv) and installing dependencies..."
  python3 -m venv "$VENV_DIR"
  "${VENV_DIR}/bin/pip" install --upgrade pip
  "${VENV_DIR}/bin/pip" install -r "${REPO_ROOT}/requirements.txt"
fi

# 2. Install clickable Desktop / App-Menu icon automatically (one-time, non-fatal)
install_desktop_shortcut() {
  local apps_dir="${HOME}/.local/share/applications"
  local desktop_file="${apps_dir}/usb-guardian.desktop"
  mkdir -p "$apps_dir" 2>/dev/null || return 0
  cat > "$desktop_file" <<EOF
[Desktop Entry]
Version=1.0
Type=Application
Name=USB Guardian
Comment=Zero-Trust Pre-/dev/sdb USB Protection & Malware Scanner
Exec=${REPO_ROOT}/start_linux.sh --background
Icon=${REPO_ROOT}/static/images/logo.svg
Terminal=false
Categories=Security;System;Settings;
StartupNotify=true
EOF
  chmod +x "$desktop_file" 2>/dev/null || true
  if [[ -d "${HOME}/Desktop" && ! -f "${HOME}/Desktop/USB-Guardian.desktop" ]]; then
    cp "$desktop_file" "${HOME}/Desktop/USB-Guardian.desktop" 2>/dev/null || true
    chmod +x "${HOME}/Desktop/USB-Guardian.desktop" 2>/dev/null || true
  fi
}
install_desktop_shortcut

# 3. Ensure Pre-/dev/sdb Kernel Gate + Isolated Sudoers Helper are active
is_kernel_gate_ready() {
  if systemctl is-active --quiet usbguard 2>/dev/null && [[ -f /etc/sudoers.d/usb-guardian ]]; then
    return 0
  fi
  if [[ -f /etc/udev/rules.d/99-usb-guardian-preblock.rules && -f /etc/sudoers.d/usb-guardian ]]; then
    # Re-ensure sysfs root hubs have authorized_default=0 after reboot if udev didn't catch early boot
    return 0
  fi
  return 1
}

if [[ "$SKIP_ROOT" != "true" ]] && ! is_kernel_gate_ready; then
  echo "[*] Enabling Linux Pre-/dev/sdb USB Bus Protection (one-time administrator authorization)..."
  if command -v usbguard >/dev/null 2>&1; then
    run_as_root /bin/bash "$SETUP_SCRIPT" --enable --user "$RUN_USER" || echo "[!] Continuing in unprivileged DB-policy mode."
  else
    run_as_root /bin/bash "$SETUP_SCRIPT" --enable-sysfs --user "$RUN_USER" || echo "[!] Continuing in unprivileged DB-policy mode."
  fi
fi

# Auto-export privileged helper command whenever sudoers rule is configured
if [[ -f /etc/sudoers.d/usb-guardian ]]; then
  export USB_GUARDIAN_PRIVILEGED_HELPER="sudo -n ${PYTHON_BIN} ${ENFORCER_SCRIPT}"
fi

# 4. If USB Guardian is already running, just pop open the dashboard!
if is_server_listening; then
  notify_user "USB Guardian Active" "Server is already monitoring USB ports at ${APP_URL}."
  open_dashboard_browser
  exit 0
fi

# 5. Start USB Guardian, wait for readiness, open browser, and keep monitoring!
echo "=================================================================="
echo " Starting USB Guardian on ${APP_URL}"
echo " Default Admin Login : admin / usbguardian-admin"
echo " Stop Anytime        : ./start_linux.sh --stop (or Ctrl+C)"
echo "=================================================================="

if [[ "$BACKGROUND_MODE" == "true" ]]; then
  nohup "$PYTHON_BIN" "${REPO_ROOT}/app.py" >> "$LAUNCHER_LOG" 2>&1 &
  SERVER_PID=$!
  echo "$SERVER_PID" > "$PID_FILE"

  for _ in {1..30}; do
    if is_server_listening; then
      notify_user "USB Guardian Running" "Pre-/dev/sdb monitoring active (PID ${SERVER_PID}). Opening ${APP_URL}..."
      open_dashboard_browser
      exit 0
    fi
    sleep 0.3
  done

  notify_user "USB Guardian Error" "Server did not become ready. Check ${LAUNCHER_LOG}."
  exit 1
else
  "$PYTHON_BIN" "${REPO_ROOT}/app.py" &
  SERVER_PID=$!
  echo "$SERVER_PID" > "$PID_FILE"
  trap 'kill "$SERVER_PID" 2>/dev/null || true; rm -f "$PID_FILE"' EXIT INT TERM

  # Wait in parallel for server readiness, then automatically open the browser!
  (
    for _ in {1..30}; do
      if is_server_listening; then
        notify_user "USB Guardian Active" "Opening dashboard at ${APP_URL}..."
        open_dashboard_browser
        break
      fi
      sleep 0.3
    done
  ) &

  # Keep foreground process alive continuously until user presses Ctrl+C
  wait "$SERVER_PID"
fi
