# Installation

Tested on Ubuntu 22.04/24.04, Debian 12, and Kali 2024+ (all with Python 3.10+).
Linux only; there is no Windows or macOS code in this project.

## 1. Base requirements

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip
```

`python3-venv` is required: without it `python3 -m venv` fails on Debian and
Ubuntu.

## 2. Install USB Guardian

```bash
git clone <repository> USB-Guardian
cd USB-Guardian
./scripts/usbguardian.sh start
```

The launcher creates `.venv/`, installs `requirements.txt` (Flask, pyudev),
creates `config.toml` from the example with mode 0600, offers to create the
administrator account, starts the dashboard and monitor, and opens
`http://127.0.0.1:8770`.

Run it as your normal user, never with `sudo`. The launcher refuses to start as
root (`USBG_ALLOW_ROOT=1` overrides it, unsupported): the database, quarantine
store and session secret belong to your account, and no privileged step is
needed to start. The only root work — the optional helper — is installed
separately after an explicit confirmation.

Manual equivalent:

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp config.example.toml config.toml && chmod 600 config.toml
.venv/bin/python -m usbguardian create-admin          # interactive
.venv/bin/python -m usbguardian serve --monitor
```

## 3. Optional: kernel-level enforcement with USBGuard

Without this, policy decisions are recorded in the database only; the OS still
allows every device.

```bash
sudo apt install -y usbguard
sudo systemctl enable --now usbguard
```

Then decide **deliberately** whether USBGuard should be restrictive. Its
shipped default is permissive; a common starting point is:

```bash
# Inspect what USBGuard currently allows
sudo usbguard list-devices
sudo usbguard list-rules
```

USB Guardian does not write `/etc/usbguard/rules.conf`. It uses
`usbguard append-rule` / `block-device` / `allow-device` for the actions you
take in the dashboard, and those rules persist in the daemon's policy.

**Before making USBGuard restrictive, read [RECOVERY.md](RECOVERY.md) and make
sure you have a second way to log in.**

Check that USB Guardian sees it:

```bash
./scripts/usbguardian.sh check
#   USBGuard   available: USBGuard daemon is reachable. ...
```

`usbguard` normally only lets root (or an explicitly authorised user) query and
change the daemon. The dashboard runs unprivileged, so on a default install you
will see this instead:

```
USBGuard   unavailable: ... this unprivileged user may not query it ... Grant access with:
           sudo usbguard add-user <your-user> --devices=list,modify --policy=list
```

USBGuard still blocks devices on its own at that point — what you lose is the
dashboard's ability to read the device list and to add rules. Pick one:

**a) Authorise your user with USBGuard's own tool (recommended, per-user):**

```bash
sudo usbguard add-user "$USER" --devices=list,modify --policy=list
sudo usbguard add-user "$USER" --devices=list,modify  # older releases without --policy
./scripts/usbguardian.sh check      # now reports "USBGuard daemon is reachable"
```

This grants your user the ability to list and modify USB authorisation. It does
not make the dashboard root; it lets it use the daemon's own API.

**b) A polkit rule instead (whole-session, coarser):**

```bash
sudo tee /etc/polkit-1/rules.d/60-usbguardian.rules >/dev/null <<'EOF'
polkit.addRule(function(action, subject) {
    if (action.id == "org.usbguard.Devices1" && subject.user == "YOUR_USER") {
        return polkit.Result.YES;
    }
});
EOF
sudo systemctl restart polkit
```

Replace `YOUR_USER`. This grants that user the same power as root over USB
authorisation — decide knowingly. If polkit is not installed, `add-user` is the
only option.

## 4. Optional: the privileged helper (sysfs enforcement)

Only needed if you want enforcement without USBGuard, or as a fallback when the
USBGuard daemon is not reachable.

```bash
sudo bash scripts/install_helper.sh
```

It will:

* create the system group `usbguardian` and add your user to it,
* install `/usr/local/lib/usbguardian/usbguardian_helper.py` (root-owned, 0755),
* install and start `usbguardian-helper.service` with hardening options,
* create `/run/usbguardian/helper.sock` (root:`usbguardian`, 0660).

Log out and back in so the group membership applies, then:

```bash
./scripts/usbguardian.sh check
#   sysfs helper   available: sysfs authorization is enforced by the privileged helper ...
```

Test unprivileged first, if you like:

```bash
python3 scripts/usbguardian_helper.py --dry-run --request '{"action":"status"}'
```

Remove it:

```bash
sudo systemctl disable --now usbguardian-helper.service
sudo rm -f /etc/systemd/system/usbguardian-helper.service /usr/local/lib/usbguardian/usbguardian_helper.py
sudo systemctl daemon-reload
```

## 5. Optional: ClamAV

```bash
sudo apt install -y clamav clamav-daemon
sudo systemctl stop clamav-freshclam || true
sudo freshclam
sudo systemctl enable --now clamav-daemon clamav-freshclam
```

Verify:

```bash
clamdscan --version
./scripts/usbguardian.sh check
#   ClamAV    clamdscan
```

Without ClamAV the built-in heuristics run and the dashboard says so. Signatures
older than 7 days produce a warning in the UI; refresh with `sudo freshclam`.

## 6. Running it automatically (optional)

The launcher is the supported path. If you want a user service:

```bash
mkdir -p ~/.config/systemd/user
cat > ~/.config/systemd/user/usbguardian.service <<'EOF'
[Unit]
Description=USB Guardian dashboard
After=graphical-session.target

[Service]
WorkingDirectory=%h/USB-Guardian
ExecStart=%h/USB-Guardian/.venv/bin/python -m usbguardian serve --monitor
Restart=on-failure
Environment=USBG_CONFIG=%h/USB-Guardian/config.toml

[Install]
WantedBy=default.target
EOF
systemctl --user daemon-reload
systemctl --user enable --now usbguardian.service
loginctl enable-linger "$USER"       # keep it running when you are logged out
```

## 7. Uninstall

```bash
./scripts/usbguardian.sh stop
./scripts/usbguardian.sh restore     # prints root cleanup steps
rm -rf .venv config.toml data/       # data/ holds the database and quarantine
```

## Platform notes

| System | Notes |
| --- | --- |
| Ubuntu 22.04/24.04 | fully tested path; pyudev from pip works with the system udev |
| Debian 12 | identical to Ubuntu; `python3-venv` is a separate package |
| Kali | same as Debian; USBGuard is packaged but ships disabled |
| WSL2 | no USB bus is exposed; use `simulate` for a demo |
| Containers | no `/sys/bus/usb`; detection reports zero devices and enforcement is unavailable |

## Verifying the installation

```bash
./scripts/usbguardian.sh check
.venv/bin/python -m pytest -q
```

`check` prints the platform, paths, root status, udev availability, USBGuard,
helper, ClamAV, the effective enforcement level and whether an administrator
exists.
