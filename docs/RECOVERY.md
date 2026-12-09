# Emergency recovery: losing USB input, and restoring normal USB behaviour

**Read this before you change system USB policy.** If you deny USB devices and
your only keyboard is USB, you can lose access to your own machine.

USB Guardian reduces this risk by design:

* keyboards, mice and hubs are **protected by default** (`policy.protect_input_devices`,
  `policy.protect_hubs`) and are never denied;
* the dashboard *does* apply denials automatically when a backend is active
  (`policy.auto_enforce_denials`, on by default) — a denied device is sent to
  USBGuard or the helper as soon as it is denied. Protected input devices and
  hubs are never sent. Allow actions are still administrator-only;
* with no USBGuard and no helper installed, USB Guardian changes nothing in the
  kernel at all.

You can still lock yourself out — for example by running USBGuard's own
`generate-policy -X -t allow` command, by blocking a hub in USBGuard, or by
deauthorizing a port the helper was told to deauthorize. Plan for it.

## Before you change anything

1. Have a **second way in**: SSH from another machine, a serial console, a
   virtual machine console, or a PS/2 / built-in laptop keyboard.
2. Test that second path **now**, while everything works.
3. Keep this page available offline (print it, or keep it on another device).
4. Know your recovery commands (below) before you need them.

## Symptom: keyboard and mouse stopped working after enabling USBGuard

You still have network access (SSH), or another input method.

```bash
# 1. See what USBGuard is doing
sudo usbguard list-devices
sudo usbguard list-rules

# 2. Allow your keyboard and mouse for the current session
sudo usbguard list-devices | grep -i -E "keyboard|mouse|input"
sudo usbguard allow-device <id>          # repeat for each input device

# 3. If that is not enough, temporarily disable USBGuard
sudo systemctl stop usbguard
#    Your devices are re-authorized when the daemon stops.

# 4. Remove policies you added, then restore USBGuard's own backup if you have one
sudo usbguard remove-rule <rule-id>
sudo cp /etc/usbguard/rules.conf.bak /etc/usbguard/rules.conf   # if you made one
sudo systemctl start usbguard
```

If USBGuard was installed but never configured, its default policy is usually
permissive; the common lockout comes from `usbguard generate-policy` output that
omits the current hub. Remove the generated rules and start again:

```bash
sudo usbguard list-rules                   # note the ids of block rules
sudo usbguard remove-rule <id>
```

## Symptom: a port is deauthorized by the helper

```bash
# Re-authorize every USB port (this is what the helper's recover_all action does)
for p in /sys/bus/usb/devices/*/authorized; do echo 1 | sudo tee "$p" >/dev/null; done

# Or ask the helper directly, if it is running
sudo systemctl status usbguardian-helper
#   then, from a shell with the usbguardian group:
python3 - <<'PY'
import json, socket
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect("/run/usbguardian/helper.sock")
s.sendall(json.dumps({"action": "recover_all"}).encode() + b"\n")
print(s.recv(65536).decode())
PY
```

## Symptom: you have no input at all and no network

1. **Unplug the device you just blocked.** Many lockouts are caused by a rule for
   a specific device that also matched your hub.
2. **Reboot.** On most systems USBGuard's in-memory blocks are re-applied from
   `rules.conf`, so a reboot alone will not help if the rule is permanent.
3. **Boot into a root shell** via the GRUB menu: press `e`, add
   `systemd.unit=rescue.target` (or `init=/bin/bash`) to the kernel line, boot,
   then:

```bash
mount -o remount,rw /
systemctl stop usbguard 2>/dev/null
mv /etc/usbguard/rules.conf /etc/usbguard/rules.conf.disabled
for p in /sys/bus/usb/devices/*/authorized; do echo 1 > "$p"; done
reboot
```

4. **Live USB from another machine** is the last resort: mount your root
   filesystem, move `/etc/usbguard/rules.conf` aside, and reboot.

## Restoring normal USB behaviour after using USB Guardian

USB Guardian itself keeps no kernel state. To undo everything:

```bash
# 1. Stop the application
./scripts/usbguardian.sh stop

# 2. Print the exact root steps for your host
./scripts/usbguardian.sh restore
```

That command changes nothing; it prints instructions that amount to:

```bash
# USBGuard: remove rules USB Guardian appended (they look like
#   block id VVVV:PPPP serial "...")
sudo usbguard list-rules
sudo usbguard remove-rule <rule-id>

# Or restore your backup entirely
sudo cp /etc/usbguard/rules.conf.bak /etc/usbguard/rules.conf
sudo systemctl restart usbguard

# sysfs: re-authorize every port
for p in /sys/bus/usb/devices/*/authorized; do echo 1 | sudo tee "$p" >/dev/null; done

# Helper: disable and remove it
sudo systemctl disable --now usbguardian-helper.service
sudo rm -f /etc/systemd/system/usbguardian-helper.service /usr/local/lib/usbguardian/usbguardian_helper.py
sudo systemctl daemon-reload

# Data: keep the database (there is your audit trail) or remove it deliberately
# rm -rf data/            # this deletes the audit trail and quarantine contents
```

### Is USBGuard still enabled now?

```bash
systemctl is-enabled usbguard            # enabled / disabled
systemctl is-active usbguard             # active / inactive
usbguard list-rules | head               # what it currently enforces
```

### Did USB Guardian change anything on the OS by itself?

Only if you asked it to, through one of these actions, each of which is recorded
in the audit trail with your administrator name:

| Action in the dashboard | What it did to the OS |
| --- | --- |
| Trust / Authorize temporarily | asked the backend to allow the device (`usbguard allow-device`, or `authorized=1`) |
| Block / Revoke | asked the backend to deny it (`usbguard append-rule`, `block-device`, or `authorized=0`) |
| Scan | nothing to USB state; only read files and moved findings to quarantine |
| Policy changes | nothing to the OS; database settings only |

## A tested recovery rehearsal

Run this once, on a machine you can reboot, so you know it works:

1. With a keyboard attached, note `lsusb` output and
   `cat /sys/bus/usb/devices/*/authorized | sort | uniq -c`.
2. From SSH, deauthorize your keyboard's port:
   `echo 0 | sudo tee /sys/bus/usb/devices/1-1.3/authorized` (use your real port).
3. Confirm the keyboard stops responding.
4. Re-authorize it: `echo 1 | sudo tee /sys/bus/usb/devices/1-1.3/authorized`.
5. If step 4 did not bring it back, unplug and replug the keyboard; if that fails,
   reboot and verify normal operation.

Record how long each step took. That is your real recovery time.
