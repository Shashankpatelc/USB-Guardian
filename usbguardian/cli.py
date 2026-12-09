"""Command-line entry point.

Commands (all safe to run as an unprivileged user):

``serve``           start the dashboard (and optionally the monitor)
``monitor``         run only the device monitor, printing events
``create-admin``    create the first administrator (prompts for the password)
``set-password``    change an administrator password
``check``           inspect capabilities: USBGuard, helper, ClamAV, udev, paths
``simulate``        inject simulated devices for a demo (requires allow_simulation)
``report``          print a report to stdout (json/markdown/csv)
``expire``          expire due temporary authorizations once and exit
``restore-enforcement`` stop applying our rules: remove USBGuard rules we added

Nothing here escalates privileges. ``restore-enforcement`` explains the manual
root commands instead of running them.
"""

from __future__ import annotations

import argparse
import getpass
import json
import logging
import os
import sys
from typing import Any, Sequence

from usbguardian import __app_name__, __version__
from usbguardian.core.config import Config, load_config
from usbguardian.core.errors import UsbGuardianError


def _configure_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )


def _state(config: Config, **kwargs: Any):
    from usbguardian.api.app import build_state

    return build_state(config, **kwargs)


# ----------------------------------------------------------------------
def cmd_serve(args: argparse.Namespace) -> int:
    from usbguardian.api.app import create_app

    config = load_config(os.environ.get("USBG_CONFIG"), base_dir=args.base_dir)
    for warning in config.warnings:
        print(f"warning: {warning}", file=sys.stderr)
    app = create_app(config)
    state = app.extensions["usbguardian"]
    if not state.auth.has_admin():
        print(
            "No administrator exists yet: open http://%s:%s/setup to create one, or run 'usbguardian create-admin'."
            % (config.app.host if config.app.host not in ("0.0.0.0", "::") else "127.0.0.1", config.app.port),
            file=sys.stderr,
        )
    if args.monitor:
        state.monitor.start()
    print(f"{__app_name__} {__version__} listening on http://{config.app.host}:{config.app.port}")
    print(f"Enforcement on this host: {state.device_service.enforcement_level.value} — {state.device_service.enforcement_explanation}")
    try:
        app.run(
            host=config.app.host,
            port=config.app.port,
            debug=False,
            use_reloader=False,
            threaded=True,
        )
    finally:
        state.monitor.stop()
    return 0


def cmd_monitor(args: argparse.Namespace) -> int:
    """Headless monitor: prints detected devices, no web server."""

    import time

    config = load_config(os.environ.get("USBG_CONFIG"), base_dir=args.base_dir)
    state = _state(config)
    state.monitor.start()
    if not state.monitor.running:
        print("Monitor could not start. Run 'usbguardian check' for diagnostics.", file=sys.stderr)
        return 1
    print(f"Monitoring USB devices ({state.monitor.detector.mode}). Ctrl+C to stop.")
    print(f"Enforcement: {state.device_service.enforcement_level.value} — {state.device_service.enforcement_explanation}")
    try:
        last_id = 0
        while True:
            time.sleep(1.0)
            state.monitor.tick()
            for event in reversed(state.events.list(limit=20)):
                if event["id"] > last_id:
                    last_id = event["id"]
                    print(f"[{event['ts']}] {event['type']:<22} {event['message']}")
    except KeyboardInterrupt:
        print("\nStopping monitor.")
    finally:
        state.monitor.stop()
    return 0


def cmd_create_admin(args: argparse.Namespace) -> int:
    config = load_config(os.environ.get("USBG_CONFIG"), base_dir=args.base_dir)
    state = _state(config)
    if state.auth.has_admin() and not args.force:
        print("An administrator already exists. Use 'usbguardian set-password'.", file=sys.stderr)
        return 1
    username = args.username or input("Administrator name: ").strip()
    password = getpass.getpass("Password: ")
    confirm = getpass.getpass("Confirm password: ")
    if password != confirm:
        print("Passwords do not match.", file=sys.stderr)
        return 1
    try:
        if state.auth.has_admin() and args.force:
            state.admins.update_password(username.lower(), _hash(password))
            print(f"Password updated for '{username}'.")
            return 0
        state.auth.create_admin(username, password, actor="launcher")
    except (UsbGuardianError, ValueError) as exc:
        message = getattr(exc, "message", str(exc))
        print(f"Could not create administrator: {message}", file=sys.stderr)
        details = getattr(exc, "details", {}) or {}
        for problem in details.get("problems", []):
            print(f"  - {problem}", file=sys.stderr)
        return 1
    print(f"Administrator '{username}' created.")
    return 0


def _hash(password: str) -> str:
    from usbguardian.security.passwords import hash_password

    return hash_password(password)


def cmd_set_password(args: argparse.Namespace) -> int:
    config = load_config(os.environ.get("USBG_CONFIG"), base_dir=args.base_dir)
    state = _state(config)
    username = args.username or input("Administrator name: ").strip().lower()
    password = getpass.getpass("New password: ")
    confirm = getpass.getpass("Confirm new password: ")
    if password != confirm:
        print("Passwords do not match.", file=sys.stderr)
        return 1
    from usbguardian.security.passwords import password_problems

    problems = password_problems(password, username=username)
    if problems:
        print("Password does not meet requirements:", file=sys.stderr)
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        return 1
    if not state.admins.update_password(username, _hash(password)):
        print(f"No administrator named '{username}'.", file=sys.stderr)
        return 1
    state.audit.record(actor=username, action="password_change", detail={"via": "cli"})
    print("Password updated.")
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    config = load_config(os.environ.get("USBG_CONFIG"), base_dir=args.base_dir)
    state = _state(config)
    capabilities = state.capabilities()
    summary = state.device_service.summary()
    print(f"{__app_name__} {__version__} capability check")
    print(f"  config            {config.paths.config_path} {'(present)' if config.paths.config_path.is_file() else '(not present, using defaults)'}")
    print(f"  data directory    {config.paths.data_dir}")
    print(f"  database          {config.paths.db_path} (integrity: {state.db.integrity_check()})")
    print(f"  quarantine        {config.quarantine.dir}")
    print(f"  running as root   {'yes' if capabilities['is_root'] else 'no'}")
    print(f"  udev/pyudev       {'available' if capabilities['udev_available'] else 'NOT available (polling fallback in use)'}")
    print(f"  USBGuard          {'available' if capabilities['usbguard']['available'] else 'unavailable'}: {capabilities['usbguard']['reason']}")
    print(f"  sysfs helper      {'available' if capabilities['sysfs']['available'] else 'unavailable'}: {capabilities['sysfs']['reason']}")
    print(f"  ClamAV            {capabilities['clamav_engine'] or 'NOT installed (built-in heuristics only)'}")
    print(f"  enforcement       {state.device_service.enforcement_level.value}: {state.device_service.enforcement_explanation}")
    print(f"  devices           {summary['connected_total']} connected, {summary['known_total']} known")
    print(f"  admins            {'configured' if state.auth.has_admin() else 'NONE — run create-admin or open /setup'}")
    for warning in config.warnings:
        print(f"  warning           {warning}")
    if args.json:
        print(json.dumps(capabilities, indent=2))
    return 0


def cmd_simulate(args: argparse.Namespace) -> int:
    """Insert a simulated device set so the UI can be demonstrated safely."""

    from usbguardian.core.models import DeviceInterface, USBDevice

    config = load_config(os.environ.get("USBG_CONFIG"), base_dir=args.base_dir)
    if not config.detector.allow_simulation:
        print(
            "Simulation is disabled. Set detector.allow_simulation = true in config.toml "
            "or USBG_ALLOW_SIMULATION=1. Simulated devices are always labelled.",
            file=sys.stderr,
        )
        return 1
    app_state = _state(config)
    from usbguardian.linux.detector import SimulatedDetector

    detector = SimulatedDetector(config.detector)
    app_state.monitor.detector = detector  # type: ignore[assignment]
    detector.on_connect(app_state.monitor._on_connect)  # noqa: SLF001 - explicit demo wiring
    detector.on_disconnect(app_state.monitor._on_disconnect)  # noqa: SLF001

    samples = [
        USBDevice(
            vendor_id="0781", product_id="5567", serial="4C530001230509116391",
            manufacturer="SanDisk", product="Cruzer Blade", bcd_device="0100",
            interfaces=[DeviceInterface(number=0, class_code="08", subclass="06", protocol="50")],
            port_path="1-1.2",
        ),
        USBDevice(
            vendor_id="046d", product_id="c31c", serial=None,
            manufacturer="Logitech", product="USB Keyboard",
            interfaces=[DeviceInterface(number=0, class_code="03", subclass="01", protocol="01")],
            port_path="1-1.3",
        ),
        USBDevice(
            vendor_id="1a40", product_id="0101", serial=None,
            manufacturer="Generic", product="USB 2.0 Hub",
            interfaces=[DeviceInterface(number=0, class_code="09", subclass="00", protocol="00")],
            port_path="1-1",
        ),
        USBDevice(
            vendor_id="dead", product_id="beef", serial="1234567890",
            manufacturer="Unknown", product="Composite HID+Storage",
            interfaces=[
                DeviceInterface(number=0, class_code="03", subclass="01", protocol="01"),
                DeviceInterface(number=1, class_code="08", subclass="06", protocol="50"),
            ],
            port_path="1-1.4",
        ),
    ]
    for device in samples:
        detector.inject(device)
    records = app_state.device_service.list_records()
    print("Simulated devices injected (they are marked simulated everywhere):")
    for record in records:
        if record.simulated:
            print(
                f"  {record.device.display_name:<28} {record.fingerprint[:18]}… "
                f"risk={record.decision.risk.level:<8} policy={record.decision.action.value}"
            )
    print("\nRun 'usbguardian serve' to view them in the dashboard.")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    config = load_config(os.environ.get("USBG_CONFIG"), base_dir=args.base_dir)
    state = _state(config)
    kind = args.kind
    report = state.report_service.build(kind, actor=args.actor)
    if args.format == "json":
        print(state.report_service.to_json(report))
    elif args.format == "csv":
        print(state.report_service.to_csv(report))
    else:
        print(state.report_service.to_markdown(report))
    return 0


def cmd_expire(args: argparse.Namespace) -> int:
    config = load_config(os.environ.get("USBG_CONFIG"), base_dir=args.base_dir)
    state = _state(config)
    expired = state.trust_service.expire_due(actor=args.actor)
    print(f"Expired {len(expired)} temporary authorization(s).")
    return 0



def cmd_selftest(args: argparse.Namespace) -> int:
    """Prove enforcement works, end to end, without root or real hardware.

    Starts the real helper against a fixture sysfs tree, ingests one untrusted
    storage device and one keyboard through the real policy pipeline, and then
    checks the kernel attribute the operating system actually reads
    (``<port>/authorized``). Exits non-zero if a denied device was not blocked,
    if a protected input device was touched, or if the helper is unavailable.
    """

    import shutil
    import subprocess
    import tempfile
    import time
    from pathlib import Path as _Path

    from usbguardian.core.models import USBDevice, DeviceInterface
    from usbguardian.linux.detector import SimulatedDetector
    from usbguardian.linux.helper_client import HelperClient

    work = _Path(tempfile.mkdtemp(prefix="usbg-selftest-"))
    sysfs = work / "sys"
    run_dir = work / "run"
    results: list[tuple[bool, str]] = []

    def check(ok: bool, label: str) -> None:
        results.append((bool(ok), label))
        print(f"  {'PASS' if ok else 'FAIL'}  {label}")

    print("USB Guardian self-test — enforcement without root or real hardware")
    print(f"  workspace: {work}")

    # --- fixture hardware ------------------------------------------------
    for port, vid, pid, cls in (("1-3", "0781", "5583", "08"), ("1-4", "046d", "c31c", "03")):
        node = sysfs / port
        node.mkdir(parents=True, exist_ok=True)
        (node / "authorized").write_text("1", encoding="ascii")
        (node / "idVendor").write_text(vid, encoding="ascii")
        (node / "idProduct").write_text(pid, encoding="ascii")
        (node / "bDeviceClass").write_text("00", encoding="ascii")
        (node / "bMaxPower").write_text("100mA", encoding="ascii")
    run_dir.mkdir(parents=True, exist_ok=True)

    helper_script = _Path(__file__).resolve().parents[1] / "scripts" / "usbguardian_helper.py"
    if not helper_script.is_file():
        print(f"FAIL  helper script not found at {helper_script}")
        return 1

    socket_path = run_dir / "helper.sock"
    process = subprocess.Popen(
        [
            sys.executable,
            str(helper_script),
            "--socket", str(socket_path),
            "--sysfs-usb", str(sysfs),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        deadline = time.time() + 10
        while time.time() < deadline and not socket_path.exists():
            if process.poll() is not None:
                output = process.stdout.read() if process.stdout else ""
                print(f"FAIL  helper exited early: {output.strip()}")
                return 1
            time.sleep(0.1)

        client = HelperClient(str(socket_path))
        if not client.available():
            print("FAIL  helper did not accept a connection")
            return 1
        status = client.call("status")
        check(status.get("dry_run") is False, "helper is live (not dry-run)")
        check(status.get("sysfs_usb") == str(sysfs), "helper bound to the fixture sysfs tree")

        # --- real app, real pipeline ------------------------------------
        config = load_config(
            base_dir=args.base_dir,
            overrides={
                "detector": {"allow_simulation": False, "use_udev": False},
                "enforcement": {
                    "backend": "sysfs",
                    "helper_socket": str(socket_path),
                    "sysfs_path": str(sysfs),
                },
                "scanner": {"prefer_clamav": False, "mount_allow_prefix": str(work / "media")},
            },
        )
        (work / "media").mkdir(exist_ok=True)
        state = _state(config, detector=SimulatedDetector(config.detector), helper=client)
        backend, explanation = state.enforcement.active_backend()
        check(backend.level.value == "sysfs", f"active backend is sysfs ({explanation[:48]})")

        untrusted = USBDevice(
            vendor_id="0781", product_id="5583", serial=None, manufacturer="SanDisk",
            product="Cruzer Blade", port_path="1-3", devnode="/dev/sdb",
            interfaces=[DeviceInterface(number=0, class_code="08", subclass="06", protocol="50")],
        )
        keyboard = USBDevice(
            vendor_id="046d", product_id="c31c", serial=None, manufacturer="Logitech",
            product="Keyboard", port_path="1-4",
            interfaces=[DeviceInterface(number=0, class_code="03", subclass="01", protocol="01")],
        )

        denied = state.device_service.ingest(untrusted, source="selftest")
        allowed = state.device_service.ingest(keyboard, source="selftest")

        check(denied.decision.action.value == "deny", "untrusted storage device is denied by policy")
        check(allowed.decision.action.value == "allow", "keyboard is allowed (protected input device)")

        stick_flag = (sysfs / "1-3" / "authorized").read_text(encoding="ascii").strip()
        kb_flag = (sysfs / "1-4" / "authorized").read_text(encoding="ascii").strip()
        check(stick_flag == "0", f"OS-level block applied: port 1-3 authorized={stick_flag} (expected 0)")
        check(kb_flag == "1", f"keyboard untouched: port 1-4 authorized={kb_flag} (expected 1)")

        events = state.events.list(limit=50)
        applied = [e for e in events if e["type"] == "enforcement_applied"]
        check(bool(applied), "enforcement_applied event recorded")
        check(
            not any(e["type"].startswith("enforcement") and "Keyboard" in (e.get("device_name") or "") for e in events),
            "no enforcement action recorded against the keyboard",
        )

        manual = client.call("authorize", {"port": "1-3"})
        restored = (sysfs / "1-3" / "authorized").read_text(encoding="ascii").strip()
        check(bool(manual.get("ok")) and restored == "1", "recovery works: port can be re-authorized")
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:  # pragma: no cover - defensive
            process.kill()
        if socket_path.exists():
            socket_path.unlink(missing_ok=True)

    failed = [label for ok, label in results if not ok]
    print()
    if failed:
        print(f"RESULT: FAIL — {len(failed)} of {len(results)} checks failed")
        for label in failed:
            print(f"  - {label}")
        return 1
    print(f"RESULT: PASS — {len(results)} checks; a denied device was blocked at the OS level")
    print("Note: this proves the enforcement path, not that /sys on this host is writable by")
    print("your user. Real blocking needs root: install the helper with")
    print("  sudo bash scripts/install_helper.sh")
    shutil.rmtree(work, ignore_errors=True)
    return 0


def cmd_restore_enforcement(args: argparse.Namespace) -> int:
    """Explain, rather than perform, how to undo OS-level policy."""

    print("To restore normal USB behaviour you must undo what was applied, with root:")
    print()
    print("  1. Check the USBGuard policy for rules USB Guardian added:")
    print("       sudo usbguard list-rules")
    print("     Remove our block rules (they look like: block id VVVV:PPPP serial \"...\"):")
    print("       sudo usbguard remove-rule <rule-id>")
    print("     Or, to restore USBGuard's own defaults entirely:")
    print("       sudo cp /etc/usbguard/rules.conf.bak /etc/usbguard/rules.conf && sudo systemctl restart usbguard")
    print()
    print("  2. Re-authorize ports deauthorized through sysfs:")
    print("       for p in /sys/bus/usb/devices/*/authorized; do echo 1 | sudo tee \"$p\" >/dev/null; done")
    print("     (The helper also accepts a 'recover_all' action; see docs/RECOVERY.md.)")
    print()
    print("  3. If you stopped the services:")
    print("       ./scripts/usbguardian.sh stop")
    print("     and disable the helper unit if you installed it:")
    print("       sudo systemctl disable --now usbguardian-helper.service")
    print()
    print("Nothing is changed by this command.")
    return 0


# ----------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="usbguardian", description=f"{__app_name__} {__version__}")
    parser.add_argument("--verbose", action="store_true", help="debug logging")
    parser.add_argument("--base-dir", default=None, help="repository root (default: detected)")
    sub = parser.add_subparsers(dest="command", required=True)

    serve = sub.add_parser("serve", help="run the dashboard")
    serve.add_argument("--monitor", action="store_true", help="also run the USB monitor in-process")
    serve.set_defaults(func=cmd_serve)

    monitor = sub.add_parser("monitor", help="run the monitor only, printing events")
    monitor.set_defaults(func=cmd_monitor)

    create = sub.add_parser("create-admin", help="create the first administrator")
    create.add_argument("--username")
    create.add_argument("--force", action="store_true", help="overwrite the password of an existing admin")
    create.set_defaults(func=cmd_create_admin)

    setpw = sub.add_parser("set-password", help="change an administrator password")
    setpw.add_argument("--username")
    setpw.set_defaults(func=cmd_set_password)

    check = sub.add_parser("check", help="inspect capabilities and configuration")
    check.add_argument("--json", action="store_true")
    check.set_defaults(func=cmd_check)

    simulate = sub.add_parser("simulate", help="inject simulated devices")
    simulate.set_defaults(func=cmd_simulate)

    report = sub.add_parser("report", help="print a report")
    report.add_argument("kind", choices=["full", "security", "devices", "audit"])
    report.add_argument("--format", choices=["json", "csv", "md"], default="json")
    report.add_argument("--actor", default="cli")
    report.set_defaults(func=cmd_report)

    expire = sub.add_parser("expire", help="expire due temporary authorizations")
    expire.add_argument("--actor", default="cli")
    expire.set_defaults(func=cmd_expire)

    selftest = sub.add_parser("selftest", help="prove enforcement works without root or hardware")
    selftest.set_defaults(func=cmd_selftest)

    restore = sub.add_parser("restore-enforcement", help="instructions to undo OS-level USB policy")
    restore.set_defaults(func=cmd_restore_enforcement)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    _configure_logging(getattr(args, "verbose", False))
    from pathlib import Path as _Path

    if getattr(args, "base_dir", None) is None:
        args.base_dir = str(_Path(__file__).resolve().parents[1])
    try:
        return int(args.func(args))
    except UsbGuardianError as exc:
        print(f"error: {exc.message}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
