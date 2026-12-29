"""fprintd over D-Bus, its journal, and the state of this machine."""

import asyncio
import contextlib
import getpass
import os
import re
import subprocess
from datetime import datetime

from gi.repository import Gio, GLib

from core import LogParser

FPRINT = "net.reactivated.Fprint"
DEVICE = FPRINT + ".Device"
LOGIN = ("org.freedesktop.login1", "/org/freedesktop/login1", "org.freedesktop.login1.Manager")
PACKAGE = "libfprint-goodix53x5"
CAPTURE_FORMAT = b"%d keypoints, %.1f%% of frame without contact"

ENABLE_LOGGING = """
set -e
mkdir -p /run/systemd/system/fprintd.service.d
printf '[Service]\\nEnvironment=G_MESSAGES_DEBUG=all\\n' \
    > /run/systemd/system/fprintd.service.d/fingerprint-tester.conf
systemctl daemon-reload
systemctl try-restart fprintd
"""


class SensorError(Exception):
    pass


def friendly(error):
    """Turn a D-Bus error into something worth showing."""
    name = Gio.DBusError.get_remote_error(error) or ""
    if name.endswith("AlreadyInUse"):
        return "Something else is using the sensor, such as a login prompt. Close it and try again."
    if name.endswith("NoSuchDevice"):
        return "fprintd cannot find a fingerprint sensor."
    if name.endswith("PermissionDenied"):
        return "Permission was refused, or the password prompt was cancelled."
    if name.endswith("NoEnrolledPrints"):
        return "That finger is not enrolled."
    Gio.DBusError.strip_remote_error(error)
    return error.message


class Sensor:
    def __init__(self, on_log):
        self.on_log = on_log
        self.parser = LogParser()
        self.log = []
        self.bus = self.device = None
        self.name = None
        self.stages = 8
        self.statuses = asyncio.Queue()
        self.sleeping = asyncio.Queue()
        self.tail = None

    async def call(self, dest, path, iface, method, args=None, reply=None, timeout=30000):
        try:
            result = await self.bus.call(
                dest, path, iface, method, args, reply and GLib.VariantType(reply),
                Gio.DBusCallFlags.ALLOW_INTERACTIVE_AUTHORIZATION, timeout)
        except GLib.Error as e:
            raise SensorError(friendly(e)) from e
        return result.unpack()

    async def dev(self, method, args=None, reply=None, timeout=30000):
        return await self.call(FPRINT, self.device, DEVICE, method, args, reply, timeout)

    async def connect(self):
        """Find the sensor. Safe to call again."""
        if self.bus is None:
            self.bus = Gio.bus_get_sync(Gio.BusType.SYSTEM)
            for signal in ("VerifyStatus", "EnrollStatus"):
                self.bus.signal_subscribe(FPRINT, DEVICE, signal, None, None,
                                          Gio.DBusSignalFlags.NONE, self._on_status)
            self.bus.signal_subscribe(LOGIN[0], LOGIN[2], "PrepareForSleep", LOGIN[1], None,
                                      Gio.DBusSignalFlags.NONE,
                                      lambda *a: self.sleeping.put_nowait(a[5].unpack()[0]))
        if self.tail is None:
            self.tail = asyncio.ensure_future(self._follow_journal())
        self.device, = await self.call(FPRINT, "/net/reactivated/Fprint/Manager",
                                       FPRINT + ".Manager", "GetDefaultDevice", None, "(o)")
        props, = await self.call(FPRINT, self.device, "org.freedesktop.DBus.Properties",
                                 "GetAll", GLib.Variant("(s)", (DEVICE,)), "(a{sv})")
        self.name = props.get("name")
        if props.get("num-enroll-stages", 0) > 0:
            self.stages = props["num-enroll-stages"]

    def _on_status(self, bus, sender, path, iface, signal, params):
        self.statuses.put_nowait(params.unpack())

    async def _follow_journal(self):
        process = Gio.Subprocess.new(
            ["journalctl", "-u", "fprintd", "-f", "-n0", "-o", "cat", "--no-pager"],
            Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_SILENCE)
        self.process = process
        stream, rest = process.get_stdout_pipe(), b""
        while chunk := (await stream.read_bytes_async(65536, GLib.PRIORITY_DEFAULT)).get_data():
            *lines, rest = (rest + chunk).split(b"\n")
            for line in lines:
                line = line.decode(errors="replace")
                self.log.append(line)
                self.parser.feed(line)
                self.on_log(line)

    def close(self):
        if getattr(self, "process", None):
            self.process.force_exit()

    async def enrolled(self):
        try:
            fingers, = await self.dev("ListEnrolledFingers",
                                      GLib.Variant("(s)", (getpass.getuser(),)), "(as)")
        except SensorError as e:
            if e.__cause__ and "NoEnrolledPrints" in (
                    Gio.DBusError.get_remote_error(e.__cause__) or ""):
                return []
            raise
        return fingers

    @contextlib.asynccontextmanager
    async def claimed(self):
        await self.dev("Claim", GLib.Variant("(s)", ("",)))
        try:
            yield
        finally:
            with contextlib.suppress(SensorError):
                await self.dev("Release")

    async def settle(self, status):
        """The journal runs slightly behind D-Bus. Wait for this touch's lines,
        but not for long: older builds do not log them all."""
        p = self.parser
        for _ in range(40):
            if status in ("verify-match", "verify-no-match"):
                ready = p.score is not None
            else:
                ready = p.keypoints is not None or p.uncovered is not None
            if ready or status == "enroll-completed":
                return
            await asyncio.sleep(0.02)

    async def _operation(self, kind, finger, on_status, hold=None):
        while not self.statuses.empty():
            self.statuses.get_nowait()
        self.parser.reset()
        await self.dev(kind + "Start", GLib.Variant("(s)", (finger,)), timeout=120000)
        try:
            while True:
                status, done = await self.statuses.get()
                await self.settle(status)
                on_status(status)
                if done:
                    if hold:
                        await hold(status)
                    return status
        finally:
            with contextlib.suppress(SensorError):
                await self.dev(kind + "Stop")

    async def verify(self, finger, on_status, hold=None):
        """Run until fprintd gives a final answer. @hold is awaited before the
        driver is told to stop."""
        return await self._operation("Verify", finger, on_status, hold)

    async def enroll(self, finger, on_status):
        # Enrolling replaces a print without asking, so check again here.
        if finger in await self.enrolled():
            raise SensorError("That finger is already enrolled. Pick another one.")
        return await self._operation("Enroll", finger, on_status)

    async def delete(self, finger):
        async with self.claimed():
            await self.dev("DeleteEnrolledFinger", GLib.Variant("(s)", (finger,)), timeout=120000)

    async def suspend(self):
        """Suspend, and return once the machine is awake again."""
        while not self.sleeping.empty():
            self.sleeping.get_nowait()
        await self.call(*LOGIN, "Suspend", GLib.Variant("(b)", (True,)), timeout=120000)
        try:
            await asyncio.wait_for(self.sleeping.get(), 30)
        except TimeoutError:
            raise SensorError("The laptop did not suspend.") from None
        while await self.sleeping.get():
            pass


def output(*command):
    try:
        return subprocess.run(command, capture_output=True, text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""


def driver_info():
    """(version, whether the installed libfprint has this driver, whether it
    reports keypoints for every touch)."""
    # The same lookup fprintd gets, so a copy in /usr/local is found too.
    paths = re.findall(r"libfprint-2\.so\.2 .*=> (\S+)", output("/sbin/ldconfig", "-p"))
    try:
        with open(paths[0], "rb") as f:
            data = f.read()
    except (IndexError, OSError):
        return "", False, False
    version = output("pacman", "-Q", PACKAGE).partition(" ")[2]
    if not version:
        # Built from source, so there is no package version. The date tells builds apart.
        built = datetime.fromtimestamp(os.stat(paths[0]).st_mtime).strftime("%Y-%m-%d")
        version = f"libfprint {output('pkg-config', '--modversion', 'libfprint-2')}".strip()
        version += f", file dated {built}"
    return version, b"goodix53x5" in data, CAPTURE_FORMAT in data


def journal_readable():
    """fprintd has just been called, so with logging on there is something to read."""
    return bool(output("journalctl", "-q", "-u", "fprintd", "-n1", "-o", "cat", "--no-pager"))


def logging_enabled():
    env = output("systemctl", "show", "fprintd", "-p", "Environment", "--value")
    return any(v.startswith("G_MESSAGES_DEBUG=") and ("all" in v or "goodix53x5" in v)
               for v in env.replace('"', "").split())


async def as_root(script):
    process = Gio.Subprocess.new(["pkexec", "/bin/sh", "-c", script],
                                 Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_MERGE)
    result = await process.communicate_utf8_async(None)
    text = result[1] or ""
    code = process.get_exit_status() if process.get_if_exited() else 1
    if code in (126, 127):
        raise SensorError("The password prompt was cancelled.")
    if code:
        raise SensorError("That did not work: " + "\n".join(text.strip().splitlines()[-4:]))
