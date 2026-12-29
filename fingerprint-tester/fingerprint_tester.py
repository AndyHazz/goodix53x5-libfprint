#!/usr/bin/env python3
"""Guided tests for the Goodix fingerprint sensor, through fprintd."""

import asyncio
import json
import os
import sys
import warnings
from datetime import datetime
from pathlib import Path

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gio, GLib, Gtk  # noqa: E402

try:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        from gi.events import GLibEventLoopPolicy
except ImportError:
    sys.exit("Fingerprint Tester needs PyGObject 3.50 or newer.")

import core  # noqa: E402
import sensor as hw  # noqa: E402
from core import FAIL, FINGERS, PASS, STOPPED, WARN, Result  # noqa: E402

APP_ID = "io.github.andyhazz.FingerprintTester"
RESULTS = Path(os.environ.get("FINGERPRINT_TESTER_RESULTS", Path.home() / "fingerprint-tests"))
ROUNDS = (5, 20, 50)
HOLD_SECONDS = 2.5
LIFT_SECONDS = 1

ICONS = {
    None: ("radio-symbolic", "dim-label"),
    "running": ("media-record-symbolic", "accent"),
    PASS: ("object-select-symbolic", "success"),
    WARN: ("dialog-warning-symbolic", "warning"),
    FAIL: ("dialog-error-symbolic", "error"),
    STOPPED: ("media-playback-stop-symbolic", "dim-label"),
}
LABELS = {PASS: "Passed", WARN: "Needs a look", FAIL: "Failed", STOPPED: "Stopped"}

CSS = """
.prompt { font-size: 1.5em; font-weight: 700; }
.sensor { padding: 28px 24px; }
.log { font-size: 0.85em; }
"""


def clear(box):
    while child := box.get_first_child():
        box.remove(child)


class Page:
    """One guided test: a prompt, a start/stop button and a list of touches."""

    key = title = intro = None

    def __init__(self, win):
        self.win = win
        self.sensor = win.sensor
        self.result = None
        self.task = None
        self.touches = []

        self.view = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=18,
                            margin_top=24, margin_bottom=24, margin_start=18, margin_end=18)
        self.view.append(Gtk.Label(label=self.intro, wrap=True, xalign=0))

        card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        card.add_css_class("card")
        card.add_css_class("sensor")
        self.icon = Gtk.Image(icon_name="auth-fingerprint-symbolic", pixel_size=64)
        self.prompt = Gtk.Label(wrap=True, justify=Gtk.Justification.CENTER)
        self.prompt.add_css_class("prompt")
        self.detail = Gtk.Label(wrap=True, justify=Gtk.Justification.CENTER)
        self.detail.add_css_class("dim-label")
        self.progress = Gtk.ProgressBar(visible=False)
        buttons = Gtk.Box(spacing=12, halign=Gtk.Align.CENTER)
        self.button = Gtk.Button(label="Start")
        self.button.add_css_class("pill")
        self.button.add_css_class("suggested-action")
        self.button.connect("clicked", lambda *_: self.toggle())
        buttons.append(self.button)
        for w in (self.icon, self.prompt, self.detail, self.progress, buttons):
            card.append(w)
        self.buttons = buttons
        self.extra(card)
        self.view.append(card)

        self.group = Adw.PreferencesGroup(title="Touches", visible=False)
        self.rows = []
        self.view.append(self.group)
        self.idle_prompt()

    def extra(self, card):
        """Add test-specific controls."""

    def idle_prompt(self):
        self.say("Ready when you are", "")

    def say(self, prompt, detail=None):
        self.prompt.set_label(prompt)
        if detail is not None:
            self.detail.set_label(detail)

    def look(self, status):
        name, css = ICONS[status]
        self.icon.set_from_icon_name(
            "auth-fingerprint-symbolic" if status in (None, "running") else name)
        for _, other in ICONS.values():
            self.icon.remove_css_class(other)
        self.icon.add_css_class(css)

    def toggle(self):
        if self.task:
            self.button.set_sensitive(False)
            self.task.cancel()
        else:
            self.task = self.win.spawn(self._run())

    async def _run(self):
        self.touches = []
        for row in self.rows:
            self.group.remove(row)
        self.rows = []
        self.group.set_visible(False)
        self.sensor.parser.events = []
        self.result = None
        self.button.set_label("Stop")
        self.button.remove_css_class("suggested-action")
        self.look("running")
        self.win.running(self, True)
        try:
            status, summary = await self.run()
        except asyncio.CancelledError:
            status, summary = self.stopped()
        except hw.SensorError as e:
            status, summary = FAIL, str(e)
        finally:
            self.task = None
            self.progress.set_visible(False)
            self.button.set_sensitive(True)
            self.button.set_label("Run again")
            self.button.add_css_class("suggested-action")
            self.win.running(self, False)
        self.result = Result(status, summary, self.touches, list(self.sensor.parser.events),
                             self.win.info.get("Driver") or "")
        self.look(status)
        stats = core.keypoint_stats(self.touches)
        self.say(LABELS[status],
                 summary + (f"\nKeypoints: {core.stats_text(stats)}" if stats else ""))
        self.win.finished(self)

    async def run(self):
        raise NotImplementedError

    def stopped(self):
        return STOPPED, "Stopped before it finished."

    def record(self, status, label=""):
        touch = self.sensor.parser.take(status, label)
        self.touches.append(touch)
        facts = []
        if touch.score is not None:
            facts.append(f"score {touch.score}")
        if touch.keypoints is not None:
            facts.append(f"{touch.keypoints} keypoints")
        if touch.uncovered is not None:
            facts.append(f"{touch.uncovered:g}% not covered")
        row = Adw.ActionRow(title=touch.text, subtitle=", ".join(facts))
        if label:
            row.add_suffix(Gtk.Label(label=label, css_classes=["dim-label"]))
        self.group.add(row)
        self.rows.append(row)
        self.group.set_visible(True)
        return touch

    async def rounds(self, n, prompt, label=""):
        """@n finished touches of one kind. Retries do not count."""
        finger = self.win.finger()
        self.progress.set_visible(n > 1)
        for i in range(n):
            self.progress.set_fraction(i / n)
            self.say(prompt, f"Touch {i + 1} of {n}" if n > 1 else "")

            def update(status):
                self.record(status, label)
                self.say(prompt if status not in core.ERRORS else core.STATUS_TEXT[status],
                         core.STATUS_TEXT.get(status, status))

            status = await self.sensor.verify(finger, update)
            if status in core.ERRORS:
                return
            self.progress.set_fraction((i + 1) / n)
            self.say("Lift your finger", core.STATUS_TEXT.get(status, status))
            await asyncio.sleep(LIFT_SECONDS)


class Repeated(Page):
    """A page with a choice of how many touches to do."""
    judge = None

    def extra(self, card):
        self.amount = Gtk.DropDown(model=Gtk.StringList.new([f"{n} touches" for n in ROUNDS]),
                                   halign=Gtk.Align.CENTER, tooltip_text="Length of the test")
        card.insert_child_after(self.amount, self.detail)

    async def repeat(self, prompt):
        self.amount.set_sensitive(False)
        try:
            async with self.sensor.claimed():
                await self.rounds(ROUNDS[self.amount.get_selected()], prompt)
        finally:
            self.amount.set_sensitive(True)
        return type(self).judge(self.touches)

    def stopped(self):
        # Finished touches still count, and a wrong match must never be hidden.
        if not core.finished(self.touches):
            return super().stopped()
        status, text = type(self).judge(self.touches)
        return (FAIL if status == FAIL else STOPPED), "Stopped early. " + text


class RightFinger(Repeated):
    key, title = "right", "Right finger"
    judge = staticmethod(core.judge_right_finger)
    intro = "Checks that your enrolled finger is accepted. Vary the placement a little, as you would in normal use."

    async def run(self):
        return await self.repeat(f"Touch with your {self.win.finger_name()}")


class WrongFinger(Repeated):
    key, title = "wrong", "Wrong finger"
    judge = staticmethod(core.judge_wrong_finger)
    intro = "Checks that other fingers are rejected. Use a different finger each time if you can."

    async def run(self):
        return await self.repeat(f"Touch with any finger except your {self.win.finger_name()}")


class HeldFinger(Page):
    key, title = "held", "Held finger"
    intro = ("Checks that the sensor recovers when a wrong finger is held down too long. "
             "In older versions of the driver this could leave it failing until it was reopened.")

    def idle_prompt(self):
        self.say("Ready when you are", "You will hold a wrong finger down for a few seconds.")

    async def run(self):
        name = self.win.finger_name()
        finger = self.win.finger()

        async def hold(status):
            if status == "verify-no-match":
                self.say("Keep holding", "Do not lift yet")
                await asyncio.sleep(HOLD_SECONDS)

        async with self.sensor.claimed():
            self.say(f"Touch and hold any finger except your {name}", "Keep it there until told to lift")
            await self.sensor.verify(finger, lambda s: self.record(s, "held"), hold)
            wrong, before = list(self.touches), len(self.touches)
            if not core.has_error(wrong) and wrong[-1].status == "verify-no-match":
                self.say("Now lift your finger", "")
                await asyncio.sleep(2.5 * LIFT_SECONDS)
                for _ in range(3):
                    await self.rounds(1, f"Now touch with your {name}", "after holding")
                    if self.touches[-1].status != "verify-no-match":
                        break
        return core.judge_recovery(wrong, self.touches[before:], "holding a wrong finger down")


class Sleep(Page):
    key, title = "sleep", "Suspend and unlock"
    intro = ("Checks the sensor after the laptop has slept. Starting this suspends the laptop straight away, "
             "so save your work first. Wake it, then unlock with your finger.")

    def idle_prompt(self):
        self.say("Ready when you are", "Your laptop will suspend when you press Start.")

    async def run(self):
        self.say("Suspending", "Wake the laptop, then unlock with your finger")
        await self.sensor.suspend()
        self.say("Awake again", "")
        unlocked = await self.win.ask(
            "Did your finger unlock the laptop?", "",
            [("yes", "Yes"), ("no", "No, it failed"), ("skip", "I did not try")])
        async with self.sensor.claimed():
            for _ in range(3):
                await self.rounds(1, f"Touch with your {self.win.finger_name()}", "after waking")
                if self.touches[-1].status != "verify-no-match":
                    break
        status, text = core.judge_recovery([], self.touches, "sleep")
        if unlocked == "no":
            return FAIL, "Unlocking with your finger failed. " + text
        if unlocked == "skip":
            return (WARN if status == PASS else status), text + " Unlocking was not tried."
        return status, "Your finger unlocked the laptop. " + text


class Enrol(Page):
    key, title = "enrol", "Enrol a spare finger"
    intro = ("Checks enrolment and records how much detail each touch has. "
             "It only offers fingers that are not enrolled, so your existing prints are not replaced.")

    def extra(self, card):
        self.choices = []
        self.choice = Gtk.DropDown(halign=Gtk.Align.CENTER, tooltip_text="Finger to enrol")
        card.insert_child_after(self.choice, self.detail)
        self.added = None
        self.remove = Gtk.Button(label="Remove spare finger", visible=False)
        self.remove.add_css_class("pill")
        self.remove.connect("clicked", lambda *_: self.win.spawn(self.delete()))
        self.buttons.append(self.remove)

    def idle_prompt(self):
        self.say("Pick a finger to enrol", "You may be asked for your password.")

    def offer(self, enrolled):
        self.choices = [f for f in FINGERS if f not in enrolled]
        self.choice.set_model(Gtk.StringList.new([FINGERS[f] for f in self.choices]))
        if self.added and self.added not in enrolled:
            self.added = None
        self.remove.set_visible(self.added is not None)

    async def run(self):
        if not self.choices:
            return FAIL, "Every finger is already enrolled."
        finger = self.choices[self.choice.get_selected()]
        self.choice.set_sensitive(False)
        total, passed = self.sensor.stages, 0
        prompt = f"Touch with your {FINGERS[finger].lower()}"

        def update(status):
            nonlocal passed
            self.record(status)
            passed += status == "enroll-stage-passed"
            self.progress.set_fraction(min(1, passed / total))
            self.say(prompt, core.STATUS_TEXT.get(status, status)
                     + (f". {passed} accepted so far" if status != "enroll-completed" else ""))

        try:
            async with self.sensor.claimed():
                self.progress.set_visible(True)
                self.progress.set_fraction(0)
                self.say(prompt, "Lift and touch again after each one, moving slightly")
                status = await self.sensor.enroll(finger, update)
        finally:
            self.choice.set_sensitive(True)
        if status == "enroll-completed":
            self.added = finger
            await self.win.refresh()
            retries = len(self.touches) - passed - (self.touches[-1].status == "enroll-completed")
            return PASS, f"{FINGERS[finger]} enrolled with {core.count(max(0, retries), 'rejected touch')}."
        return FAIL, core.STATUS_TEXT.get(status, status) + "."

    async def delete(self):
        finger = self.added
        self.remove.set_sensitive(False)
        try:
            await self.sensor.delete(finger)
            self.win.toast(f"{FINGERS[finger]} removed")
        except hw.SensorError as e:
            self.win.toast(str(e))
        self.remove.set_sensitive(True)
        await self.win.refresh()


class Window(Adw.ApplicationWindow):
    def __init__(self, app, loop):
        super().__init__(application=app, title="Fingerprint Tester",
                         default_width=940, default_height=700)
        self.loop = loop
        self.tasks = set()
        self.sensor = hw.Sensor(self.on_log)
        self.info = {}
        self.fingers = []
        self.active = None
        self.folder = None
        self.history = []  # every run, in order: (title, Result)

        self.stack = Gtk.Stack(transition_type=Gtk.StackTransitionType.CROSSFADE)
        self.list = Gtk.ListBox()
        self.list.add_css_class("navigation-sidebar")
        self.icons = {}
        self.titles = {}
        self.setup_page()
        self.pages = [cls(self) for cls in (RightFinger, WrongFinger, HeldFinger, Enrol, Sleep)]
        for page in self.pages:
            self.add_page(page.key, page.title, page.view)
        self.log_page()
        self.list.connect("row-selected", self.on_row)

        self.picker = Gtk.DropDown(tooltip_text="Enrolled finger to test with")
        side_bar = Adw.HeaderBar()
        side = Adw.ToolbarView(content=Gtk.ScrolledWindow(child=self.list, vexpand=True))
        side.add_top_bar(side_bar)
        head = Adw.HeaderBar()
        self.results = Gtk.Button(icon_name="folder-open-symbolic", sensitive=False,
                                  tooltip_text="Open the results folder")
        self.results.connect("clicked", lambda *_: Gtk.FileLauncher.new(
            Gio.File.new_for_path(str(self.folder))).launch(self, None, None))
        copy = Gtk.Button(icon_name="edit-copy-symbolic", tooltip_text="Copy the report")
        copy.connect("clicked", self.on_copy)
        head.pack_start(self.picker)
        head.pack_end(self.results)
        head.pack_end(copy)
        clamp = Adw.Clamp(child=self.stack, maximum_size=640)
        main = Adw.ToolbarView(content=Gtk.ScrolledWindow(child=clamp, vexpand=True))
        main.add_top_bar(head)
        self.content = Adw.NavigationPage(title="Setup", child=main)
        split = Adw.NavigationSplitView(
            sidebar=Adw.NavigationPage(title="Fingerprint Tester", child=side),
            content=self.content,
            min_sidebar_width=220)
        self.split = split
        self.toasts = Adw.ToastOverlay(child=split)
        self.set_content(self.toasts)
        point = Adw.Breakpoint.new(Adw.BreakpointCondition.parse("max-width: 620sp"))
        point.add_setter(split, "collapsed", True)
        self.add_breakpoint(point)
        self.list.connect("row-activated", lambda *_: split.set_show_content(True))
        self.list.select_row(self.list.get_row_at_index(0))
        self.connect("close-request", self.on_close)
        self.spawn(self.refresh())

    # ---------------------------------------------------------------- helpers

    def spawn(self, coro):
        task = self.loop.create_task(coro)
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)
        return task

    def toast(self, text):
        self.toasts.add_toast(Adw.Toast(title=GLib.markup_escape_text(text)))

    async def ask(self, heading, body, options):
        dialog = Adw.AlertDialog(heading=heading, body=body)
        for key, label in options:
            dialog.add_response(key, label)
        dialog.set_close_response(options[-1][0])
        answer = self.loop.create_future()
        dialog.connect("response", lambda d, r: answer.done() or answer.set_result(r))
        dialog.present(self)
        try:
            return await answer
        finally:
            dialog.force_close()

    def finger(self):
        return self.fingers[self.picker.get_selected()]

    def finger_name(self):
        return FINGERS.get(self.finger(), self.finger()).lower()

    # ------------------------------------------------------------------ pages

    def add_page(self, key, title, view):
        self.stack.add_named(view, key)
        box = Gtk.Box(spacing=10, margin_top=8, margin_bottom=8)
        icon = Gtk.Image()
        box.append(icon)
        box.append(Gtk.Label(label=title, xalign=0, hexpand=True))
        row = Gtk.ListBoxRow(child=box, name=key)
        self.icons[key] = icon
        self.titles[key] = title
        self.mark(key, None)
        self.list.append(row)

    def mark(self, key, status):
        name, css = ICONS[status]
        icon = self.icons[key]
        icon.set_from_icon_name(name)
        icon.set_css_classes([css])
        icon.set_tooltip_text(LABELS.get(status, "Running" if status else "Not run yet"))

    def on_row(self, _, row):
        if row:
            self.stack.set_visible_child_name(row.get_name())
            self.content.set_title(self.titles[row.get_name()])

    def setup_page(self):
        group = Adw.PreferencesGroup(title="This laptop", margin_top=24, margin_bottom=24,
                                     margin_start=18, margin_end=18)
        refresh = Gtk.Button(icon_name="view-refresh-symbolic", tooltip_text="Check again",
                             css_classes=["flat"])
        refresh.connect("clicked", lambda *_: self.spawn(self.refresh()))
        group.set_header_suffix(refresh)
        self.checks = {}
        for key, title in (("sensor", "Sensor"), ("fingers", "Enrolled fingers"),
                           ("driver", "Driver"), ("logging", "Detailed logging")):
            row = Adw.ActionRow(title=title, subtitle="Checking")
            row.set_subtitle_lines(0)
            icon = Gtk.Image()
            row.add_prefix(icon)
            row.icon = icon
            group.add(row)
            self.checks[key] = row
        self.enable = Gtk.Button(label="Turn on", valign=Gtk.Align.CENTER, visible=False)
        self.enable.connect("clicked", lambda *_: self.spawn(self.enable_logging()))
        self.checks["logging"].add_suffix(self.enable)
        self.add_page("setup", "Setup", group)

    def check(self, key, ok, text):
        row = self.checks[key]
        row.set_subtitle(GLib.markup_escape_text(text))
        name, css = ICONS[ok]
        row.icon.set_from_icon_name(name)
        row.icon.set_css_classes([css])

    def log_page(self):
        self.log = Gtk.TextView(editable=False, monospace=True, cursor_visible=False,
                                wrap_mode=Gtk.WrapMode.WORD_CHAR, css_classes=["log"])
        scroll = Gtk.ScrolledWindow(child=self.log, vexpand=True, min_content_height=520,
                                    margin_top=24, margin_bottom=24, margin_start=18, margin_end=18,
                                    css_classes=["card"])
        self.log_scroll = scroll
        self.add_page("log", "Driver log", scroll)
        self.icons["log"].set_from_icon_name("text-x-generic-symbolic")
        self.icons["log"].set_tooltip_text(None)

    def on_log(self, line):
        if "SSM" in line and "entering state" in line:
            return  # Kept in the saved log; too noisy to read here.
        buffer = self.log.get_buffer()
        buffer.insert(buffer.get_end_iter(), line + "\n")
        if buffer.get_line_count() > 3000:
            buffer.delete(buffer.get_start_iter(), buffer.get_iter_at_line(500)[1])
        adj = self.log_scroll.get_vadjustment()
        GLib.idle_add(lambda: adj.set_value(adj.get_upper()) and False)

    # ----------------------------------------------------------------- set-up

    async def refresh(self):
        ok = False
        selected = self.finger() if self.fingers else None
        try:
            await self.sensor.connect()
            self.check("sensor", PASS, self.sensor.name or "Found")
            self.fingers = sorted(await self.sensor.enrolled(),
                                  key=lambda f: list(FINGERS).index(f) if f in FINGERS else 99)
            ok = True
        except hw.SensorError as e:
            self.check("sensor", FAIL, str(e))
            self.fingers = []
        names = [FINGERS.get(f, f) for f in self.fingers]
        self.check("fingers", PASS if names else WARN,
                   ", ".join(names) or ("None yet. Use the enrol test first." if ok else "Unknown"))
        self.picker.set_model(Gtk.StringList.new(names))
        self.picker.set_visible(bool(names))
        if selected not in self.fingers:
            selected = "right-index-finger"  # The likeliest one, rather than the first.
        if selected in self.fingers:
            self.picker.set_selected(self.fingers.index(selected))

        version, installed, captures = hw.driver_info()
        if captures:
            self.check("driver", PASS, f"{version}, reports keypoints")
        elif installed:
            self.check("driver", WARN, f"{version}. This is an older build that does not report keypoints.")
        else:
            self.check("driver", FAIL, "The installed libfprint does not include the goodix53x5 driver.")
        enabled = hw.logging_enabled()
        logging = enabled and hw.journal_readable()
        if logging:
            self.check("logging", PASS, "On, scores will be shown")
        elif enabled:
            self.check("logging", WARN, "On, but you cannot read the system journal. Add yourself to the "
                       "systemd-journal group, then log out and back in.")
        else:
            self.check("logging", WARN, "Off, so scores and keypoints are not available")
        self.enable.set_visible(not enabled)
        self.mark("setup", PASS if ok and names and captures and logging else WARN if ok else FAIL)

        self.info = {"Date": datetime.now().strftime("%Y-%m-%d %H:%M"),
                     "Laptop": hw.output("cat", "/sys/class/dmi/id/product_name"),
                     "Sensor": self.sensor.name, "Driver": version,
                     "Kernel": os.uname().release}
        for page in self.pages:
            if isinstance(page, Enrol):
                page.offer(self.fingers)
                usable = ok
            else:
                usable = ok and bool(self.fingers)
            if not self.active:
                page.button.set_sensitive(usable)
            page.usable = usable

    async def enable_logging(self):
        self.enable.set_sensitive(False)
        try:
            await hw.as_root(hw.ENABLE_LOGGING)
            self.toast("Logging is on until you restart")
        except hw.SensorError as e:
            self.toast(str(e))
        self.enable.set_sensitive(True)
        await self.refresh()

    # ---------------------------------------------------------------- results

    def running(self, page, on):
        self.active = page if on else None
        self.picker.set_sensitive(not on)
        self.enable.set_sensitive(not on)
        for other in self.pages:
            if other is not page:
                other.button.set_sensitive(not on and other.usable)
            if isinstance(other, Enrol):
                other.remove.set_sensitive(not on)
        if on:
            self.mark(page.key, "running")

    def results_so_far(self):
        return self.history

    def report(self):
        info = dict(self.info, Firmware=self.sensor.parser.firmware)
        return info, self.results_so_far()

    def finished(self, page):
        self.mark(page.key, page.result.status)
        self.history.append((page.title, page.result))
        try:
            if not self.folder:
                self.folder = RESULTS / datetime.now().strftime("%Y-%m-%d-%H%M%S")
                self.folder.mkdir(parents=True)
            info, tests = self.report()
            (self.folder / "report.md").write_text(core.report_markdown(info, tests))
            (self.folder / "report.json").write_text(
                json.dumps(core.report_json(info, tests), indent=2))
            (self.folder / "fprintd.log").write_text("\n".join(self.sensor.log) + "\n")
            self.results.set_sensitive(True)
        except OSError as e:
            self.toast(f"Could not save the results: {e}")

    def on_copy(self, *_):
        if not self.results_so_far():
            self.toast("Run a test first")
            return
        self.get_clipboard().set(core.report_markdown(*self.report()))
        self.toast("Report copied")

    def on_close(self, *_):
        if self.active:
            # Let the test stop the driver and release the sensor first.
            task = self.active.task
            if task:
                task.add_done_callback(lambda *_: self.close())
                task.cancel()
                return True
        self.sensor.close()
        for task in self.tasks:
            task.cancel()
        return False


class App(Adw.Application):
    def __init__(self, loop):
        super().__init__(application_id=APP_ID)
        self.loop = loop

    def do_activate(self):
        win = self.get_active_window()
        if not win:
            css = Gtk.CssProvider()
            css.load_from_string(CSS)
            win = Window(self, self.loop)
            Gtk.StyleContext.add_provider_for_display(
                win.get_display(), css, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        win.present()


def event_loop():
    """An asyncio loop that runs inside GTK's own."""
    policy = GLibEventLoopPolicy()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        asyncio.set_event_loop_policy(policy)
        return policy.get_event_loop()


def main():
    return App(event_loop()).run(sys.argv)


if __name__ == "__main__":
    sys.exit(main())
