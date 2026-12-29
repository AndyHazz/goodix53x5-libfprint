"""Drives the real window against fake_fprintd. Started by tests/run.sh."""

import asyncio
import json
import os
import sys
import traceback
from pathlib import Path

import fingerprint_tester as ft
import sensor as hw
from gi.repository import Gio, GLib, Gtk

SHOTS = Path(os.environ["SHOTS"])
ft.HOLD_SECONDS, ft.LIFT_SECONDS = 0.1, 0.05


async def until(cond, what, seconds=5):
    for _ in range(int(seconds / 0.02)):
        if cond():
            return
        await asyncio.sleep(0.02)
    raise AssertionError("timed out: " + what)


async def shot(win, name):
    await asyncio.sleep(0.5)
    w, h = win.get_width(), win.get_height()
    snap = Gtk.Snapshot()
    Gtk.WidgetPaintable.new(win).snapshot(snap, w, h)
    node = snap.to_node()
    win.get_native().get_renderer().render_texture(node, None).save_to_png(str(SHOTS / f"{name}.png"))


async def scenario(win):
    s = win.sensor

    async def control(method, *touches):
        arg = GLib.Variant("(as)", (list(touches),)) if touches else None
        r = await s.bus.call("test.Control", "/control", "test.Control", method, arg, None, 0, 5000, None)
        return r.unpack()

    async def run(page, *touches, **expect):
        win.list.select_row(next(r for r in rows(win) if r.get_name() == page.key))
        await control("Queue", *touches)
        await control("Calls")
        page.toggle()
        await until(lambda: page.result and not page.task, page.key)
        calls, = await control("Calls")
        assert page.result.status == expect["status"], (page.key, page.result)
        assert calls.count("Claim") == calls.count("Release"), calls
        return calls

    async def stop_after(page, *touches):
        await control("Queue", *touches)
        page.toggle()
        await until(lambda: len(page.touches) == len(touches) and page.task
                    and page.prompt.get_label().startswith("Touch with"), "touches")
        await asyncio.sleep(0.2)
        page.toggle()
        await until(lambda: page.result and not page.task, "stop")

    def rows(win):
        r = win.list.get_first_child()
        while r:
            yield r
            r = r.get_next_sibling()

    await until(lambda: win.fingers, "enrolled fingers")
    assert win.fingers == ["right-index-finger"]
    await asyncio.sleep(0.5)
    await shot(win, "setup")
    right, wrong, held, enrol, sleep = win.pages

    await run(right, "match", "retry", "match", "match", "nomatch", "match", status="pass")
    t = right.touches
    assert len(t) == 6 and t[0].score == 41873 and t[1].keypoints == 7 and t[1].score is None, t
    assert s.parser.firmware == "GF3268_RTSEC_APP_10041"
    await shot(win, "right")
    await run(wrong, *["nomatch"] * 4, "match", status="fail")
    await shot(win, "wrong")
    await run(wrong, *["nomatch"] * 5, status="pass")

    # A long run stopped early still reports a wrong match.
    wrong.amount.set_selected(1)
    await stop_after(wrong, "nomatch", "match")
    assert wrong.result.status == "fail" and "1 of 2" in wrong.result.summary, wrong.result
    wrong.amount.set_selected(0)

    calls = await run(held, "nomatch", "match", status="pass")
    assert calls.index("VerifyStop") < len(calls) - 1 and calls.count("Claim") == 1, calls
    await run(held, "nomatch", "error", status="fail")
    assert "Driver and sensor out of step" in held.result.events

    # Enrolment never touches an existing print.
    assert "right-index-finger" not in enrol.choices
    try:
        await s.enroll("right-index-finger", print)
        raise AssertionError("enrolled over an existing print")
    except hw.SensorError:
        pass
    await run(enrol, "ok", "retry", *["ok"] * 7, status="pass")
    assert enrol.added == "right-thumb" and "1 rejected touch." in enrol.result.summary, enrol.result
    await shot(win, "enrol")
    # With several fingers enrolled, start with the right index, not the first in the list.
    win.fingers = []
    await win.refresh()
    assert win.fingers == ["right-thumb", "right-index-finger"], win.fingers
    assert win.finger() == "right-index-finger", win.finger()
    await enrol.delete()
    assert win.fingers == ["right-index-finger"]

    # Stop while waiting for a finger.
    await control("Calls")
    right.toggle()
    await until(lambda: right.prompt.get_label().startswith("Touch with"), "prompt")
    await asyncio.sleep(0.2)
    await shot(win, "waiting")
    right.toggle()
    await until(lambda: right.result and right.result.status == "stopped", "stop")
    calls, = await control("Calls")
    assert calls[-2:] == ["VerifyStop", "Release"], calls

    # Sleep, then answer the question.
    ask = win.ask

    async def yes(*a):
        return "yes"
    win.ask = yes
    calls = await run(sleep, "nomatch", "match", status="pass")
    assert calls[0] == "Suspend:True", calls
    win.ask = ask

    # Another program holding the sensor.
    async with s.claimed():
        right.toggle()
        await until(lambda: right.result and not right.task, "busy")
        assert right.result.status == "fail" and "Something else" in right.result.summary

    report = json.loads((win.folder / "report.json").read_text())
    assert len(report["tests"]) == 10 and "41873" not in report["info"], report["info"]
    assert all(t["driver"] == report["info"]["Driver"] for t in report["tests"]), "driver"
    text = (win.folder / "report.md").read_text()
    assert "GF3268" in text and "Keypoints:" in text and "Capture:" in (win.folder / "fprintd.log").read_text()

    win.set_default_size(400, 700)
    await shot(win, "narrow")

    # Closing mid-test releases the sensor.
    await control("Calls")
    held.toggle()
    await until(lambda: held.prompt.get_label().startswith("Touch and hold"), "held prompt")
    await asyncio.sleep(0.2)
    win.close()
    for _ in range(50):
        await asyncio.sleep(0.05)
        if not held.task:
            break
    calls, = await control("Calls")
    assert calls[-2:] == ["VerifyStop", "Release"], calls


def main():
    code = [1]
    loop = ft.event_loop()
    app = ft.App(loop)
    app.set_flags(Gio.ApplicationFlags.NON_UNIQUE)

    async def go():
        app.hold()
        try:
            await until(lambda: app.get_active_window(), "window")
            await scenario(app.get_active_window())
            print("app: OK")
            code[0] = 0
        except BaseException:
            traceback.print_exc()
        app.quit()
    app.connect("activate", lambda *_: setattr(app, "t", loop.create_task(go())))
    app.run([])
    sys.exit(code[0])


main()
