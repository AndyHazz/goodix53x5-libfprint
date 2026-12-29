"""Stand-in for fprintd and logind on a private bus. Touches come from Queue()."""

import os
from gi.repository import Gio, GLib

LOG = open(os.environ["FAKE_LOG"], "a", buffering=1)
XML = """<node>
<interface name="net.reactivated.Fprint.Manager"><method name="GetDefaultDevice"><arg type="o" direction="out"/></method></interface>
<interface name="net.reactivated.Fprint.Device">
<method name="ListEnrolledFingers"><arg type="s" direction="in"/><arg type="as" direction="out"/></method>
<method name="Claim"><arg type="s" direction="in"/></method><method name="Release"/>
<method name="VerifyStart"><arg type="s" direction="in"/></method><method name="VerifyStop"/>
<method name="EnrollStart"><arg type="s" direction="in"/></method><method name="EnrollStop"/>
<method name="DeleteEnrolledFinger"><arg type="s" direction="in"/></method>
<signal name="VerifyStatus"><arg type="s"/><arg type="b"/></signal>
<signal name="EnrollStatus"><arg type="s"/><arg type="b"/></signal>
<property name="name" type="s" access="read"/><property name="num-enroll-stages" type="i" access="read"/>
</interface>
<interface name="org.freedesktop.login1.Manager"><method name="Suspend"><arg type="b" direction="in"/></method>
<signal name="PrepareForSleep"><arg type="b"/></signal></interface>
<interface name="test.Control"><method name="Queue"><arg type="as" direction="in"/></method>
<method name="Calls"><arg type="as" direction="out"/></method></interface>
</node>"""
DEV = "net.reactivated.Fprint.Device"
fingers, queue, calls, state = ["right-index-finger"], [], [], {"claimed": False, "op": None}


def log(text):
    LOG.write(text + "\n")


def emit(bus, name, status, done):
    bus.emit_signal(None, "/dev0", DEV, name, GLib.Variant("(sb)", (status, done)))


def step(bus, op):
    if state["op"] is not op or not queue:
        return state["op"] is op  # wait for a touch, or stop
    kind = queue.pop(0)
    if op["kind"] == "Verify":
        if kind == "retry":
            log("Capture: 7 keypoints, 61.5% of frame without contact")
            emit(bus, "VerifyStatus", "verify-remove-and-retry", False)
            return True
        if kind == "error":
            log("Unexpected ACK: expected 0xae, got cat=0x03")
            emit(bus, "VerifyStatus", "verify-unknown-error", True)
            return False
        good = kind == "match"
        log(f"Capture: {131 + len(calls) % 40 if good else 118} keypoints, 2.4% of frame without contact")
        log(f"Verify best SIGFM score: {41873 if good else 0} (best_min: 150)")
        emit(bus, "VerifyStatus", "verify-match" if good else "verify-no-match", True)
        return False
    if kind == "retry":
        log("Enrollment stage rejected: 34.0% of frame has no finger contact (limit 10.0%)")
        emit(bus, "EnrollStatus", "enroll-finger-not-centered", False)
        return True
    log(f"Capture: {90 + 9 * op['n']} keypoints, 1.0% of frame without contact")
    op["n"] += 1
    emit(bus, "EnrollStatus", "enroll-stage-passed", False)
    if op["n"] == 8:
        fingers.append(op["finger"])
        emit(bus, "EnrollStatus", "enroll-completed", True)
        return False
    return True


def fail(inv, name):
    inv.return_dbus_error("net.reactivated.Fprint.Error." + name, name)


def on_call(bus, sender, path, iface, method, params, inv, *_):
    args = params.unpack()
    if method not in ("Queue", "Calls", "ListEnrolledFingers", "GetDefaultDevice"):
        calls.append(method + (":" + str(args[0]) if args and args[0] != "" else ""))
    if method == "Queue":
        queue[:] = args[0]
    elif method == "Calls":
        inv.return_value(GLib.Variant("(as)", (calls,)))
        calls.clear()
        return
    elif method == "GetDefaultDevice":
        return inv.return_value(GLib.Variant("(o)", ("/dev0",)))
    elif method == "ListEnrolledFingers":
        if not fingers:
            return fail(inv, "NoEnrolledPrints")
        return inv.return_value(GLib.Variant("(as)", (fingers,)))
    elif method == "Suspend":
        for asleep in (True, False):
            bus.emit_signal(None, "/org/freedesktop/login1", iface, "PrepareForSleep",
                            GLib.Variant("(b)", (asleep,)))
    elif method == "Claim":
        if state["claimed"]:
            return fail(inv, "AlreadyInUse")
        state["claimed"] = True
        log("Firmware version: GF3268_RTSEC_APP_10041")
    elif not state["claimed"]:
        return fail(inv, "ClaimDevice")
    elif method == "Release":
        state.update(claimed=False, op=None)
    elif method.endswith("Start"):
        if state["op"]:
            return fail(inv, "AlreadyInUse")
        op = state["op"] = {"kind": method[:-5], "finger": args[0], "n": 0}
        GLib.timeout_add(100, step, bus, op)
    elif method.endswith("Stop"):
        state["op"] = None
    elif method == "DeleteEnrolledFinger":
        fingers.remove(args[0])
    inv.return_value(None)


def get_prop(bus, sender, path, iface, name):
    return GLib.Variant("s", "Goodix HTK32") if name == "name" else GLib.Variant("i", 8)


bus = Gio.bus_get_sync(Gio.BusType.SESSION)
node = Gio.DBusNodeInfo.new_for_xml(XML)
for path, iface in (("/net/reactivated/Fprint/Manager", 0), ("/dev0", 1),
                    ("/org/freedesktop/login1", 2), ("/control", 3)):
    bus.register_object(path, node.interfaces[iface], on_call, get_prop, None)
for name in ("net.reactivated.Fprint", "org.freedesktop.login1", "test.Control"):
    Gio.bus_own_name_on_connection(bus, name, Gio.BusNameOwnerFlags.NONE, None, None)
GLib.MainLoop().run()
