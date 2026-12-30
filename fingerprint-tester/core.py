"""Log parsing, verdicts and reports. No GTK or D-Bus in here."""

import math
import re
import statistics
from dataclasses import dataclass, field, asdict

PASS, WARN, FAIL, STOPPED = "pass", "warn", "fail", "stopped"

FINGERS = {
    f"{side}-{name}": f"{side.capitalize()} {label}"
    for side in ("right", "left")
    for name, label in (
        ("thumb", "thumb"),
        ("index-finger", "index finger"),
        ("middle-finger", "middle finger"),
        ("ring-finger", "ring finger"),
        ("little-finger", "little finger"),
    )
}

STATUS_TEXT = {
    "verify-match": "Match",
    "verify-no-match": "No match",
    "verify-retry-scan": "Try again",
    "verify-swipe-too-short": "Too short, try again",
    "verify-finger-not-centered": "Not centred, try again",
    "verify-remove-and-retry": "Too little detail, lift and try again",
    "verify-too-fast": "Too fast, try again",
    "verify-disconnected": "Sensor error",
    "verify-unknown-error": "Unknown error",
    "enroll-stage-passed": "Touch accepted",
    "enroll-completed": "Enrolment complete",
    "enroll-failed": "Enrolment failed",
    "enroll-retry-scan": "Try again",
    "enroll-swipe-too-short": "Too short, try again",
    "enroll-too-fast": "Too fast, try again",
    "enroll-finger-not-centered": "Not centred, try again",
    "enroll-remove-and-retry": "Too little detail, lift and try again",
    "enroll-data-full": "Sensor storage full",
    "enroll-duplicate": "That finger is already enrolled",
    "enroll-disconnected": "Sensor error",
    "enroll-unknown-error": "Unknown error",
}

ERRORS = {"verify-disconnected", "verify-unknown-error"}

CAPTURE = re.compile(r"Capture: (\d+) keypoints, ([\d.,]+)% of frame without contact")
REJECTED = re.compile(r"Enrollment stage rejected: ([\d.,]+)% of frame")
BEST = re.compile(r"(?:Verify|Identify) best SIGFM score: (-?\d+)")
FIRMWARE = re.compile(r"Firmware version: (.+)")
# Things the driver logs when it hits or recovers from a fault.
EVENTS = (
    ("Dropping stray FDT event", "Stray touch event ignored"),
    ("Unexpected ACK", "Driver and sensor out of step"),
    ("Post-match cleanup error", "Sensor did not go to sleep cleanly"),
    ("Reinitializing device", "Sensor reinitialised"),
    ("Open FDT validation unstable", "Unsteady readings on open, retried"),
    ("did not stabilize", "Sensor open failed: readings unsteady"),
    ("None of the stored prints", "Stored prints are unusable"),
)


@dataclass
class Touch:
    """One line in the results: a touch, or an attempt that ended in one."""

    status: str
    keypoints: int | None = None
    uncovered: float | None = None
    score: int | None = None
    label: str = ""

    @property
    def text(self):
        return STATUS_TEXT.get(self.status, self.status)


def number(text):
    """fprintd logs in the system language, so this can be 0.3 or 0,3."""
    return float(text.replace(",", "."))


class LogParser:
    """Collects what the driver logs between two calls to take()."""

    def __init__(self):
        self.firmware = None
        self.saw_driver = False
        self.events = []
        self.reset()

    def reset(self):
        self.keypoints = self.uncovered = self.score = None

    def feed(self, line):
        if "goodix53x5" in line or "SIGFM" in line:
            self.saw_driver = True
        if m := CAPTURE.search(line):
            # A new touch: anything left from the one before is stale.
            self.reset()
            self.keypoints, self.uncovered = int(m[1]), number(m[2])
        elif m := REJECTED.search(line):
            self.reset()
            self.uncovered = number(m[1])
        elif m := BEST.search(line):
            self.score = int(m[1])
        elif m := FIRMWARE.search(line):
            self.firmware = m[1].strip()
        for needle, text in EVENTS:
            if needle in line:
                self.events.append(text)

    def take(self, status, label=""):
        touch = Touch(status, self.keypoints, self.uncovered, self.score, label)
        self.reset()
        return touch


@dataclass
class Result:
    status: str
    summary: str
    touches: list = field(default_factory=list)
    events: list = field(default_factory=list)
    driver: str = ""


def finished(touches):
    return [t for t in touches if t.status in ("verify-match", "verify-no-match")]


def has_error(touches):
    return any(t.status in ERRORS for t in touches)


def count(n, noun):
    return f"{n} {noun}" + ("" if n == 1 else "es" if noun.endswith("ch") else "s")


def upper_bound(bad, n, confidence=0.95):
    """The highest true rate still consistent with @bad out of @n (exact, one-sided)."""
    if not n or bad >= n:
        return 1.0
    low, high = 0.0, 1.0
    for _ in range(50):
        p = (low + high) / 2
        chance = sum(math.comb(n, k) * p**k * (1 - p)**(n - k) for k in range(bad + 1))
        low, high = (p, high) if chance > 1 - confidence else (low, p)
    return high


def rate_text(bad, n, what):
    return f" True {what} rate is likely below {math.ceil(100 * upper_bound(bad, n))}% (95% confidence)."


def judge_right_finger(touches):
    done = finished(touches)
    good = sum(t.status == "verify-match" for t in done)
    if has_error(touches):
        return FAIL, "The sensor or driver reported an error."
    text = f"{good} of {len(done)} touches matched."
    if done:
        text += rate_text(len(done) - good, len(done), "miss")
    if good >= 0.8 * len(done) and good:
        return PASS, text
    if good:
        return WARN, text + " Try again with flat, firm touches."
    return FAIL, text + " If this keeps happening, the enrolled print may be poor."


def judge_wrong_finger(touches):
    done = finished(touches)
    bad = sum(t.status == "verify-match" for t in done)
    if bad:
        return FAIL, (f"{bad} of {len(done)} touches were wrongly accepted. "
                      "Check you used a different finger, then keep this report.")
    if has_error(touches):
        return FAIL, "The sensor or driver reported an error."
    if not done:
        return WARN, "No finished touches."
    return PASS, f"All {len(done)} touches were rejected." + rate_text(0, len(done), "false match")


def judge_recovery(wrong, after, action):
    """@after: touches of the right finger once @action has been done."""
    if any(t.status == "verify-match" for t in wrong):
        return FAIL, "The wrong finger was accepted."
    if has_error(wrong) or has_error(after):
        return FAIL, f"The sensor stopped working after {action}."
    if any(t.status == "verify-match" for t in after):
        return PASS, f"The sensor still worked after {action}."
    return WARN, (f"No errors after {action}, but your finger did not match. "
                  "Run the right finger test to see if that is unusual.")


def keypoint_stats(touches):
    values = [t.keypoints for t in touches if t.keypoints is not None]
    if not values:
        return None
    return {
        "touches": len(values),
        "lowest": min(values),
        "median": round(statistics.median(values)),
        "highest": max(values),
        "under_100": sum(v < 100 for v in values),
    }


def stats_text(stats):
    return (f"{stats['lowest']} lowest, {stats['median']} median, "
            f"{stats['highest']} highest over {count(stats['touches'], 'touch')} "
            f"({stats['under_100']} under 100)")


def cell(value, suffix=""):
    return "-" if value is None else f"{value}{suffix}"


def report_markdown(info, tests):
    """@tests: list of (title, Result)."""
    out = ["# Fingerprint sensor test", ""]
    out += [f"- {k}: {v}" for k, v in info.items() if v]
    for title, r in tests:
        out += ["", f"## {title}: {r.status}", "", r.summary]
        if r.driver:
            out += ["", f"Driver: {r.driver}"]
        stats = keypoint_stats(r.touches)
        if stats:
            out += ["", f"Keypoints: {stats_text(stats)}"]
        if r.touches:
            out += ["", "| Touch | Result | Score | Keypoints | Not covered |",
                    "|---|---|---|---|---|"]
            out += [f"| {i}{' ' + t.label if t.label else ''} | {t.text} | {cell(t.score)} "
                    f"| {cell(t.keypoints)} | {cell(t.uncovered, '%')} |"
                    for i, t in enumerate(r.touches, 1)]
        if r.events:
            out += ["", "Driver events:"]
            out += [f"- {e} (x{r.events.count(e)})" for e in dict.fromkeys(r.events)]
    return "\n".join(out) + "\n"


def report_json(info, tests):
    return {"info": info,
            "tests": [{"title": t, "keypoints": keypoint_stats(r.touches), **asdict(r)}
                      for t, r in tests]}
