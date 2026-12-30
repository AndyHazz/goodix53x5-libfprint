import unittest
import core
from core import FAIL, PASS, WARN, Touch


def touches(*names):
    return [Touch("verify-" + n) for n in names]


class Core(unittest.TestCase):
    def test_parser_drops_facts_from_the_previous_touch(self):
        p = core.LogParser()
        p.feed("Capture: 120 keypoints, 3.5% of frame without contact")
        p.feed("Verify best SIGFM score: 409 (best_min: 150)")
        p.feed("Capture: 9 keypoints, 60.0% of frame without contact")
        t = p.take("verify-remove-and-retry")
        self.assertEqual((t.keypoints, t.uncovered, t.score), (9, 60.0, None))
        self.assertIsNone(p.take("verify-no-match").keypoints)

    def test_parser_reads_decimal_commas(self):
        p = core.LogParser()
        p.feed("Capture: 90 keypoints, 7,1% of frame without contact")
        t = p.take("enroll-stage-passed")
        self.assertEqual((t.keypoints, t.uncovered), (90, 7.1))
        p.feed("Enrollment stage rejected: 17,5% of frame has no finger contact (limit 10,0%)")
        self.assertEqual(p.take("enroll-finger-not-centered").uncovered, 17.5)

    def test_right_finger(self):
        j = core.judge_right_finger
        self.assertEqual(j(touches(*["match"] * 4, "no-match"))[0], PASS)
        self.assertEqual(j(touches("remove-and-retry", *["match"] * 5))[0], PASS)
        self.assertEqual(j(touches(*["match"] * 3, *["no-match"] * 2))[0], WARN)
        self.assertEqual(j(touches(*["no-match"] * 5))[0], FAIL)
        self.assertEqual(j(touches(*["match"] * 4, "unknown-error"))[0], FAIL)
        self.assertEqual(j([])[0], FAIL)

    def test_wrong_finger_never_tolerates_a_match(self):
        self.assertEqual(core.judge_wrong_finger(touches(*["no-match"] * 5))[0], PASS)
        self.assertEqual(core.judge_wrong_finger(touches(*["no-match"] * 4, "match"))[0], FAIL)

    def test_recovery(self):
        j = core.judge_recovery
        no = touches("no-match")
        self.assertEqual(j(no, touches("no-match", "match"), "x")[0], PASS)
        self.assertEqual(j(no, touches("no-match"), "x")[0], WARN)
        self.assertEqual(j(no, touches("unknown-error"), "x")[0], FAIL)
        self.assertEqual(j(touches("match"), [], "x")[0], FAIL)

    def test_stats(self):
        s = core.keypoint_stats([Touch("a", 90), Touch("b"), Touch("c", 130), Touch("d", 110)])
        self.assertEqual((s["touches"], s["lowest"], s["median"], s["under_100"]), (3, 90, 110, 1))

    def test_upper_bound(self):
        for bad, n, want in ((0, 5, .4507), (0, 50, .0582), (1, 20, .2161), (5, 5, 1)):
            self.assertAlmostEqual(core.upper_bound(bad, n), want, places=3)


if __name__ == "__main__":
    unittest.main()
