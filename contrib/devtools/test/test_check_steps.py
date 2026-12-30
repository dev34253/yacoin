"""Tests of the options of ci/containers/check.sh, without Docker.

A call that names an image without a Dockerfile stops there ("unknown image",
status 2) before any step, if its options are accepted.

Run: python3 -I -m unittest discover -s contrib/devtools/test
"""

import os
import re
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "..", "..", "..", "ci", "containers", "check.sh")
STEPS = ["lint", "format", "tag", "static", "depends", "openssl", "devsh", "build", "smoke", "ccache", "cache"]
NEEDS_LIST = "--steps needs a comma-separated list of steps\n"
UNKNOWN_IMAGE = "unknown image 'no-such-image'\n"


class CheckStepsTest(unittest.TestCase):
    def check(self, *args):
        """Run check.sh with args; return (status, stdout, stderr). The work
        directory it would make for a step stays empty."""
        with tempfile.TemporaryDirectory(prefix="check-steps-test.") as tmp:
            result = subprocess.run(["bash", SCRIPT] + list(args), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    universal_newlines=True, env=dict(os.environ, TMPDIR=tmp), timeout=60)
            self.assertEqual(os.listdir(tmp), [])
        return result.returncode, result.stdout, result.stderr

    def assert_refused(self, message, *args):
        with self.subTest(args=args):
            self.assertEqual(self.check(*args), (2, "", message))

    def test_an_unknown_step_is_refused(self):
        known = "(known: %s)\n" % ", ".join(STEPS)
        for steps, unknown in (("lnit", "lnit"), ("lint2,statc", "lint2"), ("lint,statc,format", "statc"),
                               ("lint, format", " format"), ("lint format", "lint format"), ("Lint", "Lint"), ("*", "*"),
                               ("lint\nformat", "lint\nformat")):
            self.assert_refused("unknown step '%s' %s" % (unknown, known), "--steps", steps, "no-such-image")
        # Also without an image.
        self.assert_refused("unknown step 'lnit' " + known, "--steps", "lnit")

    def test_an_empty_list_and_a_missing_value_are_refused(self):
        self.assert_refused(NEEDS_LIST, "--steps", "")
        self.assert_refused(NEEDS_LIST, "--steps")

    def test_an_empty_step_name_is_refused(self):
        for steps in (",", "lint,", ",lint", "lint,,format"):
            self.assert_refused("empty step name in '--steps %s'\n" % steps, "--steps", steps, "no-such-image")

    def test_every_step_is_known(self):
        # Also cache, which the default list leaves out.
        for steps in STEPS + [",".join(STEPS)]:
            self.assert_refused(UNKNOWN_IMAGE, "--steps", steps, "no-such-image")

    def test_the_default_steps(self):
        self.assert_refused(UNKNOWN_IMAGE, "no-such-image")
        status, out, err = self.check("--help")
        self.assertEqual((status, err), (0, ""))
        self.assertIn("Steps (default: %s;\n" % ",".join(STEPS[:-1]), out)
        with open(SCRIPT, encoding="utf8") as f:
            script = f.read()
        self.assertIn("\nsteps=%s\n" % ",".join(STEPS[:-1]), script)
        # A function for every step.
        self.assertEqual(sorted(re.findall(r"^step_(\w+)\(\) \{$", script, re.M)), sorted(STEPS))

    def test_an_unknown_option_is_refused(self):
        self.assert_refused("unknown option '--step'\n", "--step", "lint")


if __name__ == "__main__":
    unittest.main()
