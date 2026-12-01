import json
from pathlib import Path
import tempfile
import unittest

from sheca_source_adapter import digest
from sheca_source_review_queue import canonical, persist, prepare
from test_sheca_source_diff import capture, page
from trust_maintainer import parser, execute
import trust_maintainer_submission as submission
import trust_maintainer_workspace as workspace


class SubmissionTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        parent = Path(tmp.name)
        self.root = parent / "workspace"
        binary = parent / "maintainer"
        binary.write_bytes(b"synthetic CLI")
        binary.chmod(0o700)
        workspace.initialize(self.root, binary, workspace.binary_digest(binary), 168, 1,
                             ["sheca-repository"])
        self.previous, self.previous_pin = capture(page(), "2026-11-27T00:00:00Z", "HTTPS_RESPONSE")
        self.current, self.current_pin = capture(page(root=[("New", "d"*40)]),
                                                 "2026-11-27T01:00:00Z", "HTTPS_RESPONSE")
        self.batch = prepare(self.previous, self.previous_pin, self.current, self.current_pin)
        self.batch_pin = digest(canonical(self.batch))
        self.a = parent / "previous.json"
        self.b = parent / "current.json"
        for path, data in ((self.a, self.previous), (self.b, self.current)):
            path.write_bytes(data)
            path.chmod(0o600)
        self.out = parent / "submission.json"

    def export(self, pin=None):
        return submission.export(self.root, self.a, self.previous_pin, self.b,
                                 self.current_pin, pin or self.batch_pin, self.out)

    def test_exact_committed_export_and_offline_replay(self):
        persist(self.root / "review-queue", self.batch)
        receipt = self.export()
        raw = self.out.read_bytes()
        self.assertEqual(receipt["submissionSHA256"], digest(raw))
        self.assertEqual(self.out.stat().st_mode & 0o077, 0)
        check = submission.inspect_file(self.out, receipt["submissionSHA256"])
        self.assertEqual(check["status"], "SUBMISSION_CONTENT_VERIFIED_REVIEW_REQUIRED")
        self.assertEqual(check["batchSHA256"], self.batch_pin)
        self.assertEqual(check["taskCount"], self.batch["taskCount"])
        self.assertFalse(check["releaseAuthorized"])
        self.assertEqual(check["submitterAuthentication"], "NOT_ESTABLISHED")
        with self.assertRaises(FileExistsError):
            self.export()
        self.assertEqual(raw, self.out.read_bytes())

    def test_missing_batch_wrong_pins_and_mutation(self):
        with self.assertRaises(OSError):
            self.export()
        persist(self.root / "review-queue", self.batch)
        with self.assertRaises(ValueError):
            self.export("0"*64)
        self.assertFalse(self.out.exists())
        raw, value = submission.package(self.previous, self.previous_pin, self.current, self.current_pin)
        with self.assertRaises(ValueError):
            submission.inspect(raw, "0"*64)
        # A malicious sender can calculate its own digest but cannot pass exact replay
        # with a modified task or fabricated authorization.
        value["batch"]["tasks"][0]["status"] = "REVIEW_COMPLETE"
        value["batchSHA256"] = digest(canonical(value["batch"]))
        changed = canonical(value)
        with self.assertRaises(ValueError):
            submission.inspect(changed, digest(changed))
        value = json.loads(raw)
        value["previous"]["bytes"] += 1
        changed = canonical(value)
        with self.assertRaises(ValueError):
            submission.inspect(changed, digest(changed))
        changed = raw + b" "
        with self.assertRaises(ValueError):
            submission.inspect(changed, digest(changed))

    def test_local_input_and_no_task_refusal(self):
        a, ap = capture(page(), "2026-11-27T00:00:00Z")
        b, bp = capture(page(root=[("New", "d"*40)]), "2026-11-27T01:00:00Z")
        with self.assertRaises(ValueError):
            submission.package(a, ap, b, bp)
        b, bp = capture(page(), "2026-11-27T01:00:00Z", "HTTPS_RESPONSE")
        with self.assertRaises(ValueError):
            submission.package(self.previous, self.previous_pin, b, bp)

    def test_cli_and_symlink_refusal(self):
        persist(self.root / "review-queue", self.batch)
        args = ["--workspace", str(self.root), "submission-export",
                "--previous-sha256", self.previous_pin, "--current-sha256", self.current_pin,
                "--batch-sha256", self.batch_pin, "--out", str(self.out), str(self.a), str(self.b)]
        receipt, code = execute(parser().parse_args(args))
        self.assertEqual(code, 0)
        report, code = execute(parser().parse_args(["submission-inspect", "--sha256",
                                receipt["submissionSHA256"], str(self.out)]))
        self.assertEqual(code, 0)
        self.assertEqual(report["submissionSHA256"], receipt["submissionSHA256"])
        link = self.out.with_name("link.json")
        link.symlink_to(self.out)
        with self.assertRaises(ValueError):
            submission.inspect_file(link, receipt["submissionSHA256"])
