import json
from pathlib import Path
import plistlib
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from trust_maintainer import execute, parser
import trust_maintainer_pipeline as pipeline
import trust_maintainer_workspace as workspace
from sheca_source_review_index import listing, INDEX
from test_sheca_source_diff import capture, page

AT = "2026-11-29T00:00:00Z"


class PipelineTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        parent = Path(tmp.name)
        self.root = parent / "workspace"
        self.binary = parent / "maintainer"
        self.binary.write_bytes(b"synthetic CLI")
        self.binary.chmod(0o700)
        workspace.initialize(self.root, self.binary, workspace.binary_digest(self.binary), 168, 1,
                             ["sheca-repository"])
        self.stream = self.root / "observations" / ("sheca-repository-" + pipeline.MODE)
        self.stream.mkdir(mode=0o700)
        self.rows = []
        self.queue = self.root / "review-queue"
        self.add(page(), "2026-11-27T00:00:00Z")
        self.add(page(root=[("New", "d"*40)]), "2026-11-27T01:00:00Z")
        self.add(page(root=[("New", "d"*40)]), "2026-11-27T02:00:00Z")
        self.add(page(root=[("Next", "e"*40)]), "2026-11-27T03:00:00Z")
        clock = patch("trust_maintainer_pipeline.schedule.now", return_value=AT)
        clock.start()
        self.addCleanup(clock.stop)
        mocked = patch("trust_maintainer_pipeline.subprocess.run", side_effect=self.history)
        self.mock = mocked.start()
        self.addCleanup(mocked.stop)

    def add(self, html, at):
        raw, pin = capture(html, at, pipeline.MODE)
        o = json.loads(raw)
        row = {k: o[k] for k in ("source", "mode", "recordedAt", "bodySHA256", "bodyBytes",
                                  "sourceAuthentication", "trustStatus")}
        row["observationSHA256"] = pin
        path = self.stream / (pin + ".json")
        path.write_bytes(raw)
        path.chmod(0o600)
        self.rows.append(row)

    def history(self, command, **kwargs):
        self.assertEqual(command, [str(self.binary), "sources", "monitor-history", "--store",
                                   str(self.root / "observations"), "--id", "sheca-repository",
                                   "--mode", pipeline.MODE])
        h = {"schemaVersion": "1", "source": pipeline.SOURCE, "mode": pipeline.MODE,
             "observations": self.rows, "trustStatus": "NOT_ESTABLISHED"}
        return subprocess.CompletedProcess(command, 0, json.dumps(h).encode(), b"")

    def init(self):
        return pipeline.initialize(self.root, self.rows[0]["observationSHA256"])

    def test_incremental_backlog_and_no_empty_batches(self):
        self.assertEqual(self.init()["remainingPairs"], 3)
        self.assertEqual(pipeline.status(self.root)["remainingPairs"], 3)
        r, code = pipeline.run(self.root, 1)
        self.assertEqual((r["status"], code), ("PIPELINE_BACKLOG_REMAINS", 0))
        self.assertEqual(r["pairs"][0]["status"], "REVIEW_TASKS_INDEXED")
        r, code = pipeline.run(self.root, 2)
        self.assertEqual((r["status"], code), ("PIPELINE_CAUGHT_UP", 0))
        self.assertEqual([p["status"] for p in r["pairs"]], ["NO_REVIEW_TASKS", "REVIEW_TASKS_INDEXED"])
        self.assertEqual(listing(self.queue)["batchCount"], 2)
        self.assertEqual(pipeline.run(self.root)[0]["pairs"], [])
        self.assertFalse(r["releaseAuthorized"])

    def test_recovery_after_batch_commit_before_index(self):
        self.init()
        (self.queue / INDEX).write_bytes(b"corrupt")
        r, code = pipeline.run(self.root)
        self.assertEqual((r["status"], code), ("PIPELINE_BLOCKED", 1))
        self.assertEqual(r["checkpoint"]["processedCount"], 1)
        self.assertEqual(r["pairs"][0]["status"], "BATCH_COMMITTED_INDEX_PENDING")
        self.assertTrue((self.queue / (r["pairs"][0]["batchId"] + ".json")).exists())
        # Synthetic repair only: corrupt index contained no valid data.
        (self.queue / INDEX).unlink()
        r, code = pipeline.run(self.root)
        self.assertEqual(code, 0)
        self.assertEqual(r["pairs"][0]["batchCommitStatus"], "EXACT_BATCH_REUSED")
        self.assertEqual(listing(self.queue)["batchCount"], 2)

    def test_prefix_tamper_and_parse_failure(self):
        with self.assertRaises(ValueError):
            pipeline.initialize(self.root, self.rows[1]["observationSHA256"])
        self.init()
        before = (self.root / pipeline.STATE).read_bytes()
        self.rows[0]["bodySHA256"] = "0"*64
        with self.assertRaises(ValueError):
            pipeline.run(self.root)
        self.assertEqual((self.root / pipeline.STATE).read_bytes(), before)
        self.rows[0]["bodySHA256"] = json.loads((self.stream / (self.rows[0]["observationSHA256"] + ".json")).read_bytes())["bodySHA256"]
        self.rows = self.rows[:1]
        self.add("<html>challenge</html>", "2026-11-28T00:00:00Z")
        r, code = pipeline.run(self.root)
        self.assertEqual((r["status"], code), ("PIPELINE_BLOCKED", 1))
        self.assertEqual((self.root / pipeline.STATE).read_bytes(), before)

    def test_schedule_opt_in_and_cli(self):
        args = ["--workspace", str(self.root)]
        flags = ["schedule-plist", "--hour", "9", "--minute", "15", "--process-pipeline"]
        with self.assertRaises(FileNotFoundError):
            execute(parser().parse_args(args + flags))
        self.init()
        raw, code = execute(parser().parse_args(args + flags))
        self.assertEqual(code, 0)
        self.assertIn("--process-pipeline", plistlib.loads(raw)["ProgramArguments"])
        report, code = execute(parser().parse_args(args + ["pipeline-run", "--max-pairs", "1"]))
        self.assertEqual(code, 0)
        self.assertEqual(report["remainingPairs"], 2)
        with self.assertRaises(ValueError):
            pipeline.run(self.root, 5)
