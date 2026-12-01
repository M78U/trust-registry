"""Bounded local claim-review pipeline; never authorize or publish trust."""
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

from sheca_source_adapter import SOURCE, MAX_OBSERVATION, digest, unique_object, observation
from sheca_source_review_queue import canonical, private_root, prepare, persist
from sheca_source_review_index import refresh, MAX_BATCH_TASKS
from sheca_source_review_disposition import utc
import trust_maintainer_workspace as workspace
import trust_maintainer_schedule as schedule

STATE = "sheca-pipeline.json"
LAST = "last-pipeline-run.json"
MAX_REPORT = 32768
MAX_STATE = 8192
MAX_HISTORY = 512
MAX_HISTORY_BYTES = 1 << 20
MAX_PAIRS = 4
HEX = re.compile(r"[0-9a-f]{64}")
MODE = "HTTPS_RESPONSE"


def read_private(path, limit):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or not 0 < info.st_size <= limit:
        raise ValueError("invalid private pipeline input file")
    with path.open("rb") as f:
        if not os.path.samestat(info, os.fstat(f.fileno())):
            raise ValueError("pipeline input changed while opening")
        raw = f.read(limit + 1)
    if len(raw) != info.st_size or len(raw) > limit:
        raise ValueError("pipeline input changed or exceeds limit")
    return raw


def validate_state(s):
    if not isinstance(s, dict) or set(s) != {"schemaVersion", "sourceId", "mode", "processedCount",
                                           "headSHA256", "prefixSHA256", "baselineSHA256",
                                           "updatedAt", "trustStatus"}:
        raise ValueError("invalid pipeline checkpoint")
    if (s["schemaVersion"] != "1" or s["sourceId"] != SOURCE["id"] or s["mode"] != MODE
            or s["trustStatus"] != "NOT_ESTABLISHED" or type(s["processedCount"]) is not int
            or not 1 <= s["processedCount"] <= MAX_HISTORY
            or any(not isinstance(s[k], str) or not HEX.fullmatch(s[k])
                   for k in ("headSHA256", "prefixSHA256", "baselineSHA256"))):
        raise ValueError("invalid pipeline checkpoint identity")
    utc(s["updatedAt"])


def load(root):
    private_root(root)
    raw = read_private(root / STATE, MAX_STATE)
    s = json.loads(raw, object_pairs_hook=unique_object)
    validate_state(s)
    if canonical(s) != raw:
        raise ValueError("noncanonical pipeline checkpoint")
    return s


def write_private(root, name, value, limit, create=False):
    raw = canonical(value)
    if len(raw) > limit:
        raise ValueError("pipeline output size limit")
    fd, temp = tempfile.mkstemp(prefix=".pipeline-pending-", dir=root)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        if create:
            os.link(temp, root / name)
        else:
            os.replace(temp, root / name)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def save(root, state, create=False):
    validate_state(state)
    write_private(root, STATE, state, MAX_STATE, create)


def finish(root, state, count, pairs, status, code):
    value = report(state, count, pairs, status)
    value["finishedAt"] = schedule.now()
    write_private(root, LAST, value, MAX_REPORT)
    return value, code


def history(root, config):
    # One invocation of the existing Go validated-index reader. The Go
    # executable is explicitly pinned by workspace configuration.
    if SOURCE["id"] not in config["sourceIds"]:
        raise ValueError("SHECA repository is not enabled in workspace")
    binary = Path(config["binary"])
    if workspace.binary_digest(binary) != config["binarySHA256"]:
        raise ValueError("workspace binary pin mismatch")
    command = [str(binary), "sources", "monitor-history", "--store",
               str(root / "observations"), "--id", SOURCE["id"], "--mode", MODE]
    result = subprocess.run(command, check=False, capture_output=True, timeout=60)
    if result.returncode or not 0 < len(result.stdout) <= MAX_HISTORY_BYTES:
        raise ValueError("Go observation history unavailable or exceeds limit")
    h = json.loads(result.stdout, object_pairs_hook=unique_object)
    if (not isinstance(h, dict) or h.get("schemaVersion") != "1"
            or h.get("source") != SOURCE or h.get("mode") != MODE
            or h.get("trustStatus") != "NOT_ESTABLISHED"
            or not isinstance(h.get("observations"), list) or len(h["observations"]) > MAX_HISTORY):
        raise ValueError("unexpected observation history")
    rows = h["observations"]
    seen = set()
    last = None
    for row in rows:
        if (not isinstance(row, dict) or row.get("source") != SOURCE or row.get("mode") != MODE
                or row.get("trustStatus") != "NOT_ESTABLISHED"
                or row.get("sourceAuthentication") != "NOT_ESTABLISHED"
                or any(not isinstance(row.get(k), str) or not HEX.fullmatch(row[k])
                       for k in ("observationSHA256", "bodySHA256"))
                or type(row.get("bodyBytes")) is not int or not 1 <= row["bodyBytes"] <= 2 << 20):
            raise ValueError("invalid indexed observation receipt")
        pin = row["observationSHA256"]
        at = utc(row["recordedAt"])
        if pin in seen or (last is not None and at <= last):
            raise ValueError("non-increasing or duplicate observation history")
        seen.add(pin)
        last = at
    return rows


def original(root, row):
    stream = root / "observations" / (SOURCE["id"] + "-" + MODE)
    private_root(stream)
    pin = row["observationSHA256"]
    raw = read_private(stream / (pin + ".json"), MAX_OBSERVATION)
    o, _ = observation(raw, pin)
    for k in ("source", "mode", "recordedAt", "bodySHA256", "bodyBytes"):
        if (utc(o[k]) != utc(row[k]) if k == "recordedAt" else o[k] != row[k]):
            raise ValueError("indexed receipt differs from original")
    return raw


def checkpoint(rows, count, baseline, at):
    return {"schemaVersion": "1", "sourceId": SOURCE["id"], "mode": MODE,
            "processedCount": count, "headSHA256": rows[count-1]["observationSHA256"],
            "prefixSHA256": digest(canonical(rows[:count])),
            "baselineSHA256": baseline, "updatedAt": at, "trustStatus": "NOT_ESTABLISHED"}


def verify_prefix(rows, s, at):
    count = s["processedCount"]
    if (len(rows) < count or rows[0]["observationSHA256"] != s["baselineSHA256"]
            or rows[count-1]["observationSHA256"] != s["headSHA256"]
            or digest(canonical(rows[:count])) != s["prefixSHA256"]):
        raise ValueError("processed observation prefix changed or truncated")
    if utc(at) < utc(s["updatedAt"]):
        raise ValueError("pipeline clock precedes checkpoint")
    if rows and utc(rows[-1]["recordedAt"]) > utc(at):
        raise ValueError("indexed observation in the future")


def initialize(root, baseline_pin):
    if not HEX.fullmatch(baseline_pin):
        raise ValueError("explicit independently retained first observation pin required")
    with workspace.check_update_lock(root):
        config = workspace.read_config(root)
        rows = history(root, config)
        at = schedule.now()
        if not rows or rows[0]["observationSHA256"] != baseline_pin:
            raise ValueError("baseline must match first indexed HTTPS observation")
        if utc(rows[-1]["recordedAt"]) > utc(at):
            raise ValueError("indexed observation in the future")
        # Recheck original and parser profile; this is not live source acceptance.
        from sheca_source_adapter import project
        project(original(root, rows[0]), baseline_pin)
        s = checkpoint(rows, 1, baseline_pin, at)
        save(root, s, create=True)
        return report(s, len(rows), [], "PIPELINE_INITIALIZED")


def report(state, count, pairs, status):
    return {"schemaVersion": "1", "status": status,
            "checkpoint": state, "checkpointSHA256": digest(canonical(state)),
            "indexedObservations": count, "remainingPairs": count-state["processedCount"],
            "pairs": pairs, "pinOrigin": "LOCAL_INDEX_ASSERTIONS_RECHECKED_NOT_INDEPENDENT_APPROVAL",
            "liveProfileAccepted": False, "sourceAuthentication": "NOT_ESTABLISHED",
            "trustStatus": "NOT_ESTABLISHED", "releaseAuthorized": False}


def status(root):
    with workspace.check_update_lock(root):
        s = load(root)
        rows = history(root, workspace.read_config(root))
        verify_prefix(rows, s, schedule.now())
        value = report(s, len(rows), [], "PIPELINE_STATUS")
        try:
            raw = read_private(root / LAST, MAX_REPORT)
        except FileNotFoundError:
            value["lastRun"] = None
        else:
            last = json.loads(raw, object_pairs_hook=unique_object)
            if (not isinstance(last, dict) or canonical(last) != raw or last.get("schemaVersion") != "1"
                    or last.get("trustStatus") != "NOT_ESTABLISHED" or last.get("releaseAuthorized") is not False
                    or last.get("status") not in ("PIPELINE_BLOCKED", "PIPELINE_CAUGHT_UP", "PIPELINE_BACKLOG_REMAINS")
                    or not isinstance(last.get("checkpoint"), dict)):
                raise ValueError("invalid last pipeline receipt")
            validate_state(last["checkpoint"])
            if digest(canonical(last["checkpoint"])) != last.get("checkpointSHA256"):
                raise ValueError("invalid last pipeline receipt checkpoint digest")
            utc(last["finishedAt"])
            value["lastRun"] = {"status": last["status"], "finishedAt": last["finishedAt"],
                                "checkpointMatched": last["checkpointSHA256"] == value["checkpointSHA256"]}
        return value


def run(root, max_pairs=MAX_PAIRS):
    if type(max_pairs) is not int or not 1 <= max_pairs <= MAX_PAIRS:
        raise ValueError("pipeline pair budget must be 1 to 4")
    with workspace.check_update_lock(root):
        s = load(root)
        config = workspace.read_config(root)
        rows = history(root, config)
        at = schedule.now()
        verify_prefix(rows, s, at)
        count = s["processedCount"]
        pairs = []
        # Recheck the last processed original even on a no-op run. One
        # read per adjacent original in a pass, at most max_pairs+1.
        previous = original(root, rows[count-1])
        queue = root / "review-queue"
        for i in range(count, min(len(rows), count + max_pairs)):
            a, b = rows[i-1], rows[i]
            row = {"previousSHA256": a["observationSHA256"], "currentSHA256": b["observationSHA256"],
                   "status": "PAIR_REVIEW_REQUIRED", "batchId": None, "batchSHA256": None, "taskCount": None}
            try:
                current = original(root, b)
                batch = prepare(previous, a["observationSHA256"], current, b["observationSHA256"])
                pin = digest(canonical(batch))
                row.update(batchId=batch["batchId"], batchSHA256=pin, taskCount=batch["taskCount"])
                if batch["taskCount"] > MAX_BATCH_TASKS:
                    raise ValueError("batch exceeds advisory task budget")
                if batch["tasks"]:
                    committed = persist(queue, batch)
                    row["status"] = "BATCH_COMMITTED_INDEX_PENDING"
                    row["batchCommitStatus"] = committed["status"]
                    refresh(queue, batch, pin, at)
                    row["status"] = "REVIEW_TASKS_INDEXED"
                else:
                    row["status"] = "NO_REVIEW_TASKS"
                # Commit progress only after durable batch and advisory index.
                # An interruption before this step replays the exact batch.
                next_state = checkpoint(rows, i+1, s["baselineSHA256"], at)
                row["checkpointCommitStatus"] = "PENDING"
                save(root, next_state)
                row["checkpointCommitStatus"] = "COMMITTED"
                s = next_state
                previous = current
                pairs.append(row)
            except (ValueError, TypeError, KeyError, OSError, RecursionError):
                row["recovery"] = "INSPECT_LOCAL_STATE_THEN_REPLAY_SAME_PAIR"
                pairs.append(row)
                return finish(root, s, len(rows), pairs, "PIPELINE_BLOCKED", 1)
        return finish(root, s, len(rows), pairs, "PIPELINE_BACKLOG_REMAINS" if s["processedCount"] < len(rows)
                      else "PIPELINE_CAUGHT_UP", 0)
