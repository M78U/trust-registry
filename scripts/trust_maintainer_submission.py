"""Private, portable source-claim submission contract. No network or trust grant."""
import base64
import json
import os
from pathlib import Path
import re
import tempfile

from sheca_source_adapter import SOURCE, MAX_OBSERVATION, digest, unique_object
from sheca_source_review_queue import canonical, prepare, verify, private_root
from sheca_source_review_index import MAX_BATCH_TASKS
from trust_maintainer_pipeline import read_private

MAX_PACKAGE = 12 << 20
HEX = re.compile(r"[0-9a-f]{64}")
KIND = "SOURCE_CLAIM_REVIEW"


def checked_pin(pin):
    if not isinstance(pin, str) or not HEX.fullmatch(pin):
        raise ValueError("explicit lowercase SHA-256 required")
    return pin


def entry(raw, pin):
    checked_pin(pin)
    if not 0 < len(raw) <= MAX_OBSERVATION or digest(raw) != pin:
        raise ValueError("original observation size or digest mismatch")
    return {"sha256": pin, "bytes": len(raw), "base64": base64.b64encode(raw).decode("ascii")}


def decode_entry(value):
    if not isinstance(value, dict) or set(value) != {"sha256", "bytes", "base64"}:
        raise ValueError("invalid submission observation")
    checked_pin(value["sha256"])
    if (type(value["bytes"]) is not int or not 0 < value["bytes"] <= MAX_OBSERVATION
            or not isinstance(value["base64"], str)
            or len(value["base64"]) != 4*((value["bytes"]+2)//3)):
        raise ValueError("invalid submission observation size")
    raw = base64.b64decode(value["base64"], validate=True)
    if entry(raw, value["sha256"]) != value:
        raise ValueError("noncanonical or mismatched observation")
    return raw


def package(previous, previous_pin, current, current_pin):
    a, b = entry(previous, previous_pin), entry(current, current_pin)
    batch = prepare(previous, previous_pin, current, current_pin)
    if (batch["sourceId"] != SOURCE["id"] or batch["mode"] != "HTTPS_RESPONSE"
            or not 1 <= batch["taskCount"] <= MAX_BATCH_TASKS):
        raise ValueError("nonempty bounded SHECA HTTPS claim batch required")
    value = {"schemaVersion": "1", "kind": KIND, "sourceId": SOURCE["id"],
             "previous": a, "current": b, "batch": batch,
             "batchSHA256": digest(canonical(batch))}
    raw = canonical(value)
    if len(raw) > MAX_PACKAGE:
        raise ValueError("submission package exceeds size limit")
    return raw, value


def summary(raw, value, status):
    b = value["batch"]
    return {"schemaVersion": "1", "kind": KIND, "status": status,
            "submissionSHA256": digest(raw), "submissionBytes": len(raw),
            "sourceId": value["sourceId"], "batchId": b["batchId"],
            "batchSHA256": value["batchSHA256"], "taskCount": b["taskCount"],
            "previousSHA256": value["previous"]["sha256"],
            "currentSHA256": value["current"]["sha256"],
            "submitterAuthentication": "NOT_ESTABLISHED",
            "sourceAuthentication": "NOT_ESTABLISHED", "certificateIdentity": "NOT_ESTABLISHED",
            "reviewAuthorization": "NOT_ESTABLISHED", "releaseAuthorized": False,
            "trustStatus": "NOT_ESTABLISHED"}


def inspect(raw, pin):
    checked_pin(pin)
    if not 0 < len(raw) <= MAX_PACKAGE or digest(raw) != pin:
        raise ValueError("submission package size or digest mismatch")
    value = json.loads(raw, object_pairs_hook=unique_object)
    if not isinstance(value, dict) or set(value) != {"schemaVersion", "kind", "sourceId",
                                                    "previous", "current", "batch", "batchSHA256"}:
        raise ValueError("invalid submission package fields")
    if value["schemaVersion"] != "1" or value["kind"] != KIND or value["sourceId"] != SOURCE["id"]:
        raise ValueError("unsupported submission schema or source")
    previous, current = decode_entry(value["previous"]), decode_entry(value["current"])
    # Recompute exact task membership from original observations. Do not
    # accept a client-asserted batch, authorization, timestamps or task status.
    expected, rebuilt = package(previous, value["previous"]["sha256"],
                                current, value["current"]["sha256"])
    if raw != expected:
        raise ValueError("noncanonical submission or derived batch mismatch")
    return summary(expected, rebuilt, "SUBMISSION_CONTENT_VERIFIED_REVIEW_REQUIRED")


def export(root, previous_path, previous_pin, current_path, current_pin, batch_pin, out):
    checked_pin(batch_pin)
    previous = read_private(previous_path, MAX_OBSERVATION)
    current = read_private(current_path, MAX_OBSERVATION)
    raw, value = package(previous, previous_pin, current, current_pin)
    if value["batchSHA256"] != batch_pin:
        raise ValueError("selected batch pin mismatch")
    # Exact locally committed batch required. No auto-approval or queue mutation.
    private_root(root)
    private_root(root / "review-queue")
    verify(root / "review-queue", value["batch"], batch_pin)
    private_root(out.parent)
    fd, temp = tempfile.mkstemp(prefix=".submission-pending-", dir=out.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        os.link(temp, out)  # never replace existing output
    finally:
        os.unlink(temp)
    return summary(raw, value, "SUBMISSION_EXPORTED_LOCAL_ONLY")


def inspect_file(path, pin):
    return inspect(read_private(path, MAX_PACKAGE), pin)
