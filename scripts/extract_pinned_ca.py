#!/usr/bin/env python3
"""Extract a single explicitly pinned DER certificate from a local PEM bundle."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile

MAX_BUNDLE = 16 << 20
MAX_CERT = 1 << 20
MAX_MEMBERS = 2048
BEGIN = b"-----BEGIN CERTIFICATE-----"
END = b"-----END CERTIFICATE-----"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_bundle(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_BUNDLE:
        raise ValueError("bounded regular bundle file required")
    with path.open("rb") as handle:
        if not os.path.samestat(info, os.fstat(handle.fileno())):
            raise ValueError("bundle changed while opening")
        raw = handle.read(MAX_BUNDLE + 1)
    if not 0 < len(raw) <= MAX_BUNDLE:
        raise ValueError("bundle size limit")
    return raw


def select(raw, bundle_pin, cert_pin, sha1_pin):
    if (not re.fullmatch(r"[0-9a-f]{64}", bundle_pin)
            or not re.fullmatch(r"[0-9a-f]{64}", cert_pin)
            or not re.fullmatch(r"[0-9a-f]{40}", sha1_pin)
            or not 0 < len(raw) <= MAX_BUNDLE or digest(raw) != bundle_pin):
        raise ValueError("explicit pins and exact bounded bundle required")
    encoded = None
    count = 0
    matches = []
    for line in raw.splitlines():
        line = line.strip(b" \t")
        if encoded is None:
            if line == BEGIN:
                encoded = bytearray()
            elif line and not line.startswith(b"#"):
                raise ValueError("unexpected data outside certificate block")
        elif line == END:
            count += 1
            if count > MAX_MEMBERS:
                raise ValueError("certificate count limit")
            der = base64.b64decode(encoded, validate=True)
            if not 0 < len(der) <= MAX_CERT or base64.b64encode(der) != encoded:
                raise ValueError("invalid or noncanonical certificate base64")
            if digest(der) == cert_pin:
                if hashlib.sha1(der).hexdigest() != sha1_pin:
                    raise ValueError("published SHA-1 cross-check mismatch")
                matches.append((count, der))
            encoded = None
        else:
            if not line or not re.fullmatch(rb"[A-Za-z0-9+/=]+", line):
                raise ValueError("invalid PEM certificate content")
            encoded.extend(line)
            if len(encoded) > 4 * ((MAX_CERT + 2) // 3):
                raise ValueError("certificate size limit")
    if encoded is not None or not count:
        raise ValueError("incomplete or empty bundle")
    if len(matches) != 1:
        raise ValueError("exactly one pinned member required")
    index, der = matches[0]
    return der, {"schemaVersion": "1", "status": "PINNED_MEMBER_EXTRACTED_FOR_REVIEW",
                 "sourceBundleSHA256": bundle_pin, "sourceBundleBytes": len(raw),
                 "memberCount": count, "memberIndex": index,
                 "certificateSHA256": cert_pin, "publishedSHA1": sha1_pin,
                 "certificateBytes": len(der), "observationMode": "LOCAL_INPUT",
                 "sourceAuthentication": "NOT_ESTABLISHED",
                 "certificateValidation": "NOT_PERFORMED", "trustStatus": "NOT_ESTABLISHED"}


def write_new(path, data):
    fd, tmp = tempfile.mkstemp(prefix=".extract-pending-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.link(tmp, path)
    finally:
        os.unlink(tmp)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("bundle", type=Path)
    p.add_argument("--bundle-sha256", required=True)
    p.add_argument("--certificate-sha256", required=True)
    p.add_argument("--published-sha1", required=True)
    p.add_argument("--out", required=True, type=Path)
    args = p.parse_args()
    try:
        der, report = select(read_bundle(args.bundle), args.bundle_sha256,
                             args.certificate_sha256, args.published_sha1)
        write_new(args.out, der)
        print(json.dumps(report, indent=2))
        return 0
    except (ValueError, OSError) as exc:
        print("Pinned CA extraction: " + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
