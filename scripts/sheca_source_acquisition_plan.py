#!/usr/bin/env python3
"""Offline acquisition leads from an explicitly pinned SHECA catalog observation."""
import argparse
import json
from pathlib import Path
import re
import sys
from urllib.parse import urljoin

from sheca_source_adapter import SOURCE, digest, project, unique_object, MAX_OBSERVATION
from sheca_source_acceptance import baseline, DEFAULT_BASELINE, MAX_BASELINE, read_bounded
from sheca_fingerprint_claims import compare_claims

ENDPOINTS = DEFAULT_BASELINE.with_name("sheca-endpoints.json")
# Direct links observed in the public repository listing, 2026-12-01 research
# (retrieved indexed/cached representation). No original bytes retrieved.
# Never substitute a discovered href for these fixed manual acquisition leads.
DIRECT = {
    "uca-global-g2": "https://www.sheca.com/repository/certs/uca-global-g2-root.cer",
    "uca-sm2": "https://www.sheca.com/repository/certs/uca-root-sm2.cer",
    "unitrust-global-r3": "https://www.sheca.com/repository/certs/rcar3.cer",
}


def plan(data, pin, baseline_data, endpoint_data):
    catalog = baseline(baseline_data)
    projection = project(data, pin)
    if not 0 < len(endpoint_data) <= MAX_BASELINE:
        raise ValueError("endpoint catalog size limit")
    endpoints = json.loads(endpoint_data, object_pairs_hook=unique_object)
    if not isinstance(endpoints, list) or not 0 < len(endpoints) <= 128:
        raise ValueError("invalid endpoint catalog")
    by_id = {}
    for endpoint in endpoints:
        listing_id = endpoint["listingId"]
        if listing_id in by_id:
            raise ValueError("duplicate endpoint listing")
        by_id[listing_id] = endpoint
    entries = {e["id"]: e for e in catalog["entries"]}
    groups = {}
    for row in projection["rows"]:
        groups.setdefault(row["publishedSHA1"], []).append(row)
    rows = []
    for listing_id, url in sorted(DIRECT.items()):
        entry = entries[listing_id]
        published = by_id[listing_id]["publishedSHA256"]
        if (entry["publishedRole"] != "ROOT" or entry["publishedStatus"] != "LISTED"
                or not re.fullmatch(r"[0-9a-f]{64}", published["fingerprint"])
                or published["scope"] not in ("TLS_ONLY_TRANSITION", "SM_ROOT_STORE")):
            raise ValueError("first-batch baseline or external fingerprint scope changed")
        candidates = groups.get(entry["publishedSHA1"], [])
        reason = None
        if not candidates:
            reason = "PUBLISHED_CLAIM_NOT_OBSERVED"
        elif len(candidates) != 1:
            reason = "AMBIGUOUS_PUBLISHED_SHA1"
        else:
            row = candidates[0]
            if (row["section"], row["label"], row["publishedValidUntil"]) != (
                "ROOT", entry["label"], entry["publishedValidUntil"]
            ):
                reason = "BASELINE_FIELDS_DIFFER"
            else:
                # Only release a fixed lead when every observed href resolves
                # to it. Unexpected/invalid links block this manual route.
                try:
                    links = row["observedHrefs"]
                    matched = bool(links) and all(
                        not any(ord(c) <= 32 or ord(c) == 127 for c in href)
                        and "\\" not in href and urljoin(SOURCE["url"], href) == url
                        for href in links
                    )
                except ValueError:
                    matched = False
                if not matched:
                    reason = "OFFICIAL_LINK_NOT_EXACT_MATCH"
        rows.append({"listingId": listing_id, "label": entry["label"],
                     "publishedSHA1": entry["publishedSHA1"],
                     "externalPublishedSHA256": published,
                     "crossSourceFingerprintReview": compare_claims(listing_id, entry["label"], published),
                     "status": reason or "MANUAL_ACQUISITION_LEAD",
                     "officialDownloadURL": url if reason is None else None,
                     "archiveRoute": "LOCAL_ORIGINAL" if reason is None else None,
                     "redistributionStatus": "NOT_REVIEWED"})
    return {"schemaVersion": "1", "status": "HUMAN_REVIEW_REQUIRED",
            "sourceId": SOURCE["id"], "observationSHA256": pin,
            "observationMode": projection["mode"], "recordedAt": projection["recordedAt"],
            "baselineSHA256": digest(baseline_data), "endpointsSHA256": digest(endpoint_data),
            "exactDuplicateRows": projection["exactDuplicateRows"],
            "manualLeadCount": sum(r["status"] == "MANUAL_ACQUISITION_LEAD" for r in rows),
            "auditNameDifferentSHA256Count": sum(r["crossSourceFingerprintReview"]["status"] == "AUDIT_NAME_MATCH_DIFFERENT_SHA256" for r in rows),
            "rows": rows, "fetchOperations": 0, "certificateIdentity": "NOT_ESTABLISHED",
            "sourceAuthentication": "NOT_ESTABLISHED", "trustStatus": "NOT_ESTABLISHED",
            "liveProfileAccepted": False}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("observation", type=Path)
    p.add_argument("--sha256", required=True)
    args = p.parse_args()
    try:
        result = plan(read_bounded(args.observation, MAX_OBSERVATION), args.sha256,
                      read_bounded(DEFAULT_BASELINE, MAX_BASELINE), read_bounded(ENDPOINTS, MAX_BASELINE))
        print(json.dumps(result, indent=2, ensure_ascii=True))
        return 0
    except (ValueError, TypeError, KeyError, OSError, RecursionError) as exc:
        print("SHECA acquisition plan: " + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
