"""Retention cleanup (S1): when the agreed period ends, remove content, keep the record.

The methodology keeps file hashes, settings, outcomes and costs, and removes
the objects, their variants and the model records that reproduce their
content. For one rehearsal or research run folder this removes:

* the collection's object files and the derived variant files;
* the planned copies of control programs and the files written for checks,
  the code control's original source, model-written sources and built programs;
* the model exchange texts (requests and responses, also the whole answers
  received through the API), the prepared responses
  of a simulated model, and the rule-request packages, whose descriptions are
  strings taken from file content.

The frozen rule set and the rule decisions stay: they are the detector input
whose results are reported.

Plans, manifests, catalogues, functionality and detector reports, the
attempts log (hashes only), freeze records, series, accounting and cost tables
stay. Every removed file is listed with its path, size and SHA-256 in
`retention.json`, so the plan's hashes can still be checked. Nothing is removed
before the period is over, and a dry run only lists what would go.
"""
import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys

import aegis


def _now():
    return datetime.now(timezone.utc)


def candidates(panel, run_id):
    """(published path, file) pairs that hold object content or reproduce it."""
    panel = aegis.external_path(panel)
    root = panel / "rehearsals" / run_id
    collection = panel / "rehearsal-collections" / run_id
    found = []
    for folder, pattern, prefix in ((collection / "files", "*", "collection:files/"),
                                    (root / "derived", "*.bin", "derived/"),
                                    (root / "control", "*/*.bin", "control/"),
                                    (root / "control", "code*/*.exe", "control/"),
                                    (root / "control", "code*/*.c", "control/"),
                                    (root / "model" / "exchanges", "*/*.txt", "model/exchanges/"),
                                    (root / "model" / "api", "*/*.json", "model/api/"),
                                    (root / "rules", "package-*.json", "rules/")):
        for path in sorted(folder.glob(pattern)) if folder.is_dir() else []:
            if path.is_file() and not path.is_symlink():
                found.append((prefix + path.relative_to(folder).as_posix(), path))
    # The planned control copy, and the prepared (simulated) model responses, which hold rule text.
    for name in ("plan/control-marker.bin", "plan/model-responses.json", "plan/code-original.c"):
        if (root / name).is_file() and not (root / name).is_symlink():
            found.append((name, root / name))
    return root, found


def cleanup(panel, run_id, *, retention_days, apply=False, now=None):
    """List (dry run) or remove the content of a finished run whose retention period is over."""
    if not isinstance(run_id, str) or not run_id.startswith("run-") or "/" in run_id or "\\" in run_id:
        raise ValueError("Invalid run ID")
    root, found = candidates(panel, run_id)
    if not (root / "accounting.json").is_file():
        raise ValueError("Only a finished run (with its accounting) can be cleaned up")
    plan = json.loads((root / "plan.json").read_text(encoding="utf-8"))
    if (root / "retention.json").exists():
        raise ValueError("This run's content was already removed")
    if type(retention_days) is not int or retention_days < 0:
        raise ValueError("The retention period must be a whole number of days")
    frozen = datetime.fromisoformat(plan["frozen_at_utc"])
    expires = frozen + timedelta(days=retention_days)
    moment = now or _now()
    if moment < expires:
        raise ValueError("The retention period ends on " + expires.isoformat() + "; nothing is removed before it")
    items = [{"path": name, "bytes": path.stat().st_size, "sha256": aegis.digest(path)} for name, path in found]
    record = {"schema": 1, "kind": "retention_cleanup", "run_id": run_id, "retention_days": retention_days,
              "expired_at_utc": expires.isoformat(), "removed_at_utc": moment.isoformat(), "removed": items,
              "kept": "plans, manifests, hashes, settings, reports, outcomes, attempts log, accounting and costs"}
    if not apply:
        return {**record, "dry_run": True}
    # The list is written before anything is removed, so an interrupted cleanup can be finished and checked.
    partial = root / "retention.partial.json"
    if not partial.exists():
        partial.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    record = json.loads(partial.read_text(encoding="utf-8"))
    # Only files named in the record are removed, and only while they still hold the recorded content.
    present = dict(found)
    for item in record["removed"]:
        path = present.get(item["path"])
        if path is None:
            continue  # removed by the interrupted attempt
        if aegis.digest(path) != item["sha256"]:
            raise ValueError("A file changed after its removal was recorded: " + item["path"])
        path.unlink()
    for folder in (root / "model" / "exchanges", root / "model" / "api"):
        for session in sorted(folder.glob("*")) if folder.is_dir() else []:
            if session.is_dir() and not any(session.iterdir()):
                session.rmdir()
    partial.rename(root / "retention.json")
    return record


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--panel", required=True)
    parser.add_argument("--run", required=True)
    parser.add_argument("--days", type=int, required=True)
    parser.add_argument("--apply", action="store_true", help="remove the listed content (default: dry run)")
    args = parser.parse_args(argv)
    try:
        result = cleanup(args.panel, args.run, retention_days=args.days, apply=args.apply)
    except (ValueError, OSError, KeyError) as exc:
        print("Retention cleanup failed: " + str(exc), file=sys.stderr)
        return 1
    print(json.dumps({k: v for k, v in result.items() if k != "removed"} | {"removed_files": len(result["removed"])},
                     indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
