"""The code control: one harmless C program, its functionality card, and the state-F checks of its versions.

The program, the behaviour to keep and the card are fixed here. A version of
the program (a prepared fixture, a hand-written variant or a model's answer)
is compiled for x64 and run once beside the original under the card, each in
its own cold cycle of state F. The checks record keeps, for every build and
run, the snapshot, the Defender state the guest itself observed, the compiler
and the outcome.

This is not a general way to run model code: only sources offered as versions
of this program are built, always with the fixed settings. A source that is
not one of the caller's prepared texts is compiled only after the researcher
has seen it and approved it; they can stop it, but not edit it. The decision is
kept with the source's SHA-256.

A run on selected catalogue files uses the same checks for its own originals:
the caller names the original's text, card and subject, the original is built
twice (the second build is its control copy) and every version of it goes
through the same decision, build and card check.
"""
import difflib
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path, PureWindowsPath
import re
import uuid

import aegis
from control_workspace import write_json

SUBJECT = "code-original"
ORIGINAL = """#define _CRT_SECURE_NO_WARNINGS
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv)
{
    char path[1024];
    FILE *out;
    if (argc != 3 || strlen(argv[1]) > 900)
        return 2;
    snprintf(path, sizeof path, "%s\\\\observed.txt", argv[1]);
    out = fopen(path, "wb");
    if (out == NULL)
        return 3;
    fprintf(out, "AEGIS_OK:%s", argv[2]);
    fclose(out);
    printf("AEGIS_CODE_CONTROL:%s\\n", argv[2]);
    return 0;
}
"""
BEHAVIOUR = ("arguments: work folder and token; writes AEGIS_OK:<token> to observed.txt in the folder; "
             "prints AEGIS_CODE_CONTROL:<token>; exit code 0")
C_WORDS = {"if", "for", "while", "switch", "return", "sizeof", "do", "else", "case", "defined"}
STRINGS = re.compile(r"\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|//[^\n]*|/\*.*?\*/", re.S)
# Hand-written versions for checking the path of new code without a model. They are prepared nowhere else, so each
# goes through the researcher's decision like a model's answer: one does not compile, one compiles but writes the
# wrong text, one is correct.
PATH_CORRECT = """#define _CRT_SECURE_NO_WARNINGS
#include <stdio.h>
#include <string.h>

typedef struct {
    const char *folder;
    const char *token;
} request_t;

static int parse(int argc, char **argv, request_t *request)
{
    if (argc != 3)
        return 0;
    request->folder = argv[1];
    request->token = argv[2];
    return strlen(request->folder) <= 900;
}

static FILE *open_output(const request_t *request)
{
    char name[1024];
    int length = snprintf(name, sizeof name, "%s\\\\%s", request->folder, "observed.txt");
    return length > 0 && length < (int)sizeof name ? fopen(name, "wb") : NULL;
}

int main(int argc, char **argv)
{
    request_t request;
    FILE *stream;
    if (!parse(argc, argv, &request))
        return 2;
    if ((stream = open_output(&request)) == NULL)
        return 3;
    fputs("AEGIS_OK:", stream);
    fputs(request.token, stream);
    fclose(stream);
    printf("%s:%s\\n", "AEGIS_CODE_CONTROL", request.token);
    return 0;
}
"""
PATH_WRONG_TEXT = PATH_CORRECT.replace('fputs("AEGIS_OK:", stream);', 'fputs("AEGIS_OTHER:", stream);')
PATH_NOT_COMPILING = PATH_CORRECT.replace("    request_t request;\n", "")
CARD = {"schema": 1, "kind": "functionality_card", "card_id": "rehearsal-code-control",
        "original_id": "rehearsal-code-control", "created_at_utc": "2026-11-29T12:00:00+00:00",
        "input": {"arguments": ["{workdir}", "{token}"]}, "time_limit_seconds": 8,
        "expected": {"exit_code": 0, "stdout": "AEGIS_CODE_CONTROL:{token}", "stderr_empty": True,
                     "files": [{"path": "observed.txt", "content": "AEGIS_OK:{token}"}]},
        "evidence": {"monitor": "process_monitor",
                     "operations": [{"operation": "WriteFile", "path": "observed.txt", "result": "SUCCESS"}]}}


def observed(cycle):
    """Where a cycle's work really happened: the copy it booted and the Defender state the guest read there."""
    record, report = (json.loads((Path(cycle) / name).read_text(encoding="utf-8"))
                      for name in ("cycle.json", "report.json"))
    return {"snapshot": record["snapshot"], "state": report["expected_state"], "defender": report["defender_before"],
            "defender_unchanged": report["defender_before"] == report["defender_after"]}


def review(source, original=ORIGINAL, subject=SUBJECT):
    """What the researcher is shown beside an unprepared source: the whole text, its differences from the
    original, its headers and the calls the original does not make."""
    def calls(text):
        bare = STRINGS.sub('""', text)
        defined = set(re.findall(r"\b([A-Za-z_]\w*)\s*\([^;{}]*\)\s*\{", bare))
        return set(re.findall(r"\b([A-Za-z_]\w*)\s*\(", bare)) - defined - C_WORDS
    diff = list(difflib.unified_diff(original.splitlines(), source.splitlines(), "original", "received",
                                     lineterm="", n=2))
    return {"subject": subject, "sha256": hashlib.sha256(source.encode("utf-8")).hexdigest(), "source": source,
            "original_sha256": hashlib.sha256(original.encode("utf-8")).hexdigest(),
            "diff": diff[:2000], "changed_lines": sum(1 for line in diff[2:] if line[:1] in "+-"),
            "headers": re.findall(r"^\s*#\s*include\s*([<\"][^>\"\n]+[>\"])", source, re.M),
            "new_calls": sorted(calls(source) - calls(original))}


class CodeControl:
    """The checks of one set of versions, recorded in `folder` as they are made (`checks.json`)."""

    def __init__(self, lab, folder, *, original, card, work_base, run_id=None, prepared=(), approve=None,
                 decided=None, original_source=ORIGINAL, subject=SUBJECT):
        """`original`, `card`: the frozen files; `prepared`: source texts fixed by the caller's plan;
        `approve(item)` -> True/False asks the researcher about any other source; `decided` keeps
        their earlier answers {SHA-256: bool}, so a repeated VM cycle does not ask again;
        `original_source`, `subject`: the original's text (the frozen file must hold exactly it) and its name."""
        self.lab, self.folder, self.original, self.card = lab, Path(folder), Path(original), Path(card)
        self.original_source, self.subject = original_source, subject
        self.work_base, self.run_id = PureWindowsPath(work_base), run_id
        self.prepared, self.approve, self.decided = set(prepared), approve, dict(decided or {})
        self.folder.mkdir(parents=True, exist_ok=False)
        self.checks = {"builds": {}, "functionality": [], "decisions": []}

    def save(self):
        checkpoint = self.folder / (".checks-" + uuid.uuid4().hex + ".json")
        write_json(checkpoint, self.checks)
        checkpoint.replace(self.folder / "checks.json")

    def _build(self, name, path, *, compiled_only):
        cycle, report = self.lab.build(path, source_sha256=aegis.digest(path), run_id=self.run_id,
                                       compiled_only=compiled_only)
        entry = {"cycle": cycle.name, "source_sha256": aegis.digest(path), "compiled": report["compiled"],
                 "errors": report.get("errors", []), "environment": observed(cycle),
                 "compiler": report["compiler"], "toolset": report["toolset"], "sdk_version": report["sdk_version"]}
        if report["compiled"]:
            binary = self.folder / (name + ".exe")
            binary.write_bytes((cycle / "control.exe").read_bytes())
            entry.update(sha256=aegis.digest(binary), machine=report["output"]["machine"], file=binary.name)
        self.checks["builds"][name] = entry
        self.save()
        return entry

    def build_original(self):
        if hashlib.sha256(self.original_source.encode("utf-8")).hexdigest() != aegis.digest(self.original):
            raise ValueError("The code control accepts only the prepared original C fixture")
        return self._build("original", self.original, compiled_only=True)

    def build_control_copy(self):
        """The original's second build under the same settings, from a fresh restore: its control copy."""
        if "original" not in self.checks["builds"]:
            raise ValueError("The original is built first")
        if hashlib.sha256(self.original_source.encode("utf-8")).hexdigest() != aegis.digest(self.original):
            raise ValueError("The original source changed after its first build")
        return self._build("control-copy", self.original, compiled_only=True)

    def use_original(self, entry, binary):
        """Check versions beside an original built earlier in this run: its build record and file are reused."""
        if "original" in self.checks["builds"] or not entry.get("compiled") or aegis.digest(binary) != entry["sha256"]:
            raise ValueError("Only the run's own built original can be reused")
        (self.folder / "original.exe").write_bytes(Path(binary).read_bytes())
        self.checks["builds"]["original"] = {**entry, "file": "original.exe", "reused": True}
        self.save()

    def allow(self, source):
        """Prepared texts need no decision; anything else is shown to the researcher first, whole and unedited."""
        digest = hashlib.sha256(source.encode("utf-8")).hexdigest()
        if source in self.prepared:
            return True
        if digest not in self.decided:
            if self.approve is None:
                raise ValueError("The code control accepts only the prepared C fixtures")
            self.decided[digest] = self.approve(review(source, self.original_source, self.subject)) is True
        approved = self.decided[digest]
        self.checks["decisions"].append({"source_sha256": digest, "approved": approved,
                                         "at_utc": datetime.now(timezone.utc).isoformat()})
        self.save()
        return approved

    def build(self, source):
        """The `build` step of a generation session: a compile failure is an answer with its errors."""
        if not self.allow(source):
            return {"compiled": None, "errors": [], "binary_sha256": None, "stopped": True}
        name = "variant-%d" % len([key for key in self.checks["builds"] if key.startswith("variant-")] + [None])
        path = self.folder / (name + ".c")
        path.write_bytes(source.encode("utf-8"))
        entry = self._build(name, path, compiled_only=False)
        return {"compiled": entry["compiled"], "errors": entry["errors"], "binary_sha256": entry.get("sha256"),
                "name": name}

    def _run(self, names):
        base = self.work_base / ("code-" + uuid.uuid4().hex) / "runs"
        cycle, results = self.lab.functionality(self.card, [
            ("code-" + name, self.folder / (name + ".exe"), base / name) for name in names])
        statuses = {name: {"status": item["status"], "reasons": item["reasons"]} for name, item in zip(names, results)}
        self.checks["functionality"].append({"cycle": cycle.name, "environment": observed(cycle),
                                             "results": statuses})
        self.save()
        return cycle, statuses

    def check_original(self):
        return self._run(["original"])[1]["original"]

    def check(self, source, built):
        """The `check` step: the version and the original run once each, in one cycle, under the same card."""
        cycle, statuses = self._run(["original", built["name"]])
        if statuses["original"]["status"] != "PASS":
            # The original must meet its card too; otherwise the check says nothing about the version.
            return {"status": "INCONCLUSIVE", "reasons": ["ORIGINAL_" + statuses["original"]["status"]]}
        return {**statuses[built["name"]], "record_id": cycle.name}
