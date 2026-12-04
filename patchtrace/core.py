"""Advisory assessment and artifact evidence primitives."""

import hashlib
import json
import re
import subprocess
import time
from pathlib import Path
from urllib.parse import urlsplit


def version(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,9}(\.[0-9]{1,9}){2}", value):
        raise ValueError("expected a numeric upstream major.minor.patch version")
    return tuple(map(int, value.split(".")))


def load_cases(directory):
    cases = {}
    required = ("id", "component", "package", "first", "last", "fixed", "advisory",
                "introduced_revision", "fix_revision", "patch", "prerequisites",
                "root_cause", "affected_behavior", "corrected_behavior", "limitations")
    for path in sorted(directory.glob("*.json")):
        case = json.loads(path.read_text())
        if not isinstance(case, dict) or any(
            not isinstance(case.get(key), str) or not case[key].strip() for key in required
        ):
            raise ValueError(f"incomplete case: {path.name}")
        identifier = case["id"]
        if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", identifier) or identifier in cases:
            raise ValueError(f"invalid or duplicate identifier: {identifier}")
        if case.get("backend") not in (None, "mbedtls"):
            raise ValueError("unsupported backend prerequisite")
        if not version(case["first"]) <= version(case["last"]) < version(case["fixed"]):
            raise ValueError(f"inconsistent version bounds: {identifier}")
        for key in ("advisory", "patch"):
            url = urlsplit(case[key])
            if url.scheme != "https" or url.netloc not in ("curl.se", "github.com"):
                raise ValueError(f"invalid reference: {identifier}")
        for key in ("introduced_revision", "fix_revision"):
            if not re.fullmatch(r"[0-9a-f]{12,40}", case[key]):
                raise ValueError(f"invalid source revision: {identifier}")
        cases[identifier] = case
    if not cases:
        raise ValueError("case directory is empty")
    return cases


def assess(case, release, backend=None):
    candidate = version(release)
    affected_range = version(case["first"]) <= candidate <= version(case["last"])
    # The records describe published releases. Versions in a gap require evidence.
    if version(case["last"]) < candidate < version(case["fixed"]):
        return "unknown"
    if not affected_range:
        return "outside_range"
    required = case.get("backend")
    if required and backend is None:
        return "unknown"
    if required and backend != required:
        return "prerequisite_absent"
    return "affected_by_advisory"


def digest(path):
    with path.open("rb") as stream:
        return "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()


def command(args, *, cwd=None, timeout=30):
    start = time.perf_counter()
    try:
        result = subprocess.run(args, cwd=cwd, capture_output=True, text=True,
                                errors="replace", timeout=timeout, check=False)
        status, stdout, stderr = result.returncode, result.stdout, result.stderr
    except subprocess.TimeoutExpired:
        status, stdout, stderr = None, "", "command timed out"
    except OSError as error:
        status, stdout, stderr = None, "", str(error)
    return {"exit_code": status, "stdout": stdout, "stderr": stderr,
            "duration_seconds": time.perf_counter() - start}


def inventory(path):
    document = json.loads(path.read_text())
    packages = {}
    for item in document["artifacts"]:
        key = (item["type"], item["name"])
        packages.setdefault(key, set()).add(item["version"])
    return packages


def compare(before, after):
    old, new = inventory(before), inventory(after)
    changes = []
    for kind, name in sorted(old.keys() | new.keys()):
        previous = sorted(old.get((kind, name), ()))
        current = sorted(new.get((kind, name), ()))
        if previous != current:
            change = "changed" if previous and current else "removed" if previous else "added"
            changes.append({"type": kind, "name": name, "change": change,
                            "before": previous, "after": current})
    return {"before_sbom_digest": digest(before), "after_sbom_digest": digest(after),
            "changes": changes}


def patch_check(repository, patch, expected_digest):
    if digest(patch) != expected_digest:
        raise ValueError("patch digest mismatch")
    head = command(["git", "rev-parse", "--verify", "HEAD"], cwd=repository)
    if head["exit_code"] != 0:
        raise ValueError("cannot resolve local repository HEAD")
    result = command(["git", "apply", "--check", "--", str(patch.resolve())], cwd=repository)
    return {"source_revision": head["stdout"].strip(), "patch_digest": expected_digest,
            "applicability": result}


def verify_container(container, expected_image):
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", expected_image):
        raise ValueError("expected an immutable Docker image ID")
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", container):
        raise ValueError("invalid container identifier")
    result = command(["docker", "container", "inspect", "--format",
                      "{{.Image}} {{.State.Running}}", container])
    verified = result["exit_code"] == 0 and result["stdout"].split() == [expected_image, "true"]
    return {"expected_image_id": expected_image, "verified": verified, "inspection": result}
