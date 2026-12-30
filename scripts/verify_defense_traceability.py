#!/usr/bin/env python3
"""Verify OCUDU Defense Requirements Traceability Matrix (RTM).

Checks that every DEF-*-### requirement in docs/defense/REQUIREMENTS_TRACEABILITY.md:
  1. Maps to existing production source files in the repository.
  2. Maps to an existing feature documentation file under docs/defense/.
  3. Maps to existing GoogleTest source files containing the exact referenced TEST/TEST_F cases.
  4. All reference configs in configs/defense/ exist and are LF-only.
"""

from __future__ import annotations

import argparse
import pathlib
import re
import sys

REQ_ROW_RE = re.compile(r"^\|\s*`(DEF-[A-Z]+-\d{3})`\s*\|")
BACKTICK_RE = re.compile(r"`([^`]+)`")
TEST_FILE_RE = re.compile(r"\(`([^`]+\.cpp)`:\s*([^)]+)\)")


def check_rtm(repo_root: pathlib.Path) -> int:
    rtm_path = repo_root / "docs" / "defense" / "REQUIREMENTS_TRACEABILITY.md"
    if not rtm_path.is_file():
        print(f"ERROR: Missing RTM file: {rtm_path}", file=sys.stderr)
        return 1

    errors: list[str] = []
    req_ids: list[str] = []
    verified_tests = 0
    verified_sources = 0

    for line_no, raw_line in enumerate(rtm_path.read_text(encoding="utf-8").splitlines(), start=1):
        m = REQ_ROW_RE.match(raw_line)
        if not m:
            continue
        req_id = m.group(1)
        req_ids.append(req_id)
        cols = [c.strip() for c in raw_line.strip().strip("|").split("|")]
        if len(cols) < 7:
            errors.append(f"{req_id} (line {line_no}): expected >= 7 markdown columns, got {len(cols)}")
            continue

        src_col, test_col, doc_col, status_col = cols[3], cols[4], cols[5], cols[6]

        # 1. Verify status
        if status_col != "VERIFIED":
            errors.append(f"{req_id}: status is '{status_col}', expected 'VERIFIED'")

        # 2. Verify every referenced source file exists
        src_files = BACKTICK_RE.findall(src_col)
        if not src_files:
            errors.append(f"{req_id}: no source files listed")
        for sf in src_files:
            if not (repo_root / sf).is_file():
                errors.append(f"{req_id}: missing source file '{sf}'")
            else:
                verified_sources += 1

        # 3. Verify feature doc exists
        doc_files = BACKTICK_RE.findall(doc_col)
        if not doc_files:
            errors.append(f"{req_id}: no documentation file listed")
        for df in doc_files:
            if not (repo_root / df).is_file():
                errors.append(f"{req_id}: missing doc file '{df}'")

        # 4. Verify every referenced test file & test case name exists in GoogleTest source
        test_entries = TEST_FILE_RE.findall(test_col)
        if not test_entries:
            errors.append(f"{req_id}: no test file/case pairs listed in '{test_col}'")
        for tf_rel, cases_blob in test_entries:
            tf = repo_root / tf_rel
            if not tf.is_file():
                errors.append(f"{req_id}: missing test file '{tf_rel}'")
                continue
            tf_text = tf.read_text(encoding="utf-8")
            case_names = BACKTICK_RE.findall(cases_blob)
            if not case_names:
                errors.append(f"{req_id}: no test case names listed for '{tf_rel}'")
            for case_name in case_names:
                if case_name not in tf_text:
                    errors.append(f"{req_id}: test case '{case_name}' not found in '{tf_rel}'")
                else:
                    verified_tests += 1

    # 5. Verify reference configs exist and use LF line endings
    cfg_dir = repo_root / "configs" / "defense"
    cfg_files = sorted(cfg_dir.glob("*.yml")) if cfg_dir.is_dir() else []
    if len(cfg_files) < 3:
        errors.append(f"Expected >= 3 defense reference YAML configs in {cfg_dir}, found {len(cfg_files)}")
    for cf in cfg_files:
        if b"\r\n" in cf.read_bytes():
            errors.append(f"CRLF detected in reference config '{cf.relative_to(repo_root)}'")

    # 6. Verify all docs/defense/*.md use LF line endings
    for md in sorted((repo_root / "docs" / "defense").glob("*.md")):
        if b"\r\n" in md.read_bytes():
            errors.append(f"CRLF detected in doc '{md.relative_to(repo_root)}'")

    if errors:
        print(f"TRACEABILITY CHECK FAILED ({len(errors)} error(s)):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"TRACEABILITY CHECK PASSED: {len(req_ids)} defense requirements, "
        f"{verified_sources} source file links, {verified_tests} GoogleTest case links, "
        f"{len(cfg_files)} reference configs verified (all LF-clean)."
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify OCUDU Defense Requirements Traceability Matrix.")
    parser.add_argument("--check", action="store_true", help="Run full verification checks.")
    args = parser.parse_args()
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    return check_rtm(repo_root)


if __name__ == "__main__":
    sys.exit(main())
