#!/usr/bin/env python3
"""Clean-room line-overlap verification against an external reference repository.

Hashes every whitespace-normalized line of length >= MIN_LEN in the reference
repository and fails if any file under src/, tests/, or docs/ shares a hash
outside the explicitly documented trivial-boilerplate allowlist.

No reference source text is stored or emitted by this script.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REFERENCE_REPO_URL = "https://github.com/oefgassem/sap-mcp-config-agent.git"
MIN_LINE_LEN = 40
SCAN_DIRS = ("src", "tests", "docs")
SKIP_DIR_NAMES = {".git", "__pycache__", ".pytest_cache", ".ruff_cache", ".venv", "venv", "node_modules"}
TEXT_SUFFIXES = {
    ".py", ".ps1", ".psm1", ".psd1", ".md", ".txt", ".toml", ".yml", ".yaml",
    ".json", ".sh", ".cfg", ".ini", ".xml", ".csv",
}

# Explicit allowlist of trivial Python stdlib / packaging boilerplate (>=40 chars).
# Keep this list minimal; every entry must be justified in the PR description.
BOILERPLATE_ALLOWLIST: dict[str, str] = {
    "from dataclasses import dataclass, field": "Standard library dataclass import",
    "def main(argv: list[str] | None = None) -> int:": "Standard Python CLI main signature",
}


def normalize_line(line: str) -> str:
    return re.sub(r"\s+", " ", line.strip())


def line_hash(normalized: str) -> str:
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def iter_text_files(root: Path) -> list[Path]:
    files: list[Path] = []
    if not root.exists():
        return files
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIR_NAMES for part in path.parts):
            continue
        if not path.is_file():
            continue
        if path.suffix.lower() in TEXT_SUFFIXES or path.name in {"LICENSE", "Makefile", "Dockerfile"}:
            files.append(path)
    return files


def collect_reference_hashes(ref_dir: Path) -> set[str]:
    hashes: set[str] = set()
    for path in iter_text_files(ref_dir):
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for raw in text.splitlines():
            norm = normalize_line(raw)
            if len(norm) >= MIN_LINE_LEN:
                hashes.add(line_hash(norm))
    return hashes


def scan_repo(repo_root: Path, ref_hashes: set[str]) -> tuple[list[tuple[str, int, str]], list[tuple[str, int, str]]]:
    allowed_hashes = {line_hash(normalize_line(k)): v for k, v in BOILERPLATE_ALLOWLIST.items()}
    violations: list[tuple[str, int, str]] = []
    allowed_hits: list[tuple[str, int, str]] = []

    for subdir in SCAN_DIRS:
        for path in iter_text_files(repo_root / subdir):
            rel = path.relative_to(repo_root).as_posix()
            text = path.read_text(encoding="utf-8", errors="ignore")
            for lineno, raw in enumerate(text.splitlines(), start=1):
                norm = normalize_line(raw)
                if len(norm) < MIN_LINE_LEN:
                    continue
                digest = line_hash(norm)
                if digest in ref_hashes:
                    if digest in allowed_hashes:
                        allowed_hits.append((rel, lineno, norm))
                    else:
                        violations.append((rel, lineno, norm))
    return violations, allowed_hits


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify zero non-boilerplate line overlap with reference repo.")
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--ref-dir", type=Path, default=None, help="Existing local checkout of reference repo")
    parser.add_argument("--clone-ref", action="store_true", help="Shallow-clone reference repo into a temp dir")
    parser.add_argument("--ref-url", default=REFERENCE_REPO_URL)
    args = parser.parse_args(argv)

    if args.ref_dir is not None:
        ref_hashes = collect_reference_hashes(args.ref_dir)
    elif args.clone_ref:
        with tempfile.TemporaryDirectory(prefix="clean-room-ref-") as tmp:
            dest = Path(tmp) / "ref"
            subprocess.run(
                ["git", "clone", "--depth", "1", "--quiet", args.ref_url, str(dest)],
                check=True,
            )
            ref_hashes = collect_reference_hashes(dest)
    else:
        print("Error: pass either --ref-dir <path> or --clone-ref", file=sys.stderr)
        return 2

    violations, allowed_hits = scan_repo(args.repo_root, ref_hashes)

    by_file: dict[str, int] = {}
    for rel, _, _ in violations:
        by_file[rel] = by_file.get(rel, 0) + 1

    print(f"Clean-room check: scanned {', '.join(SCAN_DIRS)} (min_len={MIN_LINE_LEN}, ref_hashes={len(ref_hashes)})")
    print(f"Violations: {len(violations)} | Allowed boilerplate hits: {len(allowed_hits)}")

    if by_file:
        print("\nViolations by file:")
        for rel, count in sorted(by_file.items(), key=lambda kv: (-kv[1], kv[0])):
            print(f"  {rel}: {count}")
        print("\nMatching lines in this repository:")
        for rel, lineno, norm in violations:
            print(f"  {rel}:{lineno}: {norm}")

    if allowed_hits:
        print("\nAllowed boilerplate hits:")
        for rel, lineno, norm in allowed_hits:
            reason = BOILERPLATE_ALLOWLIST.get(norm, "allowlisted")
            print(f"  {rel}:{lineno}: {norm}  [{reason}]")

    if violations:
        print("\nFAILED: non-boilerplate lines match reference repository.", file=sys.stderr)
        return 1

    print("\nPASSED: 0 non-boilerplate shared lines.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
