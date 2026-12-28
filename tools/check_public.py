#!/usr/bin/env python3
"""Refuse files that must not be public. Needs only Python 3 and git.

    python3 tools/check_public.py [--deny FILE]

Reads every file git tracks or would add. A value that names a real
environment (an AWS account, a VPC, a UUID, a private host) fails, unless it is
one of the placeholders below. --deny names a file with one regular expression
per line for words that are themselves private: keep that file out of this
repository.
"""
import argparse
import pathlib
import re
import subprocess
import sys

RULES = {
    "AWS account id": r"(?<![\w.])\d{12}(?![\w.])",
    "AWS resource id": r"\b(?:vpc|subnet|sg|ami|i|eni|nat|igw|rtb|vol|eipalloc)-[0-9a-f]{8,17}\b",
    "AWS access key": r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    "GitHub token": r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})",
    "private key": r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    "UUID": r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    "email address": r"\b[\w.%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
    "private host": r"\b[\w-]+(?:\.[\w-]+)*\.(?:internal|corp|lan|intranet)\b",
    "work item id": r"\b(?!(?:LAB|JIT|SHA|UTF|ISO|RFC|AES|BSD|LICENSE)-)[A-Z]{3,}-\d+\b",
}
PLACEHOLDERS = re.compile(
    r"123456789012|0{12}"
    # The AWS Marketplace image LAB-001 is built for: public, and named by the listing.
    r"|ami-0d9627aa31fbf2889"
    r"|[a-z]+-0123456789abcdef[0-9]"
    r"|0{8}-0{4}-0{4}-0{4}-0{12}"
    r"|(?:[\w-]+\.)*example\.internal"
    r"|host\.docker\.internal"
    r"|.+@example\.(?:com|org|net)"
)
FORBIDDEN_NAMES = re.compile(
    r"(?:^|/)(?:terraform\.tfvars|\.env|.*\.tfstate.*|.*\.(?:pem|key|p12|pfx|zip))$"
)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--deny", type=pathlib.Path)
    arguments = parser.parse_args()
    rules = {name: re.compile(rule) for name, rule in RULES.items()}
    if arguments.deny:
        for line in arguments.deny.read_text().splitlines():
            if line.strip() and not line.startswith("#"):
                rules[f"private word /{line}/"] = re.compile(line, re.IGNORECASE)

    root = pathlib.Path(__file__).resolve().parent.parent
    listed = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        cwd=root, check=True, capture_output=True, text=True,
    ).stdout
    files = [name for name in listed.split("\0") if name and (root / name).is_file()]
    problems = []
    for name in files:
        if FORBIDDEN_NAMES.search(name):
            problems.append(f"{name}: this kind of file is never published")
        try:
            text = (root / name).read_text(encoding="utf-8")
        except UnicodeDecodeError:
            problems.append(f"{name}: not a text file, so it cannot be checked")
            continue
        for number, line in enumerate([name, *text.splitlines()]):
            for rule, pattern in rules.items():
                for match in pattern.finditer(line):
                    if not PLACEHOLDERS.fullmatch(match[0]):
                        problems.append(f"{name}:{number}: {rule}: {match[0]}")
    print("\n".join(problems) or f"{len(files)} files checked, nothing private found")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
