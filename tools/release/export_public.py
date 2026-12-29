#!/usr/bin/env python3
"""Export a release tree: `git archive` of a commit with the author tokens
(<AUTHOR_NAME>, <GH_OWNER>, ...) filled from an untracked file. Refuses to
finish if a token is left or a value is missing.

    python3 tools/release/export_public.py HEAD OUT_DIR [--author ~/.config/jetson-volatility/author.yaml]

The author file holds `KEY: value` lines; see author.yaml.example.
"""
import argparse
import io
import pathlib
import re
import subprocess
import sys
import tarfile

TOKEN = re.compile(rb"<(AUTHOR_[A-Z]+|AFFILIATION(?:_CITE)?|GH_OWNER)>")
DEFAULT_AUTHOR = pathlib.Path.home() / ".config/jetson-volatility/author.yaml"


def read_author(path):
    values = {}
    for line in path.read_text().splitlines():
        if line.strip() and not line.lstrip().startswith("#"):
            key, _, value = line.partition(":")
            values[key.strip()] = value.strip().strip('"')
    return values


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("commit")
    ap.add_argument("out_dir", type=pathlib.Path)
    ap.add_argument("--author", type=pathlib.Path, default=DEFAULT_AUTHOR)
    a = ap.parse_args()
    values = read_author(a.author)
    if a.out_dir.exists() and any(a.out_dir.iterdir()):
        sys.exit(f"{a.out_dir} is not empty")
    tar = subprocess.run(["git", "archive", a.commit],
                         check=True, capture_output=True).stdout
    missing = set()
    with tarfile.open(fileobj=io.BytesIO(tar)) as tf:
        for m in tf.getmembers():
            dest = a.out_dir / m.name
            if m.isdir():
                dest.mkdir(parents=True, exist_ok=True)
                continue
            data = tf.extractfile(m).read()
            def fill(match):
                key = match.group(1).decode()
                if key not in values:
                    missing.add(key)
                    return match.group(0)
                return values[key].encode()
            data = TOKEN.sub(fill, data)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            dest.chmod(m.mode)
    if missing:
        sys.exit(f"missing values in {a.author}: {', '.join(sorted(missing))}")
    print(f"exported {a.commit} to {a.out_dir}")


if __name__ == "__main__":
    main()
