#!/usr/bin/env python3
"""Index Sony firmware files, feature strings and ELF menu references."""

import argparse
from collections import defaultdict
import hashlib
import json
import mmap
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


DEFAULT_RULES = Path(__file__).resolve().parents[1] / "rules" / "features.json"
STRING_PATTERNS = (
    ("ascii", re.compile(rb"[ -~]{5,}"), 1),
    ("utf-16le", re.compile(rb"(?:[ -~]\x00){5,}"), 2),
)
MENU_PREFIX = "cmnViewSettingNodeRoot"
ELF_SYMBOL = re.compile(
    r"^\s*\d+:\s+([0-9a-fA-F]+)\s+(\d+)\s+(?:OBJECT|NOTYPE)\s+\S+\s+\S+\s+(\S+)\s+(\S+)"
)
ELF_RELOCATION = re.compile(r"^\s*([0-9a-fA-F]+)\s+\S+\s+(R_\S+)\s+\S+\s+(\S+)")


def load_rules(path):
    data = path.read_bytes()
    rules = json.loads(data)
    ids = [rule["id"] for rule in rules]
    if not rules or len(set(ids)) != len(ids):
        raise ValueError("Rules must contain distinct feature IDs")
    compiled = {
        rule["id"]: re.compile(rule["pattern"].encode("ascii"), re.IGNORECASE)
        for rule in rules
    }
    return rules, compiled, hashlib.sha256(data).hexdigest()


def inputs(root):
    if root.is_symlink():
        raise ValueError("The input path is a symbolic link")
    if root.is_file():
        yield root, root.name
        return
    if not root.is_dir():
        raise FileNotFoundError(root)

    def walk_error(error):
        raise error

    for directory, subdirs, names in os.walk(root, onerror=walk_error):
        subdirs.sort()
        for name in sorted(names):
            path = Path(directory) / name
            if not path.is_symlink() and path.is_file():
                yield path, path.relative_to(root).as_posix()


def readelf(path, option):
    result = subprocess.run(
        ["readelf", "--wide", option, "--", str(path.absolute())],
        stdout=subprocess.PIPE,
        check=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env={**os.environ, "LC_ALL": "C"},
    )
    return result.stdout.splitlines()


def menu_symbols(path):
    for line in readelf(path, "--dyn-syms"):
        match = ELF_SYMBOL.match(line)
        if not match:
            continue
        address, size, section, symbol = match.groups()
        if symbol.startswith(MENU_PREFIX):
            yield {
                "symbol": symbol,
                "defined": section != "UND",
                "size": int(size),
                "elf_vma": f"0x{int(address, 16):x}" if section != "UND" else None,
            }


def menu_relocations(path, symbols):
    for line in readelf(path, "--relocs"):
        match = ELF_RELOCATION.match(line)
        if not match:
            continue
        address, kind, symbol = match.groups()
        if symbol in symbols:
            yield {"symbol": symbol, "elf_vma": f"0x{int(address, 16):x}", "type": kind}


def string_hits(data, patterns, limit):
    counts = defaultdict(int)
    samples = defaultdict(list)
    for encoding, strings, stride in STRING_PATTERNS:
        for string in strings.finditer(data):
            content = string.group()[::stride]
            for feature, pattern in patterns.items():
                for match in pattern.finditer(content):
                    counts[feature] += 1
                    if len(samples[feature]) < limit:
                        left = max(0, match.start() - 60)
                        right = min(len(content), match.end() + 60)
                        samples[feature].append({
                            "file_offset": f"0x{string.start() + match.start() * stride:x}",
                            "encoding": encoding,
                            "match": match.group().decode("ascii"),
                            "context": content[left:right].decode("ascii"),
                        })
    return counts, samples


def scan(root, rules, limit):
    definitions, patterns, rules_sha256 = load_rules(rules)
    features = {rule["id"]: {**rule, "files": []} for rule in definitions}
    inventory = []
    menu_evidence = []
    for path, relative in inputs(root):
        with path.open("rb") as stream:
            size = os.fstat(stream.fileno()).st_size
            kind = "elf" if stream.read(4) == b"\x7fELF" else "data"
            stream.seek(0)
            inventory.append({
                "path": relative,
                "kind": kind,
                "size": size,
                "sha256": hashlib.file_digest(stream, "sha256").hexdigest(),
            })
            if size:
                with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
                    counts, samples = string_hits(data, patterns, limit)
            else:
                counts, samples = {}, {}

        for feature, pattern in patterns.items():
            path_match = bool(pattern.search(relative.encode("utf-8")))
            count = counts.get(feature, 0)
            if path_match or count:
                features[feature]["files"].append({
                    "path": relative,
                    "path_match": path_match,
                    "string_hits": count,
                    "samples": samples.get(feature, []),
                })

        if kind == "elf" and (path.name == "CautionConfig.so" or path.name.startswith("viewUnified")):
            symbols = sorted(menu_symbols(path), key=lambda item: item["symbol"])
            if symbols:
                names = {item["symbol"] for item in symbols}
                refs = list(menu_relocations(path, names))
                menu_evidence.append({"path": relative, "symbols": symbols, "relocations": refs})

    if not inventory:
        raise ValueError("No regular input files found")
    return {
        "schema": 1,
        "rules_sha256": rules_sha256,
        "samples_per_feature_per_file": limit,
        "inventory": inventory,
        "features": list(features.values()),
        "menu_evidence": menu_evidence,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="extracted /usr directory or a single binary")
    parser.add_argument("--rules", type=Path, default=DEFAULT_RULES)
    parser.add_argument("--samples", type=int, default=8, help="sample limit per feature and file")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.samples < 1:
        parser.error("--samples must be at least 1")
    if args.output.exists() or args.output.is_symlink():
        parser.error(f"output already exists: {args.output}")
    try:
        report = scan(args.input, args.rules, args.samples)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix=".scan-", dir=args.output.parent) as directory:
            staged = Path(directory) / "report.json"
            with staged.open("x", encoding="utf-8") as stream:
                json.dump(report, stream, ensure_ascii=False, indent=2)
                stream.write("\n")
            os.link(staged, args.output)
    except (OSError, ValueError, KeyError, TypeError, re.error, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Scan failed: {error}\n")
    print(f"Indexed {len(report['inventory'])} files in {args.output}")


if __name__ == "__main__":
    main()
