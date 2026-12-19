#!/usr/bin/env python3
"""Align Suricata's configured reload path with the node-managed rules file."""

from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path


DEFAULT_PATH = re.compile(r"(?m)^default-rule-path:[ \t]*[^\r\n]*$")
RULE_FILES = re.compile(
    r"(?m)^rule-files:[ \t]*\r?\n(?:[ \t]+[^\r\n]*(?:\r?\n|$))*"
)


def configure_rule_path(
    config_file: Path,
    rule_file: Path,
    extra_rule_files: list[Path] | None = None,
) -> bool:
    """Point YAML reloads at the managed rules file(s) used by Suricata startup.

    Returns True when the config changed. Unknown YAML layouts fail closed.
    """
    config_file = Path(config_file)
    all_rules = [Path(rule_file)] + [Path(p) for p in (extra_rule_files or [])]
    rule_file = all_rules[0]
    if config_file.is_symlink() or not config_file.is_file():
        raise ValueError("suricata_config_unavailable")
    for rf in all_rules:
        if rf.is_symlink() or not rf.is_file() or not rf.is_absolute():
            raise ValueError("managed_rule_file_unavailable")
        if any(ord(char) < 32 for char in str(rf)):
            raise ValueError("managed_rule_path_invalid")
        if rf.parent != rule_file.parent:
            raise ValueError("managed_rule_files_must_share_directory")

    try:
        original = config_file.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError("suricata_config_unreadable") from exc

    if len(DEFAULT_PATH.findall(original)) != 1 or len(RULE_FILES.findall(original)) != 1:
        raise ValueError("suricata_rule_config_layout_unrecognized")

    rule_dir = json.dumps(rule_file.parent.as_posix())
    rule_entries = "".join(f"  - {json.dumps(rf.name)}\n" for rf in all_rules)
    updated = DEFAULT_PATH.sub(lambda _match: f"default-rule-path: {rule_dir}", original)
    updated = RULE_FILES.sub(lambda _match: f"rule-files:\n{rule_entries}", updated)
    if updated == original:
        return False

    descriptor, temporary_name = tempfile.mkstemp(
        prefix=".suricata-config-", suffix=".tmp", dir=config_file.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(updated)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.chmod(config_file.stat().st_mode & 0o777)
        os.replace(temporary, config_file)
        if os.name != "nt":
            directory_fd = os.open(config_file.parent, os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
    finally:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
    return True


def main() -> None:
    import sys

    if len(sys.argv) < 3:
        raise SystemExit("usage: configure_rules.py SURICATA_CONFIG SURICATA_RULE [EXTRA_RULE ...]")
    try:
        extras = [Path(arg) for arg in sys.argv[3:]] if len(sys.argv) > 3 else None
        changed = configure_rule_path(Path(sys.argv[1]), Path(sys.argv[2]), extras)
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    print("Suricata rule reload path configured" if changed else "Suricata rule reload path already configured")


if __name__ == "__main__":
    main()
