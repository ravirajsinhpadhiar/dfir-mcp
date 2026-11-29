"""Windows shortcut (.lnk) files, on top of LnkParse3.

A shortcut records where its target lived (path, volume serial, network share), the
target's own timestamps at the moment the shortcut was last updated, and often the
NetBIOS name of the machine it was made on. That makes LNK files a standard source
for "this file was opened from that USB stick / that share".
"""
from __future__ import annotations

import warnings
from typing import Any

import LnkParse3

from .evidence import EvidenceError, check_allowed, detect_type, evidence_block, resolve


def _iso(value: Any) -> str | None:
    if value in (None, ""):
        return None
    text = str(value).replace(" ", "T", 1)
    return None if text.startswith("1601-01-01") else text


def parse(path: str) -> dict[str, Any]:
    """Target path, target timestamps, volume, network share and origin machine of one .lnk file."""
    p = resolve(path)
    check_allowed(p)
    if detect_type(p) != "lnk":
        raise EvidenceError(f"{p.name} is not a Windows shortcut (missing LNK header)")
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        try:
            with open(p, "rb") as fh:
                data = LnkParse3.lnk_file(fh).get_json()
        except Exception as exc:
            raise EvidenceError(f"{p.name} could not be parsed as LNK: {exc}") from exc
    header = data.get("header", {})
    info = data.get("link_info", {}) or {}
    loc = info.get("location_info", {}) or {}
    extra = data.get("extra", {}) or {}
    tracker = extra.get("DISTRIBUTED_LINK_TRACKER_BLOCK", {}) or {}
    strings = data.get("data", {}) or {}
    target = info.get("local_base_path") or info.get("common_network_relative_link", {}).get("net_name")
    if target and info.get("common_path_suffix"):
        target = target.rstrip("\\") + "\\" + info["common_path_suffix"]
    return {
        "evidence": evidence_block(p, "LnkParse3"),
        "target_path": target,
        "relative_path": strings.get("relative_path"),
        "working_directory": strings.get("working_directory"),
        "arguments": strings.get("command_line_arguments"),
        "description": strings.get("description"),
        "target_times_utc": {
            "created": _iso(header.get("creation_time")),
            "modified": _iso(header.get("modified_time")),
            "accessed": _iso(header.get("accessed_time")),
        },
        "target_size": header.get("file_size"),
        "target_attributes": header.get("file_flags", []),
        "volume": {
            "drive_type": loc.get("drive_type"),
            "serial_number": loc.get("drive_serial_number"),
            "label": loc.get("volume_label") or None,
        } if loc else None,
        "network_share": info.get("common_network_relative_link") or None,
        "origin_machine": tracker.get("machine_identifier"),
        "droid": {
            "volume": tracker.get("droid_volume_identifier"),
            "file": tracker.get("droid_file_identifier"),
        } if tracker else None,
        "parser_warnings": sorted({str(w.message) for w in caught}),
        "limitations": [
            "The three target times are the target file's own times when the shortcut was last "
            "updated, not the times the shortcut was used. The shortcut file's own created and "
            "modified times (see file_info) mark first and last use more closely.",
            "A shortcut shows the target existed at that path; it does not show the target still exists.",
            "origin_machine is the NetBIOS name stored by the link tracker and can be absent or copied.",
        ],
    }
