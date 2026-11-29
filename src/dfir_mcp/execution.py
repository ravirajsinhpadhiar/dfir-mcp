"""Program-execution and USB evidence from registry hives, on top of regipy plugins.

Each artifact means something different, so every row says which artifact it came
from and what its timestamp actually records. Those meanings are the most common
source of wrong conclusions in Windows forensics, so they travel with the data.
"""
from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from regipy.plugins.amcache.amcache import AmCachePlugin
from regipy.plugins.ntuser.user_assist import UserAssistPlugin
from regipy.plugins.system.bam import BAMPlugin
from regipy.plugins.system.shimcache import ShimCachePlugin
from regipy.plugins.system.usbstor import USBSTORPlugin

from .evidence import EvidenceError, evidence_block
from .registry import _open

# What the timestamp on each artifact means. Sources: SANS FOR500 "Windows Forensic
# Analysis" poster (program execution section) and the regipy plugin documentation.
MEANING = {
    "UserAssist": "last time the user launched the program through Explorer",
    "BAM": "last time the program ran (Windows 10 1709 and later)",
    "ShimCache": "last-modified time of the file itself, NOT the time it ran",
    "Amcache": "last-written time of the Amcache entry, usually near first execution or installation",
}

LIMITS = {
    "UserAssist": [
        "Records only programs started through the Explorer shell (Start menu, desktop, Explorer); "
        "programs started from a command line or by another process are not recorded.",
        "Run counts can be reset and are not a reliable total.",
    ],
    "BAM": [
        "BAM keeps entries for roughly a week and is cleared on some updates; absence proves nothing.",
        "Present only on Windows 10 1709 and later.",
    ],
    "ShimCache": [
        "ShimCache (AppCompatCache) shows that Windows saw the file. On Windows 10 and later it "
        "does not prove the file was executed, and the time is the file's modification time.",
        "ShimCache is written to the hive at shutdown, so a live or crashed system may lack recent entries.",
    ],
    "Amcache": [
        "Amcache records files Windows inventoried; an entry suggests, but does not by itself prove, execution.",
        "The SHA-1 covers only the first 31.4 MB of the file.",
    ],
}

PLUGINS = {
    "ntuser": [("UserAssist", UserAssistPlugin)],
    "system": [("BAM", BAMPlugin), ("ShimCache", ShimCachePlugin)],
    "amcache": [("Amcache", AmCachePlugin)],
}


def _run(plugin_cls: Any, hive: Any) -> list[dict[str, Any]]:
    plugin = plugin_cls(hive, as_json=True)
    try:
        plugin.run()
    except Exception as exc:  # a plugin failing on one hive must not hide the others
        return [{"_error": f"{plugin_cls.__name__}: {exc}"}]
    entries = plugin.entries
    if isinstance(entries, dict):
        entries = [{"key": k, **v} if isinstance(v, dict) else {"key": k, "value": v}
                   for k, v in entries.items()]
    return list(entries or [])


def _normalise(artifact: str, e: dict[str, Any]) -> dict[str, Any] | None:
    if artifact == "UserAssist":
        return {"path": e.get("name"), "time_utc": e.get("timestamp"),
                "details": {"run_count": e.get("run_counter"), "focus_count": e.get("focus_count"),
                            "focus_time_ms": e.get("total_focus_time_ms")}}
    if artifact == "BAM":
        return {"path": e.get("executable") or e.get("key"), "time_utc": e.get("timestamp"),
                "details": {"sid": e.get("sid")}}
    if artifact == "ShimCache":
        return {"path": e.get("path"), "time_utc": e.get("last_mod_date"),
                "details": {"exec_flag": e.get("exec_flag")}}
    if artifact == "Amcache":
        path = e.get("full_path") or e.get("file_path") or e.get("lower_case_long_path")
        if not path:
            return None  # program-level records without a file path
        return {"path": path, "time_utc": e.get("timestamp"),
                "details": {k: e[k] for k in ("sha1", "product_name", "company_name", "file_size") if e.get(k)}}
    return None


def _rows(path: str) -> tuple[Any, str, list[dict[str, Any]], list[str], list[str]]:
    p, hive = _open(path)
    hive_type = (hive.hive_type or "").lower()
    if hive_type not in PLUGINS:
        raise EvidenceError(
            f"{p.name} is a '{hive_type or 'unknown'}' hive; execution evidence needs "
            "NTUSER.DAT, SYSTEM or Amcache.hve"
        )
    rows, used, errors, seen = [], [], [], set()
    for artifact, cls in PLUGINS[hive_type]:
        used.append(artifact)
        for e in _run(cls, hive):
            if "_error" in e:
                errors.append(e["_error"])
                continue
            n = _normalise(artifact, e)
            if not (n and n["path"]):
                continue
            # regipy can report one entry under several parent keys; keep it once
            sig = (artifact, n["path"], n["time_utc"], repr(sorted(n["details"].items())))
            if sig in seen:
                continue
            seen.add(sig)
            rows.append({"artifact": artifact, **n})
    return p, hive_type, rows, used, errors


def execution(path: str, contains: str | None = None, limit: int = 100, offset: int = 0) -> dict[str, Any]:
    """Program-execution evidence from one hive: UserAssist (NTUSER.DAT), BAM and
    ShimCache (SYSTEM) or Amcache (Amcache.hve), filtered by text in the path."""
    p, hive_type, rows, used, errors = _rows(path)
    if contains:
        needle = contains.lower()
        rows = [r for r in rows if needle in str(r["path"]).lower()]
    rows.sort(key=lambda r: r["time_utc"] or "", reverse=True)
    limitations = [line for a in used for line in LIMITS[a]]
    limitations.append("Transaction logs (.LOG1/.LOG2) are not replayed.")
    return {
        "evidence": evidence_block(p, "regipy plugins: " + ", ".join(used)),
        "hive_type": hive_type,
        "artifacts": {a: MEANING[a] for a in used},
        "total": len(rows),
        "returned": len(rows[offset:offset + limit]),
        "entries": rows[offset:offset + limit],
        "plugin_errors": errors,
        "limitations": limitations,
    }


def usb_devices(path: str) -> dict[str, Any]:
    """USB mass-storage devices recorded in a SYSTEM hive (USBSTOR)."""
    p, hive = _open(path)
    if (hive.hive_type or "").lower() != "system":
        raise EvidenceError(f"{p.name} is not a SYSTEM hive; USB history lives in SYSTEM")
    devices = []
    for e in _run(USBSTORPlugin, hive):
        if "_error" in e:
            raise EvidenceError(e["_error"])
        devices.append({
            "vendor": e.get("manufacturer"), "product": e.get("title"), "revision": e.get("version"),
            "serial": e.get("serial_number"), "friendly_name": e.get("device_name"),
            "first_installed_utc": e.get("first_installed"), "last_connected_utc": e.get("last_connected"),
            "last_removed_utc": e.get("last_removed"), "key_last_written_utc": e.get("last_write"),
            "key": e.get("key_path"),
        })
    return {
        "evidence": evidence_block(p, "regipy USBSTOR plugin"),
        "devices": devices,
        "limitations": [
            "Covers USB mass-storage devices only (USBSTOR); phones in MTP mode and other device "
            "classes are not listed.",
            "Windows appends an instance number such as '&0' to every serial. When the second "
            "character of the serial is '&', the device reported no serial and Windows generated "
            "one, which is not unique across machines.",
            "To tie a device to a user, combine this with MountPoints2 in that user's NTUSER.DAT.",
            "Transaction logs (.LOG1/.LOG2) are not replayed.",
        ],
    }


def timeline_rows(path: str) -> Iterator[dict[str, Any]]:
    """Timeline rows for artifacts whose time marks activity. ShimCache is left out
    because its time is a file modification time, not an execution time."""
    p, _, rows, _, _ = _rows(path)
    for r in rows:
        if r["artifact"] == "ShimCache" or not r["time_utc"]:
            continue
        yield {"time": r["time_utc"], "source": p.name, "type": f"registry:{r['artifact'].lower()}",
               "summary": str(r["path"]), "ref": MEANING[r["artifact"]]}
