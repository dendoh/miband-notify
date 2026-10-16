"""Build band_config.json from Mi Fitness on an ADB-connected rooted phone.

Uses adb exec-out for binary-safe reads, includes SQLite WAL, and never prints keys.
The full database exists only in an automatically cleaned temporary directory.
Pair the band in Mi Fitness first. Requires Python 3.11+ and ADB; no pip packages.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import tempfile

PACKAGES = ("com.xiaomi.wearable", "com.mi.health")
MAC_PATTERN = r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}"


def find_adb(value=None):
    if value:
        if Path(value).is_file() or shutil.which(value):
            return str(value)
        raise RuntimeError("The --adb executable was not found.")
    candidates = [value, os.environ.get("ADB"), shutil.which("adb"),
                  str(Path.home() / "Documents/adb/adb.exe"),
                  str(Path.home() / "AppData/Local/Android/Sdk/platform-tools/adb.exe")]
    for item in candidates:
        if item and (Path(item).is_file() or shutil.which(item)):
            return str(item)
    raise RuntimeError("ADB not found. Pass --adb PATH_TO_ADB.")


class Adb:
    def __init__(self, executable=None, serial=None):
        self.command = [find_adb(executable)]
        if serial:
            self.command += ["-s", serial]
        else:
            lines = self.run("devices").decode().splitlines()[1:]
            devices = [line.split()[0] for line in lines
                       if len(line.split()) >= 2 and line.split()[1] == "device"]
            if len(devices) != 1:
                if not devices:
                    raise RuntimeError("No authorized ADB phone. Enable USB debugging, connect the phone, and accept its USB debugging prompt.")
                raise RuntimeError("Multiple ADB phones are connected; choose one with --serial (see adb devices).")
            self.command += ["-s", devices[0]]
        self.serial = self.command[-1]

    def run(self, *args, optional=False):
        result = subprocess.run(self.command + list(args), capture_output=True, timeout=40)
        if result.returncode:
            if optional:
                return None
            raise RuntimeError("ADB failed: " + result.stderr.decode(errors="replace").strip())
        return result.stdout

    def root(self, command, **kwargs):
        return self.run("exec-out", "su", "-c", command, **kwargs)


def read_device_rows(adb, package):
    if package not in PACKAGES:
        raise ValueError("Unsupported Mi Fitness package")
    if b"uid=0" not in adb.root("id"):
        raise RuntimeError("ADB su did not obtain root. Approve shell in your root manager.")
    remote = f"/data/data/{package}/databases/device_db"
    # A live database can change between reads. Require a stable DB and WAL pair.
    # Rebuild SHM locally; copying the app's shared memory file is unnecessary.
    for _ in range(3):
        before = adb.root("cat " + remote)
        wal = adb.root("cat " + remote + "-wal", optional=True)
        after = adb.root("cat " + remote)
        wal_after = adb.root("cat " + remote + "-wal", optional=True)
        if before != after or wal != wal_after:
            continue
        with tempfile.TemporaryDirectory(prefix="miband-", dir=Path(__file__).parent) as folder:
            path = Path(folder) / "device_db"
            path.write_bytes(before)
            if wal:
                Path(str(path) + "-wal").write_bytes(wal)
            connection = sqlite3.connect(path)
            try:
                connection.row_factory = sqlite3.Row
                if connection.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                    raise RuntimeError("Inconsistent SQLite snapshot; close Mi Fitness and retry.")
                return [dict(row) for row in connection.execute("SELECT model, name, detail FROM device")]
            finally:
                connection.close()
    raise RuntimeError("Mi Fitness database is changing. Close the app and retry extraction.")


def band_candidates(rows, model=None, key_field=None, mac_filter=None):
    candidates = []
    for row in rows:
        if (model and row.get("model") != model) or not row.get("detail"):
            continue
        try:
            detail = json.loads(row["detail"])
        except (TypeError, ValueError):
            continue
        if not isinstance(detail, dict):
            continue
        keys = {key: value.lower() for key, value in detail.items()
                if key in ("encrypt_key", "auth_key", "token")
                and isinstance(value, str) and re.fullmatch(r"[0-9a-fA-F]{32}", value)}
        source = key_field or next((key for key in ("encrypt_key", "auth_key", "token") if key in keys), None)
        if source not in keys:
            continue
        mac = detail.get("mac", "")
        if not isinstance(mac, str) or not re.fullmatch(MAC_PATTERN, mac):
            continue
        if mac_filter and mac.upper() != mac_filter.upper():
            continue
        name = row.get("name")
        candidates.append({"name": name.strip() if isinstance(name, str) and name.strip() else mac.upper(), "model": row["model"],
                           "mac": mac.upper(), "auth_key": keys[source],
                           "key_source": source, "auth_key_candidates": keys})
    return candidates


def select_band(rows, model, key_field, mac_filter=None):
    candidates = band_candidates(rows, model, key_field, mac_filter)
    if len(candidates) != 1:
        raise RuntimeError(f"Found {len(candidates)} keyed devices matching {model!r}; select the correct --model and/or --mac.")
    return candidates[0]


def discover_bands(adb, package="auto"):
    if package == "auto":
        installed = []
        for candidate in PACKAGES:
            # pm list packages accepts a filter; match the result exactly.
            output = adb.run("shell", "pm", "list", "packages", candidate).decode(errors="replace")
            if f"package:{candidate}" in output.splitlines():
                installed.append(candidate)
        if not installed:
            raise RuntimeError("Mi Fitness was not found. Install it and pair/sync your band first.")
    else:
        installed = [package]
    found = []
    for candidate in installed:
        rows = read_device_rows(adb, candidate)
        for config in band_candidates(rows):
            config["package"] = candidate
            config["adb_serial"] = adb.serial
            found.append(config)
    return found


def print_bands(configs):
    for config in configs:
        print(f"{config['mac']}  {config['name']}  model={config['model']}  package={config['package']}  key={config['key_source']} (hidden)")


def write_config(config, output):
    """Replace the destination only after the entire config has been written."""
    output = output.expanduser().resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".band-config-", suffix=".tmp", dir=output.parent)
    try:
        # mkstemp uses owner-only permissions on POSIX; Windows inherits its ACL.
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            json.dump(config, file, indent=2, ensure_ascii=False)
            file.write("\n")
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary, output)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return output


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adb")
    parser.add_argument("--serial")
    parser.add_argument("--package", default="auto", choices=["auto", *PACKAGES], help="Auto-detect Mi Fitness / Mi Health by default")
    parser.add_argument("--model", default="miwear.watch.m66gl")
    parser.add_argument("--mac", help="Choose a specific band if the database contains several of the same model")
    parser.add_argument("--list", action="store_true", help="List device records with usable keys, without writing any config or displaying keys")
    parser.add_argument("--key-field", choices=["encrypt_key", "auth_key", "token"])
    parser.add_argument("--out", type=Path, default=Path(__file__).with_name("band_config.json"))
    args = parser.parse_args(argv)
    if args.mac and not re.fullmatch(MAC_PATTERN, args.mac):
        parser.error("--mac must look like AA:BB:CC:DD:EE:FF")
    try:
        adb = Adb(args.adb, args.serial)
        configs = discover_bands(adb, args.package)
        if not configs:
            raise RuntimeError("No paired device with a usable key/MAC found. Pair the band in Mi Fitness, let it sync, then retry.")
        if args.list:
            print_bands(configs)
            return 0
        matches = [config for config in configs if config["model"] == args.model
                   and (not args.mac or config["mac"] == args.mac.upper())]
        if len(matches) != 1:
            print_bands(configs)
            raise RuntimeError(f"Found {len(matches)} matching bands. Choose from the list with --mac, --model, and/or --package.")
        config = matches[0]
        if args.key_field:
            if args.key_field not in config["auth_key_candidates"]:
                raise RuntimeError(f"Selected band has no '{args.key_field}' key")
            config["key_source"] = args.key_field
            config["auth_key"] = config["auth_key_candidates"][args.key_field]
        output = write_config(config, args.out)
        print(f"Saved {config['name']} ({config['mac']}) to {output}")
        print(f"16-byte authentication key from {config['key_source']}; key value hidden.")
        print("Config is ready for miband_notify.py --config PATH. Bluetooth authentication is not tested by this extractor.")
    except (RuntimeError, OSError, sqlite3.Error, ValueError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"Extraction failed: {exc}\n")
    return 0


if __name__ == "__main__":
    main()
