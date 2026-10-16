Mi Band 8 Python notifications
=============================

Send notifications directly to a Xiaomi Smart Band 8 over Bluetooth LE.
Includes a rooted-ADB credential extractor, support for multiple band configs,
a beginner-commented Python sender, and high-level ESP32 porting notes.
Requires Python 3.11 or newer and a BLE adapter for sending notifications.

Verified on 2026-10-17 (Asia/Taipei):
  - Rooted Sony XQ-CC72, Android 14, Mi Fitness com.xiaomi.wearable.
  - Xiaomi Smart Band 8, model miwear.watch.m66gl.
  - Key extracted from device_db, device.detail.encrypt_key.
  - Direct PC Bluetooth authentication succeeded; band HMAC verified.
  - Band acknowledged the test notification; its display was confirmed.
  - Mi Fitness was reopened after each live test.

SEND A NOTIFICATION (PowerShell)

  Set-Location C:\path\to\miband_codex
  .\.venv\Scripts\python.exe miband_notify.py "Hello from Python" --title "My alert" --pause-mi-fitness

This option temporarily force-stops Mi Fitness through ADB, sends directly over
the PC's Bluetooth adapter, disconnects, and reopens Mi Fitness in a finally
block. The ADB phone connection is required when using --pause-mi-fitness.
If interrupted forcibly or the phone disconnects, reopen Mi Fitness yourself.

For operation without ADB, disconnect the phone from the band (for example,
temporarily switch off the phone's Bluetooth), and omit --pause-mi-fitness:

  .\.venv\Scripts\python.exe miband_notify.py "Build finished" --title "Build"

Do not unpair the band in Mi Fitness or factory-reset it to disconnect: that can
invalidate the extracted key. The script never unpairs or resets the band.

The PC needs working Bluetooth LE and the band nearby. ADB alone does not
transport these Bluetooth packets. Mi Fitness can reconnect after Python exits.
Only one central device should connect to the band at a time.

CHOOSE ONE OR MORE BANDS

Pass the config file for the band you want:

  .\.venv\Scripts\python.exe miband_notify.py "Hello" --config configs\office.json

Repeat --config to send the same message to selected bands, sequentially:

  .\.venv\Scripts\python.exe miband_notify.py "Meeting starts" --title "Reminder" --config configs\office.json --config configs\home.json

For short names, edit bands.json. The default config is registered as main:

  {
    "bands": {
      "main": "band_config.json",
      "office": "configs/office.json",
      "home": "configs/home.json"
    }
  }

Add only entries for real config files you have created. Each config contains
that band's own mac and auth_key; copying one band's key does not configure a
different band. Registry paths are relative to bands.json. The registry contains
file paths, not authentication keys. Names are case-sensitive.

  .\.venv\Scripts\python.exe miband_notify.py --list-bands
  .\.venv\Scripts\python.exe miband_notify.py "Hello" --band main --pause-mi-fitness
  .\.venv\Scripts\python.exe miband_notify.py "Hello both" --band office --band home

--registry PATH selects a different registry. Explicit --config paths are
relative to the current directory. --config and --band can be combined; explicit
config files are processed first, then named bands. Selecting the same file more
than once sends once. Different selected files with the same MAC are rejected.

With no --config or --band, the original band_config.json beside the script is
still used. --check and --scan support the same selection options. Listing bands
does not connect to Bluetooth/ADB or read authentication keys.

All selected configs are validated before any device is contacted. A Bluetooth
failure on one band is reported and the remaining selected bands are attempted.
The process exits with code 1 if any band failed, 0 if all succeeded. Ctrl+C stops
the batch and reopens the current band's Mi Fitness app when possible.

Multiple phones: each config can include an optional "adb_serial" string for
its paired phone. --pause-mi-fitness uses that phone; --serial overrides it for
all selected bands. Without either, ADB must have exactly one authorized phone.
For several bands using one phone, the app is paused and reopened for each send.

CREATE ANOTHER BAND CONFIG

The standalone extract_auth.py script uses only Python's standard library and
ADB. No Bluetooth adapter or pip dependencies are needed for extraction. Enable
USB debugging, connect and authorize the phone, and allow root access for the
ADB shell in your root manager. The band must already be paired in Mi Fitness;
installing the app alone does not create a pairing key.

With one phone connected and one regular Smart Band 8 record, simply run:

  python extract_auth.py

This detects Mi Fitness (com.xiaomi.wearable) or Mi Health (com.mi.health), reads
the device database with its WAL, and builds band_config.json beside the script.
It includes name, model, mac, auth_key, key_source, auth_key_candidates, package,
and adb_serial. It does not test Bluetooth authentication or change the pairing.
The output is replaced only after the complete new config has been written.

To inspect available device records without writing a config or showing keys:

  python extract_auth.py --list

Connect another rooted phone with Mi Fitness already paired to its band, then run:

  python extract_auth.py --serial PHONE_SERIAL --out configs\office.json

If the phone database contains multiple bands of the same model, select by MAC:

  python extract_auth.py --serial PHONE_SERIAL --mac AA:BB:CC:DD:EE:FF --out configs\office.json

The extractor creates the output directory and records the selected ADB phone
serial. Then add "office": "configs/office.json" to the registry. JSON files
under configs/ are ignored by Git. Keep all band config files private.

If both supported apps are installed, --package com.xiaomi.wearable selects the
one you intend. --model selects another model shown by --list; this only creates
its config and does not establish compatibility with the Band 8 sender.

To run just the standalone extractor's offline tests:

  python -m unittest -v test_extract_auth.py

KEY AND FILES

  band_config.json     Local plaintext key, MAC, model, and device key candidates.
                       auth_key is the verified encrypt_key for this band.
                       Excluded by .gitignore; keep this file private.
  extract_auth.py      Repeatable rooted ADB extraction; Python standard library.
  miband_notify.py     Bluetooth sender: handshake, encryption, protobuf, framing.
  bands.json          Named bands mapped to their private config files.
  band_config.example.json
                       Placeholder config showing the format; not real credentials.
  esp32_porting_tips.txt
                       Arduino IDE porting guidance without implementation code.
  test_miband.py       Offline tests with synthetic keys.
  reference/          Upstream protocol sources and AGPL license.

The extractor reads only Mi Fitness's device database, including its WAL.
It requires a stable snapshot, queries device records locally, selects the
requested band model, and removes the temporary full database. It does not
print secrets or fetch Xiaomi account credentials. SQLite on Android is not
required. The raw key is in band_config.json if you need to copy it elsewhere.

RE-EXTRACT (if you pair/reset the band and the key changes)

  python extract_auth.py

ADB is found from PATH, ADB environment variable, or your Documents\adb folder.
Explicit selection if needed:

  python extract_auth.py --adb "C:\path\to\platform-tools\adb.exe" --serial PHONE_SERIAL

The default model is miwear.watch.m66gl. This is the regular Smart Band 8;
Band 8 Active/Pro and other generations have not been validated here.

OTHER COMMANDS

  .\.venv\Scripts\python.exe miband_notify.py --check --pause-mi-fitness
  .\.venv\Scripts\python.exe miband_notify.py --scan --pause-mi-fitness
  .\.venv\Scripts\python.exe -m unittest -v test_miband.py test_extract_auth.py

--check authenticates but sends no notification. --scan only checks visibility.
--title changes the heading; --app-name changes the displayed source name.
UTF-8 notification text is supported. Long payloads are fragmented; the band
may truncate displayed text. The CLI accepts up to 4096 UTF-8 bytes of body text.

FROM YOUR OWN PYTHON PROGRAM

The simplest integration is to invoke the CLI without shell interpolation:

  import subprocess
  from pathlib import Path

  project = Path(r"C:\path\to\miband_codex")
  subprocess.run([
      str(project / ".venv/Scripts/python.exe"),
      str(project / "miband_notify.py"),
      "The job finished successfully.",
      "--title", "Job status", "--band", "main", "--pause-mi-fitness",
  ], check=True)

For a persistent BLE connection, import BandProtocol and notification, connect
using bleak.BleakClient, await protocol.start(), await protocol.authenticate(key)
once, then await protocol.send(notification(title, body)) for each notification.
Call await protocol.close() in finally before disconnecting the BleakClient.
Use bytes.fromhex(config["auth_key"]) for key; do not hard-code the real key.

INSTALL ON ANOTHER COMPUTER

  python -m venv .venv
  .\.venv\Scripts\python.exe -m pip install -r requirements.txt

Copy your private band_config.json separately. Use Python 3.11 or newer. The
current environment was tested with Python 3.13, Bleak 3.0.2, cryptography 46.0.1.
Bleak supports other desktop platforms, but live validation here was on Windows.

Real band credential files are excluded from this repository. Run the extractor
to create your own config, or use band_config.example.json to see the expected
format. Its all-zero key and example address are placeholders, not working
credentials. The default registry entry works after band_config.json is created.

Git ignores JSON files except bands.json and files ending in .example.json.
Use examples only for placeholder data. Never put real auth keys into examples
or the registry, and do not force-add private configs.

TROUBLESHOOTING

Band not found: disconnect Mi Fitness, keep band nearby, check PC Bluetooth.
Authentication HMAC mismatch: re-extract after pairing/reset; --key-field token
can select the alternative saved device key on other app/firmware versions.
For this band, encrypt_key was confirmed correct by a real handshake.
Acknowledged but not visible: check the band's notification list and DND mode.
The Bluetooth acknowledgement confirms packet receipt, not screen visibility.

SOURCES AND LICENSE

Pairing and rooted extraction:
https://gadgetbridge.org/basics/pairing/huami-xiaomi-server/
Mi Band 8 protocol/support:
https://gadgetbridge.org/gadgets/wearables/xiaomi/#mi-band-8
Source used for the protocol implementation:
https://github.com/Freeyourgadget/Gadgetbridge/tree/master/app/src/main/java/nodomain/freeyourgadget/gadgetbridge/service/devices/xiaomi
Bleak API:
https://bleak.readthedocs.io/en/latest/api/client.html

The protocol implementation is adapted from Gadgetbridge, AGPL-3.0-or-later.
See NOTICE.txt and reference/LICENSE for attribution and terms.
