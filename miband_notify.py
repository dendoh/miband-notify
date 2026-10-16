"""Send a text notification directly to a Xiaomi Smart Band 8 over Bluetooth LE.

Protocol adaptation from Gadgetbridge (AGPL-3.0-or-later); see NOTICE.txt.
ADB is needed only for extraction or the optional temporary Mi Fitness pause.
"""
# BEGINNER'S GUIDE TO THIS FILE
#
# The overall path is:
#   command-line arguments -> choose config files -> connect to one band
#   -> prove that we know its saved key -> encode/encrypt a message -> send it.
# The PC's Bluetooth adapter sends the message. ADB is used only if you ask
# this script to pause the phone's Mi Fitness app during the connection.
#
# Python executes this file from top to bottom, but a function's body does not
# run when Python encounters its "def" statement. That statement defines the
# function for later use. The bottom of this file calls main(), which starts
# the actual work. You can read main(), process_targets(), and run() first
# to understand the big picture, then return to the lower-level helpers.
#
# A few types you will see often:
#   str: text, such as a title or a MAC address written as "AA:BB:...".
#   bytes: raw byte values sent over Bluetooth; b"..." creates a bytes literal.
#   dict: named values, such as config["mac"], or numbered protobuf fields.
#   list/tuple: ordered values; tuples also group a few related values together.
#   Path: an object for working with filesystem paths without joining strings.
#
# "async def" defines a coroutine. "await" waits for an operation while letting
# other scheduled coroutines run. This allows replies to be received while a
# send operation is waiting. It does not make the whole program multithreaded.
#
# These imports are from Python's standard library. argparse handles the CLI;
# asyncio coordinates waiting; contextlib helps guarantee cleanup; the other
# modules handle files, text, timestamps, hashing, and binary values.
import argparse
import asyncio
from contextlib import contextmanager, suppress
from datetime import datetime
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import struct
import sys
import time

# These two packages must be installed separately (see requirements.txt).
# BleakScanner discovers nearby Bluetooth Low Energy (BLE) devices.
# BleakClient connects to a device and exchanges bytes with it.
from bleak import BleakClient, BleakScanner
# AESCCM encrypts data and checks that received encrypted data is authentic.
from cryptography.hazmat.primitives.ciphers.aead import AESCCM

# Reuse our project's ADB helper; importing it does not run the extractor.
from extract_auth import Adb

# BLE devices expose "characteristics": individually addressed data endpoints.
# These UUID strings identify Xiaomi's command endpoints, not a specific band.
# READ receives band messages; WRITE sends commands and receives their ACKs.
# Both can carry Bluetooth notifications (incoming data events). Those events
# are different from the text notifications displayed on the band's screen.
READ = "00000051-0000-1000-8000-00805f9b34fb"
WRITE = "00000052-0000-1000-8000-00805f9b34fb"
# __file__ is this script's path. with_name() chooses a file beside the script,
# so these defaults still work when you launch Python from another directory.
DEFAULT_CONFIG = Path(__file__).with_name("band_config.json")
DEFAULT_REGISTRY = Path(__file__).with_name("bands.json")


def read_registry(path):
    """Registry paths are relative to the registry file, not the working directory."""
    # A registry looks like {"bands": {"main": "band_config.json"}}.
    # read_text() reads a file as text; json.loads() turns JSON into Python data.
    # utf-8-sig also accepts files with a UTF-8 byte-order mark from an editor.
    registry = json.loads(path.read_text(encoding="utf-8-sig"))
    # isinstance() checks a value's type. dict.get() returns None when a key is
    # absent, which lets us validate a file before using its contents.
    if not isinstance(registry, dict) or not isinstance(registry.get("bands"), dict):
        raise ValueError("Band registry must contain a 'bands' object mapping names to config paths")
    result = {}
    for name, filename in registry["bands"].items():
        # .items() supplies each dictionary key/value pair. A fullmatch regular
        # expression checks the entire band name, not just part of the name.
        if not re.fullmatch(r"[A-Za-z0-9_-]+", name):
            raise ValueError("Band names may contain only letters, digits, underscores and hyphens")
        if not isinstance(filename, str) or not filename.strip():
            raise ValueError(f"Band '{name}' must map to a config file path")
        config_path = Path(filename).expanduser()
        # expanduser() handles a leading ~ (the user's home directory).
        # The / operator on Path objects joins paths; it is not division here.
        if not config_path.is_absolute():
            config_path = path.parent / config_path
        result[name] = config_path.resolve()
    # Return a dictionary of aliases mapped to absolute config paths.
    return result


# Convert a saved hexadecimal key into the 16 raw bytes required by AES.
# The optional key_field selects an alternative extracted key by its name.
def get_auth_key(config, key_field=None):
    if key_field:
        candidates = config.get("auth_key_candidates")
        if not isinstance(candidates, dict) or key_field not in candidates:
            raise ValueError(f"Config has no authentication key candidate '{key_field}'")
        value = candidates[key_field]
    else:
        value = config.get("auth_key")
    # Each pair of hexadecimal digits represents one byte: 32 digits = 16 bytes.
    # The optional 0x prefix is accepted. Error messages never include the key.
    if not isinstance(value, str) or not re.fullmatch(r"(?:0[xX])?[0-9a-fA-F]{32}", value):
        raise ValueError("Config authentication key must be 32 hex digits (16 bytes)")
    return bytes.fromhex(value[-32:])


# Each returned target is (display label, absolute config path, config dict).
# Validate the complete batch here, before any ADB or Bluetooth work starts.
def load_targets(config_paths=None, band_names=None, registry_path=DEFAULT_REGISTRY, key_field=None):
    # This list comprehension builds a new list from the given paths.
    # "config_paths or []" uses an empty list when no paths were supplied.
    selected = [(str(path), Path(path).expanduser().resolve()) for path in config_paths or []]
    if band_names:
        registry = read_registry(registry_path)
        for name in band_names:
            if name not in registry:
                available = ", ".join(registry) or "(none)"
                raise ValueError(f"Unknown band '{name}'. Registered bands: {available}")
            selected.append((name, registry[name]))
    if not selected:
        # Preserve the original single-band behavior when no selector is given.
        selected = [("default", DEFAULT_CONFIG)]
    # A set efficiently remembers paths already seen. A dictionary also keeps
    # the label associated with each MAC so duplicate-device errors are clear.
    targets, seen_paths, seen_macs = [], set(), {}
    for label, path in selected:
        path = path.resolve()
        if path in seen_paths:
            continue  # Alias + explicit path to the same file sends only once.
        seen_paths.add(path)
        try:
            # An invalid config raises an exception. The except block below adds
            # the filename so the user can tell which config needs correcting.
            config = json.loads(path.read_text(encoding="utf-8-sig"))
            if not isinstance(config, dict):
                raise ValueError("Config must be a JSON object")
            mac = config.get("mac")
            if not isinstance(mac, str) or not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", mac):
                raise ValueError("Config must include a Bluetooth MAC address in 'mac'")
            config["mac"] = mac.upper()
            # The MAC identifies the target Bluetooth device. Normalize letter
            # case so two spellings of the same address compare as equal.
            # Check the key now, even though it will be read again when sending.
            get_auth_key(config, key_field)
            # setdefault() adds a value only when this dictionary key is absent.
            config.setdefault("name", config["mac"])
            if not isinstance(config["name"], str) or not config["name"].strip():
                raise ValueError("Config name must be a nonempty string")
            serial = config.get("adb_serial")
            # adb_serial identifies the Android phone; it is not the band's MAC.
            if serial is not None and (not isinstance(serial, str) or not serial.strip()):
                raise ValueError("Config adb_serial must be a nonempty string")
            if config.get("package", "com.xiaomi.wearable") not in ("com.xiaomi.wearable", "com.mi.health"):
                raise ValueError("Unsupported Mi Fitness package in config")
        except (OSError, ValueError) as exc:
            # "from None" hides the preceding exception chain for this input
            # error; the new message already includes the useful context.
            raise ValueError(f"Invalid config '{label}' ({path}): {exc}") from None
        # The same file can be selected twice harmlessly, but two different
        # files claiming one MAC may disagree about its key. Reject that case.
        if config["mac"] in seen_macs:
            raise ValueError(f"Configs '{seen_macs[config['mac']]}' and '{label}' target the same band; select one")
        seen_macs[config["mac"]] = label
        targets.append((label, path, config))
    return targets


# PROTOBUF: TURNING VALUES INTO THE BINARY FORMAT THE BAND EXPECTS
#
# The band does not receive our JSON config. It receives protobuf messages:
# fields identified by numbers, with small tags that describe each value's type.
# The field numbers and nesting below come from Xiaomi's protocol definitions
# (see reference/xiaomi.proto); they are not arbitrary Python choices.
# These helpers implement only the protobuf features needed by this script.

# A varint stores a nonnegative integer using seven data bits per byte.
# The highest bit is 1 when another byte follows. For example, 150 is encoded
# as bytes 0x96, 0x01: the data bits represent 22 + (1 << 7).
def varint(value):
    if value < 0 or value >= 1 << 64:
        raise ValueError("Invalid unsigned protobuf integer")
    out = bytearray()
    # bytearray is mutable, so we can append bytes while building the result.
    # &: bitwise AND; |: bitwise OR; >>: shift bits right.
    while value >= 128:
        # Keep the lowest seven bits and set the "another byte follows" bit.
        out.append((value & 127) | 128)
        # Remove the seven bits we just stored before handling the next group.
        value >>= 7
    # The final byte has no continuation bit. Convert the buffer to bytes.
    return bytes(out) + bytes([value])


def uint(field, value):
    # A protobuf tag is (field number << 3) | wire type.
    # Wire type 0 means varint, so only the shifted field number is needed here.
    return varint(field << 3) + varint(value)


def blob(field, value):
    # Wire type 2 means "length followed by this many bytes". The bytes can be
    # text, arbitrary binary data, or an entire nested protobuf message.
    if isinstance(value, str):
        value = value.encode("utf-8")
    return varint((field << 3) | 2) + varint(len(value)) + value


def fields(data):
    """Decode the small subset of protobuf wire types used here, with bounds checks."""
    # offset is our current position in the input bytes. Slices such as
    # data[start:end] include start and stop just before end.
    offset = 0
    result = {}

    def read_varint():
        # This nested function shares the outer function's cursor. nonlocal
        # allows it to update that cursor rather than creating a local one.
        nonlocal offset
        value = 0
        for shift in range(0, 70, 7):
            # Up to ten bytes are enough for an unsigned 64-bit integer.
            # Check lengths before indexing so incomplete packets are rejected.
            if offset >= len(data):
                raise ValueError("Truncated protobuf integer")
            byte = data[offset]
            offset += 1
            if shift == 63 and byte > 1:
                raise ValueError("Oversized protobuf integer")
            value |= (byte & 127) << shift
            # Combine each seven-bit group at its original bit position.
            if byte < 128:
                return value
        raise ValueError("Oversized protobuf integer")

    while offset < len(data):
        tag = read_varint()
        # Undo the tag encoding: upper bits give the field number, lower three
        # bits give the wire type. Field number zero is never valid protobuf.
        number, wire = tag >> 3, tag & 7
        if number == 0:
            raise ValueError("Invalid protobuf field zero")
        if wire == 0:
            value = read_varint()
        else:
            if wire == 2:
                size = read_varint()
            elif wire in (1, 5):
                # Fixed-width values occupy eight or four bytes. Leave them as
                # bytes here; a caller can interpret them if it needs to.
                size = 8 if wire == 1 else 4
            else:
                raise ValueError(f"Unsupported protobuf wire type {wire}")
            if offset + size > len(data):
                raise ValueError("Truncated protobuf field")
            value = data[offset:offset + size]
            offset += size
        result[number] = value
        # This decoder keeps only the last value if a field number repeats.
        # It is sufficient for the commands parsed here, not a general-purpose
        # protobuf decoder that preserves every repeated field.
    return result


def command(kind, subtype, field=None, payload=b""):
    # Every command contains a type (field 1) and subtype (field 2).
    # A payload, when supplied, is placed in its own numbered field.
    # Explicitly encoding subtype zero matters: omitted and zero are different
    # in some protobuf uses, and the notification command requires this field.
    return uint(1, kind) + uint(2, subtype) + (blob(field, payload) if field else b"")


def notification(title, body, app_name="Python", notification_id=None):
    # Build bytes describing the notification; this function does not send it.
    if notification_id is None:
        notification_id = int(time.time() * 1000) & 0x7FFFFFFF
        # Milliseconds since the Unix epoch, limited to 31 bits, provide a
        # convenient ID. This is not guaranteed unique for simultaneous calls.
    # Field meanings: 1=source package, 2=app name, 3=title, 4=empty placeholder
    # of unknown purpose, 5=body, 6=timestamp, 7=notification ID.
    # org.python.miband is a source label; no matching Android app is required.
    # datetime.now() uses the computer's local time for the displayed timestamp.
    inner = (blob(1, "org.python.miband") + blob(2, app_name) + blob(3, title)
             + blob(4, "") + blob(5, body) + blob(6, datetime.now().strftime("%Y%m%dT%H%M%S"))
             + uint(7, notification_id))
    # Nest Notification3 inside Notification2 inside Notification, then inside
    # command field 9. Type 7/subtype 0 is Xiaomi's "send notification" command.
    return command(7, 0, 9, blob(3, blob(1, inner)))


# AUTHENTICATION HELPERS
#
# The saved key is a shared secret obtained from Mi Fitness. It is used to
# derive temporary keys for each connection, not sent as plaintext to the band.
# A nonce is a byte sequence used to distinguish one cryptographic operation
# from another; the handshake uses fresh random nonces on each connection.
def digest(key, data):
    # HMAC-SHA256 computes a 32-byte authentication value using a secret key.
    # This authenticates data; it does not encrypt or hide the data itself.
    return hmac.new(key, data, hashlib.sha256).digest()


def derive_keys(secret, phone_nonce, watch_nonce):
    # "phone" names the client role in Xiaomi's protocol. This Python program
    # takes that role even though it is running on a PC rather than a phone.
    if len(secret) != 16 or len(phone_nonce) != 16 or len(watch_nonce) != 16:
        raise ValueError("Key and authentication nonces must each be 16 bytes")
    prk = digest(phone_nonce + watch_nonce, secret)
    # This is the extract/expand structure of HKDF with SHA-256. The first HMAC
    # creates a pseudorandom key; the next two expand it into 64 bytes. The
    # literal "miwear-auth" and counters 1 and 2 are required by the protocol.
    first = digest(prk, b"miwear-auth\x01")
    material = first + digest(prk, first + b"miwear-auth\x02")
    # Return receive key, transmit key, receive nonce prefix, transmit prefix.
    # rx/tx throughout the class are from this Python client's perspective.
    return material[:16], material[16:32], material[32:36], material[36:40]


# BLUETOOTH SESSION AND XIAOMI PACKET HANDLING
#
# A class groups state and the operations that use that state. Each instance
# represents one connection to one band. "self" refers to that instance, so
# different instances have their own queues, encryption keys, and counters.
# The caller must create the instance inside a running asyncio event loop.
class BandProtocol:
    def __init__(self, client, timeout=15):
        # __init__ initializes an instance. The BleakClient is already connected
        # by the caller; this class adds Xiaomi's application protocol on top.
        self.client = client
        self.timeout = timeout
        self.packets = asyncio.Queue()
        self.acks = asyncio.Queue()
        self.messages = asyncio.Queue()
        # These queues separate three stages of incoming information:
        # packets: raw BLE events waiting to be processed;
        # acks: acknowledgement packets that a send operation is waiting for;
        # messages: decoded protobuf commands, including authentication replies.
        # A Queue lets one coroutine provide an item that another awaits.
        self.failure = asyncio.get_running_loop().create_future()
        # A Future holds a result that will become available later. This one
        # is completed only if the reader fails, so waiting senders can stop.
        # It stores the exception as its result; _get() turns it into an error.
        self.write_lock = asyncio.Lock()
        self.send_lock = asyncio.Lock()
        # A Lock allows only one coroutine into a protected section at a time.
        # write_lock serializes individual BLE writes, including replies.
        # send_lock prevents whole outgoing messages from being interleaved.
        self.rx_chunks = {}
        # A long incoming message is split into numbered chunks. Track its
        # expected count, encryption flag, and collected pieces by endpoint.
        self.authenticated = False
        self.counter = 1
        # Counter zero is reserved for encrypted device information during
        # authentication. Later outgoing messages start at counter one.
        self.rx_key = self.tx_key = self.rx_nonce = self.tx_nonce = None
        self.worker = None

    async def start(self):
        # Check that the connected device exposes the expected endpoints before
        # trying to use them. UUIDs alone do not establish the band's identity;
        # the authentication handshake also verifies possession of the key.
        for uuid in (READ, WRITE):
            if self.client.services.get_characteristic(uuid) is None:
                raise RuntimeError("Expected Mi Band 8 characteristics missing; check the device model.")
        self.worker = asyncio.create_task(self._read_packets())
        # create_task() schedules a coroutine to run alongside our sending work.
        # Subscribe to BLE events on both endpoints. The small lambda is a
        # callback Bleak calls when data arrives. It quickly copies and queues
        # the bytes; the worker does the slower parsing and acknowledgement.
        for uuid in (WRITE, READ):
            await self.client.start_notify(uuid, lambda sender, data: self.packets.put_nowait((sender.uuid, bytes(data))))

    async def close(self):
        # Stop our reader task when this session ends. Awaiting the cancelled
        # task gives it a chance to finish cleanup. Only its expected cancellation
        # exception is suppressed; this does not suppress every possible error.
        if self.worker:
            self.worker.cancel()
            with suppress(asyncio.CancelledError):
                await self.worker

    async def _write(self, uuid, packet):
        # A leading underscore conventionally marks an internal helper. Python
        # does not enforce privacy; callers should normally use send() instead.
        characteristic = self.client.services.get_characteristic(uuid)
        async with self.write_lock:
            # "async with" acquires the lock and releases it even if a write
            # fails. Request a Bluetooth-level write response if supported.
            # This response is separate from Xiaomi's ACK packets handled below.
            await self.client.write_gatt_char(characteristic, packet,
                                              response="write" in characteristic.properties)

    async def _get(self, queue):
        # Wait for either a queue item OR a reader failure, with a timeout.
        # Waiting only for queue.get() could hide a reader failure until timeout.
        get = asyncio.create_task(queue.get())
        try:
            done, _ = await asyncio.wait([get, self.failure], timeout=self.timeout,
                                         return_when=asyncio.FIRST_COMPLETED)
            # asyncio.wait() returns completed and still-pending tasks/futures.
            # "_" conventionally means we will not use that returned value.
            # Prioritize a reader error even if an item arrived at the same time.
            if self.failure in done:
                raise RuntimeError("Bluetooth receive failed") from self.failure.result()
            if get not in done:
                raise TimeoutError("Timed out waiting for the band's reply")
            return get.result()
        finally:
            # finally runs on success, failure, or cancellation. Cancel a leftover
            # queue wait so it cannot consume a future reply meant for another call.
            if not get.done():
                get.cancel()
                with suppress(asyncio.CancelledError):
                    await get

    def _receive_payload(self, payload, encrypted):
        # A payload is the useful content after removing transport headers.
        # AES-CCM verifies its authentication tag while decrypting; a damaged
        # or wrongly keyed ciphertext raises an error instead of being trusted.
        if encrypted:
            if self.rx_key is None:
                raise RuntimeError("Band encrypted a reply before key negotiation")
            # Band -> phone does not include the outgoing two-byte packet counter.
            # bytes(8) means eight zero bytes, not the text "8". Combined with
            # the four-byte prefix, this forms the 12-byte receive nonce used
            # by this protocol. None means there is no extra authenticated data.
            payload = AESCCM(self.rx_key, tag_length=4).decrypt(self.rx_nonce + bytes(8), payload, None)
        self.messages.put_nowait(fields(payload))

    async def _read_packets(self):
        # One worker processes incoming packets in queue order. Having a single
        # worker avoids multiple callbacks modifying chunk state simultaneously.
        try:
            while True:
                uuid, packet = await self.packets.get()
                await self._handle_packet(uuid, packet)
        except asyncio.CancelledError:
            # Cancellation is how close() deliberately stops this loop. Re-raise
            # it rather than reporting an intentional shutdown as a read failure.
            raise
        except Exception as exc:
            # Wake any sender waiting on an ACK or message when parsing fails.
            if not self.failure.done():
                self.failure.set_result(exc)

    async def _handle_packet(self, uuid, packet):
        # Xiaomi's framing is outside the protobuf payload. The first two bytes
        # form a little-endian chunk number: low byte first. Zero means this is
        # a control/single-message packet; positive numbers identify fragments.
        if len(packet) < 2:
            raise ValueError("Short Xiaomi packet")
        index = int.from_bytes(packet[:2], "little")
        if index:
            # A fragment must belong to a transfer whose header we received.
            if uuid not in self.rx_chunks:
                raise ValueError("Unexpected Xiaomi fragment")
            count, encrypted, parts = self.rx_chunks[uuid]
            if not 1 <= index <= count:
                raise ValueError("Invalid Xiaomi fragment index")
            parts[index] = packet[2:]
            # Keep pieces by number so arrival order does not determine the
            # reconstructed message order. Receiving the same index replaces it.
            if len(parts) == count:
                # All pieces arrived: send a completion ACK on the same endpoint,
                # then join pieces 1..count and decode the complete payload.
                # In a bytes literal, \0 is byte 0 and \1 is byte 1, not text.
                await self._write(uuid, b"\0\0\1\0")
                del self.rx_chunks[uuid]
                self._receive_payload(b"".join(parts[i] for i in range(1, count + 1)), encrypted)
            return
        # Control packets need a type byte and a status/encryption byte after
        # their two zero bytes. Their meaning depends on the control type.
        if len(packet) < 4:
            raise ValueError("Short Xiaomi control packet")
        kind, value = packet[2:4]
        if kind == 0:
            # Type 0 announces an incoming chunked transfer. Its six-byte header
            # includes the encryption flag and a two-byte expected chunk count.
            if len(packet) != 6 or value not in (0, 1):
                raise ValueError("Invalid Xiaomi fragment header")
            count = int.from_bytes(packet[4:6], "little")
            if not 1 <= count <= 4096:
                raise ValueError("Invalid Xiaomi fragment count")
            self.rx_chunks[uuid] = (count, bool(value), {})
            # ACK type 1/status 1 tells the band it may start sending chunks.
            await self._write(uuid, b"\0\0\1\1")
        elif kind == 2:
            # Type 2 contains one complete message after a four-byte header.
            # Encryption flag 1 means encrypted; accepted flags 0/2 mean plaintext.
            if value not in (0, 1, 2):
                raise ValueError("Unknown Xiaomi encryption flag")
            await self._write(uuid, b"\0\0\3\0")
            # ACK type 3/status 0 acknowledges receipt of this single packet.
            self._receive_payload(packet[4:], value == 1)
        elif kind in (1, 3) and uuid == WRITE:
            # These are ACKs for messages we sent. Put them on a separate queue
            # so _send() can decide whether to finish, send chunks, or retry.
            self.acks.put_nowait((kind, value, packet[4:]))

    async def send(self, payload):
        # Public entry point: serialize whole outgoing messages and place an
        # overall time limit around retries. Individual reply waits also have
        # timeouts in _get(), so neither a silent band nor endless retries hang.
        async with self.send_lock:
            async with asyncio.timeout(self.timeout * 2):
                await self._send(payload)

    async def _send(self, payload):
        # Discard old ACKs already queued before starting this new message.
        while not self.acks.empty():
            self.acks.get_nowait()
        encrypted = self.authenticated
        # Handshake envelopes are initially sent unencrypted. After the band
        # accepts authentication, ordinary message payloads use session keys.
        if encrypted:
            if self.counter > 65535:
                # The wire format stores a 16-bit counter. Do not wrap and reuse
                # an encryption nonce under the same session key: reconnect.
                raise RuntimeError("Reconnect before the packet counter wraps")
            nonce = self.tx_nonce + bytes(4) + struct.pack("<I", self.counter)
            # struct.pack() converts numbers to bytes. "<" means little-endian;
            # "I" is a four-byte unsigned integer, "H" is a two-byte one.
            # The nonce contains a four-byte counter; the packet carries only
            # its two-byte representation before the authenticated ciphertext.
            payload = struct.pack("<H", self.counter) + AESCCM(self.tx_key, tag_length=4).encrypt(nonce, payload, None)
            self.counter += 1
        characteristic = self.client.services.get_characteristic(WRITE)
        limit = min(244, self.client.mtu_size - 3)
        # MTU is the maximum size of a Bluetooth ATT packet. Subtract its
        # three-byte header and apply this implementation's 244-byte limit.
        # Writes without a Bluetooth response may have a smaller supported size.
        if "write" not in characteristic.properties:
            limit = min(limit, characteristic.max_write_without_response_size)
        if limit < 20:
            raise RuntimeError("Bluetooth MTU is too small")
        # Gadgetbridge reserves six framing bytes even for cleartext handshake packets.
        # For encrypted messages the two-byte counter is already in payload,
        # leaving four header bytes to add. The plaintext check reserves six
        # bytes conservatively, although its actual header is four bytes.
        if len(payload) + (4 if encrypted else 6) <= limit:
            await self._write(WRITE, b"\0\0\2" + bytes([1 if encrypted else 2]) + payload)
            kind, status, _ = await self._get(self.acks)
            # Receipt must be acknowledged with single-packet type 3/status 0.
            if kind != 3 or status != 0:
                raise RuntimeError(f"Band rejected packet (type={kind}, status={status})")
            return
        # The message is too large for one write. Encrypt first, then split the
        # result: fragments are not encrypted independently. Each fragment needs
        # two bytes of its own for its one-based index.
        chunks = [payload[i:i + limit - 2] for i in range(0, len(payload), limit - 2)]
        if len(chunks) > 65535:
            raise ValueError("Notification too large")
        await self._write(WRITE, b"\0\0\0" + bytes([int(encrypted)]) + struct.pack("<H", len(chunks)))
        # Announce the transfer and wait for permission to send its pieces.
        # int(encrypted) converts False/True into the wire values 0/1.
        started = False
        while True:
            kind, status, extra = await self._get(self.acks)
            if kind != 1:
                raise RuntimeError("Unexpected acknowledgement during fragmented send")
            if status == 0:
                # Completion is valid only after the band allowed us to start.
                if not started:
                    raise RuntimeError("Premature fragment acknowledgement")
                return
            if status == 1:
                # Start ACK: send all pieces. range's upper bound is excluded,
                # so range(1, len(chunks) + 1) gives 1 through the chunk count.
                indices = range(1, len(chunks) + 1)
                started = True
            elif status == 5 and extra and len(extra) % 2 == 0:
                # Status 5 requests missing pieces. Each requested index takes
                # two bytes. iter_unpack() yields one-element tuples here;
                # value[0] extracts each integer from its tuple.
                indices = [value[0] for value in struct.iter_unpack("<H", extra)]
            else:
                raise RuntimeError(f"Band rejected fragmented message (status={status})")
            for index in indices:
                if not 1 <= index <= len(chunks):
                    raise ValueError("Band requested an invalid fragment")
                await self._write(WRITE, struct.pack("<H", index) + chunks[index - 1])
                # Protocol indices start at 1, while Python list indices start
                # at 0; subtract one only when looking up the list element.

    async def _auth_reply(self, subtype):
        # Wait for the expected authentication command, ignoring unrelated
        # command types. Field 100 is a status code; absent is treated as zero.
        # An overall timeout still applies if unrelated messages keep arriving.
        async with asyncio.timeout(self.timeout):
            while True:
                message = await self._get(self.messages)
                if message.get(1) != 1:
                    continue
                if message.get(100, 0) != 0:
                    raise RuntimeError(f"Band rejected authentication (status={message[100]})")
                if message.get(2) != subtype:
                    raise RuntimeError(f"Unexpected authentication response {message.get(2)}")
                # Command field 3 contains the nested authentication message.
                return fields(message.get(3, b""))

    async def authenticate(self, secret):
        # Step 1: send a fresh 16-byte client nonce in auth command 1/26.
        # os.urandom() obtains cryptographically suitable random bytes.
        phone_nonce = os.urandom(16)
        await self.send(command(1, 26, 3, blob(30, blob(1, phone_nonce))))
        auth = await self._auth_reply(26)
        watch = fields(auth.get(31, b""))
        watch_nonce = watch.get(1, b"")
        # Step 2: the band returns its nonce and a proof based on the shared key.
        # Both sides can derive the same temporary keys from the secret and
        # these two nonces; keys for each direction are different.
        self.rx_key, self.tx_key, self.rx_nonce, self.tx_nonce = derive_keys(secret, phone_nonce, watch_nonce)
        if not hmac.compare_digest(digest(self.rx_key, watch_nonce + phone_nonce), watch.get(2, b"")):
            # compare_digest() is intended for cryptographic comparisons and
            # avoids content-dependent short-circuit comparison behavior.
            raise RuntimeError("Authentication key does not match the band. Try --key-field token, or extract again.")
        # Step 3: identify the client and prove that it also knows the secret.
        # These client-information values match this implementation: API level
        # 34.0, name "Python", protocol value 224, region "TW". They are fixed
        # values, not automatic detection of this computer's OS or location.
        # "<f" stores the API level as a little-endian four-byte floating value.
        info = (uint(1, 0) + varint((2 << 3) | 5) + struct.pack("<f", 34.0)
                + blob(3, "Python") + uint(4, 224) + blob(5, "TW"))
        encrypted_info = AESCCM(self.tx_key, tag_length=4).encrypt(self.tx_nonce + bytes(8), info, None)
        # Only this nested device-information blob is encrypted at this stage.
        # The enclosing auth command still uses the plaintext transport format.
        step3 = blob(1, digest(self.tx_key, phone_nonce + watch_nonce)) + blob(2, encrypted_info)
        await self.send(command(1, 27, 3, blob(32, step3)))
        await self._auth_reply(27)
        # Step 4: after the expected band response, enable transport encryption
        # for subsequent messages. Counter zero was used for device information.
        self.authenticated = True
        self.counter = 1


# OPTIONAL PHONE APP MANAGEMENT
#
# A context manager defines setup and cleanup around a "with" block. This
# decorator lets a generator function (one containing yield) act as a context
# manager. Code before yield is setup; the caller's with-block runs at yield;
# execution then resumes here to clean up, including when that block raises.
@contextmanager
def pause_fitness(enabled, package, adb_path, serial):
    if not enabled:
        # A no-op context when --pause-mi-fitness was not requested. No phone
        # or ADB connection is created on this path.
        yield
        return
    if package not in ("com.xiaomi.wearable", "com.mi.health"):
        raise ValueError("Unsupported Mi Fitness package")
    adb = Adb(adb_path, serial)
    # A package identifies an Android app. An activity is one of its launchable
    # screens. Resolve the launch activity before stopping the app so we know
    # how to reopen it afterward. ADB subprocess arguments are passed separately.
    resolved = adb.run("shell", "cmd", "package", "resolve-activity", "--brief", package).decode().splitlines()
    components = [line.strip() for line in resolved if re.fullmatch(r"[\w.]+/[\w.$]+", line.strip())]
    # Keep only lines shaped like package/activity. Other command output is
    # not a component we can pass to "am start".
    if not components:
        raise RuntimeError("Could not find Mi Fitness's launch activity; pause it manually.")
    print("Pausing Mi Fitness temporarily...")
    adb.run("shell", "am", "force-stop", package)
    # Stopping Mi Fitness releases its connection so the PC can use the band.
    # It does not unpair the band or erase Mi Fitness's saved pairing data.
    try:
        yield
    finally:
        # Attempt to reopen the app even if the Bluetooth operation failed.
        # A forcibly terminated process or disconnected phone can still prevent
        # cleanup; finally cannot guarantee an external device stays reachable.
        adb.run("shell", "am", "start", "-n", components[-1])
        print("Reopened Mi Fitness.")


# ONE BAND'S COMPLETE WORKFLOW
#
# args is argparse's Namespace: options are available as attributes such as
# args.timeout. config is the already-validated dictionary for this one band.
async def run(args, config):
    print(f"Looking for {config['name']} ({config['mac']})...")
    device = await BleakScanner.find_device_by_address(config["mac"], timeout=args.timeout)
    # Scanning waits for a nearby device advertising this address. If another
    # device holds the band connection, the band may not be advertising.
    if device is None:
        raise RuntimeError("Band not found. Keep it nearby and disconnect Mi Fitness (or use --pause-mi-fitness). Do not unpair/reset it.")
    if args.scan:
        # --scan checks discovery only; it does not connect or authenticate.
        print("Target band is advertising and reachable from this PC.")
        return
    secret = get_auth_key(config, args.key_field)
    async with BleakClient(device, timeout=args.timeout) as client:
        # This asynchronous context manager connects on entry and disconnects
        # on exit. Exceptions also leave the block and trigger disconnection.
        print(f"Connected; Bluetooth MTU {client.mtu_size}. Authenticating...")
        protocol = BandProtocol(client, args.timeout)
        try:
            await protocol.start()
            # Subscribe before starting authentication so its replies cannot
            # arrive before we have installed the callback and reader.
            await protocol.authenticate(secret)
            print("Authentication succeeded; band HMAC verified.")
            if not args.check:
                # --check stops after authentication. Normal operation builds
                # one protobuf notification and waits for its transport ACK.
                await protocol.send(notification(args.title, args.message, args.app_name))
                # Give the band time to process before disconnecting.
                # asyncio.sleep() pauses this coroutine, allowing the reader
                # to keep running; time.sleep() would block the event loop.
                await asyncio.sleep(1)
                while not protocol.messages.empty():
                    # Inspect messages already received during that grace period
                    # for an explicit rejection of the notification command.
                    reply = protocol.messages.get_nowait()
                    if reply.get(1) == 7 and reply.get(2, 0) == 0 and reply.get(100, 0) != 0:
                        raise RuntimeError(f"Band rejected notification (status={reply[100]})")
                if protocol.failure.done():
                    raise RuntimeError("Bluetooth receive failed after sending") from protocol.failure.result()
                print("Band acknowledged the notification packet. Check its screen/notification list.")
                # An ACK confirms receipt, not that the user saw the message.
                # The band's display settings or DND can affect presentation.
        finally:
            # Stop our background reader before Bleak disconnects the client.
            await protocol.close()


def report_error(exc, label="Failed"):
    # Never print packet buffers or configuration values containing secrets.
    # stderr is the stream for diagnostic messages; ordinary progress uses
    # stdout. type(exc).__name__ provides an error category such as ValueError.
    print(f"{label}: {type(exc).__name__}: {exc}", file=sys.stderr)
    if exc.__cause__:
        # "raise ... from ..." explicitly links a higher-level error to the
        # original cause. Include that cause when it provides additional context.
        print(f"Cause: {type(exc.__cause__).__name__}: {exc.__cause__}", file=sys.stderr)


def process_targets(args, targets):
    # Bands are processed sequentially. Each run creates a fresh connection,
    # protocol instance, session keys, and packet counter for that band.
    failures = 0
    for index, (label, path, config) in enumerate(targets, 1):
        # enumerate(..., 1) supplies human-friendly numbering starting at one.
        # The tuple is unpacked into its three components. path is available
        # here, though the progress message uses the label, name, and MAC.
        print(f"[{index}/{len(targets)}] {label}: {config['name']} ({config['mac']})")
        try:
            serial = args.serial or config.get("adb_serial")
            # An explicit CLI serial takes precedence over the config's phone.
            with pause_fitness(args.pause_mi_fitness, config.get("package", "com.xiaomi.wearable"), args.adb, serial):
                asyncio.run(run(args, config))
                # asyncio.run() creates and manages an event loop for this
                # coroutine, then returns when this band's work finishes.
        except Exception as exc:
            # Record ordinary errors and continue to the next selected band.
            # KeyboardInterrupt (Ctrl+C) is not an Exception subclass, so it
            # escapes this handler and stops the batch in main() below.
            failures += 1
            report_error(exc, f"Failed [{label}]")
    if len(targets) > 1:
        print(f"Completed: {len(targets) - failures} succeeded, {failures} failed.")
    # The returned number becomes the shell exit status: zero for success,
    # nonzero if any band failed. Automation can check it without parsing text.
    return 1 if failures else 0


# COMMAND-LINE ENTRY POINT
#
# From this project's folder, an example command is:
#   .\.venv\Scripts\python.exe miband_notify.py "Hello" --band main
# Add --pause-mi-fitness when an ADB-connected phone needs its app paused.
# Repeat --band or --config to select several targets for the same message.
def main(argv=None):
    # Passing argv explicitly is useful for tests or calling main() from Python.
    # When argv is None, argparse reads the arguments used to launch the script.
    # __doc__ is the module's original docstring, displayed in --help.
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("message", nargs="?")
    # nargs="?" makes the positional message optional during parsing, because
    # --scan, --check, and --list-bands do not require a message. We validate
    # the combination after parsing instead of requiring text for every mode.
    parser.add_argument("--title", default="Python")
    parser.add_argument("--app-name", default="Python")
    parser.add_argument("--config", type=Path, action="append", help="Config file to use; repeat to select multiple bands")
    # type=Path converts each supplied string to a Path. action="append" keeps
    # repeated options as a list instead of replacing the earlier selection.
    parser.add_argument("--band", action="append", help="Name from the band registry; repeat to select multiple bands")
    parser.add_argument("--registry", type=Path, default=DEFAULT_REGISTRY, help="Band name registry (default: bands.json beside this script)")
    parser.add_argument("--key-field", choices=["encrypt_key", "auth_key", "token"])
    # choices rejects misspelled values before the script contacts a device.
    parser.add_argument("--timeout", type=float, default=20)
    parser.add_argument("--pause-mi-fitness", action="store_true", help="Temporarily force-stop Mi Fitness through ADB, then reopen it")
    # store_true options are False when absent and True when supplied; they
    # do not take an extra value such as the text "true" on the command line.
    parser.add_argument("--adb")
    parser.add_argument("--serial", help="ADB phone serial; overrides each config's optional adb_serial")
    mode = parser.add_mutually_exclusive_group()
    # At most one of these modes can be requested. With none selected, the
    # script's normal behavior is to authenticate and send a notification.
    mode.add_argument("--scan", action="store_true", help="Only check whether the target band is advertising")
    mode.add_argument("--check", action="store_true", help="Authenticate without sending a notification")
    mode.add_argument("--list-bands", action="store_true", help="List registered names and config paths without contacting devices")
    args = parser.parse_args(argv)
    # parser.error() prints usage and ends the process with an argument error.
    # These checks describe combinations that argparse cannot infer on its own.
    if args.list_bands and (args.config or args.band):
        parser.error("--list-bands lists the registry; omit --config and --band")
    if not (args.scan or args.check or args.list_bands) and not args.message:
        parser.error("provide a message, --check, --scan, or --list-bands")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    if args.message and len(args.message.encode("utf-8")) > 4096:
        # Limit the encoded byte length, not the number of visible characters.
        # Chinese characters and emoji typically occupy multiple UTF-8 bytes.
        parser.error("message must be at most 4096 UTF-8 bytes")
    try:
        if args.list_bands:
            # List registry entries without loading their private config data
            # or contacting any band. Missing config files are marked in output.
            registry = read_registry(args.registry.expanduser().resolve())
            for name, path in registry.items():
                print(f"{name}\t{path}" + (" (missing)" if not path.is_file() else ""))
            if not registry:
                print("No bands registered.")
            return 0
        # Preflight every selected config before any Bluetooth or ADB side effects.
        targets = load_targets(args.config, args.band, args.registry.expanduser().resolve(), args.key_field)
        return process_targets(args, targets)
    except KeyboardInterrupt:
        # Conventional exit status for a user interrupt. Stack unwinding has
        # already given the with/finally cleanup blocks a chance to run.
        return 130
    except Exception as exc:
        # Configuration and other errors outside the per-band loop end here.
        report_error(exc)
        return 1


# Python sets __name__ to "__main__" when this file is run as a program.
# When another Python file imports it, __name__ is instead the module name,
# so helpers become available without automatically connecting to any band.
# sys.exit() returns main()'s status to PowerShell or the calling program.
if __name__ == "__main__":
    sys.exit(main())
