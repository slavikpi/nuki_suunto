#!/usr/bin/env python3
import argparse
import asyncio
import binascii
import hmac
import hashlib
import json
import os
import random
import struct
import sys
import time
from pathlib import Path

sys.path[:0] = [
    "/private/tmp/codex_ble",
    "/private/tmp/codex_nacl",
]

from bleak import BleakClient, BleakScanner
from nacl import bindings
from nacl.secret import SecretBox


PAIRING_SERVICE = "a92ee100-5501-11e4-916c-0800200c9a66"
PAIRING_IO = "a92ee101-5501-11e4-916c-0800200c9a66"
KEYTURNER_SERVICE = "a92ee200-5501-11e4-916c-0800200c9a66"
USER_IO = "a92ee202-5501-11e4-916c-0800200c9a66"

CMD_REQUEST_DATA = 0x0001
CMD_PUBLIC_KEY = 0x0003
CMD_CHALLENGE = 0x0004
CMD_AUTH_AUTHENTICATOR = 0x0005
CMD_AUTH_DATA = 0x0006
CMD_AUTH_ID = 0x0007
CMD_KEYTURNER_STATES = 0x000C
CMD_LOCK_ACTION = 0x000D
CMD_STATUS = 0x000E
CMD_AUTH_ID_CONFIRM = 0x001E

ACTION_UNLOCK = 0x01
ACTION_LOCK = 0x02

DEFAULT_CREDENTIALS = Path("secrets/nuki_credentials.json")


def crc16(data: bytes) -> bytes:
    return binascii.crc_hqx(data, 0xFFFF).to_bytes(2, "little")


def command(command_id: int, payload: bytes = b"") -> bytes:
    body = command_id.to_bytes(2, "little") + payload
    return body + crc16(body)


def hmac_sha256(key: bytes, message: bytes) -> bytes:
    return hmac.new(key, msg=message, digestmod=hashlib.sha256).digest()


def pad_name(name: str) -> bytes:
    return name.encode("utf-8")[:32].ljust(32, b"\0")


def strip_crc(frame: bytes) -> tuple[int, bytes]:
    if len(frame) < 4:
        raise ValueError(f"short frame: {frame.hex()}")
    expected = crc16(frame[:-2])
    actual = frame[-2:]
    if actual != expected:
        raise ValueError(
            f"bad CRC for {frame[:2].hex()}: expected {expected.hex()}, got {actual.hex()}"
        )
    return int.from_bytes(frame[:2], "little"), frame[2:-2]


def encrypted_command(auth_id: int, shared_key: bytes, command_id: int, payload: bytes = b"") -> bytes:
    auth_id_le = auth_id.to_bytes(4, "little")
    plain = auth_id_le + command(command_id, payload)[:-2]
    plain += crc16(plain)
    nonce = os.urandom(24)
    encrypted = SecretBox(shared_key).encrypt(plain, nonce)[24:]
    return nonce + auth_id_le + len(encrypted).to_bytes(2, "little") + encrypted


def decrypt_command(shared_key: bytes, frame: bytes) -> tuple[int, bytes]:
    if len(frame) < 30:
        raise ValueError("encrypted frame is too short")
    nonce = frame[:24]
    length = int.from_bytes(frame[28:30], "little")
    encrypted = nonce + frame[30 : 30 + length]
    plain = SecretBox(shared_key).decrypt(encrypted)
    expected = crc16(plain[:-2])
    actual = plain[-2:]
    if actual != expected:
        command_bytes = plain[4:6] if len(plain) >= 6 else b""
        raise ValueError(
            f"bad CRC for {command_bytes.hex()}: expected {expected.hex()}, got {actual.hex()}"
        )
    return int.from_bytes(plain[4:6], "little"), plain[6:-2]


class FrameCollector:
    def __init__(self, shared_key: bytes | None = None):
        self.shared_key = shared_key
        self.buffers = {"pairing": bytearray(), "user": bytearray()}
        self.queue: asyncio.Queue[tuple[str, int, bytes]] = asyncio.Queue()

    def feed_pairing(self, data: bytes) -> None:
        self.buffers["pairing"].extend(data)
        while True:
            frame = self._pop_unencrypted(self.buffers["pairing"])
            if frame is None:
                return
            cmd, payload = strip_crc(frame)
            self.queue.put_nowait(("pairing", cmd, payload))

    def feed_user(self, data: bytes) -> None:
        self.buffers["user"].extend(data)
        while True:
            buf = self.buffers["user"]
            if len(buf) < 30:
                return
            length = int.from_bytes(buf[28:30], "little")
            total = 30 + length
            if len(buf) < total:
                return
            frame = bytes(buf[:total])
            del buf[:total]
            cmd, payload = decrypt_command(self.shared_key, frame)
            self.queue.put_nowait(("user", cmd, payload))

    @staticmethod
    def _pop_unencrypted(buf: bytearray) -> bytes | None:
        if len(buf) < 2:
            return None
        cmd = int.from_bytes(buf[:2], "little")
        expected = {
            CMD_PUBLIC_KEY: 36,
            CMD_CHALLENGE: 36,
            CMD_AUTH_ID: 88,
            CMD_STATUS: 5,
            0x0012: 7,
        }.get(cmd)
        if expected is None:
            if len(buf) >= 4:
                raise ValueError(f"unknown unencrypted command 0x{cmd:04x}: {bytes(buf).hex()}")
            return None
        if len(buf) < expected:
            return None
        frame = bytes(buf[:expected])
        del buf[:expected]
        return frame

    async def wait_for(self, command_id: int, source: str | None = None, timeout: float = 20) -> bytes:
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"timed out waiting for 0x{command_id:04x}")
            got_source, got_cmd, got_payload = await asyncio.wait_for(self.queue.get(), remaining)
            print(f"< {got_source} 0x{got_cmd:04x} {got_payload.hex()}")
            if got_cmd == 0x0012:
                code = got_payload[0] if got_payload else None
                raise RuntimeError(f"Nuki error report code=0x{code:02x} payload={got_payload.hex()}")
            if got_cmd == command_id and (source is None or source == got_source):
                return got_payload


async def find_nuki(timeout: float = 8) -> str:
    devices = await BleakScanner.discover(timeout=timeout, return_adv=True)
    candidates = []
    for device, adv in devices.values():
        name = device.name or adv.local_name or ""
        manufacturer = {k: v.hex() for k, v in (adv.manufacturer_data or {}).items()}
        if "nuki" in name.lower() or "a92ee200550111e4916c0800200c9a66" in "".join(manufacturer.values()):
            candidates.append((adv.rssi, name, device.address, manufacturer))
    candidates.sort(reverse=True)
    if not candidates:
        raise RuntimeError("No Nuki lock found nearby")
    for rssi, name, address, manufacturer in candidates:
        print(f"found {name or '<unnamed>'} {address} rssi={rssi} mfg={manufacturer}")
    return candidates[0][2]


async def cmd_scan(args) -> None:
    await find_nuki(args.timeout)


async def cmd_services(args) -> None:
    address = args.address or await find_nuki(args.timeout)
    async with BleakClient(address, services=[PAIRING_SERVICE, KEYTURNER_SERVICE], timeout=12) as client:
        print("connected", client.is_connected, address)
        for service in client.services:
            print("service", service.uuid)
            for char in service.characteristics:
                print("  char", char.uuid, sorted(char.properties))


async def write(client: BleakClient, char: str, data: bytes) -> None:
    print(f"> {char} {data.hex()}")
    await client.write_gatt_char(char, data, response=True)


async def cmd_pair(args) -> None:
    address = args.address or await find_nuki(args.timeout)
    app_id = args.app_id if args.app_id is not None else random.randint(1, 0x7FFFFFFE)
    private_key = os.urandom(32)
    public_key = bindings.crypto_scalarmult_base(private_key)
    collector = FrameCollector()

    print("Put the Nuki lock into pairing mode now: press its button for about 5 seconds.")
    print(f"pairing as name={args.name!r} app_id={app_id}")

    async with BleakClient(address, services=[PAIRING_SERVICE, KEYTURNER_SERVICE], timeout=20) as client:
        await client.start_notify(PAIRING_IO, lambda _sender, data: collector.feed_pairing(bytes(data)))

        await write(client, PAIRING_IO, command(CMD_REQUEST_DATA, CMD_PUBLIC_KEY.to_bytes(2, "little")))
        nuki_public_key = await collector.wait_for(CMD_PUBLIC_KEY, "pairing")
        if len(nuki_public_key) != 32:
            raise ValueError(f"unexpected public key length: {len(nuki_public_key)}")

        shared_key = bindings.crypto_box_beforenm(nuki_public_key, private_key)
        await write(client, PAIRING_IO, command(CMD_PUBLIC_KEY, public_key))

        challenge = await collector.wait_for(CMD_CHALLENGE, "pairing")
        auth = hmac_sha256(shared_key, public_key + nuki_public_key + challenge)
        await write(client, PAIRING_IO, command(CMD_AUTH_AUTHENTICATOR, auth))

        challenge = await collector.wait_for(CMD_CHALLENGE, "pairing")
        client_nonce = os.urandom(32)
        auth_data = (
            bytes([0]) +
            app_id.to_bytes(4, "little") +
            pad_name(args.name) +
            client_nonce +
            challenge
        )
        auth = hmac_sha256(shared_key, auth_data)
        await write(client, PAIRING_IO, command(CMD_AUTH_DATA, auth + auth_data[:-32]))

        payload = await collector.wait_for(CMD_AUTH_ID, "pairing")
        authenticator, auth_id_le, lock_uuid, nonce = struct.unpack("<32s4s16s32s", payload[:84])
        auth_id = int.from_bytes(auth_id_le, "little")
        print(f"authorized auth_id={auth_id} uuid={lock_uuid.hex()}")

        confirm_auth = hmac_sha256(shared_key, auth_id_le + nonce)
        await write(client, PAIRING_IO, command(CMD_AUTH_ID_CONFIRM, confirm_auth + auth_id_le))
        status_payload = await collector.wait_for(CMD_STATUS, "pairing")
        print(f"pairing status={status_payload[0]}")

    credentials = {
        "address": address,
        "name": args.name,
        "app_id": app_id,
        "authorization_id": auth_id,
        "shared_key_hex": shared_key.hex(),
        "private_key_hex": private_key.hex(),
        "public_key_hex": public_key.hex(),
        "nuki_public_key_hex": nuki_public_key.hex(),
        "lock_uuid_hex": lock_uuid.hex(),
    }
    args.credentials.parent.mkdir(parents=True, exist_ok=True)
    args.credentials.write_text(json.dumps(credentials, indent=2) + "\n")
    print(f"saved credentials to {args.credentials}")


def load_credentials(path: Path) -> dict:
    if not path.exists():
        raise FileNotFoundError(f"credentials not found: {path}. Run pair first.")
    return json.loads(path.read_text())


def parse_state(payload: bytes) -> dict:
    names = {
        0x00: "uncalibrated",
        0x01: "locked",
        0x02: "unlocking",
        0x03: "unlocked",
        0x04: "locking",
        0x05: "unlatched",
        0x06: "unlocked_lock_n_go",
        0x07: "unlatching",
        0xFC: "calibration",
        0xFD: "boot_run",
        0xFE: "motor_blocked",
        0xFF: "undefined",
    }
    if len(payload) < 2:
        return {"raw": payload.hex()}
    return {
        "nuki_state": payload[0],
        "lock_state": payload[1],
        "lock_state_name": names.get(payload[1], "unknown"),
        "raw": payload.hex(),
    }


async def with_user_connection(args, fn) -> None:
    creds = load_credentials(args.credentials)
    shared_key = bytes.fromhex(creds["shared_key_hex"])
    auth_id = int(creds["authorization_id"])
    address = args.address or creds["address"]
    collector = FrameCollector(shared_key)
    async with BleakClient(address, services=[KEYTURNER_SERVICE], timeout=15) as client:
        await client.start_notify(USER_IO, lambda _sender, data: collector.feed_user(bytes(data)))
        await fn(client, collector, creds, auth_id, shared_key)


async def cmd_state(args) -> None:
    async def run(client, collector, _creds, auth_id, shared_key):
        await write(client, USER_IO, encrypted_command(auth_id, shared_key, CMD_REQUEST_DATA, CMD_KEYTURNER_STATES.to_bytes(2, "little")))
        payload = await collector.wait_for(CMD_KEYTURNER_STATES, "user")
        print(json.dumps(parse_state(payload), indent=2))

    await with_user_connection(args, run)


async def cmd_action(args) -> None:
    action = ACTION_LOCK if args.action == "lock" else ACTION_UNLOCK
    if not args.execute:
        print(f"Dry run only. Add --execute to send {args.action}.")
        return

    async def run(client, collector, creds, auth_id, shared_key):
        await write(client, USER_IO, encrypted_command(auth_id, shared_key, CMD_REQUEST_DATA, CMD_CHALLENGE.to_bytes(2, "little")))
        challenge = await collector.wait_for(CMD_CHALLENGE, "user")
        payload = (
            bytes([action]) +
            int(creds["app_id"]).to_bytes(4, "little") +
            bytes([0]) +
            challenge
        )
        await write(client, USER_IO, encrypted_command(auth_id, shared_key, CMD_LOCK_ACTION, payload))
        for _ in range(5):
            source, cmd, payload = await asyncio.wait_for(collector.queue.get(), 20)
            print(f"< {source} 0x{cmd:04x} {payload.hex()}")
            if cmd == CMD_KEYTURNER_STATES:
                print(json.dumps(parse_state(payload), indent=2))
            if cmd == CMD_STATUS and payload and payload[0] == 0:
                print("complete")
                return

    await with_user_connection(args, run)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Mac-side Nuki BLE protocol harness")
    parser.add_argument("--credentials", type=Path, default=DEFAULT_CREDENTIALS)
    parser.add_argument("--address")
    parser.add_argument("--timeout", type=float, default=8)
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("scan").set_defaults(func=cmd_scan)
    sub.add_parser("services").set_defaults(func=cmd_services)

    pair = sub.add_parser("pair")
    pair.add_argument("--name", default="SuuntoNuki")
    pair.add_argument("--app-id", type=int)
    pair.set_defaults(func=cmd_pair)

    state = sub.add_parser("state")
    state.set_defaults(func=cmd_state)

    for action in ["lock", "unlock"]:
        p = sub.add_parser(action)
        p.add_argument("--execute", action="store_true")
        p.set_defaults(func=cmd_action, action=action)

    return parser


async def main() -> None:
    args = build_parser().parse_args()
    await args.func(args)


if __name__ == "__main__":
    asyncio.run(main())
