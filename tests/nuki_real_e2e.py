import asyncio
import importlib.util
import os
import unittest
from argparse import Namespace
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
HARNESS = ROOT / "scripts" / "nuki_mac.py"
CREDENTIALS = ROOT / "secrets" / "nuki_credentials.json"

SPEC = importlib.util.spec_from_file_location("nuki_mac", HARNESS)
nuki_mac = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(nuki_mac)


def real_e2e_enabled():
    return os.environ.get("NUKI_REAL_E2E") == "1"


async def read_state():
    creds = nuki_mac.load_credentials(CREDENTIALS)
    shared_key = bytes.fromhex(creds["shared_key_hex"])
    auth_id = int(creds["authorization_id"])
    address = creds["address"]
    collector = nuki_mac.FrameCollector(shared_key)

    async with nuki_mac.BleakClient(address, services=[nuki_mac.KEYTURNER_SERVICE], timeout=15) as client:
        await client.start_notify(
            nuki_mac.USER_IO,
            lambda _sender, data: collector.feed_user(bytes(data)),
        )
        await nuki_mac.write(
            client,
            nuki_mac.USER_IO,
            nuki_mac.encrypted_command(
                auth_id,
                shared_key,
                nuki_mac.CMD_REQUEST_DATA,
                nuki_mac.CMD_KEYTURNER_STATES.to_bytes(2, "little"),
            ),
        )
        payload = await collector.wait_for(nuki_mac.CMD_KEYTURNER_STATES, "user")
        return nuki_mac.parse_state(payload)


async def run_action(action):
    args = Namespace(
        action=action,
        address=None,
        credentials=CREDENTIALS,
        execute=True,
    )
    await nuki_mac.cmd_action(args)


class NukiRealE2ETest(unittest.TestCase):
    @unittest.skipUnless(real_e2e_enabled(), "set NUKI_REAL_E2E=1 to actuate the physical Nuki lock")
    def test_real_lock_action_leaves_lock_locked(self):
        async def scenario():
            initial = await read_state()
            print(f"initial lock_state={initial.get('lock_state')} {initial.get('lock_state_name')}")

            if os.environ.get("NUKI_REAL_E2E_UNLOCK") == "1":
                await run_action("unlock")
                unlocked = await read_state()
                print(f"after unlock lock_state={unlocked.get('lock_state')} {unlocked.get('lock_state_name')}")
                self.assertEqual(unlocked.get("lock_state"), 3)

            await run_action("lock")
            final = await read_state()
            print(f"final lock_state={final.get('lock_state')} {final.get('lock_state_name')}")
            self.assertEqual(final.get("lock_state"), 1)

        asyncio.run(scenario())


if __name__ == "__main__":
    unittest.main()
