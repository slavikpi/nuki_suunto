import importlib.util
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "nuki_mac.py"
SPEC = importlib.util.spec_from_file_location("nuki_mac", SCRIPT)
nuki_mac = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(nuki_mac)


class NukiMacProtocolTest(unittest.TestCase):
    def test_encrypted_command_round_trip_validates_crc_over_plaintext(self):
        shared_key = bytes(range(32))
        auth_id = 0x01020304
        payload = nuki_mac.CMD_KEYTURNER_STATES.to_bytes(2, "little")

        frame = nuki_mac.encrypted_command(
            auth_id, shared_key, nuki_mac.CMD_REQUEST_DATA, payload
        )

        command_id, decrypted_payload = nuki_mac.decrypt_command(shared_key, frame)
        self.assertEqual(command_id, nuki_mac.CMD_REQUEST_DATA)
        self.assertEqual(decrypted_payload, payload)


if __name__ == "__main__":
    unittest.main()
