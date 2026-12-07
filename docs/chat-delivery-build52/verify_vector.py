"""Verify the public Android interoperability fixture. Requires Python cryptography."""
import base64
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def sha256(data):
    return hashlib.sha256(data).digest()


def main():
    fixture = json.loads(Path(__file__).with_name("PUBLIC-VECTOR.json").read_text(encoding="utf-8-sig"))

    def blob(name):
        return base64.b64decode(fixture[name], validate=True)

    sender = Ed25519PublicKey.from_public_bytes(blob("sender_device_ed25519"))
    receiver = Ed25519PublicKey.from_public_bytes(blob("receiver_device_ed25519"))

    def frame(name, kind, key):
        wire = blob(name)
        assert wire[0] == 0xC0 and wire[5:7] == bytes([2, kind])
        assert int.from_bytes(wire[1:5], "big") == len(wire) - 5
        assert int.from_bytes(wire[207:211], "big") == len(wire) - 275
        key.verify(wire[-64:], b"Secure-DEVICE-TRANSPORT-v2\0" + wire[:-64])
        return wire

    def verify_response(data, response):
        assert response[7:39] == data[39:71] and response[39:71] == data[7:39]
        assert response[71:103] == data[103:135] and response[103:135] == data[71:103]
        assert response[135:207] == data[135:207]
        assert response[211:-64] == sha256(data)

    original = frame("original_data", 3, sender)
    repair = frame("repair_data", 3, sender)
    negative = frame("bootstrap_needed", 8, receiver)
    ack = frame("repair_ack", 7, receiver)
    sender.verify(blob("original_offer_signature"), b"Secure-C0-inline-repair-v1\0" + sha256(original))
    verify_response(original, negative)
    verify_response(repair, ack)
    assert original[211] == 0 and repair[211] == 1
    assert original[135:167] != repair[135:167] and original[175:207] != repair[175:207]

    wrapper = blob("repair_application_plaintext")
    assert wrapper[0] == 0x72 and wrapper[1:33] == original[175:207]
    assert wrapper[33:73] == original[135:175] and wrapper[73:105] == sha256(original)
    assert wrapper[137:] == blob("original_application_plaintext")
    assert wrapper[105:137] == sha256(wrapper[137:])
    logical = sha256(b"Secure-DEVICE-TRANSPORT-v1/job\0" + original[7:39] +
                     original[71:103] + original[175:207])
    assert fixture["visible_message_id"] == "dev_" + base64.urlsafe_b64encode(logical).decode().rstrip("=")
    print("Verified both DATA signatures, offer, negative, storage ACK, repair mapping and original visible ID.")


if __name__ == "__main__":
    main()
