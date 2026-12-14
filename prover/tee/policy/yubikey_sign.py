"""Signs a message with the Ed25519 key in PIV slot 9c of the one YubiKey
attached, as it is (no prehash), and prints the key and the signature in hex.

    ykman script --force yubikey_sign.py <message hex>

`tee-policy sign --yubikey` runs this. The PIN is asked for on the terminal.
"""

import contextlib
import getpass
import sys

from ykman import scripting
from yubikit.core.smartcard import SmartCardConnection
from yubikit.piv import KEY_TYPE, SLOT, PivSession

message = bytes.fromhex(sys.argv[1])
# Standard output carries only the key and the signature; ykman prints its
# request to insert a YubiKey there.
with contextlib.redirect_stdout(sys.stderr):
    device = scripting.single()
with device.open_connection(SmartCardConnection) as connection:
    piv = PivSession(connection)
    slot = piv.get_slot_metadata(SLOT.SIGNATURE)
    if slot.key_type != KEY_TYPE.ED25519:
        sys.exit(f"PIV slot 9c holds a {slot.key_type.name} key, not an Ed25519 key")
    key = slot.public_key.public_bytes_raw().hex()
    piv.verify_pin(getpass.getpass(f"PIV PIN of the YubiKey that holds {key}: "))
    print("Touch the YubiKey if it blinks.", file=sys.stderr)
    signature = piv.sign(SLOT.SIGNATURE, KEY_TYPE.ED25519, message, None)
print(key, signature.hex())
