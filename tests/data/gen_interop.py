#!/usr/bin/env python3
"""Generate public verification fixtures using the pinned Python reference."""

import csv
import sys
from pathlib import Path


def main():
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} <pinned shrincs-bip checkout>")
    sys.path.insert(0, str(Path(sys.argv[1]).resolve()))
    from impl import shrincs

    # Public, deterministic test inputs; never use these seeds for real keys.
    balanced = shrincs.shrincs_keygen(bytes(range(48)), bytes([1, 9]))
    unbalanced = shrincs.shrincs_keygen(bytes(reversed(range(48))), bytes([0, 3]))
    binary = bytes(range(256)) * 2
    cases = (
        (balanced, b"", bytes(range(255)), 0x101, None, 246),
        (unbalanced, binary, b"\x00\xff", 3, bytes(range(16)), 252),
        # Counter 4 is beyond the capacity of this depth-3 unbalanced tree.
        (unbalanced, binary, b"\x00\xff", 4, bytes(range(16)), 255),
    )
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(["pubkey", "message", "ctx", "signature"])
    for keypair, message, context, counter, rand, indicator in cases:
        secret, public = keypair
        signature = shrincs.shrincs_sign(message, context, secret, counter, rand)
        if not isinstance(signature, bytes) or signature[0] != indicator:
            raise RuntimeError("reference produced the wrong signature kind")
        if not shrincs.shrincs_verify(message, signature, context, public):
            raise RuntimeError("reference signature failed to verify")
        writer.writerow(data.hex() for data in (public, message, context, signature))


if __name__ == "__main__":
    main()
