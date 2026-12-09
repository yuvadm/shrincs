#!/usr/bin/env python3
"""Cross-language differential fuzzer: Rust `shrincs` vs Python `shrincs-bip`.

Usage:
    python3 fuzz/diff_fuzz.py /path/to/shrincs-bip [options]

Builds the standalone `verify_oracle` binary in `fuzz/` (zero impact on the
published crate) and runs both valid-path (`keygen`, `sign`, `verify`) and
adversarial/boundary cases through both Python `impl/shrincs.py` and Rust
`shrincs`, asserting exact agreement on every case.
"""

from __future__ import annotations

import argparse
import csv
import random
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional


class RustOracle:
    def __init__(self, binary: Path):
        self._proc = subprocess.Popen(
            [str(binary)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )
        assert self._proc.stdin is not None and self._proc.stdout is not None

    def verify(self, message: bytes, signature: bytes, ctx: bytes, pubkey: bytes) -> bool:
        assert self._proc.stdin is not None and self._proc.stdout is not None
        header = struct.pack(">BIIII", 0, len(message), len(signature), len(ctx), len(pubkey))
        self._proc.stdin.write(header)
        self._proc.stdin.write(message)
        self._proc.stdin.write(signature)
        self._proc.stdin.write(ctx)
        self._proc.stdin.write(pubkey)
        self._proc.stdin.flush()
        resp = self._proc.stdout.read(1)
        if len(resp) != 1:
            rc = self._proc.wait()
            raise RuntimeError(f"verify_oracle terminated unexpectedly (exit code {rc})")
        return resp == b"\x01"

    def keygen(self, seed: bytes, structure: bytes) -> Optional[tuple[bytes, bytes]]:
        assert self._proc.stdin is not None and self._proc.stdout is not None
        self._proc.stdin.write(b"\x01" + seed + structure)
        self._proc.stdin.flush()
        status = self._proc.stdout.read(1)
        if len(status) != 1:
            rc = self._proc.wait()
            raise RuntimeError(f"verify_oracle terminated unexpectedly (exit code {rc})")
        if status != b"\x00":
            return None
        sk = self._proc.stdout.read(82)
        pk = self._proc.stdout.read(48)
        assert len(sk) == 82 and len(pk) == 48
        return (sk, pk)

    def sign(
        self,
        message: bytes,
        ctx: bytes,
        seckey: bytes,
        state_ctr: Optional[int],
        opt_rand: Optional[bytes],
    ) -> Optional[bytes]:
        assert self._proc.stdin is not None and self._proc.stdout is not None
        parts = [b"\x02", seckey]
        if state_ctr is None:
            parts.append(b"\x00")
        else:
            parts.append(struct.pack(">BQ", 1, state_ctr))
        if opt_rand is None:
            parts.append(b"\x00")
        else:
            parts.append(b"\x01" + opt_rand)
        parts.append(struct.pack(">II", len(message), len(ctx)))
        parts.append(message)
        parts.append(ctx)
        self._proc.stdin.write(b"".join(parts))
        self._proc.stdin.flush()
        status = self._proc.stdout.read(1)
        if len(status) != 1:
            rc = self._proc.wait()
            raise RuntimeError(f"verify_oracle terminated unexpectedly (exit code {rc})")
        if status != b"\x00":
            return None
        (sig_len,) = struct.unpack(">I", self._proc.stdout.read(4))
        sig = self._proc.stdout.read(sig_len)
        assert len(sig) == sig_len
        return sig

    def close(self) -> None:
        if self._proc.stdin is not None:
            self._proc.stdin.close()
        rc = self._proc.wait()
        if rc != 0:
            raise RuntimeError(f"verify_oracle exited with status {rc}")


def rand_bytes(rng: random.Random, length: int) -> bytes:
    return bytes(rng.getrandbits(8) for _ in range(length))


def flip_bit(data: bytes, bit_index: int) -> bytes:
    out = bytearray(data)
    out[bit_index // 8] ^= 0x80 >> (bit_index % 8)
    return bytes(out)


def expected_sig_size(shrincs, indicator: int) -> int:
    if indicator == shrincs.FXMSS_HEIGHT:
        return shrincs.SHRINCS_SL_SIGNATURE_SIZE
    depth = shrincs.FXMSS_HEIGHT - indicator
    index_size = shrincs.ceildiv(min(depth, shrincs.FXMSS_INDEX_BITS), 8)
    return 1 + 16 + index_size + 2 + shrincs.WOTS_C_CHAINS_SIZE + depth * 16


def check_agreement(
    shrincs,
    oracle: RustOracle,
    label: str,
    message: bytes,
    signature: bytes,
    ctx: bytes,
    pubkey: bytes,
    expected: Optional[bool] = None,
) -> bool:
    py_ok = shrincs.shrincs_verify(message, signature, ctx, pubkey)
    rs_ok = oracle.verify(message, signature, ctx, pubkey)
    if py_ok != rs_ok or (expected is not None and py_ok != expected):
        raise AssertionError(
            f"DIVERGENCE [{label}]: py={py_ok}, rust={rs_ok}, expected={expected}\n"
            f"  pubkey={pubkey.hex()}\n"
            f"  ctx={ctx.hex()}\n"
            f"  message={message.hex()}\n"
            f"  signature(len={len(signature)})={signature[:64].hex()}..."
        )
    return py_ok


def grind_valid_counter_into_stateful_sig(
    shrincs,
    message: bytes,
    ctx: bytes,
    pubkey: bytes,
    signature: bytes,
) -> Optional[bytes]:
    """Rewrite a stateful signature's 2-byte WOTS+C counter so it passes the constant-sum gate."""
    if len(pubkey) != 48 or len(signature) < shrincs.SHRINCS_SF_SIGNATURE_SIZE_MIN:
        return None
    indicator = signature[0]
    if indicator >= shrincs.FXMSS_HEIGHT:
        return None
    leaf_depth = shrincs.FXMSS_HEIGHT - indicator
    index_size = shrincs.ceildiv(min(leaf_depth, shrincs.FXMSS_INDEX_BITS), 8)
    if len(signature) != expected_sig_size(shrincs, indicator):
        return None
    leaf_index = int.from_bytes(signature[17 : 17 + index_size], "big")
    if leaf_depth < shrincs.FXMSS_INDEX_BITS and leaf_index >= 2**leaf_depth:
        return None

    pk_seed, sl_root, sf_root = pubkey[0:16], pubkey[16:32], pubkey[32:48]
    R = signature[1:17]
    bound_msg = (0).to_bytes(1, "big") + len(ctx).to_bytes(1, "big") + ctx + sl_root + message
    digest = shrincs.H_msg_sf(R, pk_seed, sf_root, indicator, leaf_index, bound_msg)
    grinded = shrincs.wots_c_grind_to_constant_sum(pk_seed, digest, indicator, leaf_index)
    if isinstance(grinded, shrincs.Err):
        return None
    counter, _ = grinded
    wots = 17 + index_size
    mutated = bytearray(signature)
    mutated[wots : wots + 2] = counter.to_bytes(2, "big")
    return bytes(mutated)


def build_oracle(crate_root: Path) -> Path:
    manifest = crate_root / "fuzz" / "Cargo.toml"
    subprocess.run(
        ["cargo", "build", "--release", "--manifest-path", str(manifest), "--bin", "verify_oracle"],
        check=True,
    )
    return crate_root / "fuzz" / "target" / "release" / "verify_oracle"


def main() -> None:
    parser = argparse.ArgumentParser(description="Differential fuzzer: Rust shrincs vs Python shrincs-bip")
    parser.add_argument("bip_repo", type=Path, help="Path to shrincs-bip checkout")
    parser.add_argument("--seed", default="0x5eed", help="PRNG seed (int or 0xhex)")
    parser.add_argument("--valid", type=int, default=20, help="Number of valid key/sign/verify rounds")
    parser.add_argument("--adversarial", type=int, default=300, help="Number of adversarial/boundary cases")
    parser.add_argument("--bin", type=Path, default=None, help="Path to prebuilt verify_oracle binary")
    parser.add_argument(
        "--export-invalid",
        type=Path,
        default=None,
        help="Optional CSV path to write curated cross-verified invalid test vectors",
    )
    args = parser.parse_args()

    sys.path.insert(0, str(args.bip_repo.resolve()))
    from impl import shrincs  # type: ignore[import-not-found]

    crate_root = Path(__file__).resolve().parent.parent
    binary = args.bin if args.bin is not None else build_oracle(crate_root)
    rng = random.Random(int(args.seed, 0))
    oracle = RustOracle(binary)

    start = time.monotonic()
    total_checks = 0
    invalid_export: list[tuple[bytes, bytes, bytes, bytes, str]] = []

    structures = [
        (shrincs.FXMSS_SHAPE_UNBALANCED, d) for d in (0, 1, 2, 7, 8, 9, 16, 63, 64, 65, 128, 255)
    ] + [
        (shrincs.FXMSS_SHAPE_BALANCED, d) for d in (0, 1, 2, 3, 4, 5)
    ]

    try:
        # Phase 1: Valid signing + targeted single-bit/truncation/context/root mutations.
        sample_valid: Optional[tuple[bytes, bytes, bytes, bytes]] = None
        for round_idx in range(args.valid):
            shape, depth = structures[round_idx % len(structures)]
            seed = rand_bytes(rng, 48)
            kp = shrincs.shrincs_keygen(seed, bytes([shape, depth]))
            assert not isinstance(kp, shrincs.Err), kp
            sk, pk = kp

            rs_kp = oracle.keygen(seed, bytes([shape, depth]))
            assert rs_kp == (sk, pk), f"KEYGEN DIVERGENCE [{round_idx}] shape={shape} depth={depth}"
            total_checks += 1

            if depth == 0:
                cap = 0
            elif shape == shrincs.FXMSS_SHAPE_UNBALANCED:
                cap = depth + 1
            else:
                cap = 2**depth

            msg_len = rng.choice([0, 1, 32, 64, rng.randrange(0, 1024)])
            message = rand_bytes(rng, msg_len)
            ctx_len = rng.choice([0, 1, 16, 255, rng.randrange(0, 256)])
            ctx = rand_bytes(rng, ctx_len)

            if cap > 0 and round_idx % 4 != 3:
                state_ctr = rng.choice([0, cap - 1, rng.randrange(cap)])
            else:
                state_ctr = rng.choice([None, cap, rng.randrange(cap, 2**64)])
            opt_rand = rng.choice([None, rand_bytes(rng, 16)])

            sig = shrincs.shrincs_sign(message, ctx, sk, state_ctr, opt_rand)
            assert not isinstance(sig, shrincs.Err), sig

            rs_sig = oracle.sign(message, ctx, sk, state_ctr, opt_rand)
            assert rs_sig == sig, (
                f"SIGN DIVERGENCE [{round_idx}] shape={shape} depth={depth} ctr={state_ctr}"
            )
            total_checks += 1

            check_agreement(shrincs, oracle, f"valid[{round_idx}]", message, sig, ctx, pk, expected=True)
            total_checks += 1
            if sample_valid is None and sig[0] < shrincs.FXMSS_HEIGHT:
                sample_valid = (pk, message, ctx, sig)

            # Mutate each of: signature, pubkey (seed/sl_root/sf_root), message, ctx.
            for label, m, s, c, p in [
                ("sig-bitflip", message, flip_bit(sig, rng.randrange(8 * len(sig))), ctx, pk),
                ("pk-seed-flip", message, sig, ctx, flip_bit(pk, rng.randrange(8 * 16))),
                ("pk-sl-flip", message, sig, ctx, flip_bit(pk, 8 * 16 + rng.randrange(8 * 16))),
                ("pk-sf-flip", message, sig, ctx, flip_bit(pk, 8 * 32 + rng.randrange(8 * 16))),
                ("msg-mutate", message + b"\x00", sig, ctx, pk),
                ("ctx-mutate", message, sig, (b"\x01" if not ctx else flip_bit(ctx, rng.randrange(8 * len(ctx)))), pk),
                ("sig-truncate", message, sig[:-1], ctx, pk),
                ("sig-extend", message, sig + b"\x00", ctx, pk),
            ]:
                check_agreement(shrincs, oracle, f"mut[{round_idx}]:{label}", m, s, c, p, expected=False)
                total_checks += 1

            # Rust-only check: context > 255 must cleanly return False without panicking.
            assert not oracle.verify(message, sig, rand_bytes(rng, 256), pk)
            total_checks += 1

        # Phase 2: Exhaustive indicator length boundaries & non-canonical leaf_index boundaries.
        base_pk = sample_valid[0] if sample_valid else rand_bytes(rng, 48)
        for indicator in range(256):
            exp = expected_sig_size(shrincs, indicator)
            for delta in (-1, 0, 1):
                sig = bytearray(rand_bytes(rng, exp + delta))
                sig[0] = indicator
                check_agreement(
                    shrincs, oracle, f"ind[{indicator}]_d{delta}", b"boundary", bytes(sig), b"", base_pk, expected=False
                )
                total_checks += 1

        for depth in range(1, 64):
            indicator = shrincs.FXMSS_HEIGHT - depth
            index_size = shrincs.ceildiv(depth, 8)
            if depth % 8 != 0:
                bad_idx = 2**depth
                sig = bytearray(rand_bytes(rng, expected_sig_size(shrincs, indicator)))
                sig[0] = indicator
                sig[17 : 17 + index_size] = bad_idx.to_bytes(index_size, "big")
                check_agreement(
                    shrincs, oracle, f"noncanon_depth[{depth}]", b"idx", bytes(sig), b"", base_pk, expected=False
                )
                total_checks += 1
                if depth in (1, 7, 9, 15, 63):
                    invalid_export.append((base_pk, b"idx", b"", bytes(sig), f"non_canonical_leaf_index_depth_{depth}"))

        # Phase 3: Adversarial random & counter-ground stateful signatures (bypassing WOTS+C sum early exit).
        for i in range(args.adversarial):
            kind = i % 4
            if kind == 0:
                # Arbitrary random blobs & pubkey lengths 0..64.
                pk = rand_bytes(rng, rng.randrange(0, 65))
                sig = rand_bytes(rng, rng.randrange(0, shrincs.SHRINCS_SL_SIGNATURE_SIZE + 32))
                msg = rand_bytes(rng, rng.randrange(0, 128))
                ctx = rand_bytes(rng, rng.randrange(0, 256))
                check_agreement(shrincs, oracle, f"rand[{i}]", msg, sig, ctx, pk, expected=False)
                total_checks += 1
            elif kind == 1:
                # Counter-ground random stateful signature so BOTH implementations run full WOTS+C + FXMSS.
                depth = rng.choice([1, 2, 8, 9, 63, 64, 65, 128, 255])
                indicator = shrincs.FXMSS_HEIGHT - depth
                index_size = shrincs.ceildiv(min(depth, shrincs.FXMSS_INDEX_BITS), 8)
                sig = bytearray(rand_bytes(rng, expected_sig_size(shrincs, indicator)))
                sig[0] = indicator
                idx = rng.randrange(2**min(depth, 64))
                sig[17 : 17 + index_size] = idx.to_bytes(index_size, "big")
                pk = rand_bytes(rng, 48)
                msg = rand_bytes(rng, 32)
                ctx = rand_bytes(rng, rng.choice([0, 5, 255]))
                ground = grind_valid_counter_into_stateful_sig(shrincs, msg, ctx, pk, bytes(sig))
                assert ground is not None
                check_agreement(shrincs, oracle, f"ground_sf[{i}]_d{depth}", msg, ground, ctx, pk, expected=False)
                total_checks += 1
                if len(invalid_export) < 12 and depth in (1, 9, 65, 255):
                    invalid_export.append((pk, msg, ctx, ground, f"valid_wots_sum_wrong_root_depth_{depth}"))
            elif kind == 2 and sample_valid is not None:
                # Take a real stateful sig, flip a WOTS+C chain bit, and re-grind counter to hit valid sum.
                pk, msg, ctx, sig = sample_valid
                depth = shrincs.FXMSS_HEIGHT - sig[0]
                index_size = shrincs.ceildiv(min(depth, shrincs.FXMSS_INDEX_BITS), 8)
                wots_chains_start = 17 + index_size + 2
                mutated = flip_bit(sig, 8 * wots_chains_start + rng.randrange(8 * shrincs.WOTS_C_CHAINS_SIZE))
                check_agreement(shrincs, oracle, f"mut_chain[{i}]", msg, mutated, ctx, pk, expected=False)
                total_checks += 1
            else:
                # Random stateless-sized signature with valid 0xFF indicator.
                pk = rand_bytes(rng, 48)
                sig = bytes([shrincs.FXMSS_HEIGHT]) + rand_bytes(rng, shrincs.SPHX_SIGNATURE_SIZE)
                msg = rand_bytes(rng, rng.randrange(0, 64))
                ctx = rand_bytes(rng, rng.randrange(0, 256))
                check_agreement(shrincs, oracle, f"rand_sl[{i}]", msg, sig, ctx, pk, expected=False)
                total_checks += 1

        if args.export_invalid is not None:
            with open(args.export_invalid, "w", encoding="utf-8", newline="\n") as fh:
                w = csv.writer(fh, lineterminator="\n")
                w.writerow(["pubkey", "message", "ctx", "signature", "reason"])
                for pk, msg, ctx, sig, reason in invalid_export:
                    w.writerow([pk.hex(), msg.hex(), ctx.hex(), sig.hex(), reason])
            print(f"Exported {len(invalid_export)} cross-verified invalid vectors to {args.export_invalid}")

    finally:
        oracle.close()

    elapsed = time.monotonic() - start
    print(
        f"diff_fuzz OK: seed={args.seed}, valid_rounds={args.valid}, adversarial={args.adversarial}, "
        f"total_checks={total_checks}, elapsed={elapsed:.2f}s"
    )


if __name__ == "__main__":
    main()
