#!/usr/bin/env python3
"""Generate an Ed25519 keypair using the local compact25519 implementation.

The script compiles compact25519.c into a temporary shared library (unless
--library is provided), calls compact_ed25519_keygen through ctypes, and prints
material that can be copied into provisioning assets.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import secrets
import shutil
import subprocess
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parent
ED25519_SEED_SIZE = 32
ED25519_PUBLIC_KEY_SIZE = 32
ED25519_PRIVATE_KEY_SIZE = 64


def parse_seed(seed_hex: str | None) -> bytes:
    if seed_hex is None:
        return secrets.token_bytes(ED25519_SEED_SIZE)
    seed_hex = seed_hex.strip()
    if len(seed_hex) != ED25519_SEED_SIZE * 2:
        raise ValueError("--seed-hex must be exactly 64 hex characters")
    try:
        seed = bytes.fromhex(seed_hex)
    except ValueError as error:
        raise ValueError("--seed-hex must contain valid hexadecimal") from error
    return seed


def compiler_command(compiler: str, source: Path, output: Path) -> list[str]:
    if os.name == "nt":
        return [compiler, "-shared", "-O2", "-o", str(output), str(source)]
    return [compiler, "-shared", "-fPIC", "-O2", "-o", str(output), str(source)]


def build_library(compiler: str, directory: Path) -> Path:
    name = "compact25519_gen.dll" if os.name == "nt" else "libcompact25519_gen.so"
    output = directory / name
    command = compiler_command(compiler, ROOT / "compact25519.c", output)
    try:
        subprocess.run(command, cwd=ROOT, check=True, capture_output=True, text=True)
    except FileNotFoundError as error:
        raise RuntimeError(f"compiler not found: {compiler}") from error
    except subprocess.CalledProcessError as error:
        details = (error.stderr or error.stdout).strip()
        raise RuntimeError(f"failed to build shared library:\n{details}") from error
    return output


def load_library(path: Path) -> ctypes.CDLL:
    api = ctypes.CDLL(str(path))
    byte32 = ctypes.POINTER(ctypes.c_uint8)
    byte64 = ctypes.POINTER(ctypes.c_uint8)
    api.compact_ed25519_keygen.argtypes = [byte64, byte32, byte32]
    api.compact_ed25519_keygen.restype = None
    return api


def to_u8_array(data: bytes) -> ctypes.Array[ctypes.c_uint8]:
    return (ctypes.c_uint8 * len(data)).from_buffer_copy(data)


def render_c_array(name: str, value: bytes) -> str:
    elements = ", ".join(f"0x{byte:02x}" for byte in value)
    return f"static const uint8_t {name}[{len(value)}] = {{{elements}}};"


def generate_keypair(api: ctypes.CDLL, seed: bytes) -> tuple[bytes, bytes]:
    private_key = (ctypes.c_uint8 * ED25519_PRIVATE_KEY_SIZE)()
    public_key = (ctypes.c_uint8 * ED25519_PUBLIC_KEY_SIZE)()
    api.compact_ed25519_keygen(private_key, public_key, to_u8_array(seed))
    return bytes(private_key), bytes(public_key)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--seed-hex",
        help="32-byte seed in hex (64 characters). Omit to use secure randomness.",
    )
    parser.add_argument(
        "--library",
        type=Path,
        help="path to a prebuilt compact25519 shared library",
    )
    parser.add_argument(
        "--compiler",
        default=shutil.which("gcc") or shutil.which("clang") or "gcc",
        help="C compiler to use when --library is omitted",
    )
    parser.add_argument(
        "--format",
        choices=("json", "c"),
        default="json",
        help="output format for provisioning artifacts",
    )
    args = parser.parse_args()

    seed = parse_seed(args.seed_hex)

    if args.library:
        library_path = args.library.resolve()
        api = load_library(library_path)
        private_key, public_key = generate_keypair(api, seed)
    else:
        with tempfile.TemporaryDirectory(prefix="compact25519-") as temp_dir:
            library_path = build_library(args.compiler, Path(temp_dir))
            api = load_library(library_path)
            private_key, public_key = generate_keypair(api, seed)

    if args.format == "json":
        payload = {
            "seed_hex": seed.hex(),
            "public_key_hex": public_key.hex(),
            "private_key_hex": private_key.hex(),
        }
        print(json.dumps(payload, indent=2))
    else:
        print("#include <stdint.h>")
        print(render_c_array("ed25519_seed", seed))
        print(render_c_array("ed25519_public_key", public_key))
        print(render_c_array("ed25519_private_key", private_key))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
