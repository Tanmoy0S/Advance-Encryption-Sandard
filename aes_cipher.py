"""Pure Python Advanced Encryption Standard (AES) project.

This module implements AES-128, AES-192, and AES-256 with ECB and CBC modes.
It is designed as a readable showcase project for learning and resume use.
"""

from __future__ import annotations

import argparse
import base64
import os
from pathlib import Path
from typing import Iterable


S_BOX = [
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B,
    0xFE, 0xD7, 0xAB, 0x76, 0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0,
    0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0, 0xB7, 0xFD, 0x93, 0x26,
    0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2,
    0xEB, 0x27, 0xB2, 0x75, 0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0,
    0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84, 0x53, 0xD1, 0x00, 0xED,
    0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F,
    0x50, 0x3C, 0x9F, 0xA8, 0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5,
    0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2, 0xCD, 0x0C, 0x13, 0xEC,
    0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14,
    0xDE, 0x5E, 0x0B, 0xDB, 0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C,
    0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79, 0xE7, 0xC8, 0x37, 0x6D,
    0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F,
    0x4B, 0xBD, 0x8B, 0x8A, 0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E,
    0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E, 0xE1, 0xF8, 0x98, 0x11,
    0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F,
    0xB0, 0x54, 0xBB, 0x16,
]

INV_S_BOX = [0] * 256
for index, value in enumerate(S_BOX):
    INV_S_BOX[value] = index

RCON = [
    0x00,
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36,
    0x6C, 0xD8, 0xAB, 0x4D, 0x9A,
]


def bytes_to_matrix(block: bytes) -> list[list[int]]:
    return [list(block[i:i + 4]) for i in range(0, len(block), 4)]


def matrix_to_bytes(matrix: Iterable[Iterable[int]]) -> bytes:
    return bytes(value for column in matrix for value in column)


def xor_bytes(left: bytes, right: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(left, right))


def pad(data: bytes, block_size: int = 16) -> bytes:
    padding_len = block_size - (len(data) % block_size)
    return data + bytes([padding_len] * padding_len)


def unpad(data: bytes, block_size: int = 16) -> bytes:
    if not data or len(data) % block_size != 0:
        raise ValueError("Invalid padded data length.")
    padding_len = data[-1]
    if padding_len < 1 or padding_len > block_size:
        raise ValueError("Invalid PKCS#7 padding.")
    if data[-padding_len:] != bytes([padding_len] * padding_len):
        raise ValueError("Invalid PKCS#7 padding bytes.")
    return data[:-padding_len]


def xtime(byte: int) -> int:
    return (((byte << 1) ^ 0x1B) & 0xFF) if (byte & 0x80) else (byte << 1)


def mix_single_column(column: list[int]) -> None:
    total = column[0] ^ column[1] ^ column[2] ^ column[3]
    first = column[0]
    column[0] ^= total ^ xtime(column[0] ^ column[1])
    column[1] ^= total ^ xtime(column[1] ^ column[2])
    column[2] ^= total ^ xtime(column[2] ^ column[3])
    column[3] ^= total ^ xtime(column[3] ^ first)


def mul_by_2(byte: int) -> int:
    return xtime(byte) & 0xFF


def mul_by_3(byte: int) -> int:
    return mul_by_2(byte) ^ byte


def mul_by_9(byte: int) -> int:
    return mul_by_2(mul_by_2(mul_by_2(byte))) ^ byte


def mul_by_11(byte: int) -> int:
    return mul_by_2(mul_by_2(mul_by_2(byte)) ^ byte) ^ byte


def mul_by_13(byte: int) -> int:
    return mul_by_2(mul_by_2(mul_by_2(byte) ^ byte)) ^ byte


def mul_by_14(byte: int) -> int:
    return mul_by_2(mul_by_2(mul_by_2(byte) ^ byte) ^ byte)


class AESCipher:
    """AES implementation with key expansion and block operations."""

    rounds_by_key_size = {16: 10, 24: 12, 32: 14}

    def __init__(self, key: bytes) -> None:
        if len(key) not in self.rounds_by_key_size:
            raise ValueError("AES key must be exactly 16, 24, or 32 bytes.")
        self.key = key
        self.rounds = self.rounds_by_key_size[len(key)]
        self.round_keys = self._expand_key(key)

    def _expand_key(self, master_key: bytes) -> list[list[list[int]]]:
        key_columns = bytes_to_matrix(master_key)
        iteration_size = len(master_key) // 4
        i = 1

        while len(key_columns) < (self.rounds + 1) * 4:
            word = key_columns[-1][:]

            if len(key_columns) % iteration_size == 0:
                word.append(word.pop(0))
                word = [S_BOX[byte] for byte in word]
                word[0] ^= RCON[i]
                i += 1
            elif iteration_size > 6 and len(key_columns) % iteration_size == 4:
                word = [S_BOX[byte] for byte in word]

            word = [value ^ previous for value, previous in zip(word, key_columns[-iteration_size])]
            key_columns.append(word)

        return [key_columns[index:index + 4] for index in range(0, len(key_columns), 4)]

    @staticmethod
    def add_round_key(state: list[list[int]], round_key: list[list[int]]) -> None:
        for column in range(4):
            for row in range(4):
                state[column][row] ^= round_key[column][row]

    @staticmethod
    def sub_bytes(state: list[list[int]]) -> None:
        for column in range(4):
            for row in range(4):
                state[column][row] = S_BOX[state[column][row]]

    @staticmethod
    def inv_sub_bytes(state: list[list[int]]) -> None:
        for column in range(4):
            for row in range(4):
                state[column][row] = INV_S_BOX[state[column][row]]

    @staticmethod
    def shift_rows(state: list[list[int]]) -> None:
        state[0][1], state[1][1], state[2][1], state[3][1] = (
            state[1][1], state[2][1], state[3][1], state[0][1]
        )
        state[0][2], state[1][2], state[2][2], state[3][2] = (
            state[2][2], state[3][2], state[0][2], state[1][2]
        )
        state[0][3], state[1][3], state[2][3], state[3][3] = (
            state[3][3], state[0][3], state[1][3], state[2][3]
        )

    @staticmethod
    def inv_shift_rows(state: list[list[int]]) -> None:
        state[0][1], state[1][1], state[2][1], state[3][1] = (
            state[3][1], state[0][1], state[1][1], state[2][1]
        )
        state[0][2], state[1][2], state[2][2], state[3][2] = (
            state[2][2], state[3][2], state[0][2], state[1][2]
        )
        state[0][3], state[1][3], state[2][3], state[3][3] = (
            state[1][3], state[2][3], state[3][3], state[0][3]
        )

    @staticmethod
    def mix_columns(state: list[list[int]]) -> None:
        for column in state:
            mix_single_column(column)

    @staticmethod
    def inv_mix_columns(state: list[list[int]]) -> None:
        for index, column in enumerate(state):
            a0, a1, a2, a3 = column
            state[index][0] = mul_by_14(a0) ^ mul_by_11(a1) ^ mul_by_13(a2) ^ mul_by_9(a3)
            state[index][1] = mul_by_9(a0) ^ mul_by_14(a1) ^ mul_by_11(a2) ^ mul_by_13(a3)
            state[index][2] = mul_by_13(a0) ^ mul_by_9(a1) ^ mul_by_14(a2) ^ mul_by_11(a3)
            state[index][3] = mul_by_11(a0) ^ mul_by_13(a1) ^ mul_by_9(a2) ^ mul_by_14(a3)

    def encrypt_block(self, plaintext_block: bytes) -> bytes:
        if len(plaintext_block) != 16:
            raise ValueError("AES works on 16-byte blocks.")

        state = bytes_to_matrix(plaintext_block)
        self.add_round_key(state, self.round_keys[0])

        for round_index in range(1, self.rounds):
            self.sub_bytes(state)
            self.shift_rows(state)
            self.mix_columns(state)
            self.add_round_key(state, self.round_keys[round_index])

        self.sub_bytes(state)
        self.shift_rows(state)
        self.add_round_key(state, self.round_keys[-1])
        return matrix_to_bytes(state)

    def decrypt_block(self, ciphertext_block: bytes) -> bytes:
        if len(ciphertext_block) != 16:
            raise ValueError("AES works on 16-byte blocks.")

        state = bytes_to_matrix(ciphertext_block)
        self.add_round_key(state, self.round_keys[-1])
        self.inv_shift_rows(state)
        self.inv_sub_bytes(state)

        for round_index in range(self.rounds - 1, 0, -1):
            self.add_round_key(state, self.round_keys[round_index])
            self.inv_mix_columns(state)
            self.inv_shift_rows(state)
            self.inv_sub_bytes(state)

        self.add_round_key(state, self.round_keys[0])
        return matrix_to_bytes(state)

    def encrypt_ecb(self, plaintext: bytes) -> bytes:
        padded = pad(plaintext)
        blocks = (padded[index:index + 16] for index in range(0, len(padded), 16))
        return b"".join(self.encrypt_block(block) for block in blocks)

    def decrypt_ecb(self, ciphertext: bytes) -> bytes:
        if len(ciphertext) % 16 != 0:
            raise ValueError("Ciphertext length must be a multiple of 16.")
        blocks = (ciphertext[index:index + 16] for index in range(0, len(ciphertext), 16))
        decrypted = b"".join(self.decrypt_block(block) for block in blocks)
        return unpad(decrypted)

    def encrypt_cbc(self, plaintext: bytes, iv: bytes | None = None) -> bytes:
        if iv is None:
            iv = os.urandom(16)
        if len(iv) != 16:
            raise ValueError("CBC mode requires a 16-byte IV.")

        padded = pad(plaintext)
        previous = iv
        ciphertext_blocks: list[bytes] = []

        for index in range(0, len(padded), 16):
            block = xor_bytes(padded[index:index + 16], previous)
            encrypted = self.encrypt_block(block)
            ciphertext_blocks.append(encrypted)
            previous = encrypted

        return iv + b"".join(ciphertext_blocks)

    def decrypt_cbc(self, ciphertext: bytes) -> bytes:
        if len(ciphertext) < 32 or len(ciphertext) % 16 != 0:
            raise ValueError("CBC data must include a 16-byte IV and full blocks.")

        iv = ciphertext[:16]
        payload = ciphertext[16:]
        previous = iv
        plaintext_blocks: list[bytes] = []

        for index in range(0, len(payload), 16):
            block = payload[index:index + 16]
            decrypted = self.decrypt_block(block)
            plaintext_blocks.append(xor_bytes(decrypted, previous))
            previous = block

        return unpad(b"".join(plaintext_blocks))


def parse_key(raw_key: str, key_format: str) -> bytes:
    if key_format == "utf8":
        key = raw_key.encode("utf-8")
    elif key_format == "hex":
        key = bytes.fromhex(raw_key)
    elif key_format == "base64":
        key = base64.b64decode(raw_key, validate=True)
    else:
        raise ValueError(f"Unsupported key format: {key_format}")

    if len(key) not in (16, 24, 32):
        raise ValueError("Parsed key must be 16, 24, or 32 bytes long.")
    return key


def read_input(text: str | None, input_file: str | None) -> bytes:
    if text is None and input_file is None:
        raise ValueError("Provide either --text or --input-file.")
    if text is not None and input_file is not None:
        raise ValueError("Use only one of --text or --input-file.")
    if text is not None:
        return text.encode("utf-8")
    return Path(input_file).read_bytes()


def write_output(output: bytes | str, output_file: str | None) -> None:
    if output_file is None:
        if isinstance(output, bytes):
            print(output.decode("utf-8"))
        else:
            print(output)
        return

    path = Path(output_file)
    if isinstance(output, bytes):
        path.write_bytes(output)
    else:
        path.write_text(output, encoding="utf-8")


def run_self_test() -> str:
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    plaintext = bytes.fromhex("00112233445566778899aabbccddeeff")
    expected_ciphertext = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")

    cipher = AESCipher(key)
    encrypted = cipher.encrypt_block(plaintext)
    if encrypted != expected_ciphertext:
        raise AssertionError("AES-128 test vector failed.")
    if cipher.decrypt_block(encrypted) != plaintext:
        raise AssertionError("AES block decryption failed.")

    message = b"Resume-ready AES project in Python."
    cbc_encrypted = cipher.encrypt_cbc(message, iv=bytes(range(16)))
    if cipher.decrypt_cbc(cbc_encrypted) != message:
        raise AssertionError("AES CBC round-trip failed.")

    return "Self-test passed: AES block and CBC mode verified."


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Pure Python AES implementation with ECB and CBC modes."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    for command_name in ("encrypt", "decrypt"):
        command_parser = subparsers.add_parser(command_name)
        command_parser.add_argument("--key", required=True, help="AES key value.")
        command_parser.add_argument(
            "--key-format",
            default="utf8",
            choices=("utf8", "hex", "base64"),
            help="How to decode the provided key.",
        )
        command_parser.add_argument(
            "--mode",
            default="cbc",
            choices=("cbc", "ecb"),
            help="Encryption mode. CBC prepends a random IV to the output.",
        )
        command_parser.add_argument("--text", help="UTF-8 text input.")
        command_parser.add_argument("--input-file", help="Path to a file to encrypt or decrypt.")
        command_parser.add_argument("--output-file", help="Optional destination path.")

    subparsers.add_parser("self-test", help="Run a built-in AES verification.")
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "self-test":
        print(run_self_test())
        return

    key = parse_key(args.key, args.key_format)
    cipher = AESCipher(key)

    if args.command == "encrypt":
        plaintext = read_input(args.text, args.input_file)
        if args.mode == "cbc":
            encoded = base64.b64encode(cipher.encrypt_cbc(plaintext)).decode("utf-8")
        else:
            encoded = base64.b64encode(cipher.encrypt_ecb(plaintext)).decode("utf-8")
        write_output(encoded, args.output_file)
        return

    encrypted_bytes = base64.b64decode(read_input(args.text, args.input_file), validate=True)
    if args.mode == "cbc":
        decrypted = cipher.decrypt_cbc(encrypted_bytes)
    else:
        decrypted = cipher.decrypt_ecb(encrypted_bytes)
    write_output(decrypted, args.output_file)


if __name__ == "__main__":
    main()
