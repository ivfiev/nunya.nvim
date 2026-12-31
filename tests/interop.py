"""Cross-check Nunya with Python's standard library and OpenSSL 3+."""

import base64
import hashlib
import hmac
import os
from pathlib import Path
import struct
import subprocess
import textwrap


def chacha20(key, iv, message):
    return subprocess.check_output(
        ["openssl", "enc", "-chacha20", "-K", key.hex(), "-iv", iv.hex()],
        input=message,
    )


def hchacha20(key, nonce):
    # Undo ChaCha20's final word additions on the first and last rows.
    stream = chacha20(key, nonce, bytes(64))
    rows = struct.unpack("<8I", stream[:16] + stream[-16:])
    initial = struct.unpack("<8I", b"expand 32-byte k" + nonce)
    return struct.pack("<8I", *((x - y) % 2**32 for x, y in zip(rows, initial)))


def poly1305(key, data):
    return subprocess.check_output(
        ["openssl", "mac", "-binary", "-macopt", "hexkey:" + (key + bytes(16)).hex(), "POLY1305"],
        input=data,
    )


def encrypt(phrase, salt, plaintext):
    master = hashlib.pbkdf2_hmac("sha256", phrase.encode(), salt, 600000)
    key = hmac.digest(master, b"nunya:daence\x01", "sha256")
    auth = hmac.digest(master, key + b"nunya:daence\x02", "sha256")
    header = b"nunya:" + salt
    data = header + bytes(-len(header) % 16) + plaintext + bytes(-len(plaintext) % 16)
    data += struct.pack("<QQ", len(header), len(plaintext))
    a, b = poly1305(auth[:16], data), poly1305(auth[16:], data)
    tag = hchacha20(hchacha20(key, a), b)[:24]
    ciphertext = chacha20(hchacha20(key, tag[:16]), bytes(8) + tag[16:], plaintext)
    payload = base64.b64encode(salt + tag + ciphertext).decode()
    return textwrap.fill("{nunya:" + payload + "}", width=100)


if __name__ == "__main__":
    phrase = "sample passphrase"
    plaintext = "sample document 📚\n" * 5
    block = encrypt(phrase, os.urandom(16), plaintext.encode())
    lua_block = subprocess.check_output(
        ["nvim", "--clean", "--headless", "-l", "-", phrase, block, plaintext],
        cwd=Path(__file__).resolve().parents[1],
        text=True,
        input="""
vim.opt.runtimepath:prepend(".")
local crypto = require("nunya.crypto")
local session = crypto.prepare(arg[1])
assert(crypto.decrypt(session, arg[2]) == arg[3])
io.write(crypto.encrypt(session, arg[3]))
""",
    )
    assert lua_block == block
    print("Python and Lua produced identical blocks")
