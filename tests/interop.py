"""Cross-check Nunya with Python's standard library and OpenSSL ChaCha20."""

import base64
import hashlib
import hmac
import os
from pathlib import Path
import subprocess
import textwrap

phrase = "sample passphrase"
plaintext = ("sample document 📚\n" * 5).encode()


def keys(salt, block_id):
    master = hashlib.pbkdf2_hmac("sha256", phrase.encode(), salt, 600000)
    key = hmac.digest(master, b"nunya:encrypt" + block_id, "sha256")
    auth = hmac.digest(master, b"nunya:authenticate", "sha256")
    return key, auth


def chacha20(key, block_id, message):
    iv = (1).to_bytes(4, "little") + block_id[:12]
    return subprocess.check_output(
        ["openssl", "enc", "-chacha20", "-K", key.hex(), "-iv", iv.hex()],
        input=message,
    )


# Python encrypts, Lua authenticates and decrypts.
salt, block_id = os.urandom(16), os.urandom(16)
key, auth = keys(salt, block_id)
data = salt + block_id + chacha20(key, block_id, plaintext)
tag = hmac.digest(auth, b"nunya:" + data, "sha256")
block = textwrap.fill("{nunya:" + base64.b64encode(data + tag).decode() + "}", width=100)

lua_block = subprocess.check_output(
    ["nvim", "--clean", "--headless", "-l", "-", phrase, block, plaintext.decode()],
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

# Lua encrypts with fresh randomness, Python authenticates and decrypts.
assert lua_block.startswith("{nunya:") and lua_block.endswith("}")
raw = base64.b64decode("".join(lua_block[7:-1].splitlines()), validate=True)
salt, block_id, ciphertext, tag = raw[:16], raw[16:32], raw[32:-32], raw[-32:]
key, auth = keys(salt, block_id)
assert hmac.compare_digest(tag, hmac.digest(auth, b"nunya:" + raw[:-32], "sha256"))
assert chacha20(key, block_id, ciphertext) == plaintext
print("Python → Lua and Lua → Python passed")
