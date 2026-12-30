# nunya.nvim

Buffer content encryption.

Vibe-coded in Lua for Neovim 0.11+ with LuaJIT. No external dependencies.

https://github.com/user-attachments/assets/80a499f5-3d99-4c0e-be4c-b1eeb0076945

## Install

Sample [lazy.nvim](https://github.com/folke/lazy.nvim) installation.

```lua
{
    "ivfiev/nunya.nvim",
    cmd = "Nunya",
    keys = { "<leader>np" },
    config = function()
        vim.keymap.set("n", "<leader>np", ":Nunya password ")
        vim.keymap.set("x", "<leader>ne", ":Nunya encrypt<CR>", { silent = true })
        vim.keymap.set("x", "<leader>nd", ":Nunya decrypt<CR>", { silent = true })
        vim.keymap.set("n", "<leader>ne", "vip:Nunya encrypt<CR>", { silent = true })
        vim.keymap.set("n", "<leader>nd", "va}:Nunya decrypt<CR>", { silent = true })
    end,
},
```

## Use

| Command | What it does |
| --- | --- |
| `:Nunya password` | Prompts for a passphrase shared across buffers. |
| `:Nunya encrypt` | Replaces a selection made with `v` or `V` with a `{nunya:…}` block. |
| `:Nunya decrypt` | Restores the text. Press `va{` anywhere inside a block to select it first. |
| `:Nunya clear` | Forgets the active passphrase and cached keys. Decrypted text stays in the buffer. |

Keep the `'<,'>` range Neovim inserts in Visual mode. Press `gv` to reselect
the result, or `u` to undo a quick peek. Rectangular selections are unsupported.

**Re-encrypt before saving.** Nunya has no save hooks. Writing the buffer
while a block is decrypted saves the plaintext, including when a plugin autosaves.

## How it works

Each block wraps at 100 characters. Inside the braces, the Base64 payload
contains four fields in order.

```text
salt (16 bytes) | block ID (16 bytes) | ciphertext | authentication tag (32 bytes)
```

- **Key derivation.** [PBKDF2-HMAC-SHA256](https://www.rfc-editor.org/rfc/rfc8018#section-5.2)
  derives a 32-byte master key from the passphrase and salt in 600,000 iterations.
  Open the note before setting the passphrase to prepare the first block’s key.
  Nunya caches one key per salt across buffers.
- **Encryption.** Each write gets a random block ID. Nunya uses it to derive
  a fresh [ChaCha20](https://www.rfc-editor.org/rfc/rfc8439) key, so encrypting the
  same text twice produces different blocks. A shared salt still links blocks.
- **Verification.** Nunya checks the HMAC-SHA256 tag with a separate key
  before decrypting. A wrong passphrase or damaged block leaves the buffer unchanged.

## Privacy

Nunya is an unaudited implementation for low-stakes personal notes.

- `:Nunya password` uses a hidden prompt. The inline form, `:Nunya password my phrase`,
  puts the phrase in command history, which ShaDa can save across sessions.
  `:Nunya clear` leaves that history intact.
- [Swap](https://neovim.io/doc/user/recover/) and [persistent undo](https://neovim.io/doc/user/undo/)
  can retain plaintext. Run `:setlocal noswapfile noundofile` before decrypting
  if you can forgo crash recovery and persistent undo for that buffer.

## Tests

```sh
nvim --clean --headless -l tests/nunya.lua  # Includes a fixed reference block
python3 tests/interop.py                   # Optional two-way check with Python and OpenSSL
```
