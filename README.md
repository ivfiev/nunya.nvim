# nunya.nvim

Buffer content encryption.

Vibe-coded in Lua for Neovim 0.11+ with LuaJIT. No external dependencies.

> **For low-stakes notes only.** Nunya aims to keep selected text private
> if someone gets a copy of your files. The Lua cryptography is unaudited.

<br>

https://github.com/user-attachments/assets/8b760439-7a3a-481c-8bfb-2335e460d02c

## Install

Sample [lazy.nvim](https://github.com/folke/lazy.nvim) installation.

```lua
{
    "ivfiev/nunya.nvim",
    cmd = "Nunya",
    keys = {
        { "<leader>np", "<Cmd>Nunya password<CR>", desc = "Nunya: Set passphrase" },
        { "<leader>nr", "<Cmd>Nunya remember<CR>", desc = "Nunya: Remember passphrase" },
        { "<leader>nf", "<Cmd>Nunya forget<CR>", desc = "Nunya: Forget passphrase" },
        { "<leader>ne", ":Nunya encrypt<CR>", mode = "x", silent = true, desc = "Nunya: Encrypt selection" },
        { "<leader>nd", ":Nunya decrypt<CR>", mode = "x", silent = true, desc = "Nunya: Decrypt selection" },
        { "<leader>ne", "vip:Nunya encrypt<CR>", silent = true, desc = "Nunya: Encrypt paragraph" },
        { "<leader>nd", "va}:Nunya decrypt<CR>", silent = true, desc = "Nunya: Decrypt block" },
    },
},
```

## Use

**Re-encrypt before saving.** Nunya has no save hooks. Saving or autosaving
a decrypted buffer writes plaintext to disk.

| Command | What it does |
| --- | --- |
| `:Nunya password` | Opens a hidden prompt. The passphrase overrides saved entries across buffers. |
| `:Nunya encrypt` | Replaces a `v` or `V` selection with a `{nunya:…}` block. |
| `:Nunya decrypt` | Restores the text. Use `va{` inside a block to select it first. |
| `:Nunya remember` | Saves the manual passphrase for the global working directory without overwriting existing entries. |
| `:Nunya forget` | Removes that directory’s entry and clears cached sessions. |
| `:Nunya status` | Shows the passphrase source for this buffer. |
| `:Nunya clear` | Drops cached sessions and resumes automatic lookup. |

Keep the `'<,'>` range Neovim inserts in Visual mode. For a quick peek, press
`u` immediately after decrypting. To keep Git diffs clean, use `gv:Nunya encrypt`
on the unchanged text before decrypting another block. If Nunya warns that
`gv` would include adjacent text, use `u` instead.

Use `:verbose Nunya password` to time key derivation. In Visual mode,
`:'<,'>verbose Nunya encrypt` and `:'<,'>verbose Nunya decrypt` show
the input and output byte counts, total time and either the time spent
deriving keys or a cache hit. Credentials/plaintext are not logged.

## Saved passphrases

The optional `:Nunya remember` command writes **plaintext passphrases** to
`vim.fn.stdpath("state") .. "/nunya/nunya.json"`. Anyone who can read this
file can use them. Keep it out of Git and shared backups. Nunya creates the
directory with mode `0700` and the file with `0600` on Unix. Windows uses
inherited permissions.

Example for one project

```vim
:cd ~/dev/notes
:Nunya password
:Nunya remember
:Nunya clear
```

After `:Nunya clear` or a restart, the closest saved directory containing
the file wins. A project entry overrides a home directory entry. With no
match, Nunya asks you to run `:Nunya password`.

## Security considerations

- **Passphrases.** Use a long, unique passphrase and the hidden prompt.
  An inline passphrase can persist in command history and ShaDa. A typo can
  encrypt new text under an unintended passphrase. Changing a saved entry
  does not re-encrypt existing blocks.
- **Editor access.** Plugins and attached language servers may see decrypted
  text before you save. `:Nunya clear` leaves the buffer and undo history
  intact and does not guarantee secure memory erasure.
- **Local copies.** [Swap](https://neovim.io/doc/user/recover/) and
  [persistent undo](https://neovim.io/doc/user/undo/) can retain plaintext.
  To disable both for this buffer, run `:setlocal noswapfile noundofile`
  before decrypting. This also disables swap-based crash recovery.
- **Git history.** Check for earlier plaintext commits before publishing.
  Encrypting a file leaves its history intact.

## How it works

Blocks wrap at 100 characters. The Base64 payload contains three fields.

```text
public salt (16 bytes) | authentication tag (24 bytes) | ciphertext
```

- **Salt.** Nunya uses the most recently authenticated block’s salt in each
  session, or generates a random salt if no block has been authenticated.
- **Key derivation.** [PBKDF2-HMAC-SHA256](https://www.rfc-editor.org/rfc/rfc8018#section-5.2)
  derives a 32-byte master key from the passphrase and salt in 600,000 iterations.
  [HKDF-Expand](https://www.rfc-editor.org/rfc/rfc5869#section-2.3) with SHA-256
  expands it to a 64-byte key, cached per salt.
- **Encryption.** [ChaCha-Daence](https://eprint.iacr.org/2020/067) produces
  identical blocks for the same text, passphrase and salt. This keeps Git
  diffs clean but reveals repeated text. Failed authentication during
  decryption leaves the buffer unchanged.

## Tests

```sh
nvim --clean --headless -l tests/nunya.lua  # Includes a fixed reference block
python3 tests/interop.py                   # Optional check with Python and OpenSSL 3+
```
