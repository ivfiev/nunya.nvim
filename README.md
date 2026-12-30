# Nunya

Manually encrypt and decrypt selections in Neovim. Intended for low-stakes
personal notes. Requires Neovim 0.11+ with LuaJIT. No external dependencies.

https://github.com/user-attachments/assets/80a499f5-3d99-4c0e-be4c-b1eeb0076945


## Installation

### lazy.nvim

Add this local checkout to your plugin specs. Replace the path with the
project root. Remove any separate runtime path or deferred loader for Nunya.

```lua
{
  "ivfiev/nunya.nvim",
  cmd = "Nunya",
}
```

lazy.nvim loads the plugin on demand. No settings are required.

### Other package managers

Install the project as a standard Neovim plugin. For native packages, place
the checkout under `stdpath("data")/site/pack/local/start/nunya.nvim`.
Neovim registers `:Nunya` when it loads the plugin. If you manually add the
plugin to the runtime path after startup, call `require("nunya").setup()`.

### Try without installing

From the project directory, start Neovim with the plugin loaded.

```sh
nvim --cmd 'set runtimepath^=.' notes.md
```

## Usage

1. Run `:Nunya password your phrase here` with a unique passphrase.
   It applies to all buffers in this session. Omit the phrase for a hidden prompt.
2. Select characters with `v` or whole lines with `V`. Type `:`, keep the
   automatic `'<,'>` range, and enter `Nunya encrypt`.
3. Check that the selection became a `{nunya:…}` block. Use `:write` to save.
4. Put the cursor inside the block, press `va{` and run `:Nunya decrypt`.
   A wrong phrase, incomplete selection or damaged block triggers a
   `decryption failed` warning and leaves the buffer unchanged.
5. After editing, select the plaintext and encrypt it again **before saving**.
   If you only wanted to read it, press `u` immediately after decrypting.

The Base64 text wraps at 100 characters per line, including the opening
`{nunya:` and closing `}`. The braces avoid Markdown link syntax.
Use `gv` immediately after either operation to reselect the result.
Rectangular selections are unsupported.

Type `:Nunya ` with a trailing space and press Tab for native completion.
With blink.cmp's command-line menu enabled, actions appear automatically.
Visual ranges offer only `encrypt` and `decrypt`. Nunya never suggests passphrases.

## Passphrase history

The inline form puts the phrase in command history in plain text. Use `q:`
to browse previous commands. If [ShaDa](https://neovim.io/doc/user/options/#shada-:)
saves command history, anyone with access to it can read the phrase across
sessions. History entries can expire. Keep a separate copy if losing the
notes would matter.

The [hidden prompt](https://neovim.io/doc/user/vimfn/#inputsecret()) keeps
the phrase out of history. `:Nunya clear` clears the active
phrase and cached keys and leaves both history and decrypted text in place.

## How encryption works

1. Open your note and run `:Nunya password`. Nunya combines your passphrase
   with the first block's salt, or a random salt for a new note. It derives
   a 32-byte master key with 600,000 rounds of [PBKDF2-HMAC-SHA256](https://www.rfc-editor.org/rfc/rfc8018#section-5.2).
2. Each encryption generates a random block ID. Nunya derives a fresh key
   from the master key and ID, encrypts the selection with
   [ChaCha20](https://www.rfc-editor.org/rfc/rfc8439), and uses a separate key
   to compute an HMAC-SHA256 authentication tag.
3. The Base64 payload contains the salt, block ID, encrypted text and tag.
   Nunya checks the tag before decrypting. Only authenticated blocks can
   supply a salt for new writes. Blocks sharing a salt are linkable.

The plugin retains the passphrase and caches one master key per salt across
buffers. Deriving each key takes about half a second on the test machine.
If the first block fails authentication, Nunya waits until you encrypt to
derive a fresh write key. Setting or clearing the phrase drops the old session.

## Limits

Nunya only edits the buffer. It never writes files, installs autocommands,
or changes editor settings. Saving while text is decrypted writes plaintext.
Check any autosave plugins. [Swap files](https://neovim.io/doc/user/recover/)
and [persistent undo](https://neovim.io/doc/user/undo/) can also retain plaintext.
To disable both for a buffer, run `:setlocal noswapfile noundofile` before
working with plaintext. This gives up crash recovery and persistent undo for
that buffer. Keep a backup and remember the passphrase. There is no reset.

This Lua implementation has not been independently audited.

## Test

The Lua suite checks both directions against a fixed reference block.

```sh
nvim --clean --headless -l tests/nunya.lua
```

The optional interoperability test exchanges freshly encrypted blocks in
both directions. Only this test requires Python 3 and the OpenSSL CLI.

```sh
python3 tests/interop.py
```
