-- Run from the project root with nvim --clean --headless -l tests/nunya.lua
vim.opt.runtimepath:prepend(".")
local nunya = require("nunya")
nunya.setup()
assert(vim.fn.exists(":Nunya") == 2)
vim.cmd.runtime("plugin/nunya.lua")
nunya.setup({})
local crypto = require("nunya.crypto")

local function suggestions(line)
  return vim.fn.getcompletion(line, "cmdline", true)
end

assert(vim.deep_equal(suggestions("Nunya p"), { "password" }))
assert(vim.deep_equal(suggestions("Nunya c"), { "clear" }))
assert(vim.deep_equal(suggestions("'<,'>Nunya "), { "encrypt", "decrypt" }))
assert(vim.deep_equal(suggestions("'<,'>Nunya de"), { "decrypt" }))
assert(#suggestions("Nunya password ") == 0)
assert(#suggestions("Nunya password my Nunya p") == 0)

-- Independent fixture from Python hashlib/hmac and OpenSSL ChaCha20.
-- Salt and block ID are bytes 0..31. Covers a long HMAC key and multiple cipher blocks.
local fixture = [=[{nunya:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh+9ACS483BZj7ON133WZAxPhycEoz0m2p3YNQYGTV3haTINVh2SC
VtDLDFucNCFKk5Zt6qVXLVK+F1C0l0rYZNzxR0DKlo8R/pRAgDXM9zdA/JaxFrnsi/BDBu25sQO+9tbYvYQuSN/kvCdz1bJa3eX3
rzZrJqhDBffdlFPJ0NjB3HkHlUlVsj2rQ==}]=]
vim.api.nvim_buf_set_lines(0, 0, -1, false, vim.split(fixture, "\n"))
local reference = crypto.prepare(("x"):rep(80))
local plaintext = ("sample document 📚\n"):rep(5)
assert(crypto.decrypt(reference, fixture) == plaintext)

-- The fixture supplies the salt. Fix only the block ID for this one encryption.
local random = vim.uv.random
vim.uv.random = function(size)
  assert(size == 16)
  return string.char(16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31)
end
local ok, encrypted_fixture = pcall(crypto.encrypt, reference, plaintext)
vim.uv.random = random
assert(ok, encrypted_fixture)
assert(encrypted_fixture == fixture)

vim.cmd("enew!")

-- Count derivations instead of asserting machine-dependent timings.
local sha256 = require("nunya.sha256")
local derive, calls = sha256.pbkdf2, 0
sha256.pbkdf2 = function(phrase, salt, iterations)
  assert(iterations == 600000)
  calls = calls + 1
  return derive(phrase, salt, iterations)
end

local warning
vim.notify = function(message, level)
  assert(level == vim.log.levels.WARN)
  warning = message
end

local function run(keys, expected_warning)
  warning = nil
  vim.api.nvim_feedkeys(keys .. "\r", "ntx", false)
  if expected_warning then
    assert(warning and warning:find(expected_warning, 1, true), warning or "missing warning")
  else
    assert(not warning, warning)
  end
  assert(vim.v.errmsg == "", vim.v.errmsg)
end

local function buffer()
  return vim.api.nvim_buf_get_lines(0, 0, -1, false)
end

local function block(lines)
  return table.concat(lines, "\n", 2, #lines - 1)
end

local path = vim.fn.tempname()
local notes = { "before", ("  question "):rep(100), "", "answer  ", "", "after" }
vim.fn.writefile(notes, path)
vim.cmd.edit(path)
run("2GV3j:Nunya encrypt", "Nunya password")
run(":Nunya password\rtest phrase")
assert(calls == 1)
assert(vim.fn.histget("input", -1) ~= "test phrase")
run(":Nunya encrypt", "visual range")
run("2G\022j:Nunya encrypt", "rectangular")
assert(vim.deep_equal(buffer(), notes))

run("2GV3j:Nunya encrypt")
assert(calls == 1)
local encrypted = buffer()
assert(#encrypted > 10 and encrypted[1] == "before" and encrypted[#encrypted] == "after")
assert(block(encrypted):match("^{nunya:[%w+/=\n]+}$"))
for i = 2, #encrypted - 1 do
  assert(#encrypted[i] <= 100)
end
assert(vim.deep_equal(vim.fn.readfile(path), notes))
vim.cmd("silent write")
vim.cmd("silent edit!")

run(":Nunya password\rwrong")
run("4Gva{:Nunya decrypt", "decryption failed")
assert(vim.deep_equal(buffer(), encrypted) and not vim.bo.modified)
assert(calls == 2) -- No second derivation for a mismatched phrase.
local before_setup = calls
run(":Nunya password test phrase")
assert(vim.fn.histget(":", -1) == "Nunya password test phrase")
assert(calls == before_setup + 1)
run("4Gva{:Nunya decrypt")
assert(vim.deep_equal(buffer(), notes) and vim.bo.modified)
assert(vim.deep_equal(vim.fn.readfile(path), encrypted))
vim.cmd("silent undo")
assert(vim.deep_equal(buffer(), encrypted) and not vim.bo.modified)
vim.cmd("silent redo")
run("gv:Nunya encrypt")
local first = block(buffer())
assert(first ~= block(encrypted))
run("gv:Nunya decrypt")
assert(vim.deep_equal(buffer(), notes))
run("gv:Nunya encrypt")
local second = block(buffer())
assert(first ~= second and calls == before_setup + 1)
vim.cmd("bwipeout!")
vim.fn.delete(path)

local inline = { "aβ", "cd🍋z" }
vim.api.nvim_buf_set_lines(0, 0, -1, false, inline)
run("gg0lvjl:Nunya encrypt")
assert(table.concat(buffer(), "\n"):match("^a{nunya:[%w+/=\n]+}z$"))
run("gg05lva{:Nunya decrypt")
assert(vim.deep_equal(buffer(), inline))
run("gv:Nunya decrypt", "decryption failed")
assert(vim.deep_equal(buffer(), inline))

vim.o.selection = "exclusive"
run("gg0vl:Nunya encrypt")
assert(buffer()[1]:match("^{nunya:[%w+/=]+}β$"))
run("gv:Nunya decrypt")
assert(vim.deep_equal(buffer(), inline))
vim.o.selection = "inclusive"

local damaged = first:sub(1, 60) .. (first:sub(61, 61) == "A" and "B" or "A") .. first:sub(62)
vim.api.nvim_buf_set_lines(0, 0, -1, false, vim.split(damaged, "\n"))
run("ggVG:Nunya decrypt", "decryption failed")
assert(table.concat(buffer(), "\n") == damaged)
run(":Nunya clear")
run("V:Nunya decrypt", "Nunya password")
local cleared = calls
local invalid = "[" .. fixture:sub(2, -2) .. "]"
vim.api.nvim_buf_set_lines(0, 0, -1, false, vim.split(invalid .. "\ninline " .. first .. "\n" .. fixture, "\n"))
local session = crypto.prepare("test phrase")
assert(calls == cleared + 1)
assert(not crypto.decrypt(session, invalid))
assert(crypto.decrypt(session, second) and calls == cleared + 1)
assert(not crypto.decrypt(session, fixture) and calls == cleared + 2)
assert(not crypto.decrypt(session, fixture) and calls == cleared + 2)

-- Don't reuse the salt from an unauthenticated block for new writes.
vim.api.nvim_buf_set_lines(0, 0, -1, false, vim.split(damaged, "\n"))
local mismatch = crypto.prepare("test phrase")
assert(not mismatch.salt and calls == cleared + 3)
local fresh = crypto.encrypt(mismatch, "new note")
assert(mismatch.salt ~= session.salt and calls == cleared + 4)
assert(crypto.decrypt(mismatch, fresh) == "new note")

-- One file, one passphrase, two distinct salts. Start with either salt.
local mixed = vim.fn.tempname()
local plain = { "A1", "B1", "A2", "B2" }
local blocks = {}
for i, writer in ipairs({ session, mismatch, session, mismatch }) do
  blocks[i] = crypto.encrypt(writer, plain[i])
end
vim.fn.writefile(blocks, mixed)
for _, order in ipairs({ { 1, 2, 3, 4 }, { 2, 1, 4, 3 } }) do
  vim.cmd.edit({ args = { mixed }, bang = true })
  local before = calls
  run(":Nunya password test phrase")
  assert(calls == before + 1)
  local expected = before + 1
  for _, row in ipairs(order) do
    if row == 2 then
      expected = expected + 1 -- B1 is the first encounter with salt B.
    end
    run(row .. "G0llva{:Nunya decrypt")
    assert(buffer()[row] == plain[row])
    assert(calls == expected)
  end
  assert(vim.deep_equal(buffer(), plain))
end
vim.cmd("bwipeout!")
vim.fn.delete(mixed)
print("Nunya tests passed")
