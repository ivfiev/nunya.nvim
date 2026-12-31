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

-- ChaCha-Daence vector for 33 bytes from https://github.com/riastradh/daence/blob/master/kat_chachadaence.exp
local daence = require("nunya.daence")
local key = string.char(unpack(vim.fn.range(0, 63)))
local header = string.char(unpack(vim.fn.range(64, 79)))
local message = string.char(unpack(vim.fn.range(80, 112)))
local sealed = ("9976709c453c8f94e492efa770e3c221e08ea6a0e588d54e"
  .. "227d2c0cdee408bce9d0532a3a3627010f11f2b2e47267e533e95aa3b2e71efb68"):gsub("..", function(hex)
  return string.char(tonumber(hex, 16))
end)
assert(daence.encrypt(key, header, message) == sealed)
assert(daence.decrypt(key, header, sealed) == message)
assert(not daence.decrypt(key, header .. "x", sealed))
assert(not daence.decrypt(key, header, sealed:sub(1, -2)))

-- Independent fixture from tests/interop.py, with a long passphrase and salt bytes 0..15.
local fixture = [=[{nunya:AAECAwQFBgcICQoLDA0OD0+WSBE9c/PHmGokW8S+Zb4gMXa1slO6YhghwpJGfK0XH+vU38jxF0SpljsVFDtZxyufD0Q3p
Om/Vmhn+kx8F78uiN0SSbxTVCTJlZHn6eEpcORyYlHNEWBVAqfGbZoWl+dTos7G7TtrD26rzWAWGCAfy5OGT3dTeH5pAWPcfEXUr
g==}]=]
vim.api.nvim_buf_set_lines(0, 0, -1, false, vim.split(fixture, "\n"))
local reference = crypto.prepare(("x"):rep(80))
local plaintext = ("sample document 📚\n"):rep(5)
assert(crypto.encrypt(reference, plaintext) == fixture)
assert(crypto.decrypt(reference, fixture) == plaintext)
assert(crypto.decrypt(reference, crypto.encrypt(reference, "")) == "")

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

-- A repeated range can refer to a column that no longer exists.
vim.cmd("normal! gg0v4l\027")
vim.cmd("normal! 0Cz\027")
run(":'<,'>Nunya encrypt", "Select the text again")
assert(buffer()[1] == "z")
vim.cmd("silent edit!")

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
assert(first == block(encrypted))
vim.cmd("silent write")
assert(vim.deep_equal(vim.fn.readfile(path), encrypted))
run("gv:Nunya decrypt")
assert(vim.deep_equal(buffer(), notes))
vim.api.nvim_buf_set_text(0, 1, 2, 1, 3, { "Q" })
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
-- Ending at column one includes the line break but none of the next line.
run("gg0lvj0:Nunya encrypt")
local joined = buffer()
assert(#joined == 1 and joined[1]:match("^a{nunya:[%w+/=]+}cd🍋z$"))
run("gv:Nunya decrypt")
assert(vim.deep_equal(buffer(), inline))
run("gv:Nunya encrypt")
assert(vim.deep_equal(buffer(), joined))
vim.o.selection = "inclusive"
run("gg05lva{:Nunya decrypt", "gv would include adjacent text")
assert(vim.deep_equal(buffer(), inline))
vim.cmd("silent undo")
assert(vim.deep_equal(buffer(), joined))

local damaged = first:sub(1, 60) .. (first:sub(61, 61) == "A" and "B" or "A") .. first:sub(62)
vim.api.nvim_buf_set_lines(0, 0, -1, false, vim.split(damaged, "\n"))
run("ggVG:Nunya decrypt", "decryption failed")
assert(table.concat(buffer(), "\n") == damaged)
run(":Nunya clear")
run("V:Nunya decrypt", "Nunya password")
local cleared = calls
local invalid = "[" .. fixture:sub(2, -2) .. "]"
-- Find the first valid block even with a malformed prefix and a tightly wrapped salt.
local prefix = "📚 {nunya:bad} inline "
local wrapped = "{nunya:" .. first:sub(8, -2):gsub("\n", ""):gsub("....", "%0\n") .. "}"
vim.api.nvim_buf_set_lines(0, 0, -1, false, vim.split(prefix .. wrapped .. " suffix\n" .. fixture, "\n"))
vim.cmd("normal! G")
local cursor = vim.api.nvim_win_get_cursor(0)
local session = crypto.prepare("test phrase")
assert(vim.deep_equal(vim.api.nvim_win_get_cursor(0), cursor))
assert(calls == cleared + 1)
assert(crypto.encrypt(session, block(notes)) == first)
assert(not crypto.decrypt(session, invalid))
assert(crypto.decrypt(session, second) == block(notes):gsub("question", "Question", 1))
assert(calls == cleared + 1)
assert(not crypto.decrypt(session, fixture) and calls == cleared + 2)
assert(not crypto.decrypt(session, fixture) and calls == cleared + 2)
assert(crypto.encrypt(session, block(notes)) == first)

-- Don't reuse the salt from an unauthenticated block for new writes.
vim.api.nvim_buf_set_lines(0, 0, -1, false, vim.split(damaged, "\n"))
local mismatch = crypto.prepare("test phrase")
assert(not mismatch.salt and calls == cleared + 3)
local fresh = crypto.encrypt(mismatch, "new note")
assert(mismatch.salt ~= session.salt and calls == cleared + 4)
assert(crypto.encrypt(mismatch, "new note") == fresh)
assert(crypto.decrypt(mismatch, fresh) == "new note")
assert(crypto.encrypt(session, "new note") ~= fresh)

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
    run("gv:Nunya encrypt")
    assert(buffer()[row] == blocks[row])
    run("gv:Nunya decrypt")
    assert(calls == expected)
  end
  assert(vim.deep_equal(buffer(), plain))
end
vim.cmd("bwipeout!")
vim.fn.delete(mixed)
print("Nunya tests passed")
