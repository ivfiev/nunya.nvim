local bit = require("bit")
local sha256 = require("nunya.sha256")
local int, bxor, rol = bit.tobit, bit.bxor, bit.rol

-- ChaCha20 (RFC 8439), with little-endian words and initial counter 1.
local function quarter(x, a, b, c, d)
  x[a] = int(x[a] + x[b])
  x[d] = rol(bxor(x[d], x[a]), 16)
  x[c] = int(x[c] + x[d])
  x[b] = rol(bxor(x[b], x[c]), 12)
  x[a] = int(x[a] + x[b])
  x[d] = rol(bxor(x[d], x[a]), 8)
  x[c] = int(x[c] + x[d])
  x[b] = rol(bxor(x[b], x[c]), 7)
end

local function chacha20(key, nonce, text)
  local input = "expand 32-byte k" .. key .. "\0\0\0\0" .. nonce
  local state, out = {}, {}
  for i = 1, 64, 4 do
    local a, b, c, d = input:byte(i, i + 3)
    state[#state + 1] = a + b * 256 + c * 65536 + d * 16777216
  end
  for pos = 1, #text, 64 do
    state[13] = state[13] + 1
    local x = { unpack(state) }
    for _ = 1, 10 do
      quarter(x, 1, 5, 9, 13)
      quarter(x, 2, 6, 10, 14)
      quarter(x, 3, 7, 11, 15)
      quarter(x, 4, 8, 12, 16)
      quarter(x, 1, 6, 11, 16)
      quarter(x, 2, 7, 12, 13)
      quarter(x, 3, 8, 9, 14)
      quarter(x, 4, 5, 10, 15)
    end
    local block = {}
    for i = 0, math.min(63, #text - pos) do
      local j = math.floor(i / 4) + 1
      local byte = bit.band(bit.rshift(x[j] + state[j], i % 4 * 8), 255)
      block[i + 1] = bxor(text:byte(pos + i), byte)
    end
    out[#out + 1] = string.char(unpack(block))
  end
  return table.concat(out)
end

-- {nunya:base64(salt[16] || block_id[16] || ciphertext || tag[32])}
local M = {}

local function master_key(session, salt)
  if not session.keys[salt] then
    session.keys[salt] = sha256.pbkdf2(session.phrase, salt, 600000)
  end
  return session.keys[salt]
end

-- A fresh random block ID gives each write its own key, even across sessions.
local function transform(master, id, text)
  local key = sha256.hmac(master, "nunya:encrypt" .. id)
  return chacha20(key, id:sub(1, 12), text)
end

local function tag(master, data)
  local auth = sha256.hmac(master, "nunya:authenticate")
  return sha256.hmac(auth, "nunya:" .. data)
end

local block_pattern = "{nunya:([%w+/=%s]+)}"

local function decode(encoded)
  if not encoded then
    return nil
  end
  encoded = encoded:gsub("%s", "")
  local ok, raw = pcall(vim.base64.decode, encoded)
  if ok and #raw >= 64 and vim.base64.encode(raw) == encoded then
    return raw
  end
end

local function verified_data(session, raw)
  local salt = raw:sub(1, 16)
  local master = master_key(session, salt)
  local data, actual = raw:sub(1, -33), raw:sub(-32)
  local expected = tag(master, data)
  local diff = 0
  for i = 1, 32 do
    diff = bit.bor(diff, bxor(expected:byte(i), actual:byte(i)))
  end
  if diff == 0 then
    -- Only reuse a salt for writing after authenticating a block.
    session.salt = session.salt or salt
    return data, master
  end
end

local function first_block()
  -- Avoid copying a plaintext buffer into Lua just to look for a block.
  if vim.fn.search([[\C{nunya:]], "cnw") == 0 then
    return
  end
  local text = table.concat(vim.api.nvim_buf_get_lines(0, 0, -1, false), "\n")
  for encoded in text:gmatch(block_pattern) do
    local raw = decode(encoded)
    if raw then
      return raw
    end
  end
end

function M.prepare(phrase)
  local session = { phrase = phrase, keys = {} }
  local raw = first_block()
  if raw then
    -- On a mismatch, defer deriving a fresh write key until encryption.
    verified_data(session, raw)
  else
    session.salt = assert(vim.uv.random(16))
    master_key(session, session.salt)
  end
  return session
end

function M.encrypt(session, text)
  session.salt = session.salt or assert(vim.uv.random(16))
  local master = master_key(session, session.salt)
  local id = assert(vim.uv.random(16))
  local data = session.salt .. id .. transform(master, id, text)
  local block = "{nunya:" .. vim.base64.encode(data .. tag(master, data)) .. "}"
  local lines = {}
  for i = 1, #block, 100 do
    lines[#lines + 1] = block:sub(i, i + 99)
  end
  return table.concat(lines, "\n")
end

function M.decrypt(session, block)
  local raw = decode(block:match("^" .. block_pattern .. "$"))
  if not raw then
    return nil
  end
  local data, master = verified_data(session, raw)
  if data then
    return transform(master, data:sub(17, 32), data:sub(33))
  end
end

return M
