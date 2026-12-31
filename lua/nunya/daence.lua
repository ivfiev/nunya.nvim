-- ChaCha-Daence, section 3 of https://eprint.iacr.org/2020/067
local bit = require("bit")
local int, bxor, rol = bit.tobit, bit.bxor, bit.rol

-- ChaCha20 (RFC 8439).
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

local function state_for(key, input)
  local bytes = "expand 32-byte k" .. key .. input
  local state = {}
  for i = 1, 64, 4 do
    local a, b, c, d = bytes:byte(i, i + 3)
    state[#state + 1] = a + b * 256 + c * 65536 + d * 16777216
  end
  return state
end

local function rounds(state)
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
  return x
end

local function le32(n)
  return string.char(n % 256, bit.rshift(n, 8) % 256, bit.rshift(n, 16) % 256, bit.rshift(n, 24))
end

local function hchacha(key, input)
  local x = rounds(state_for(key, input))
  return le32(x[1]) .. le32(x[2]) .. le32(x[3]) .. le32(x[4])
    .. le32(x[13]) .. le32(x[14]) .. le32(x[15]) .. le32(x[16])
end

local function xchacha(key, nonce, text)
  local subkey = hchacha(key, nonce:sub(1, 16))
  local state = state_for(subkey, string.rep("\0", 8) .. nonce:sub(17))
  local out = {}
  for pos = 1, #text, 64 do
    local x = rounds(state)
    local block = {}
    for i = 0, math.min(63, #text - pos) do
      local j = math.floor(i / 4) + 1
      local byte = bit.band(bit.rshift(x[j] + state[j], i % 4 * 8), 255)
      block[i + 1] = bxor(text:byte(pos + i), byte)
    end
    state[13] = state[13] + 1
    out[#out + 1] = string.char(unpack(block))
  end
  return table.concat(out)
end

-- Little-endian byte limbs keep every product exact in Lua numbers.
local function carry_bytes(out, limbs, carry)
  for i = 1, 16 do
    local n = limbs[i] + carry
    out[i], carry = n % 256, math.floor(n / 256)
  end
  return carry
end

-- Daence uses Poly1305 with a zero additive key and full 16-byte blocks.
local function poly1305(key, data)
  local r = { key:byte(1, 16) }
  for i = 4, 16, 4 do
    r[i] = bit.band(r[i], 15)
    if i < 16 then
      r[i + 1] = bit.band(r[i + 1], 252)
    end
  end
  local h, product = {}, {}
  for i = 1, 17 do
    h[i] = 0
  end
  for pos = 1, #data, 16 do
    for i = 1, 16 do
      h[i] = h[i] + data:byte(pos + i - 1)
    end
    h[17] = h[17] + 1

    -- Multiply modulo 2^130 - 5. Terms past byte 17 wrap with
    -- a factor of 320 because 2^136 = 64 * 2^130.
    for i = 1, 17 do
      local sum = 0
      for j = 1, math.min(i, 16) do
        sum = sum + h[i - j + 1] * r[j]
      end
      for j = i + 1, 16 do
        sum = sum + 320 * h[i - j + 18] * r[j]
      end
      product[i] = sum
    end
    local top = product[17] + carry_bytes(h, product, 0)
    h[17] = top % 4 + carry_bytes(h, h, 5 * math.floor(top / 4))
  end

  -- Subtract the modulus if h + 5 overflows 130 bits, then keep 128 bits.
  local carry = 5
  for i = 1, 16 do
    carry = math.floor((h[i] + carry) / 256)
  end
  carry_bytes(h, h, 5 * math.floor((h[17] + carry) / 4))
  return string.char(unpack(h, 1, 16))
end

local function pad(text)
  return text .. string.rep("\0", -#text % 16)
end

local function le64(n)
  return le32(n) .. le32(math.floor(n / 2^32))
end

local function tag(key, header, text)
  local data = pad(header) .. pad(text) .. le64(#header) .. le64(#text)
  local a = poly1305(key:sub(33, 48), data)
  local b = poly1305(key:sub(49, 64), data)
  return hchacha(hchacha(key:sub(1, 32), a), b):sub(1, 24)
end

local M = {}

function M.encrypt(key, header, text)
  local t = tag(key, header, text)
  return t .. xchacha(key:sub(1, 32), t, text)
end

function M.decrypt(key, header, sealed)
  if #sealed < 24 then
    return nil
  end
  local t = sealed:sub(1, 24)
  local text = xchacha(key:sub(1, 32), t, sealed:sub(25))
  local expected = tag(key, header, text)
  local diff = 0
  for i = 1, 24 do
    diff = bit.bor(diff, bxor(t:byte(i), expected:byte(i)))
  end
  if diff == 0 then
    return text
  end
end

return M
