local daence = require("nunya.daence")
local sha256 = require("nunya.sha256")

-- {nunya:base64(salt[16] || tag[24] || ciphertext)}
local M = {}

local function key_for(session, salt, timing)
  if not session.keys[salt] then
    local start = timing and vim.uv.hrtime()
    local master = sha256.pbkdf2(session.phrase, salt, 600000)
    -- HKDF-Expand (RFC 5869) to the 64-byte ChaCha-Daence key.
    local first = sha256.hmac(master, "nunya:daence\1")
    session.keys[salt] = first .. sha256.hmac(master, first .. "nunya:daence\2")
    if timing then
      timing.key_ms = (timing.key_ms or 0) + (vim.uv.hrtime() - start) / 1e6
    end
  end
  return session.keys[salt]
end

local function decode(encoded)
  if not encoded then
    return nil
  end
  encoded = encoded:gsub("%s", "")
  local ok, raw = pcall(vim.base64.decode, encoded)
  if ok and #raw >= 40 and vim.base64.encode(raw) == encoded then
    return raw
  end
end

local function open(session, raw, timing)
  local salt = raw:sub(1, 16)
  local text = daence.decrypt(key_for(session, salt, timing), "nunya:" .. salt, raw:sub(17))
  if text then
    -- The next write uses the salt of the last successfully opened block.
    session.salt = salt
    return text
  end
end

local function first_block()
  -- Locate the prefix without moving the cursor. Authentication needs the full block.
  local buf = vim.api.nvim_get_current_buf()
  for _, start in ipairs(vim.fn.matchbufline(buf, [[\C{nunya:]], 1, "$")) do
    local parts, col = {}, start.byteidx + #start.text + 1
    for row = start.lnum, vim.api.nvim_buf_line_count(buf) do
      local part, delimiter = vim.fn.getline(row):match("^([%w+/=%s]*)(.?)", col)
      parts[#parts + 1] = part
      if delimiter ~= "" then
        local raw = delimiter == "}" and decode(table.concat(parts))
        if raw then
          return raw
        end
        break
      end
      col = 1
    end
  end
end

function M.prepare(phrase, timing)
  local session = { phrase = phrase, keys = {} }
  local raw = first_block()
  if raw then
    -- On a mismatch, defer deriving a fresh write key until encryption.
    open(session, raw, timing)
  else
    session.salt = assert(vim.uv.random(16))
    key_for(session, session.salt, timing)
  end
  return session
end

function M.encrypt(session, text, timing)
  session.salt = session.salt or assert(vim.uv.random(16))
  local salt = session.salt
  local sealed = daence.encrypt(key_for(session, salt, timing), "nunya:" .. salt, text)
  local block = "{nunya:" .. vim.base64.encode(salt .. sealed) .. "}"
  local lines = {}
  for i = 1, #block, 100 do
    lines[#lines + 1] = block:sub(i, i + 99)
  end
  return table.concat(lines, "\n")
end

function M.decrypt(session, block, timing)
  local raw = decode(block:match("^{nunya:([%w+/=%s]+)}$"))
  if raw then
    return open(session, raw, timing)
  end
end

return M
