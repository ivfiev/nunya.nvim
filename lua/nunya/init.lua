local M = {}
local manual, saved = nil, {}

local function warn(message)
  vim.notify(message, vim.log.levels.WARN, { title = "Nunya" })
end

local function nunya(opts)
  local action, inline = opts.args:match("^(%S+)%s*(.*)$")
  local timing = opts.smods.verbose > 0 and {} or nil
  if action == "password" then
    local input = inline ~= "" and inline or vim.fn.inputsecret("Nunya passphrase: ")
    if input == "" then
      return warn("Passphrase unchanged")
    end
    manual = require("nunya.crypto").prepare(input, timing)
    if timing then
      vim.notify(("[Nunya] Key derived in %.2f ms"):format(timing.key_ms))
    end
    return
  elseif opts.args == "clear" then
    manual, saved = nil, {}
    return
  elseif opts.args == "remember" or opts.args == "forget" then
    local remember = opts.args == "remember"
    if remember and not manual then
      return warn("Run :Nunya password first")
    end
    local dir, err = require("nunya.credentials").update(remember and manual.phrase or nil)
    if not dir then
      return warn(err)
    end
    if not remember then
      manual, saved = nil, {}
    end
    vim.notify((remember and "Saved passphrase for " or "Forgot passphrase for ") .. dir)
    return
  elseif opts.args == "status" then
    if manual then
      return vim.notify("Using the manual passphrase across buffers")
    end
    local dir, _, err = require("nunya.credentials").lookup()
    if err then
      return warn(err)
    end
    vim.notify(dir and "Using saved passphrase for " .. dir or "No matching passphrase")
    return
  elseif opts.args ~= "encrypt" and opts.args ~= "decrypt" then
    return warn("Use password, remember, forget, status, clear, encrypt or decrypt")
  end

  local start = timing and vim.uv.hrtime()
  local session = manual
  if not session then
    local dir, phrase, err = require("nunya.credentials").lookup()
    if not dir then
      return warn(err or "Run :Nunya password first")
    end
    session = saved[dir]
    if not session or session.phrase ~= phrase then
      session = require("nunya.crypto").prepare(phrase, timing)
      saved[dir] = session
    end
  end
  if not vim.bo.modifiable then
    return warn("Buffer is not modifiable")
  end
  local first, last = vim.fn.getpos("'<"), vim.fn.getpos("'>")
  if opts.range ~= 2 or first[2] ~= opts.line1 or last[2] ~= opts.line2 then
    return warn("Select text with v or V and run the command with the visual range")
  end
  local mode = vim.fn.visualmode()
  if mode ~= "v" and mode ~= "V" then
    return warn("Use v or V instead of a rectangular selection")
  end
  if first[4] ~= 0 or last[4] ~= 0 then
    return warn("Select text without virtual spaces")
  end

  local selection = vim.o.selection
  local row, end_row = first[2] - 1, last[2] - 1
  local col, end_col = 0, -1
  if mode == "v" then
    -- Visual marks can outlive the text when a line is shortened.
    if first[3] > vim.fn.col({ first[2], "$" }) or last[3] > vim.fn.col({ last[2], "$" }) then
      return warn("Select the text again with v or V")
    end
    col = first[3] - 1
    if selection == "exclusive" and (row ~= end_row or first[3] ~= last[3]) then
      -- An exclusive end at column one includes the preceding newline.
      end_col = last[3] - 1
    else
      -- Only the final character needs expanding to its full byte length.
      end_col = vim.fn.getregionpos(last, last, { exclusive = false })[1][2][3]
    end
    if row == end_row and col > end_col then
      return warn("Select text with v or V")
    end
  end
  local lines = vim.api.nvim_buf_get_text(0, row, col, end_row, end_col, {})
  local transform = require("nunya.crypto")[opts.args]
  local text = table.concat(lines, "\n")
  local result = transform(session, text, timing)
  if not result then
    return warn("decryption failed")
  end
  local replacement = vim.split(result, "\n", { plain = true })
  vim.api.nvim_buf_set_text(0, row, col, end_row, end_col, replacement)
  if timing then
    local elapsed = (vim.uv.hrtime() - start) / 1e6
    local verb = action == "encrypt" and "Encrypted" or "Decrypted"
    local key = timing.key_ms and ("%.2f ms key derivation"):format(timing.key_ms) or "cached key"
    vim.notify(("[Nunya] %s %d B → %d B in %.2f ms (%s)"):format(verb, #text, #result, elapsed, key))
  end

  -- Keep gv on the entire replacement, even when one block expands to many lines.
  local tail = replacement[#replacement]
  local offset = #tail
  if mode == "v" and selection ~= "exclusive" and #tail > 0 then
    offset = vim.fn.byteidx(tail, vim.fn.strchars(tail, 1) - 1)
  end
  local last_line = row + #replacement
  local last_col = (#replacement == 1 and col or 0) + offset
  vim.fn.setpos("'<", { 0, row + 1, col + 1, 0 })
  vim.fn.setpos("'>", { 0, last_line, last_col + 1, 0 })

  if mode == "v" and opts.args == "decrypt" then
    -- Some inline boundaries cannot be represented by Visual marks.
    local includes_prefix = selection == "old" and col > 0 and replacement[1] == ""
    local includes_suffix = tail == "" and (result == "" or selection ~= "exclusive")
      and last_col + 1 < vim.fn.col({ last_line, "$" })
    if includes_prefix or includes_suffix then
      warn("gv would include adjacent text. Use u to restore the original block")
    end
  end
end

local function complete(lead, line, pos)
  local args = line:sub(1, pos):match("Nunya%s+(.*)")
  if not args or args:find("%s") then
    return {}
  end
  local actions = { "password", "remember", "forget", "status", "clear", "encrypt", "decrypt" }
  if line:find("'<,'>", 1, true) then
    actions = { "encrypt", "decrypt" }
  end
  return vim.tbl_filter(function(action)
    return vim.startswith(action, lead)
  end, actions)
end

function M.setup()
  vim.api.nvim_create_user_command("Nunya", nunya, {
    nargs = 1,
    range = true,
    complete = complete,
    desc = "Manage passphrases, encrypt or decrypt a selection",
  })
end

return M
