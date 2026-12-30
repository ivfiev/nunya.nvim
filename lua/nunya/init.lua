local M = {}
local session

local function warn(message)
  vim.notify(message, vim.log.levels.WARN, { title = "Nunya" })
end

local function nunya(opts)
  local action, inline = opts.args:match("^(%S+)%s*(.*)$")
  if action == "password" then
    local input = inline ~= "" and inline or vim.fn.inputsecret("Nunya passphrase: ")
    if input == "" then
      return warn("Passphrase unchanged")
    end
    session = require("nunya.crypto").prepare(input)
    return
  elseif opts.args == "clear" then
    session = nil
    return
  elseif opts.args ~= "encrypt" and opts.args ~= "decrypt" then
    return warn("Use password, clear, encrypt or decrypt")
  end

  if not session then
    return warn("Run :Nunya password first")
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

  -- getregionpos handles inclusive/exclusive selections and multibyte endpoints.
  local region = vim.fn.getregionpos(first, last, { type = mode, bounds = true })
  local stop = region[#region][2]
  local row, col = first[2] - 1, first[3] - 1
  local end_row, end_col = stop[2] - 1, stop[3]
  if row == end_row and col > end_col then
    return warn("Select text with v or V")
  end
  local lines = vim.api.nvim_buf_get_text(0, row, col, end_row, end_col, {})
  local transform = require("nunya.crypto")[opts.args]
  local result = transform(session, table.concat(lines, "\n"))
  if not result then
    return warn("decryption failed")
  end
  local replacement = vim.split(result, "\n", { plain = true })
  vim.api.nvim_buf_set_text(0, row, col, end_row, end_col, replacement)

  -- Keep gv on the entire replacement, even when one block expands to many lines.
  local tail = replacement[#replacement]
  local offset = #tail
  if mode == "v" and vim.o.selection ~= "exclusive" and #tail > 0 then
    offset = vim.fn.byteidx(tail, vim.fn.strchars(tail, 1) - 1)
  end
  local last_col = (#replacement == 1 and col or 0) + offset
  vim.fn.setpos("'<", { 0, row + 1, col + 1, 0 })
  vim.fn.setpos("'>", { 0, row + #replacement, last_col + 1, 0 })
end

local function complete(lead, line, pos)
  local args = line:sub(1, pos):match("Nunya%s+(.*)")
  if not args or args:find("%s") then
    return {}
  end
  local actions = { "password", "clear", "encrypt", "decrypt" }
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
    desc = "Set or clear the session passphrase, encrypt or decrypt a selection",
  })
end

return M
