local bit = require("bit")
local M = {}
local uv = vim.uv
local dir = vim.fs.joinpath(vim.fn.stdpath("state"), "nunya")
local path = vim.fs.joinpath(dir, "nunya.json")

local function canonical(name)
  return vim.fs.normalize(uv.fs_realpath(name) or vim.fn.resolve(name), { expand_env = false })
end

local function read()
  local stat, _, code = uv.fs_lstat(path)
  if code == "ENOENT" then
    return vim.empty_dict()
  end
  if not stat or stat.type ~= "file" then
    return nil, "Cannot read " .. path
  end
  if vim.fn.has("win32") == 0 and bit.band(stat.mode, 63) ~= 0 then
    return nil, "Set permissions to 0600 on " .. path
  end
  local ok, entries = pcall(function()
    return vim.json.decode(table.concat(vim.fn.readfile(path), "\n"))
  end)
  -- Parser errors can contain part of a passphrase.
  if not ok or type(entries) ~= "table" or vim.islist(entries) then
    return nil, "Invalid credentials file at " .. path
  end
  for name, phrase in pairs(entries) do
    if type(name) ~= "string" or name == "" or type(phrase) ~= "string" or phrase == "" then
      return nil, "Invalid credential in " .. path
    end
  end
  return entries
end

function M.lookup()
  local name = vim.api.nvim_buf_get_name(0)
  if name == "" or vim.bo.buftype ~= "" then
    return
  end
  local entries, err = read()
  if not entries then
    return nil, nil, err
  end
  for parent in vim.fs.parents(canonical(name)) do
    if entries[parent] then
      return parent, entries[parent]
    end
  end
end

-- A nil phrase removes only the exact global directory, never an ancestor.
function M.update(phrase)
  local cwd = canonical(vim.fn.getcwd(-1, -1))
  local ok, created = pcall(vim.fn.mkdir, dir, "p", 448) -- 0700
  local stat = uv.fs_lstat(dir)
  if not ok or created == 0 or not stat or stat.type ~= "directory" then
    return nil, "Cannot use credentials directory " .. dir
  end
  -- Exclusive creation serializes writers. Rename only after a complete write.
  local temp = path .. ".lock"
  local fd = uv.fs_open(temp, "wx", 384) -- 0600
  if not fd then
    return nil, "Cannot lock credentials file at " .. temp
  end
  local entries, err = read()
  if entries then
    if phrase and entries[cwd] then
      err = "A passphrase is already saved for " .. cwd
    elseif not phrase and not entries[cwd] then
      err = "No passphrase saved for " .. cwd
    else
      entries[cwd] = phrase
      local data = vim.json.encode(next(entries) and entries or vim.empty_dict()) .. "\n"
      if uv.fs_write(fd, data, 0) ~= #data then
        err = "Cannot write " .. path
      end
    end
  end
  local closed = uv.fs_close(fd)
  if err or not closed or not uv.fs_rename(temp, path) then
    uv.fs_unlink(temp)
    return nil, err or "Cannot replace " .. path
  end
  return cwd
end

return M
