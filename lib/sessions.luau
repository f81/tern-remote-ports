--!strict
-- Tern's own connected remotes as places to look for listening ports: which
-- of them hold a session, and a read of their listeners through this
-- plugin's host half (host.luau) there. Anything unusable (no API, an old
-- remote without the plugin, an error, a bad answer) reads as nil so the
-- caller falls back to ssh.

local ssh = require("./ssh")

local M = {}

export type Source = { id: number, host: string, name: string, current: boolean }

-- Must match host.luau.
local OP = "listeners"
-- The host half's scan is cut at 5 s; the window gives up a little after.
local TIMEOUT_MS = 8000
local MAX_LISTENERS = 2048

-- A connected remote that holds a session, as the ssh destination of its
-- address; nil for anything else (local, still connecting, key unverified,
-- stalled, relay-only, malformed).
local function source_of(h: ManagedHost): Source?
	if h.kind ~= "remote" or h.state ~= "connected" or type(h.id) ~= "number" then
		return nil
	end
	if type(h.sessions) ~= "table" or #h.sessions == 0 or type(h.address) ~= "string" then
		return nil
	end
	local host = ssh.from_tern_address(h.address)
	if host == "" then
		return nil
	end
	return { id = h.id, host = host, name = if type(h.name) == "string" then h.name else host, current = h.current == true }
end

-- The sources with a live session, the focused one first, none twice; and
-- the preferred one. A focused remote is the preferred source, or nothing
-- when it has no usable session: its being ineligible is no reason to pick
-- another machine. From a local context the sole source is preferred, and
-- with several none is guessed.
function M.attached(cx: WindowCx): ({ Source }, Source?)
	local ok, hosts = pcall(function(): { ManagedHost }
		return cx.hosts:list()
	end)
	if not ok or type(hosts) ~= "table" then
		return {}, nil
	end
	local sources: { Source } = {}
	local seen: { [string]: Source } = {}
	local focused: ManagedHost? = nil
	for _, h in hosts do
		if h.current == true and focused == nil then
			focused = h
		end
		local s = source_of(h)
		if s then
			local earlier: Source? = seen[s.host]
			if earlier == nil then
				seen[s.host] = s
				if s.current then
					table.insert(sources, 1, s)
				else
					table.insert(sources, s)
				end
			elseif s.current and not earlier.current then
				-- The same address twice: the focused one stands for it, even
				-- when it comes later.
				local at = table.find(sources, earlier)
				if at then
					table.remove(sources, at)
				end
				seen[s.host] = s
				table.insert(sources, 1, s)
			end
		end
	end
	local preferred: Source? = nil
	if focused and focused.kind == "remote" then
		local s = source_of(focused)
		for _, c in sources do
			if s and c.host == s.host then
				preferred = c
				break
			end
		end
	elseif #sources == 1 then
		preferred = sources[1]
	end
	return sources, preferred
end

-- A listening port as the host half sent it, rebuilt from what passes the
-- checks: the strings end up in actions and views, so nothing else is kept
-- and the forward target is worked out here, not taken from the answer.
local function listener_of(v: any): ssh.Listener?
	if type(v) ~= "table" or type(v.addrs) ~= "table" then
		return nil
	end
	local port = v.port
	if type(port) ~= "number" or not ssh.valid_port(port) then
		return nil
	end
	local addrs: { string } = {}
	for _, a in v.addrs do
		if type(a) == "string" and #a <= 64 and string.find(a, "^[%x%.:%[%]%*]+$") and #addrs < 16 then
			table.insert(addrs, a)
		end
	end
	if #addrs == 0 then
		return nil
	end
	local process: string? = nil
	if type(v.process) == "string" then
		local clean: string = (string.gsub(v.process, "[%c|]", ""))
		-- Cut on a character boundary; text that isn't UTF-8 is dropped.
		local chars = utf8.len(clean)
		if chars and chars > 0 then
			local cut: number? = if chars > 64 then utf8.offset(clean, 65) else nil
			process = if cut then string.sub(clean, 1, cut - 1) else clean
		end
	end
	return { port = port, addrs = addrs, process = process, target = ssh.target_of(addrs) }
end

-- Source's listening TCP ports through its host half. cb gets nil when the
-- answer is unavailable, {} when it says nothing listens.
function M.read(cx: WindowCx, source: Source, cb: (ports: { ssh.Listener }?, cx: WindowCx) -> ())
	local ok, call = pcall(function(): Awaitable<any>
		return cx.hosts:send(source.id, { op = OP }, { timeout_ms = TIMEOUT_MS })
	end)
	if not ok then
		cb(nil, cx)
		return
	end
	call:next(function(answer: any, err: string?, cx2: WindowCx?)
		if not cx2 then
			return
		end
		if err or type(answer) ~= "table" or answer.ok ~= true or type(answer.ports) ~= "table" then
			cb(nil, cx2)
			return
		end
		local seen: { [number]: boolean } = {}
		local ports: { ssh.Listener } = {}
		local entries = 0
		for _, v in answer.ports do
			entries += 1
			local l = listener_of(v)
			if l and not seen[l.port] and #ports < MAX_LISTENERS then
				seen[l.port] = true
				table.insert(ports, l)
			end
		end
		-- Nothing listening is a valid answer; entries none of which parse
		-- are a broken one.
		if entries > 0 and #ports == 0 then
			cb(nil, cx2)
			return
		end
		table.sort(ports, function(a: ssh.Listener, b: ssh.Listener): boolean
			return a.port < b.port
		end)
		cb(ports, cx2)
	end)
end

return M
