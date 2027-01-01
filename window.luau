--!strict
-- Tern Ports, window half: forwards localhost ports to ports on ssh hosts.
--
-- On macOS and Linux every forward rides one OpenSSH control master per host
-- (`lib/ssh.luau`), so each action is a short `ssh -O …` command and the
-- forwards stay up while that master does, across windows and plugin
-- reloads. Windows' ssh has no control masters, so there each forward is its
-- own `ssh -N -L` process ("direct" mode, `ssh.MULTIPLEX` false) and a host
-- counts as connected once ssh logs in to it without prompts.
--
-- The forwards the user asked for live as small per-record files in the
-- plugin's data directory (shared by every window); what is actually up is
-- read back every TICK_MS from ssh (`-O check`) and this machine's listening
-- sockets (`ss` or lsof on Linux, lsof on macOS, netstat on Windows). A
-- forward whose host is connected but whose port isn't held (after a
-- reconnect) is started again; a duplicate fails to bind and goes away, so
-- two windows doing it at once is harmless. A forward to the host itself
-- stops once nothing has listened on its remote port for IDLE_STOP_S (see
-- retire_idle). A host carrying forwards reconnects on its own when it is
-- down, without prompts and backing off (see auto_reconnect); other
-- connections start on a user action.
--
-- All of it runs here, not in the host half: the window half runs on this
-- machine, the host half wherever the panes run (possibly the remote itself).
-- Tern on iOS starts no processes, so there this half only opens the host
-- half's `listening` block (host.luau), which lists the ports of the
-- session's host and opens them through Tern's link instead of forwarding.

local ssh = require("./lib/ssh")
local sessions = require("./lib/sessions")
local panel = require("./lib/panel")
local chrome = require("./lib/chrome")

type Forward = ssh.Forward
type Listener = ssh.Listener

local TITLE = "Ports"
local SHOW = "plugin." .. tern.plugin.id .. ".show"
local TICK_MS = 10000
-- Direct mode: how long a new forward process gets to hold its port.
local TUNNEL_WAIT_MS = 30000
-- A panel rescans a host's listening ports at most this often on its own.
local SCAN_EVERY_MS = 30000
-- How long "Connect in a terminal" waits for the master to come up.
local TERMINAL_WAIT_MS = 180000

local RECENT_MAX = 8
-- Auto-reconnect: the wait after a host's nth try, in seconds; the last repeats.
local RETRY_S = { 10, 30, 60, 120, 300 }
-- Auto-reconnect: how long a window waits after claiming a try before
-- reading the claim back, so a claim another window overwrote loses.
local CLAIM_SETTLE_MS = 500
-- How long a forward's remote port may have nothing listening before the forward stops, in seconds.
local IDLE_STOP_S = 300

-- The manifest's version, read once: the panel shows it, so a bug report can
-- name the build it came from. The manifest is the only place it lives;
-- Tern itself never compares versions.
local function manifest_version(): string?
	local ok, text = pcall(tern.fs.read, "plugin.toml", 65536)
	if not ok or type(text) ~= "string" then
		return nil
	end
	for line in string.gmatch(text, "[^\n]+") do
		local v = string.match(line, "^%s*version%s*=%s*\"([^\"]+)\"")
		if v then
			return v
		end
	end
	return nil
end

local VERSION = manifest_version()

type HostState = {
	state: "unknown" | "up" | "down" | "connecting",
	pid: number?,
	error: string?,
}
type FwdState = "unknown" | "up" | "down" | "restoring" | "conflict"
-- `native`: listed through a Tern session's host half, not ssh.
type Scan = { at: number, ports: { Listener }?, error: string?, native: boolean? }
-- The Tern session the panel and Forward look at by default: the source
-- sessions.attached prefers, and the stored name of its machine (`host`,
-- once `resolved`).
type Pref = { src: sessions.Source, host: string, resolved: boolean }
-- A look at one host's listening ports in flight, and who waits on it.
-- `explicit`: the user asked for it (a chosen host, Forward, Connect), so it
-- may connect where a lookup nobody asked for may not.
type Finding = { waiters: { (cx: WindowCx) -> () }, explicit: boolean }

-- Runtime state of this window's VM; the truth is ssh's, this is its last reading.
local host_state: { [string]: HostState } = {}
local fwd_state: { [string]: FwdState } = {}
local fwd_error: { [string]: string } = {}
local scans: { [string]: Scan } = {}
-- Port → pids listening on it here, and those pids' program names; nil when
-- no local listener tool is available.
local local_ports: ssh.LocalPorts? = nil
local local_names: { [number]: string } = {}
-- Direct mode: forward processes this VM started, by forward key. `settled`
-- once the start reported back; `stopping` when we end it on purpose.
type Tunnel = { settled: boolean, stopping: boolean, pids: { number }? }
local tunnels: { [string]: Tunnel } = {}
-- Callbacks waiting on a host being connected, by host.
local starting: { [string]: { (ok: boolean, err: string?, cx: WindowCx) -> () } } = {}
-- Who each host name reaches (see identify); false when `ssh -G` failed.
type Identity = { user: string, addr: string, keys: { string } }
local identities: { [string]: Identity | false } = {}
-- Hosts being dropped as another stored host's alias.
local merging: { [string]: boolean } = {}
-- Forwards whose remote end is being reached for (retire_idle).
local reaching: { [string]: boolean } = {}
local reconciling = false
local reconcile_started = 0
-- Live Tern sessions as sources (last read), and the preferred one.
local sources: { sessions.Source } = {}
local pref: Pref? = nil
-- Hosts the user disconnected or forgot: no discovery, Show, Refresh, tick or
-- change of session brings them back; only the user naming the host does
-- (Connect, Rescan, Forward, choosing it). Not kept across a plugin reload.
local dismissed: { [string]: boolean } = {}
-- Lookups of listening ports in flight, by host.
local finding: { [string]: Finding } = {}
-- The page the panel shows of each long list, by host (its listeners) or ""
-- (the forwards); 1-based. Reset by a plugin reload.
local pages: { [string]: number } = {}

---------------------------------------------------------------------------
-- Stored state
--
-- One small file per forward, host, retry, idle clock and Windows tunnel.
-- A single shared JSON array in kv.json lost entries when two windows added
-- or updated different items at the same time; separate files cannot
-- overwrite each other. Reads still scan the little directories, and the
-- old kv.json tables are migrated once.

local STATE_DIR = tern.plugin.data .. "/state"
local STATE_KINDS = { "forwards", "hosts", "recent", "retries", "idle", "tunnels", "connects", "stopping" }

local function key_of(f: Forward): string
	return f.host .. "|" .. tostring(f.lport)
end

local function fnv(s: string, seed: number): string
	local h = seed
	for i = 1, #s do
		h = bit32.bxor(h, string.byte(s, i))
		h = (bit32.lshift(h, 24) + h * 403) % 4294967296
	end
	return string.format("%08x", h)
end

local function hash_key(s: string): string
	return fnv(s, 2166136261) .. fnv(s, 3735928559)
end

local function ensure_dir(path: string): boolean
	local ok, exists = pcall(tern.fs.exists, path)
	if ok and exists then
		return true
	end
	local mok = pcall(tern.fs.mkdir, path)
	if mok then
		return true
	end
	local ok2, exists2 = pcall(tern.fs.exists, path)
	return ok2 and exists2
end

local state_ready = false
local function prepare_state()
	if state_ready then
		return
	end
	if ensure_dir(STATE_DIR) then
		local all = true
		for _, kind in STATE_KINDS do
			all = ensure_dir(STATE_DIR .. "/" .. kind) and all
		end
		state_ready = all
	end
end

local function state_path(kind: string, key: string): string
	return STATE_DIR .. "/" .. kind .. "/" .. hash_key(key) .. ".json"
end

-- Tern 1.0.8 writes and removes files off-thread: the call returns at once
-- and the file changes when it settles (earlier Tern did it synchronously
-- and returned nothing). Each path takes its changes one at a time, in
-- order, and until they settle this VM reads back the last one it asked for:
-- a record just saved is listed, one just removed is gone, and a queued
-- change is never overwritten by, or raced with, the next. Other windows see
-- the file once it settles.
type FileChange = { text: string?, done: ((err: string?) -> ())? }
local file_queue: { [string]: { FileChange } } = {}

-- Calls cb once what a file call began has settled, with its error if any.
local function settled(started: any, cb: (err: string?) -> ())
	local kind = typeof(started)
	if kind ~= "table" and kind ~= "userdata" then
		cb(nil)
		return
	end
	started:next(function(_res: any, err: string?)
		cb(err)
	end)
end

local function apply_change(path: string)
	local queue = file_queue[path]
	local change = queue[1]
	local function finish(err: string?)
		table.remove(queue, 1)
		if #queue == 0 then
			file_queue[path] = nil
		else
			apply_change(path)
		end
		if err then
			tern.log.warn("ports: couldn't update " .. path, err)
		end
		if change.done then
			change.done(err)
		end
	end
	local ok, started: any = pcall(function(): any
		if change.text then
			return tern.fs.write(path, change.text)
		end
		return if tern.fs.exists(path) then tern.fs.remove(path) else nil
	end)
	if not ok then
		finish(tostring(started))
		return
	end
	settled(started, finish)
end

-- Writes text to path, or removes it when text is nil; done runs once settled.
local function change_file(path: string, text: string?, done: ((err: string?) -> ())?)
	local change: FileChange = { text = text, done = done }
	local queue = file_queue[path]
	if queue then
		table.insert(queue, change)
		return
	end
	file_queue[path] = { change }
	apply_change(path)
end

local function file_exists(path: string): boolean
	local queue = file_queue[path]
	if queue then
		return queue[#queue].text ~= nil
	end
	local ok, exists = pcall(tern.fs.exists, path)
	return ok and exists == true
end

local function decode(text: string): any
	local ok, value = pcall(tern.json.decode, text)
	if ok then
		return value
	end
	return nil
end

local function read_json(path: string): any
	local queue = file_queue[path]
	if queue then
		local text = queue[#queue].text
		return if text then decode(text) else nil
	end
	local ok, text = pcall(tern.fs.read, path, 65536)
	if not ok or type(text) ~= "string" then
		return nil
	end
	return decode(text)
end

local function write_json(path: string, value: any, done: ((err: string?) -> ())?)
	prepare_state()
	change_file(path, tern.json.encode(value), done)
end

local function remove_state(kind: string, key: string)
	change_file(state_path(kind, key), nil, nil)
end

local function list_json(kind: string): { any }
	prepare_state()
	local dir = STATE_DIR .. "/" .. kind
	local ok, names = pcall(tern.fs.list, dir)
	local out = {}
	local listed: { [string]: boolean } = {}
	if ok and type(names) == "table" then
		for _, name in names do
			if string.sub(name, -5) == ".json" then
				local path = dir .. "/" .. name
				listed[path] = true
				local v = read_json(path)
				if v ~= nil then
					table.insert(out, v)
				end
			end
		end
	end
	-- Records changed here that the directory doesn't show yet.
	for path in file_queue do
		if string.sub(path, 1, #dir + 1) == dir .. "/" and not listed[path] then
			local v = read_json(path)
			if v ~= nil then
				table.insert(out, v)
			end
		end
	end
	return out
end

local function forwards(): { Forward }
	local out: { Forward } = {}
	for _, f in list_json("forwards") do
		if type(f) == "table"
			and type(f.host) == "string"
			and ssh.valid_host(f.host)
			and ssh.valid_port(f.lport)
			and ssh.valid_port(f.rport) then
			local rhost = if type(f.rhost) == "string" and f.rhost ~= "" then f.rhost else "127.0.0.1"
			table.insert(out, { host = f.host, lport = f.lport, rhost = rhost, rport = f.rport })
		end
	end
	table.sort(out, function(a: Forward, b: Forward)
		if a.host == b.host then
			return a.lport < b.lport
		end
		return a.host < b.host
	end)
	return out
end

local function save_forward(f: Forward)
	write_json(state_path("forwards", key_of(f)), { host = f.host, lport = f.lport, rhost = f.rhost, rport = f.rport })
end

local function delete_forward_state(k: string)
	remove_state("forwards", k)
	remove_state("idle", k)
	remove_state("tunnels", k)
	remove_state("stopping", k)
	fwd_state[k] = nil
	fwd_error[k] = nil
end

local function set_stopping(k: string)
	write_json(state_path("stopping", k), { key = k })
end

local function clear_stopping(k: string)
	remove_state("stopping", k)
end

local function is_stopping(k: string): boolean
	return read_json(state_path("stopping", k)) ~= nil
end

local function stored_hosts(): { string }
	local out = {}
	local seen: { [string]: boolean } = {}
	for _, v in list_json("hosts") do
		if type(v) == "table" and type(v.host) == "string" and ssh.valid_host(v.host) and not seen[v.host] then
			seen[v.host] = true
			table.insert(out, v.host)
		end
	end
	table.sort(out)
	return out
end

local function recent_hosts(): { string }
	type Recent = { host: string, at: number }
	local items: { Recent } = {}
	for _, v in list_json("recent") do
		if type(v) == "table" and type(v.host) == "string" and ssh.valid_host(v.host) and type(v.at) == "number" then
			table.insert(items, { host = v.host, at = v.at })
		end
	end
	table.sort(items, function(a: Recent, b: Recent)
		return a.at > b.at
	end)
	local out = {}
	local seen: { [string]: boolean } = {}
	for _, item in items do
		if not seen[item.host] and #out < RECENT_MAX then
			seen[item.host] = true
			table.insert(out, item.host)
		end
	end
	return out
end

local function remember_host(host: string)
	if not ssh.valid_host(host) then
		return
	end
	write_json(state_path("hosts", host), { host = host })
	write_json(state_path("recent", host), { host = host, at = tern.now() })
end

local function forget_host(host: string)
	remove_state("hosts", host)
	remove_state("retries", host)
	for _, f in forwards() do
		if f.host == host then
			delete_forward_state(key_of(f))
		end
	end
	host_state[host] = nil
	scans[host] = nil
end

-- Hosts the panel shows: connected through Ports, or carrying a forward.
local function all_hosts(): { string }
	local out = stored_hosts()
	for _, f in forwards() do
		if not table.find(out, f.host) then
			table.insert(out, f.host)
		end
	end
	return out
end

local function carries(host: string): boolean
	for _, f in forwards() do
		if f.host == host then
			return true
		end
	end
	return false
end

-- When each forward's remote port was first found with nothing listening
-- (os.time seconds), by forward key; see retire_idle.
local function idles(): { [string]: number }
	local out: { [string]: number } = {}
	for _, v in list_json("idle") do
		if type(v) == "table" and type(v.key) == "string" and type(v.at) == "number" then
			out[v.key] = v.at
		end
	end
	return out
end

local function set_idle(k: string, t: number?)
	if t == nil then
		remove_state("idle", k)
	else
		write_json(state_path("idle", k), { key = k, at = t })
	end
end

-- Auto-reconnect schedule, shared by every window: when a host's next try
-- may start (os.time seconds), its tries since it last forwarded, the
-- window that claimed the latest try, and the error of a try that needed a
-- prompt, which stops the tries until a user action.
type Retry = { at: number, tries: number, by: string?, stop: string? }

-- This VM in claims: a live table's address, with the clock for windows in other processes.
local ME = string.format("%s %.3f", tostring({}), tern.now())

local function retries(): { [string]: Retry }
	local out: { [string]: Retry } = {}
	for _, v in list_json("retries") do
		if type(v) == "table"
			and type(v.host) == "string"
			and type(v.at) == "number"
			and type(v.tries) == "number" then
			out[v.host] = {
				at = v.at,
				tries = v.tries,
				by = if type(v.by) == "string" then v.by else nil,
				stop = if type(v.stop) == "string" then v.stop else nil,
			}
		end
	end
	return out
end

local function set_retry(host: string, r: Retry?)
	if r == nil then
		remove_state("retries", host)
	else
		write_json(state_path("retries", host), {
			host = host,
			at = r.at,
			tries = r.tries,
			by = r.by,
			stop = r.stop,
		})
	end
end

-- Direct mode: pids of the ssh processes this plugin started for a forward.
local function tunnel_pids(k: string): { number }
	local out: { number } = {}
	local v = read_json(state_path("tunnels", k))
	if type(v) == "table" and type(v.pids) == "table" then
		for _, pid in v.pids do
			if type(pid) == "number" then
				table.insert(out, pid)
			end
		end
	end
	return out
end

local function set_tunnel_pids(k: string, pids: { number }?)
	if pids == nil or #pids == 0 then
		remove_state("tunnels", k)
	else
		write_json(state_path("tunnels", k), { key = k, pids = pids })
	end
end

-- Cross-window claim before deleting a stale control socket or starting a
-- master: write our token, wait a moment, read it back. The last writer wins
-- and the loser waits for its master instead of deleting the socket.
local function claim_connect(host: string, cb: (owned: boolean, token: string, cx: WindowCx) -> ())
	local path = state_path("connects", host)
	local existing = read_json(path)
	if type(existing) == "table" and type(existing.at) == "number" and type(existing.by) == "string" then
		if existing.by ~= ME and tern.now() - existing.at < 30000 then
			tern.timer(0, function(cx: WindowCx?)
				cb(false, "", cx :: WindowCx)
			end)
			return
		end
	end
	local token = ME .. " " .. tostring(tern.now())
	-- The settling wait starts once our claim is in the file, so the read
	-- back sees every window's claim and the last writer wins.
	write_json(path, { host = host, by = token, at = tern.now() }, function(err)
		if err then
			tern.timer(0, function(cx: WindowCx?)
				cb(false, "", cx :: WindowCx)
			end)
			return
		end
		tern.timer(150, function(cx: WindowCx?)
			local v = read_json(path)
			if type(v) == "table" and v.by == token then
				cb(true, token, cx :: WindowCx)
			else
				cb(false, "", cx :: WindowCx)
			end
		end)
	end)
end

local function release_connect(host: string, token: string)
	local v = read_json(state_path("connects", host))
	if type(v) == "table" and v.by == token then
		remove_state("connects", host)
	end
end

-- One-time copy of the old kv.json tables into the per-record files. The old
-- tables are cleared only after every record, then the marker, has settled in
-- the files; a failed write leaves them for the next start.
local function migrate_legacy()
	prepare_state()
	if not state_ready then
		return
	end
	local marker = STATE_DIR .. "/.migrated"
	if file_exists(marker) then
		return
	end
	local function old(key: string): any
		local ok, v = pcall(tern.kv.get, key)
		return if ok then v else nil
	end
	-- One extra count is held until every record is queued.
	local outstanding = 1
	local failed = false
	local function release(err: string?)
		if err then
			failed = true
		end
		outstanding -= 1
		if outstanding > 0 or failed then
			return
		end
		change_file(marker, "1", function(merr)
			if merr then
				return
			end
			for _, key in { "forwards", "hosts", "recent", "reconnect", "idle" } do
				pcall(tern.kv.set, key, nil)
			end
		end)
	end
	-- Records already in the files (newer than the old tables) win.
	local function put(kind: string, key: string, value: any)
		local path = state_path(kind, key)
		if file_exists(path) then
			return
		end
		outstanding += 1
		write_json(path, value, release)
	end
	local fwds = old("forwards")
	if type(fwds) == "table" then
		for _, f in fwds do
			if type(f) == "table"
				and type(f.host) == "string"
				and ssh.valid_host(f.host)
				and ssh.valid_port(f.lport)
				and ssh.valid_port(f.rport) then
				local ff: Forward = {
					host = f.host,
					lport = f.lport,
					rhost = if type(f.rhost) == "string" then f.rhost else "127.0.0.1",
					rport = f.rport,
				}
				put("forwards", key_of(ff), ff)
			end
		end
	end
	local hosts = old("hosts")
	if type(hosts) == "table" then
		for _, h in hosts do
			if type(h) == "string" and ssh.valid_host(h) then
				put("hosts", h, { host = h })
			end
		end
	end
	local recent = old("recent")
	if type(recent) == "table" then
		local now = tern.now()
		for i, h in recent do
			if type(h) == "string" and ssh.valid_host(h) then
				put("recent", h, { host = h, at = now - i })
			end
		end
	end
	local old_retries = old("reconnect")
	if type(old_retries) == "table" then
		for host, r in old_retries do
			if type(host) == "string" and type(r) == "table" and type(r.at) == "number" and type(r.tries) == "number" then
				put("retries", host, {
					host = host,
					at = r.at,
					tries = r.tries,
					by = r.by,
					stop = r.stop,
				})
			end
		end
	end
	local old_idles = old("idle")
	if type(old_idles) == "table" then
		for k, t in old_idles do
			if type(k) == "string" and type(t) == "number" then
				put("idle", k, { key = k, at = t })
			end
		end
	end
	release(nil)
end

-- A user's connection to host: tries start over, and wait secs while it runs.
local function hold_retries(host: string, secs: number)
	if carries(host) then
		set_retry(host, { at = os.time() + secs, tries = 0, by = ME })
	end
end

-- A connection attempt's outcome: connected ends the schedule, a failure
-- needing a prompt stops it, and other failures leave it to run, ending a
-- user's hold (tries 0) so the tries start now.
local function note_try(host: string, ok: boolean, err: string?)
	local r = retries()[host]
	if ok then
		set_retry(host, nil)
	elseif err and ssh.needs_prompt(err) and carries(host) then
		set_retry(host, { at = if r then r.at else 0, tries = if r then r.tries else 0, stop = err })
	elseif r and r.tries == 0 then
		set_retry(host, nil)
	end
end

---------------------------------------------------------------------------
-- Processes

type Result = { status: number, stdout: string, stderr: string, timed_out: boolean }

-- tern.process.run with a fresh cx always; a spawn failure (no ssh, no lsof)
-- arrives as a failed result instead of raising in the caller.
local function run(argv: { string }, timeout_ms: number, cb: (res: Result, cx: WindowCx) -> ())
	local ok, err: any = pcall(function(): any
		tern.process.run(argv, { timeout_ms = timeout_ms }, function(res: ProcessResult, cx: WindowCx?)
			cb(res, cx :: WindowCx)
		end)
		return nil
	end)
	if not ok then
		-- No cx to hand back synchronously: deliver on the next turn.
		tern.timer(0, function(cx: WindowCx?)
			cb({ status = -1, stdout = "", stderr = tostring(err), timed_out = false }, cx :: WindowCx)
		end)
	end
end

local function refresh_local(cb: (cx: WindowCx) -> ())
	local scans = ssh.LOCAL_SCANS
	local function attempt(i: number)
		run(scans[i], 5000, function(res, cx)
			-- A command that ran exits 0 or 1 (nothing listening); -1 means it
			-- wasn't installed or timed out, so try the next tool.
			if res.status >= 0 then
				local ports, names = ssh.parse_local(res.stdout)
				local_ports, local_names = ports, names
				cb(cx)
			elseif scans[i + 1] then
				attempt(i + 1)
			else
				local_ports, local_names = nil, {}
				cb(cx)
			end
		end)
	end
	attempt(1)
end

-- Direct mode: pids of ssh processes holding lport here.
local function ssh_holders(lport: number): { number }
	local out = {}
	for pid in (local_ports and (local_ports :: ssh.LocalPorts)[lport]) or {} do
		if ssh.is_ssh(local_names[pid]) then
			table.insert(out, pid)
		end
	end
	return out
end

-- Reads whether host's master runs. Direct mode has nothing to ask: a host
-- is connected from a login (ensure_connected) until a forward's ssh drops.
local function check(host: string, cb: (cx: WindowCx) -> ())
	if not ssh.MULTIPLEX then
		tern.timer(0, function(cx: WindowCx?)
			cb(cx :: WindowCx)
		end)
		return
	end
	run(ssh.check(host), 5000, function(res, cx)
		-- A host the user disconnected meanwhile: its master is on its way out.
		if dismissed[host] then
			cb(cx)
			return
		end
		local pid = ssh.master_pid(res.stderr .. res.stdout)
		if pid then
			host_state[host] = { state = "up", pid = pid }
		elseif not starting[host] then
			-- A host Ports knows nothing of (no connection, no forward, no try)
			-- isn't "down": nothing has been tried yet.
			local prev = host_state[host]
			if prev or carries(host) or table.find(stored_hosts(), host) then
				host_state[host] = { state = "down", error = prev and prev.error }
			end
		end
		cb(cx)
	end)
end

---------------------------------------------------------------------------
-- View

local FWD_STATUS: { [string]: { text: string, dot: string } } = {
	unknown = { text = "Checking", dot = "muted" },
	up = { text = "Forwarding", dot = "success" },
	restoring = { text = "Restoring", dot = "pending" },
	down = { text = "Host disconnected", dot = "error" },
	conflict = { text = "Port taken here", dot = "warning" },
	-- Up here, but nothing listens on the remote port (see retire_idle).
	idle = { text = "Nothing listening", dot = "warning" },
}

local function remote_label(f: Forward): string
	local rhost = if string.find(f.rhost, ":", 1, true) then "[" .. f.rhost .. "]" else f.rhost
	return rhost .. ":" .. f.rport
end

-- f's status for the panel and pickers, and what explains it.
local function status_of(f: Forward, idle: { [string]: number }): ({ text: string, dot: string }, string?)
	local k = key_of(f)
	local s = fwd_state[k] or "unknown"
	local since = idle[k]
	if s == "up" and since then
		local mins = math.max(1, math.ceil((since + IDLE_STOP_S - os.time()) / 60))
		return FWD_STATUS.idle,
			string.format("Nothing listens on %s %s: forwarding stops in %d min unless something does", f.host, remote_label(f), mins)
	end
	return FWD_STATUS[s], fwd_error[k]
end

local function forward_of(host: string, rhost: string, rport: number): Forward?
	for _, f in forwards() do
		if f.host == host and f.rhost == rhost and f.rport == rport then
			return f
		end
	end
	return nil
end

-- The forwards as the panel and the chrome draw them: one reading of the
-- stored forwards and their statuses.
local function forward_rows(): { panel.ForwardRow }
	local idle = idles()
	local out: { panel.ForwardRow } = {}
	for _, f in forwards() do
		local st, why = status_of(f, idle)
		local key = key_of(f)
		local state = fwd_state[key]
		table.insert(out, {
			f = f,
			key = key,
			status = st.text,
			dot = st.dot,
			why = why,
			bad = state == "down" or state == "conflict",
		})
	end
	return out
end

-- The Tern session to host, if one is live.
local function source_for(host: string): sessions.Source?
	local p = pref
	if p and p.host == host then
		return p.src
	end
	for _, s in sources do
		if s.host == host then
			return s
		end
	end
	return nil
end

local function host_row(host: string, session: boolean, r: Retry?, carried: boolean): panel.HostRow
	local hs = host_state[host]
	local scan = scans[host]
	local hidden = dismissed[host] == true
	local state = if hs then hs.state else "unknown"
	local row: panel.HostRow = { host = host, state = state }
	if session then
		row.session = true
	end
	if finding[host] and not hidden then
		row.loading = true
	end
	-- Ports found over a Tern session show while that session lives, whatever
	-- ssh says; an ssh scan only counts while ssh is connected.
	local native = false
	if scan and not hidden then
		if scan.native then
			if source_for(host) then
				row.native = true
				native = true
				row.ports = scan.ports
				row.scanError = scan.error
			end
		elseif state == "up" then
			row.ports = scan.ports
			row.scanError = scan.error
		end
	end
	-- ssh's own error shows even next to native ports (forwarding needs ssh);
	-- "not connected" only where the connection is the host's whole story
	-- and was lost, never for a host nothing was tried on.
	if state == "down" and not hidden then
		local err = hs and hs.error
		if err then
			row.error = err
		elseif not native and (carried or r ~= nil) then
			row.error = "not connected"
		end
		if row.error and r and not r.stop then
			local wait = r.at - os.time()
			row.retry = if wait > 0 then string.format("retrying in %d s", wait) else "retrying"
		end
	end
	return row
end

-- What the panel shows: the forwards, the stored hosts and, first, the
-- preferred Tern session's host even when nothing is known of it yet.
local function build_model(): panel.Model
	local rows = forward_rows()
	local hosts = stored_hosts()
	local carried: { [string]: boolean } = {}
	for _, r in rows do
		carried[r.f.host] = true
		if not table.find(hosts, r.f.host) then
			table.insert(hosts, r.f.host)
		end
	end
	local p = pref
	local order: { string } = {}
	if p then
		table.insert(order, p.host)
	end
	for _, h in hosts do
		if not (p and h == p.host) then
			table.insert(order, h)
		end
	end
	local schedule = retries()
	local out: { panel.HostRow } = {}
	for _, h in order do
		table.insert(out, host_row(h, p ~= nil and p.host == h, schedule[h], carried[h] == true))
	end
	return { version = VERSION, forwards = rows, hosts = out, sessionCount = #sources, pages = pages }
end

local function panels(cx: WindowCx): { number }
	local out = {}
	for _, c in cx.canvas:list() do
		if c.owner == tern.plugin.id and c.title == TITLE then
			table.insert(out, c.pane)
		end
	end
	return out
end

-- Panels in the session the user is in: another session's panel is not
-- somewhere to send them, nor to draw this session's hosts on.
local function panels_here(cx: WindowCx): { number }
	local tabs: { number } = {}
	for _, s in cx.session:sessions() do
		if s.current then
			tabs = s.tabs
		end
	end
	local out = {}
	for _, pane in panels(cx) do
		local tab = cx.session:tab_of(pane)
		if tab and table.find(tabs, tab) then
			table.insert(out, pane)
		end
	end
	return out
end

local function render(cx: WindowCx)
	local panes = panels_here(cx)
	if #panes > 0 then
		local v = panel.view(build_model())
		for _, pane in panes do
			local ok, err: any = pcall(function(): any
				cx.canvas:set(pane, { view = v })
				return nil
			end)
			if not ok then
				tern.log.warn("ports: canvas update failed", err)
			end
		end
	end
	tern.chrome.refresh()
end

---------------------------------------------------------------------------
-- Connections

-- Removes host's control socket if there is one, then calls cb: with an
-- error if it is still there, and with the fresh cx of the call that settled
-- it (nil when the window is gone). tern.fs.remove is asynchronous since
-- Tern 1.0.8 and was synchronous before, so nothing starts or goes on until
-- it settles: a new master must not find the socket half removed, nor lose
-- its own to the removal.
local function remove_socket(host: string, cx: WindowCx, cb: (err: string?, cx: WindowCx?) -> ())
	local sock = ssh.socket(host)
	local ok, pending: any = pcall(function(): any
		return if tern.fs.exists(sock) then tern.fs.remove(sock) else nil
	end)
	if not ok then
		cb(tostring(pending), cx)
		return
	end
	local kind = typeof(pending)
	if kind ~= "table" and kind ~= "userdata" then
		cb(nil, cx)
		return
	end
	pending:next(function(_res: any, err: string?, cx2: WindowCx?)
		-- A socket gone by now is as good as removed.
		cb(if err and tern.fs.exists(sock) then err else nil, cx2)
	end)
end

local function finish_start(host: string, ok: boolean, err: string?, cx: WindowCx)
	note_try(host, ok, err)
	local waiting = starting[host] or {}
	starting[host] = nil
	for _, cb in waiting do
		cb(ok, err, cx)
	end
end

-- Direct mode: a login without prompts, which each forward will repeat.
local function probe(host: string, cb: (ok: boolean, err: string?, cx: WindowCx) -> ())
	run(ssh.probe(host), 20000, function(res, cx)
		if res.status == 0 then
			cb(true, nil, cx)
		else
			cb(false, if res.timed_out then "timed out connecting" else ssh.error_line(res.stderr), cx)
		end
	end)
end

-- Calls cb(true) once host is connected: its master runs, starting one
-- (without prompts) if needed, or in direct mode ssh logs in without prompts.
local function ensure_connected(host: string, cb: (ok: boolean, err: string?, cx: WindowCx) -> ())
	if starting[host] then
		table.insert(starting[host], cb)
		return
	end
	starting[host] = { cb }
	if not ssh.MULTIPLEX then
		local hs = host_state[host]
		if hs and hs.state == "up" then
			tern.timer(0, function(cx: WindowCx?)
				finish_start(host, true, nil, cx :: WindowCx)
			end)
			return
		end
		host_state[host] = { state = "connecting" }
		probe(host, function(ok, err, cx)
			host_state[host] = if ok then { state = "up" } else { state = "down", error = err }
			if ok then
				remember_host(host)
			end
			render(cx)
			finish_start(host, ok, err, cx)
		end)
		return
	end
	run(ssh.check(host), 5000, function(res, cx)
		local pid = ssh.master_pid(res.stderr .. res.stdout)
		if pid then
			host_state[host] = { state = "up", pid = pid }
			finish_start(host, true, nil, cx)
			return
		end
		host_state[host] = { state = "connecting" }
		render(cx)
		claim_connect(host, function(owned, token, cx1)
			if not owned then
				local deadline = tern.now() + 20000
				local function wait_master()
					run(ssh.check(host), 5000, function(resw, cxw)
						local p = ssh.master_pid(resw.stderr .. resw.stdout)
						if p then
							host_state[host] = { state = "up", pid = p }
							finish_start(host, true, nil, cxw)
						elseif tern.now() < deadline then
							tern.timer(500, function(_cx: WindowCx?)
								wait_master()
							end)
						else
							local err = "another window is connecting"
							host_state[host] = { state = "down", error = err }
							render(cxw)
							finish_start(host, false, err, cxw)
						end
					end)
				end
				wait_master()
				return
			end
			-- We own the try: no other window is starting or deleting this
			-- socket. No master answered, so a socket file left there is stale
			-- and would make the new master give up multiplexing.
			remove_socket(host, cx1, function(rerr, cx2)
				if not cx2 then
					release_connect(host, token)
					host_state[host] = { state = "down" }
					starting[host] = nil
					return
				end
				if rerr then
					release_connect(host, token)
					local err = "couldn't remove the stale ssh socket: " .. rerr
					host_state[host] = { state = "down", error = err }
					render(cx2)
					finish_start(host, false, err, cx2)
					return
				end
				run(ssh.master(host), 25000, function(res2, cx3)
					if res2.status ~= 0 then
						release_connect(host, token)
						local err = if res2.timed_out then "timed out connecting" else ssh.error_line(res2.stderr)
						host_state[host] = { state = "down", error = err }
						render(cx3)
						finish_start(host, false, err, cx3)
						return
					end
					remember_host(host)
					run(ssh.check(host), 5000, function(res3, cx4)
						release_connect(host, token)
						local pid3 = ssh.master_pid(res3.stderr .. res3.stdout)
						if pid3 then
							host_state[host] = { state = "up", pid = pid3 }
							finish_start(host, true, nil, cx4)
						else
							local err = ssh.error_line(res3.stderr)
							host_state[host] = { state = "down", error = err }
							finish_start(host, false, err, cx4)
						end
						render(cx4)
					end)
				end)
			end)
		end)
	end)
end

local forward_flow: (cx: WindowCx, host: string?, contextual: boolean) -> ()

-- Opens a terminal on this machine where ssh can prompt, then polls until
-- the host is connected and runs `after`. The terminal runs the master, or
-- in direct mode one login (to accept a host key; a password can't carry
-- over to the forwards, which log in without prompts). Always "local": ssh
-- must run where the window does, and a tab on the current session would
-- run it on whatever host that session lives on. If no local terminal
-- opens, the command goes to the clipboard.
local function connect_in_terminal(cx: WindowCx, host: string, after: ((cx: WindowCx) -> ())?)
	local command = if ssh.MULTIPLEX then ssh.master_shell(host) else ssh.probe_shell(host)
	-- Kept out of agent lists: it is a login, not an agent. Tern from before
	-- `agent` rejects the option, hence the second try.
	local ok, err: any = pcall(function(): any
		cx.hosts:terminal("local", { command = command, agent = false })
		return nil
	end)
	if not ok then
		ok, err = pcall(function(): any
			cx.hosts:terminal("local", { command = command })
			return nil
		end)
	end
	if not ok then
		cx:copy(command)
		cx:toast("error", "Couldn't open a local terminal", "Copied the ssh command: run it in a terminal on this machine. " .. tostring(err))
	end
	remember_host(host)
	hold_retries(host, TERMINAL_WAIT_MS // 1000)
	host_state[host] = { state = "connecting" }
	render(cx)
	local deadline = tern.now() + TERMINAL_WAIT_MS
	local function connected(pcx: WindowCx, pid: number?)
		identities[host] = nil
		note_try(host, true, nil)
		host_state[host] = { state = "up", pid = pid }
		pcx:toast("success", "Connected to " .. host)
		render(pcx)
		if after then
			after(pcx)
		end
	end
	local function poll()
		tern.timer(2000, function(_tcx: WindowCx?)
			-- Disconnected meanwhile: the wait is over.
			if dismissed[host] then
				return
			end
			local function retry(pcx: WindowCx, last_err: string?)
				if tern.now() < deadline then
					poll()
					return
				end
				local why = if ssh.MULTIPLEX
					then "not connected"
					else "needs a key or ssh-agent: on Windows each forward logs in again, without prompts ("
						.. (last_err or "not connected") .. ")"
				host_state[host] = { state = "down", error = why }
				render(pcx)
			end
			if ssh.MULTIPLEX then
				run(ssh.check(host), 5000, function(res, pcx)
					local pid = ssh.master_pid(res.stderr .. res.stdout)
					if pid then
						connected(pcx, pid)
					else
						retry(pcx, nil)
					end
				end)
			else
				probe(host, function(pok, perr, pcx)
					if pok then
						connected(pcx, nil)
					else
						retry(pcx, perr)
					end
				end)
			end
		end)
	end
	poll()
end

-- `choose`: also offers another host (a failed lookup for the user's own
-- Tern session shouldn't leave a terminal login as the only way on).
local function connect_failed(cx: WindowCx, host: string, err: string?, after: ((cx: WindowCx) -> ())?, choose: boolean?)
	local items: { PickItem } = {
		{
			label = "Connect in a terminal",
			detail = (err or "ssh failed") .. ": ssh can ask for a password, passphrase or host key there",
			icon = "terminal",
		},
	}
	if choose then
		items[#items + 1] = {
			label = "Choose host…",
			detail = "Forward from a host other than " .. host,
			icon = "server",
			choose = true,
		}
	end
	cx:pick({
		placeholder = "Couldn't connect to " .. host,
		icon = "warn",
		action = "connect",
		items = items,
	}):next(function(item, _err, cx2)
		if not item or not cx2 then
			return
		end
		if item.choose then
			forward_flow(cx2, nil, false)
		else
			connect_in_terminal(cx2, host, after)
		end
	end)
end

-- Tries host again without prompts once this window holds the try: two
-- windows may claim it at once, the last write wins, and only its writer
-- connects. `after` runs once connected.
local function auto_reconnect(host: string, r: Retry?, after: (cx: WindowCx) -> ())
	local tries = (if r then r.tries else 0) + 1
	set_retry(host, { at = os.time() + RETRY_S[math.min(tries, #RETRY_S)], tries = tries, by = ME })
	tern.timer(CLAIM_SETTLE_MS, function(_cx: WindowCx?)
		local claim = retries()[host]
		-- Gone meanwhile (disconnected, forwards stopped): nothing to restore.
		if not claim or claim.by ~= ME or claim.tries ~= tries or starting[host] or dismissed[host] or not carries(host) then
			return
		end
		ensure_connected(host, function(ok, _err, cx)
			if ok then
				after(cx)
			end
		end)
	end)
end

---------------------------------------------------------------------------
-- Forwards

-- Local ports to try for remote port rport: the same one, else (privileged
-- or taken) +10000, else the next few.
local function candidates(rport: number): { number }
	local out = {}
	local function add(p: number)
		if ssh.valid_port(p) and not table.find(out, p) then
			table.insert(out, p)
		end
	end
	if rport >= 1024 then
		add(rport)
	end
	add(rport + 10000)
	for i = 1, 20 do
		add(rport + i)
	end
	return out
end

local function taken(port: number, list: { Forward }?): boolean
	if local_ports and local_ports[port] then
		return true
	end
	for _, f in (list or forwards()) do
		if f.lport == port then
			return true
		end
	end
	return false
end

local function find_forward(k: string): Forward?
	for _, f in forwards() do
		if key_of(f) == k then
			return f
		end
	end
	return nil
end

-- Direct mode: starts f's ssh process; cb(true) once its new ssh process
-- holds the port here, cb(false, err) if it exits first. A later exit (the
-- link died) marks the forward and its host down, unless we ended it on
-- purpose. The pids we actually started are persisted so Stop/Disconnect
-- only ever kills those, never the user's own ssh on the same port.
local function start_tunnel(f: Forward, cb: (ok: boolean, err: string?, cx: WindowCx) -> ())
	local k = key_of(f)
	local t: Tunnel = { settled = false, stopping = false }
	tunnels[k] = t
	local before: { [number]: boolean } = {}
	for _, pid in ssh_holders(f.lport) do
		before[pid] = true
	end
	run(ssh.tunnel(f), 0, function(res, cx)
		local current = tunnels[k] == t
		if current then
			tunnels[k] = nil
			if t.pids then
				set_tunnel_pids(k, nil)
			end
		end
		local err = if string.find(res.stderr, "%S") then ssh.error_line(res.stderr) else "SSH tunnel exited; reconnect to restore forwarding"
		if not t.settled then
			t.settled = true
			cb(false, err, cx)
		elseif not t.stopping and find_forward(k) then
			fwd_state[k] = "down"
			fwd_error[k] = err
			host_state[f.host] = { state = "down", error = err }
			render(cx)
		end
	end)
	local deadline = tern.now() + TUNNEL_WAIT_MS
	local function poll()
		tern.timer(1500, function(_cx: WindowCx?)
			if t.settled then
				return
			end
			refresh_local(function(cx)
				if t.settled then
					return
				end
				local fresh: { number } = {}
				for _, pid in ssh_holders(f.lport) do
					if not before[pid] then
						table.insert(fresh, pid)
					end
				end
				if #fresh > 0 then
					t.settled = true
					t.pids = fresh
					set_tunnel_pids(k, fresh)
					cb(true, nil, cx)
				elseif tern.now() >= deadline then
					t.settled = true
					t.stopping = true
					cb(false, "timed out connecting", cx)
				else
					poll()
				end
			end)
		end)
	end
	poll()
end

-- Direct mode: ends only the ssh processes recorded for f's tunnel. Returns
-- true when our tunnel is gone (or was already gone); it never kills an ssh
-- process the plugin did not start.
local function kill_tunnel(f: Forward, cx: WindowCx, cb: (ok: boolean, err: string?, cx: WindowCx) -> ())
	local k = key_of(f)
	local t = tunnels[k]
	if t then
		t.stopping = true
	end
	local recorded = tunnel_pids(k)
	local holder_set: { [number]: boolean } = {}
	for _, pid in ssh_holders(f.lport) do
		holder_set[pid] = true
	end
	local targets: { number } = {}
	for _, pid in recorded do
		if holder_set[pid] then
			table.insert(targets, pid)
		end
	end
	if #targets == 0 then
		if #recorded == 0 and next(holder_set) ~= nil then
			if t then
				t.stopping = false
			end
			cb(false, "no tracked ssh process holds this port; not killing it", cx)
			return
		end
		set_tunnel_pids(k, nil)
		if t then
			t.pids = nil
		end
		cb(true, nil, cx)
		return
	end
	local pending = #targets
	local failed: string? = nil
	for _, pid in targets do
		run(ssh.kill(pid), 5000, function(res, rcx)
			if res.status ~= 0 and failed == nil then
				failed = ssh.error_line(res.stderr)
			end
			pending -= 1
			if pending == 0 then
				if failed then
					if t then
						t.stopping = false
					end
					cb(false, failed, rcx)
				else
					set_tunnel_pids(k, nil)
					if t then
						t.pids = nil
					end
					cb(true, nil, rcx)
				end
			end
		end)
	end
end

-- Starts forwarding f on a connected host: cb(true) once it is up.
local function open_forward(f: Forward, cb: (ok: boolean, err: string?, cx: WindowCx) -> ())
	if not ssh.MULTIPLEX then
		start_tunnel(f, cb)
		return
	end
	run(ssh.forward(f), 8000, function(res, cx)
		cb(res.status == 0, if res.status == 0 then nil else ssh.error_line(res.stderr), cx)
	end)
end

-- Whether ssh's error says the local port couldn't be bound, so another
-- port may work: `Port forwarding failed`, `Could not request local forwarding`.
local function bind_failed(err: string?): boolean
	local e = string.lower(err or "")
	return string.find(e, "forwarding", 1, true) ~= nil or string.find(e, "bind", 1, true) ~= nil or string.find(e, "in use", 1, true) ~= nil
end

local function add_forward(cx: WindowCx, host: string, rhost: string, rport: number, lport: number?)
	dismissed[host] = nil
	local existing = forward_of(host, rhost, rport)
	if existing and (lport == nil or existing.lport == lport) then
		cx:toast("info", string.format("Already forwarded at localhost:%d", existing.lport), host .. " " .. remote_label(existing))
		return
	end
	ensure_connected(host, function(ok, err, cx1)
		if not ok then
			connect_failed(cx1, host, err, function(cx2)
				add_forward(cx2, host, rhost, rport, lport)
			end)
			return
		end
		refresh_local(function(cx2)
			local current = forwards()
			local tries: { number }
			if lport then
				if taken(lport, current) then
					cx2:toast("error", string.format("localhost:%d is already in use", lport), "Pick another local port")
					return
				end
				tries = { lport }
			else
				tries = {}
				for _, p in candidates(rport) do
					if not taken(p, current) then
						table.insert(tries, p)
					end
				end
			end
			local function try(i: number, last_err: string?, cx3: WindowCx)
				local p = tries[i]
				if not p then
					cx3:toast("error", "Couldn't forward " .. host .. " " .. rhost .. ":" .. rport, last_err or "no free local port")
					return
				end
				local f: Forward = { host = host, lport = p, rhost = rhost, rport = rport }
				open_forward(f, function(fok, ferr, cx4)
					if not fok then
						if bind_failed(ferr) then
							try(i + 1, ferr, cx4)
						else
							cx4:toast("error", "Couldn't forward " .. host .. " " .. rhost .. ":" .. rport, ferr)
						end
						return
					end
					save_forward(f)
					remember_host(host)
					fwd_state[key_of(f)] = "up"
					fwd_error[key_of(f)] = nil
					cx4:toast("success", string.format("localhost:%d → %s %s", p, host, remote_label(f)))
					render(cx4)
				end)
			end
			try(1, nil, cx2)
		end)
	end)
end

local function remove_forward(k: string)
	delete_forward_state(k)
end

-- Stops forwarding k and forgets it. `why` explains a stop the user didn't
-- ask for (retire_idle): the toast gives it instead of ssh's answer.
local function stop_forward(k: string, why: string?)
	local f = find_forward(k)
	if not f then
		return
	end
	local fwd = f :: Forward
	set_stopping(k)
	local function stopped(cx: WindowCx, err: string?)
		if err then
			cx:toast("error", "Couldn't stop localhost:" .. fwd.lport, err)
		elseif why then
			cx:toast("info", "Stopped forwarding localhost:" .. fwd.lport, why)
		else
			cx:toast("success", "Stopped forwarding localhost:" .. fwd.lport)
		end
		render(cx)
	end
	if not ssh.MULTIPLEX then
		refresh_local(function(cx)
			kill_tunnel(fwd, cx, function(ok, err, kcx)
				if ok then
					remove_forward(k)
					stopped(kcx, nil)
				else
					clear_stopping(k)
					stopped(kcx, err)
				end
			end)
		end)
		return
	end
	run(ssh.cancel(fwd), 8000, function(res, cx)
		local up = host_state[fwd.host]
		if res.status ~= 0 and up and up.state == "up" then
			clear_stopping(k)
			stopped(cx, ssh.error_line(res.stderr))
			return
		end
		remove_forward(k)
		stopped(cx, nil)
	end)
end

-- Ends host's connection and its forwards and forgets it.
local function close_host(host: string, cb: (cx: WindowCx) -> ())
	if not ssh.MULTIPLEX then
		refresh_local(function(cx)
			local list: { Forward } = {}
			for _, f in forwards() do
				if f.host == host then
					table.insert(list, f)
				end
			end
			if #list == 0 then
				forget_host(host)
				cb(cx)
				return
			end
			local pending = #list
			for _, f in list do
				kill_tunnel(f, cx, function(_ok, _err, kcx)
					pending -= 1
					if pending == 0 then
						forget_host(host)
						cb(kcx)
					end
				end)
			end
		end)
		return
	end
	run(ssh.exit(host), 8000, function(_res, _cx)
		forget_host(host)
		-- The socket goes only under our claim and only when no master
		-- answers: another window may have started one meanwhile.
		claim_connect(host, function(owned, token, cx1)
			if not owned then
				cb(cx1)
				return
			end
			run(ssh.check(host), 5000, function(res2, cx2)
				local pid = ssh.master_pid(res2.stderr .. res2.stdout)
				local function done(cx3: WindowCx?)
					release_connect(host, token)
					if cx3 then
						cb(cx3)
					end
				end
				if pid then
					done(cx2)
					return
				end
				remove_socket(host, cx2, function(rerr, cx3)
					if rerr then
						tern.log.warn("ports: couldn't remove the ssh socket", rerr)
					end
					done(cx3)
				end)
			end)
		end)
	end)
end

-- Disconnects host from Ports only. It stays gone, even as the preferred
-- session's header, until an explicit choice: lookups under way are dropped.
local function disconnect(host: string)
	dismissed[host] = true
	finding[host] = nil
	close_host(host, function(cx)
		local p = pref
		if p and p.host == host then
			host_state[host] = { state = "down" }
		end
		cx:toast("success", "Disconnected " .. host)
		render(cx)
	end)
end

---------------------------------------------------------------------------
-- Aliases
--
-- Ports keys hosts by the name picked, and one machine often has several
-- (`gx10`, `gx10.tailnet.ts.net`, an ssh config alias). Names with the same
-- ssh user that reach the same address or present a shared server host key
-- are one machine, which gets one connection: the first stored name's.

-- Reads who host reaches: `ssh -G` for its user and address, then its host
-- keys from the known_hosts files ssh uses. Cached; connect_in_terminal
-- drops the entry, since a login there may accept a new key.
local function identify(host: string, cb: (id: Identity?, cx: WindowCx) -> ())
	local known = identities[host]
	if known ~= nil then
		tern.timer(0, function(cx: WindowCx?)
			cb(if known then known else nil, cx :: WindowCx)
		end)
		return
	end
	run(ssh.resolve(host), 5000, function(res, cx)
		local r = if res.status == 0 then ssh.parse_resolved(res.stdout) else nil
		if not r then
			identities[host] = false
			cb(nil, cx)
			return
		end
		local resolved = r :: ssh.Resolved
		local id: Identity = { user = resolved.user, addr = resolved.addr, keys = {} }
		local files = {}
		for _, path in resolved.known_hosts do
			local ok, exists = pcall(tern.fs.exists, path)
			if ok and exists then
				table.insert(files, path)
			end
		end
		local pending = #files
		if pending == 0 then
			identities[host] = id
			cb(id, cx)
			return
		end
		for _, path in files do
			run(ssh.known_keys(resolved.keyname, path), 5000, function(kres, kcx)
				for _, k in ssh.parse_known_keys(kres.stdout) do
					table.insert(id.keys, k)
				end
				pending -= 1
				if pending == 0 then
					identities[host] = id
					cb(id, kcx)
				end
			end)
		end
	end)
end

local function same_machine(a: Identity, b: Identity): boolean
	if a.user ~= b.user then
		return false
	end
	if a.addr == b.addr then
		return true
	end
	for _, k in a.keys do
		if table.find(b.keys, k) then
			return true
		end
	end
	return false
end

-- The first host in `among` reaching host's machine, from cached identities;
-- nil when none does or host itself comes first.
local function alias_of(host: string, among: { string }): string?
	local id = identities[host]
	if not id then
		return nil
	end
	for _, h in among do
		if h == host then
			return nil
		end
		local other = identities[h]
		if other and same_machine(id, other) then
			return h
		end
	end
	return nil
end

-- Calls cb with the stored host to use for host: an earlier name of its
-- machine, else host itself.
local function canonical(host: string, cb: (host: string, cx: WindowCx) -> ())
	local stored = all_hosts()
	local names = { host }
	table.move(stored, 1, #stored, 2, names)
	local i = 1
	local function step(_id: Identity?, cx: WindowCx)
		i += 1
		if names[i] then
			identify(names[i], step)
		else
			cb(alias_of(host, stored) or host, cx)
		end
	end
	identify(host, step)
end

-- Which scan a host's login shell runs, once one has worked.
local scan_kind: { [string]: ssh.ScanKind } = {}

-- Lists host's listening ports. Tries the scan that worked last (POSIX
-- first); output without its marker means the shell didn't run it, so the
-- other one (Windows' cmd or PowerShell) gets a turn.
local function scan(host: string, cb: (cx: WindowCx) -> (), alive: (() -> boolean)?)
	local first: ssh.ScanKind = scan_kind[host] or "posix"
	local second: ssh.ScanKind = if first == "posix" then "windows" else "posix"
	local function attempt(kind: ssh.ScanKind, first_error: string?)
		run(ssh.scan(host, kind), 15000, function(res, cx)
			-- A reading of a host dropped meanwhile belongs to no session.
			if alive and not alive() then
				cb(cx)
				return
			end
			if ssh.scanned(res.stdout) then
				scan_kind[host] = kind
				scans[host] = { at = tern.now(), ports = ssh.parse_scan(res.stdout) }
			elseif first_error == nil and not res.timed_out and host_state[host] and host_state[host].state == "up" then
				attempt(second, ssh.error_line(res.stderr))
				return
			else
				local err = if res.timed_out then "timed out" else first_error or ssh.error_line(res.stderr)
				scans[host] = { at = tern.now(), error = err }
			end
			cb(cx)
		end)
	end
	attempt(first, nil)
end

---------------------------------------------------------------------------
-- Sessions
--
-- The panel and Forward look at the Tern session the user is in: its host
-- answers over Tern (the plugin's host half) without any ssh login, and
-- ssh, which every forward needs anyway, covers hosts that can't.

-- Reads the live sessions and which one is preferred; true when that is
-- another host than before. Synchronous, so it can run before anything
-- moves the focus the preferred session is read from.
local function sync_session(cx: WindowCx): boolean
	local list, preferred = sessions.attached(cx)
	sources = list
	local p = pref
	if not preferred then
		pref = nil
		return p ~= nil
	end
	if p and p.src.host == preferred.host then
		p.src = preferred
		return false
	end
	pref = { src = preferred, host = preferred.host, resolved = false }
	return true
end

-- Resolves the preferred session's host to the stored name of the same
-- machine (see canonical), once per session.
local function resolve_session(cx: WindowCx, cb: (cx: WindowCx) -> ())
	local p = pref
	if not p or p.resolved then
		cb(cx)
		return
	end
	local want: Pref = p
	canonical(want.src.host, function(c, cx2)
		if pref == want then
			want.host = c
			want.resolved = true
		end
		cb(cx2)
	end)
end

local function follow_session(cx: WindowCx, cb: ((cx: WindowCx, changed: boolean) -> ())?)
	local changed = sync_session(cx)
	resolve_session(cx, function(cx2)
		if cb then
			cb(cx2, changed)
		end
	end)
end

-- Whether a lookup nobody asked for may start a connection to host: not one
-- the user disconnected, one carrying forwards (auto_reconnect's schedule
-- owns those), or one that already failed (a login needing a prompt would
-- fail the same way; the user's Connect or choice tries again).
local function may_connect(host: string): boolean
	if dismissed[host] or carries(host) then
		return false
	end
	local hs = host_state[host]
	return not (hs and hs.state == "down" and hs.error)
end

-- Looks up host's listening ports for the panel and the pickers, then calls
-- cb. A fresh reading is reused unless `force` (the user's lookups only
-- reuse one that found ports). A Tern session to host (src) answers first,
-- else ssh: its master if one runs, else, when `explicit` or may_connect
-- allows, one started without prompts. A failure shows inline and no popup,
-- no terminal and no forward come of it. Lookups of one host coalesce; an
-- unrequested one never touches a host the user disconnected.
local function discover(
	cx: WindowCx,
	host: string,
	src: sessions.Source?,
	force: boolean,
	explicit: boolean,
	cb: ((cx: WindowCx) -> ())?
)
	if dismissed[host] and not explicit then
		if cb then
			cb(cx)
		end
		return
	end
	local running = finding[host]
	if running then
		if explicit and not running.explicit then
			-- The running lookup may give up on connecting; the user's gets its own turn.
			table.insert(running.waiters, function(cx2: WindowCx)
				discover(cx2, host, src, force, true, cb)
			end)
		elseif cb then
			table.insert(running.waiters, cb)
		end
		return
	end
	local last = scans[host]
	if not force and last and tern.now() - last.at < SCAN_EVERY_MS and (last.ports or not explicit) then
		if cb then
			cb(cx)
		end
		return
	end
	local job: Finding = { waiters = {}, explicit = explicit }
	if cb then
		table.insert(job.waiters, cb)
	end
	finding[host] = job
	-- Dropped (disconnected meanwhile) lookups apply nothing, but still answer.
	local function finish(cx2: WindowCx)
		if finding[host] == job then
			finding[host] = nil
		end
		render(cx2)
		for _, w in job.waiters do
			w(cx2)
		end
	end
	local function unreachable(cx2: WindowCx)
		local s = scans[host]
		if s and s.native then
			scans[host] = nil
		end
		finish(cx2)
	end
	local function through_ssh(cx2: WindowCx)
		-- Dropped meanwhile (disconnected): no new connection for it.
		if finding[host] ~= job then
			finish(cx2)
			return
		end
		local hs = host_state[host]
		local up = hs ~= nil and hs.state == "up"
		if not explicit and (dismissed[host] or not (up or may_connect(host))) then
			unreachable(cx2)
			return
		end
		ensure_connected(host, function(ok, _err, cx3)
			if ok and dismissed[host] and not carries(host) then
				-- Disconnected while connecting: that connection goes too.
				close_host(host, function(cx4)
					host_state[host] = { state = "down" }
					finish(cx4)
				end)
			elseif finding[host] ~= job then
				finish(cx3)
			elseif ok then
				scan(host, finish, function(): boolean
					return finding[host] == job
				end)
			else
				unreachable(cx3)
			end
		end)
	end
	render(cx)
	if not src then
		through_ssh(cx)
		return
	end
	sessions.read(cx, src, function(ports, cx2)
		if finding[host] ~= job then
			finish(cx2)
		elseif ports then
			scans[host] = { at = tern.now(), ports = ports, native = true }
			finish(cx2)
		else
			through_ssh(cx2)
		end
	end)
end

-- Stops forwards whose remote port nothing has listened on for IDLE_STOP_S,
-- so a forward doesn't outlive its server. A scan of the connected host
-- finding the port empty starts the clock, kept per forward in the shared
-- state so windows and reloads share it; a scan listing the port again, or
-- the host going down, clears it. When it runs out, one connection through
-- ssh has the last word: refused stops the forward; taken starts the clock
-- over, since a scan can miss another user's program. Forwards through the
-- host to another machine are never judged: a scan can't see there.
local function retire_idle(flist: { Forward })
	local was = idles()
	local now = os.time()
	local idle: { [string]: number } = {}
	for _, f in flist do
		local k = key_of(f)
		local hs = host_state[f.host]
		local s = scans[f.host]
		if not hs or hs.state ~= "up" then
			continue
		end
		if not (s and s.ports) then
			-- No reading of the host yet, or the scan failed: the clock holds.
			idle[k] = was[k]
			continue
		end
		if ssh.listening(f, s.ports :: { Listener }) ~= false then
			continue
		end
		local since = was[k] or now
		idle[k] = since
		if now - since >= IDLE_STOP_S and not reaching[k] then
			reaching[k] = true
			run(ssh.reach(f), 5000, function(res, cx)
				reaching[k] = nil
				if res.status == 0 then
					-- Something accepted: the scan can't see it (usually another
					-- user's program). Start the clock over instead of hiding it forever.
					if find_forward(k) then
						set_idle(k, os.time())
					end
					render(cx)
				elseif ssh.refused(res.stderr) then
					stop_forward(k, string.format("Nothing has listened on %s %s for %d min", f.host, remote_label(f), IDLE_STOP_S // 60))
				elseif find_forward(k) then
					set_idle(k, os.time())
				end
			end)
		end
	end
	for k, t in idle do
		if was[k] ~= t then
			set_idle(k, t)
		end
	end
	for k in was do
		if idle[k] == nil then
			set_idle(k, nil)
		end
	end
end

-- Reads back what is up, restores forwards whose host is connected but whose
-- port isn't held, rescans hosts carrying forwards (and the rest when asked),
-- stops forwards nothing listens behind, then renders.
local function reconcile(opts: { scan: boolean, force: boolean? })
	-- Every process has a timeout, so a reading finishes; the age check only
	-- recovers from a callback that raised halfway.
	if reconciling and tern.now() - reconcile_started < 60000 then
		return
	end
	reconciling = true
	reconcile_started = tern.now()
	local hosts: { string }
	if opts.scan then
		hosts = all_hosts()
	else
		-- A reading nobody looks at covers the hosts carrying forwards only.
		hosts = {}
		local seen: { [string]: boolean } = {}
		for _, f in forwards() do
			if not seen[f.host] then
				seen[f.host] = true
				table.insert(hosts, f.host)
			end
		end
	end
	-- The preferred session's host is looked at while a panel is open, even
	-- when Ports stores nothing of it.
	local p = pref
	local session_host: string? = if opts.scan and p and not dismissed[p.host] then p.host else nil
	local watch = table.clone(hosts)
	if session_host and not table.find(watch, session_host) then
		table.insert(watch, session_host)
	end
	local pending = #watch + 1

	local function apply(cx: WindowCx)
		reconciling = false
		local flist = forwards()
		-- A stored host whose machine an earlier one already reaches goes,
		-- with its connection, unless forwards ride it. Identities not read
		-- yet are read for a later pass.
		for _, h in hosts do
			if identities[h] == nil then
				identify(h, function() end)
				continue
			end
			local alias = alias_of(h, hosts)
			if not alias or merging[h] or starting[h] then
				continue
			end
			if not carries(h) then
				merging[h] = true
				close_host(h, function(mcx)
					merging[h] = nil
					mcx:toast("info", h .. " is " .. (alias :: string), "Same machine: Ports keeps one connection to it")
					render(mcx)
				end)
			end
		end
		if not ssh.MULTIPLEX and local_ports then
			-- Direct mode, fresh VM (a reload, a new window): a host is
			-- connected only when a tunnel pid recorded for one of its forwards
			-- still holds that port. An unrelated user's ssh does not count.
			for _, f in flist do
				if host_state[f.host] == nil then
					local holders = (local_ports :: ssh.LocalPorts)[f.lport] or {}
					local found = false
					for _, pid in tunnel_pids(key_of(f)) do
						found = found or holders[pid] == true
					end
					host_state[f.host] = if found then { state = "up" } else nil
				end
			end
			for _, host in hosts do
				host_state[host] = host_state[host] or { state = "down" }
			end
		end
		for _, f in flist do
			local k = key_of(f)
			local hs = host_state[f.host]
			local up = hs ~= nil and hs.state == "up"
			if local_ports == nil then
				fwd_state[k] = if up then "up" elseif hs and hs.state == "connecting" then "unknown" else "down"
				continue
			end
			-- Ours is the master's pid, or in direct mode an ssh pid recorded
			-- for this tunnel. Up only when ours alone holds the port: ssh binds
			-- 127.0.0.1 and ::1 and succeeds if either binds, so another program
			-- can hold the other one and catch the connections.
			local recorded: { [number]: boolean } = {}
			if not ssh.MULTIPLEX then
				for _, pid in tunnel_pids(k) do
					recorded[pid] = true
				end
			end
			local ours = false
			local others = {}
			for pid in (local_ports :: ssh.LocalPorts)[f.lport] or {} do
				local mine = if ssh.MULTIPLEX
					then up and pid == (hs :: HostState).pid
					else ssh.is_ssh(local_names[pid]) and recorded[pid] == true
				if mine then
					ours = true
				else
					table.insert(others, tostring(pid))
				end
			end
			if #others > 0 and (ours or up) then
				fwd_state[k] = "conflict"
				fwd_error[k] = "localhost:" .. f.lport .. " is also held by pid " .. table.concat(others, ", ")
			elseif ours then
				fwd_state[k] = "up"
				fwd_error[k] = nil
			elseif up and fwd_state[k] ~= "restoring" and not tunnels[k] and not is_stopping(k) then
				fwd_state[k] = "restoring"
				open_forward(f, function(ok, err, rcx)
					fwd_state[k] = if ok then "up" else "down"
					fwd_error[k] = err
					render(rcx)
				end)
			elseif not up and fwd_state[k] ~= "restoring" then
				fwd_state[k] = if hs and hs.state == "connecting" then "unknown" else "down"
			end
		end
		retire_idle(flist)
		-- Down hosts carrying forwards reconnect on their own. A host leaves
		-- the schedule once one of its forwards is up, or when it carries
		-- none: `forwarding` is nil then, else whether one is up.
		local forwarding: { [string]: boolean } = {}
		for _, f in flist do
			forwarding[f.host] = forwarding[f.host] or fwd_state[key_of(f)] == "up"
		end
		local schedule = retries()
		for host in schedule do
			if forwarding[host] ~= false then
				set_retry(host, nil)
				schedule[host] = nil
			end
		end
		for _, host in hosts do
			local hs = host_state[host]
			local r = schedule[host]
			local due = not (r and (r.stop or os.time() < r.at))
			if due and forwarding[host] == false and hs and hs.state == "down" and not starting[host] and not merging[host] then
				auto_reconnect(host, r, function(rcx)
					reconcile({ scan = #panels_here(rcx) > 0 })
				end)
			end
		end
		render(cx)
	end

	local function done(cx: WindowCx)
		pending -= 1
		if pending == 0 then
			apply(cx)
		end
	end

	refresh_local(done)
	for _, host in watch do
		if starting[host] then
			pending -= 1
		else
			check(host, function(cx)
				local hs = host_state[host]
				local last = scans[host]
				if host == session_host then
					-- Not waited for: connecting may take a while, and the
					-- other hosts' readings and restores must not. The session
					-- is read again: it may have moved, or the host been
					-- disconnected, while check ran.
					local cur = pref
					if cur and cur.host == host and not dismissed[host] then
						discover(cx, host, cur.src, opts.force == true, false, nil)
					end
					done(cx)
				elseif (opts.scan or carries(host)) and hs and hs.state == "up" and (opts.force or not last or tern.now() - last.at >= SCAN_EVERY_MS) then
					scan(host, done, function(): boolean
						return not dismissed[host]
					end)
				else
					done(cx)
				end
			end)
		end
	end
end

---------------------------------------------------------------------------
-- Pickers

-- Where ~/.ssh lives: HOME, or on Windows USERPROFILE (ssh reads both).
local function home(): string
	return tern.getenv("HOME") or tern.getenv("USERPROFILE") or ""
end

local function ssh_config_hosts(): { string }
	local found: { string } = {}
	local seen: { [string]: boolean } = {}
	local function read(path: string, depth: number)
		if depth > 4 or seen[path] then
			return
		end
		seen[path] = true
		local ok, text = pcall(tern.fs.read, path, 1024 * 1024)
		if not ok then
			return
		end
		for _, h in ssh.parse_config(text, function(inc: string)
			inc = string.gsub(inc, "\\", "/")
			if string.sub(inc, 1, 2) == "~/" then
				inc = home() .. string.sub(inc, 2)
			elseif string.sub(inc, 1, 1) ~= "/" and not string.find(inc, "^%a:/") then
				inc = home() .. "/.ssh/" .. inc
			end
			local dir, name = string.match(inc, "^(.*)/([^/]*)$")
			if dir and name and string.find(name, "[%*%?]") then
				local pattern = "^" .. string.gsub(string.gsub(name, "[%^%$%(%)%%%.%[%]%+%-]", "%%%0"), "[%*%?]", { ["*"] = ".*", ["?"] = "." }) .. "$"
				local lok, entries = pcall(tern.fs.list, dir)
				if lok then
					for _, e in entries do
						if string.find(e, pattern) then
							read(dir .. "/" .. e, depth + 1)
						end
					end
				end
			else
				read(inc, depth + 1)
			end
		end) do
			table.insert(found, h)
		end
	end
	read(home() .. "/.ssh/config", 0)
	return found
end

local function pick_host(cx: WindowCx, cb: (host: string, cx: WindowCx) -> ())
	sync_session(cx)
	local items: { PickItem } = {}
	local seen: { [string]: boolean } = {}
	local stored = all_hosts()
	local function add(host: string, group: string, detail: string?, icon: string)
		if seen[host] or not ssh.valid_host(host) then
			return
		end
		seen[host] = true
		-- A name of a machine the panel already holds shows that host's state.
		local alias = alias_of(host, stored)
		local hs = host_state[alias or host]
		local up = hs ~= nil and hs.state == "up"
		items[#items + 1] = {
			label = host,
			detail = if alias then "same machine as " .. alias .. (if up then ", connected" else "") elseif up then "connected" else detail,
			group = group,
			icon = icon,
			host = host,
			current = up,
		}
	end
	-- The session the user is in first, then the other live ones.
	local p = pref
	if p then
		add(p.src.host, "Tern sessions", "Tern session", "server")
	end
	for _, s in sources do
		add(s.host, "Tern sessions", "Tern session", "server")
	end
	for _, h in recent_hosts() do
		add(h, "Recent", nil, "history")
	end
	local ok, hosts = pcall(cx.hosts.list, cx.hosts)
	if ok then
		for _, h in hosts do
			if h.kind == "remote" and h.address then
				add(ssh.from_tern_address(h.address), "Tern hosts", h.name, "server")
			end
		end
	end
	for _, h in ssh_config_hosts() do
		add(h, "~/.ssh/config", nil, "server")
	end
	items[#items + 1] = { label = "Another host…", detail = "user@host, an ssh alias or ssh://user@host:port", icon = "plus", other = true }
	cx:pick({ items = items, placeholder = "Forward a port from which host?", icon = "swap", action = "choose" })
		:next(function(item, _err, cx2)
			if not item or not cx2 then
				return
			end
			if not item.other then
				cb(item.host, cx2)
				return
			end
			cx2:prompt({ placeholder = "user@host", icon = "server", action = "connect" }):next(function(text, _e, cx3)
				if not text or not cx3 then
					return
				end
				local host = string.gsub(text, "^%s*(.-)%s*$", "%1")
				if not ssh.valid_host(host) then
					cx3:toast("error", "Not an ssh destination: " .. host)
					return
				end
				cb(host, cx3)
			end)
		end)
end

-- `contextual`: the host was chosen for the user (their Tern session), so
-- the picker offers another one.
local function pick_port(cx: WindowCx, host: string, contextual: boolean)
	local items: { PickItem } = {}
	local s = scans[host]
	-- What host already forwards, read once: by remote address and port.
	local held: { [string]: boolean } = {}
	for _, f in forwards() do
		if f.host == host then
			held[f.rhost .. "|" .. f.rport] = true
		end
	end
	local listeners: { Listener } = if s and s.ports then s.ports else {}
	for _, l in listeners do
		if not held[l.target .. "|" .. l.port] then
			items[#items + 1] = {
				label = tostring(l.port),
				detail = (l.process or "") .. "  " .. table.concat(l.addrs, " "),
				group = "Listening on " .. host,
				icon = "plug",
				listener = l,
			}
		end
	end
	items[#items + 1] = {
		label = "Another port…",
		detail = "8080, local:remote (3000:8080) or [local:]host:port (5432:db:5432)",
		group = if s and s.error then "Couldn't list ports: " .. s.error else "Other",
		icon = "pen",
		other = true,
	}
	if contextual then
		items[#items + 1] = {
			label = "Choose host…",
			detail = "Forward from a host other than " .. host,
			group = "Other",
			icon = "server",
			choose = true,
		}
	end
	cx:pick({ items = items, placeholder = "Forward which port on " .. host .. "?", icon = "swap", action = "forward" })
		:next(function(item, _err, cx2)
			if not item or not cx2 then
				return
			end
			if item.choose then
				forward_flow(cx2, nil, false)
				return
			end
			if not item.other then
				add_forward(cx2, host, item.listener.target, item.listener.port, nil)
				return
			end
			cx2:prompt({ placeholder = "Port on " .. host .. " (8080, 3000:8080, 5432:db:5432)", icon = "swap", action = "forward" })
				:next(function(text, _e, cx3)
					if not text or not cx3 then
						return
					end
					local spec, perr = ssh.parse_spec(text)
					if not spec then
						cx3:toast("error", perr or "Not a port")
						return
					end
					add_forward(cx3, host, spec.rhost or "127.0.0.1", spec.rport, spec.lport)
				end)
		end)
end

-- Picks a port to forward. Without a host: `contextual` goes straight to
-- the Tern session's host, else (or without a session) the user picks one.
-- Looking up the ports needs no ssh login when a Tern session answers; a
-- host neither answers for offers connecting in a terminal.
forward_flow = function(cx: WindowCx, host: string?, contextual: boolean)
	if not host then
		if contextual then
			follow_session(cx, function(cx2)
				local p = pref
				if p then
					forward_flow(cx2, p.host, true)
				else
					forward_flow(cx2, nil, false)
				end
			end)
			return
		end
		pick_host(cx, function(h, cx2)
			canonical(h, function(c, cx3)
				if c ~= h then
					cx3:toast("info", h .. " is " .. c, "Same machine: using that connection")
				end
				forward_flow(cx3, c, false)
			end)
		end)
		return
	end
	local h = host :: string
	-- Picking a host is an explicit choice: it undoes a disconnect, may start
	-- a connection, and reuses a reading still fresh.
	dismissed[h] = nil
	discover(cx, h, source_for(h), false, true, function(cx2)
		local s = scans[h]
		local hs = host_state[h]
		if not (s and s.ports) and hs and hs.state == "down" then
			connect_failed(cx2, h, hs.error, function(cx3)
				forward_flow(cx3, h, contextual)
			end, contextual)
			return
		end
		pick_port(cx2, h, contextual)
	end)
end

local function pick_forward(cx: WindowCx, placeholder: string, icon: string, cb: (f: Forward, cx: WindowCx) -> ())
	local items: { PickItem } = {}
	local idle = idles()
	for _, f in forwards() do
		local st = status_of(f, idle)
		items[#items + 1] = {
			label = "localhost:" .. f.lport,
			detail = f.host .. " " .. remote_label(f) .. " · " .. st.text,
			icon = "swap",
			fkey = key_of(f),
		}
	end
	if #items == 0 then
		cx:toast("info", "No ports are forwarded")
		return
	end
	cx:pick({ items = items, placeholder = placeholder, icon = icon }):next(function(item, _err, cx2)
		local f = item and find_forward(item.fkey)
		if f and cx2 then
			cb(f, cx2)
		end
	end)
end

---------------------------------------------------------------------------
-- Commands

local function show(cx: WindowCx)
	-- The session is read first: focusing a panel can move what the context
	-- sees as current.
	sync_session(cx)
	local here = panels_here(cx)
	if #here > 0 then
		cx.layout:focus(here[1])
	else
		local pane, err = cx.canvas:open({
			title = TITLE,
			about = "Ports forwarded from ssh hosts to localhost, and the ports listening on the Tern session you are in. "
				.. "Forward port… adds one, Choose host… another host, Stop ends one, Open shows it in the browser, "
				.. "Copy URL copies its address, Forward on a listening port forwards it.",
			view = panel.view(build_model()),
			how = "beside",
			ratio = 0.42,
		})
		if not pane then
			cx:toast("error", "Ports panel not opened", err)
			return
		end
	end
	resolve_session(cx, function(_cx2)
		reconcile({ scan = true })
	end)
end

-- cx:open follows the `link_target` setting (Settings › "Where web links
-- open"): the system's default browser for "Browser", a Tern browser block
-- for "Tern".
local function open_port(cx: WindowCx, lport: number)
	cx:open("http://localhost:" .. lport)
end

-- The current session's host's listening ports, in the host half's block on
-- that host. new_block answers nil when Ports isn't ready there.
local function show_host_ports(cx: WindowCx)
	if cx:new_block(tern.plugin.id .. ".listening", {}, "beside") == nil then
		cx:toast("error", "Ports isn't installed on this session's host", "On the host: tern plugin install github.com/f81/tern-remote-ports")
	end
end

if tern.runtime.os == "ios" then
	-- No processes on iOS: no ssh, no lsof, so no forwards, ticking or status
	-- line. The one command opens the host's block instead.
	tern.command({
		id = "show",
		title = "Show listening ports",
		icon = "swap",
		run = show_host_ports,
	})
	return
end

-- The green forwarded-port buttons; scoped by the table's data-role.
tern.css("ports", tern.fs.read("ports.css"))

local function has_forwards(_cx: WindowCx): boolean
	return #forwards() > 0
end

tern.command({
	id = "show",
	title = "Show forwarded ports",
	icon = "swap",
	run = show,
})

tern.command({
	id = "forward",
	title = "Forward a port from an ssh host…",
	icon = "swap",
	run = function(cx: WindowCx)
		forward_flow(cx, nil, true)
	end,
})

tern.command({
	id = "stop",
	title = "Stop forwarding a port…",
	icon = "stop",
	available = has_forwards,
	run = function(cx: WindowCx)
		pick_forward(cx, "Stop forwarding which port?", "stop", function(f)
			stop_forward(key_of(f))
		end)
	end,
})

tern.command({
	id = "open",
	title = "Open a forwarded port in the browser…",
	icon = "globe",
	available = has_forwards,
	run = function(cx: WindowCx)
		pick_forward(cx, "Open which port?", "globe", function(f, cx2)
			open_port(cx2, f.lport)
		end)
	end,
})

tern.command({
	id = "disconnect",
	title = "Disconnect an ssh host from Ports…",
	icon = "log-out",
	available = function(_cx: WindowCx): boolean
		return #all_hosts() > 0
	end,
	run = function(cx: WindowCx)
		local items: { PickItem } = {}
		local list = forwards()
		for _, h in all_hosts() do
			local n = 0
			for _, f in list do
				if f.host == h then
					n += 1
				end
			end
			items[#items + 1] = { label = h, detail = string.format("%d forward%s", n, if n == 1 then "" else "s"), icon = "server", host = h }
		end
		cx:pick({ items = items, placeholder = "Disconnect which host? Its forwards stop.", icon = "log-out", action = "disconnect" })
			:next(function(item, _err, _cx2)
				if item then
					disconnect(item.host)
				end
			end)
	end,
})

-- What a click in the panel, the status segment or the widget card asks.
local function act_on(action: string, cx: WindowCx): boolean
	local act, arg = string.match(action, "^(%a+):?(.*)$")
	local target = arg :: string
	if act == "add" then
		forward_flow(cx, nil, true)
	elseif act == "choose" then
		forward_flow(cx, nil, false)
	elseif act == "port" then
		if ssh.valid_host(target) then
			forward_flow(cx, target, false)
		end
	elseif act == "refresh" then
		-- A new reading only: it neither undoes a disconnect nor retries a
		-- connection that failed or whose retries are scheduled.
		follow_session(cx, function(_cx2)
			reconcile({ scan = true, force = true })
		end)
	elseif act == "page" then
		local key, n = string.match(target, "^(.*)|(%d+)$")
		if key and n then
			pages[key] = math.max(1, tonumber(n) :: number)
			render(cx)
		end
	elseif act == "open" then
		open_port(cx, tonumber(target) :: number)
	elseif act == "copy" then
		local url = "http://localhost:" .. target
		cx:copy(url)
		cx:toast("success", "Copied " .. url)
	elseif act == "stop" then
		stop_forward(target)
	elseif act == "fwd" then
		local host, rhost, rport = string.match(target, "^([^|]+)|([^|]+)|(%d+)$")
		if host then
			add_forward(cx, host, rhost :: string, tonumber(rport) :: number, nil)
		end
	elseif act == "scan" then
		-- Rescan names the host: an explicit choice, it undoes a disconnect.
		dismissed[target] = nil
		discover(cx, target, source_for(target), true, true, nil)
	elseif act == "connect" then
		local host = target
		dismissed[host] = nil
		hold_retries(host, 60)
		ensure_connected(host, function(ok, err, cx2)
			if ok then
				reconcile({ scan = true, force = true })
			else
				connect_failed(cx2, host, err, nil)
			end
		end)
	elseif act == "terminal" then
		dismissed[target] = nil
		connect_in_terminal(cx, target, nil)
	elseif act == "disconnect" then
		disconnect(target)
	else
		return false
	end
	return true
end

tern.on("canvas_action", function(ev: CanvasAction, cx: WindowCx): boolean?
	return act_on(ev.act, cx)
end)

-- The status segment and the widget bar's button: they show the forwards'
-- summary, open the panel, and act through act_on.
chrome.install(SHOW, forward_rows, function(action: string, cx: WindowCx)
	act_on(action, cx)
end)

-- Moving between sessions with a panel open: the panel follows the one the
-- user is in.
tern.on("focus", function(_ev: FocusEvent, cx: WindowCx)
	if #panels_here(cx) == 0 then
		return
	end
	follow_session(cx, function(cx2, changed)
		-- A panel revisited is drawn at once, then read again.
		render(cx2)
		reconcile({ scan = true, force = changed })
	end)
end)

---------------------------------------------------------------------------
-- Ticking

local function tick()
	tern.timer(TICK_MS, function(cx: WindowCx?)
		if cx and #panels_here(cx :: WindowCx) > 0 then
			follow_session(cx :: WindowCx, function(_cx2, changed)
				reconcile({ scan = true, force = changed })
			end)
		elseif #forwards() > 0 then
			reconcile({ scan = false })
		end
		tick()
	end)
end

-- First reading right after load (a reload runs no window_start), then every
-- TICK_MS. A panel left open across a reload is drawn again from here, with
-- the session read again.
tern.timer(0, function(cx: WindowCx?)
	migrate_legacy()
	if not cx then
		return
	end
	if #panels_here(cx :: WindowCx) > 0 then
		follow_session(cx :: WindowCx, function(_cx2)
			reconcile({ scan = true })
		end)
	elseif #forwards() > 0 then
		reconcile({ scan = false })
	end
end)
tick()
