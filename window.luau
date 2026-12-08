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
-- The forwards the user asked for live in `tern.kv` (shared by every
-- window); what is actually up is read back every TICK_MS from ssh
-- (`-O check`) and this machine's listening sockets (lsof, or netstat on
-- Windows). A forward whose host is connected but whose port isn't held
-- (after a reconnect) is started again; a duplicate fails to bind and goes
-- away, so two windows doing it at once is harmless. A forward to the host
-- itself stops once nothing has listened on its remote port for
-- IDLE_STOP_S (see retire_idle). A host carrying forwards reconnects on its
-- own when it is down, without prompts and backing off (see
-- auto_reconnect); other connections start on a user action.
--
-- All of it runs here, not in the host half: the window half runs on this
-- machine, the host half wherever the panes run (possibly the remote itself).
-- Tern on iOS starts no processes, so there this half only opens the host
-- half's `listening` block (host.luau), which lists the ports of the
-- session's host and opens them through Tern's link instead of forwarding.

local ssh = require("./lib/ssh")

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

local KV_FORWARDS = "forwards" -- { Forward }: what the user asked for
local KV_HOSTS = "hosts" -- { string }: hosts shown in the panel (connected through Ports)
local KV_RECENT = "recent" -- { string }: hosts picked lately, newest first
local KV_RECONNECT = "reconnect" -- { [string]: Retry }: auto-reconnect schedule by host
local KV_IDLE = "idle" -- { [string]: number }: when a forward's remote port went quiet, by forward key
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
type Scan = { at: number, ports: { Listener }?, error: string? }

-- Runtime state of this window's VM; the truth is ssh's, this is its last reading.
local host_state: { [string]: HostState } = {}
local fwd_state: { [string]: FwdState } = {}
local fwd_error: { [string]: string } = {}
local scans: { [string]: Scan } = {}
-- Port → pids listening on it here, and those pids' program names; nil when
-- lsof isn't available.
local local_ports: ssh.LocalPorts? = nil
local local_names: { [number]: string } = {}
-- Direct mode: forward processes this VM started, by forward key. `settled`
-- once the start reported back; `stopping` when we end it on purpose.
type Tunnel = { settled: boolean, stopping: boolean }
local tunnels: { [string]: Tunnel } = {}
-- Callbacks waiting on a host being connected, by host.
local starting: { [string]: { (ok: boolean, err: string?, cx: WindowCx) -> () } } = {}
-- Who each host name reaches (see identify); false when `ssh -G` failed.
type Identity = { user: string, addr: string, keys: { string } }
local identities: { [string]: Identity | false } = {}
-- Hosts being dropped as another stored host's alias.
local merging: { [string]: boolean } = {}
-- Forwards whose remote end is being reached for (retire_idle), and ones
-- that answered while a scan listed nothing on their port: the scan can't
-- see them (lsof run as the user misses other users' programs).
local reaching: { [string]: boolean } = {}
local unseen: { [string]: boolean } = {}
local reconciling = false
local reconcile_started = 0

---------------------------------------------------------------------------
-- Stored state

local function key_of(f: Forward): string
	return f.host .. "|" .. tostring(f.lport)
end

local function list_of(key: string): { any }
	local ok, v = pcall(tern.kv.get, key)
	return if ok and type(v) == "table" then v else {}
end

local function store(key: string, list: { any })
	tern.kv.set(key, if #list == 0 then nil else tern.json.array(list))
end

local function forwards(): { Forward }
	local out: { Forward } = {}
	for _, f in list_of(KV_FORWARDS) do
		if type(f) == "table" and type(f.host) == "string" and ssh.valid_port(f.lport) and ssh.valid_port(f.rport) then
			table.insert(out, { host = f.host, lport = f.lport, rhost = tostring(f.rhost or "127.0.0.1"), rport = f.rport })
		end
	end
	return out
end

local function set_forwards(list: { Forward })
	store(KV_FORWARDS, list)
end

local function strings(key: string): { string }
	local out = {}
	for _, s in list_of(key) do
		if type(s) == "string" and ssh.valid_host(s) then
			table.insert(out, s)
		end
	end
	return out
end

local function remember_host(host: string)
	local hosts = strings(KV_HOSTS)
	if not table.find(hosts, host) then
		table.insert(hosts, host)
		store(KV_HOSTS, hosts)
	end
	local recent = { host }
	for _, h in strings(KV_RECENT) do
		if h ~= host and #recent < RECENT_MAX then
			table.insert(recent, h)
		end
	end
	store(KV_RECENT, recent)
end

local function forget_host(host: string)
	local hosts = {}
	for _, h in strings(KV_HOSTS) do
		if h ~= host then
			table.insert(hosts, h)
		end
	end
	store(KV_HOSTS, hosts)
	local kept = {}
	for _, f in forwards() do
		if f.host ~= host then
			table.insert(kept, f)
		end
	end
	set_forwards(kept)
	host_state[host] = nil
	scans[host] = nil
end

-- Hosts the panel shows: connected through Ports, or carrying a forward.
local function all_hosts(): { string }
	local out = strings(KV_HOSTS)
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
	local ok, v = pcall(tern.kv.get, KV_IDLE)
	local out: { [string]: number } = {}
	if ok and type(v) == "table" then
		for k, t in v do
			if type(k) == "string" and type(t) == "number" then
				out[k] = t
			end
		end
	end
	return out
end

local function set_idles(all: { [string]: number })
	tern.kv.set(KV_IDLE, if next(all) == nil then nil else all)
end

local function set_idle(k: string, t: number?)
	local all = idles()
	all[k] = t
	set_idles(all)
end

-- Auto-reconnect schedule, shared by every window: when a host's next try
-- may start (os.time seconds), its tries since it last forwarded, the
-- window that claimed the latest try, and the error of a try that needed a
-- prompt, which stops the tries until a user action.
type Retry = { at: number, tries: number, by: string?, stop: string? }

-- This VM in claims: a live table's address, with the clock for windows in other processes.
local ME = string.format("%s %.3f", tostring({}), tern.now())

local function retries(): { [string]: Retry }
	local ok, v = pcall(tern.kv.get, KV_RECONNECT)
	local out: { [string]: Retry } = {}
	if ok and type(v) == "table" then
		for host, r in v do
			if type(host) == "string" and type(r) == "table" and type(r.at) == "number" and type(r.tries) == "number" then
				out[host] = {
					at = r.at,
					tries = r.tries,
					by = if type(r.by) == "string" then r.by else nil,
					stop = if type(r.stop) == "string" then r.stop else nil,
				}
			end
		end
	end
	return out
end

local function set_retry(host: string, r: Retry?)
	local all = retries()
	if all[host] == nil and r == nil then
		return
	end
	all[host] = r
	tern.kv.set(KV_RECONNECT, if next(all) == nil then nil else all)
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
	local ok, err = pcall(tern.process.run, argv, { timeout_ms = timeout_ms }, function(res: ProcessResult, cx: WindowCx?)
		cb(res, cx :: WindowCx)
	end)
	if not ok then
		-- No cx to hand back synchronously: deliver on the next turn.
		tern.timer(0, function(cx: WindowCx?)
			cb({ status = -1, stdout = "", stderr = tostring(err), timed_out = false }, cx :: WindowCx)
		end)
	end
end

local function refresh_local(cb: (cx: WindowCx) -> ())
	run(ssh.LOCAL_LISTENERS, 5000, function(res, cx)
		-- lsof exits 1 when nothing listens; -1 means it isn't installed.
		if res.status >= 0 then
			local ports, names = ssh.parse_local(res.stdout)
			local_ports, local_names = ports, names
		else
			local_ports, local_names = nil, {}
		end
		cb(cx)
	end)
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
		local pid = ssh.master_pid(res.stderr .. res.stdout)
		if pid then
			host_state[host] = { state = "up", pid = pid }
		elseif not starting[host] then
			local prev = host_state[host]
			host_state[host] = { state = "down", error = prev and prev.error }
		end
		cb(cx)
	end)
end

---------------------------------------------------------------------------
-- View

local span = tern.ui.span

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

local function button(text: string, act: string, props: { [string]: any }?): Node
	local p: { [string]: any } = props or {}
	p.actions = { click = act }
	return tern.ui.button(text, p)
end

local function head_row(left: Node, right: { Node }): Node
	return tern.ui.node("row", { justify = "between", align = "center" }, {
		left,
		tern.ui.node("buttons", nil, right),
	})
end

local function forwards_table(list: { Forward }): Node
	local rows = {}
	local idle = idles()
	for _, f in list do
		local k = key_of(f)
		local st, why = status_of(f, idle)
		table.insert(rows, {
			id = k,
			title = why,
			cells = {
				span("localhost:" .. f.lport, "mono"),
				span(remote_label(f), "mono"),
				f.host,
				{ text = st.text, dot = st.dot },
				{ button = { text = "Open", act = "open:" .. f.lport, icon = "globe", variant = "quiet" } },
				{ button = { text = "Stop", act = "stop:" .. k, icon = "stop", variant = "quiet" } },
			},
		})
	end
	local t = tern.ui.table({
		{ id = "local", head = "Local", mono = true },
		{ id = "remote", head = "Remote", mono = true, grow = 1, truncate = "middle" },
		{ id = "host", head = "Host", priority = -2 },
		{ id = "status", head = "Status" },
		{ id = "open", head = "", align = "end", priority = -1 },
		{ id = "stop", head = "", align = "end" },
	}, rows)
	t.p = t.p or {}
	;(t.p :: any).key = "forwards"
	return t
end

local function host_block(host: string): Node
	local st = host_state[host] or { state = "unknown" }
	local meta, buttons
	if st.state == "up" then
		meta = span("  connected", "muted")
		buttons = {
			button("Rescan", "scan:" .. host, { icon = "search", variant = "quiet", size = "sm" }),
			button("Disconnect", "disconnect:" .. host, { icon = "log-out", variant = "quiet", size = "sm" }),
		}
	elseif st.state == "connecting" then
		meta = span("  connecting…", "muted")
		buttons = { button("Connect", "connect:" .. host, { busy = true, size = "sm" }) }
	elseif st.state == "down" then
		local why = st.error or "not connected"
		local r = retries()[host]
		if r and not r.stop then
			local wait = r.at - os.time()
			why ..= if wait > 0 then string.format(" · retrying in %d s", wait) else " · retrying"
		end
		meta = span("  " .. why, "error")
		buttons = {
			button("Connect", "connect:" .. host, { icon = "log-in", size = "sm" }),
			button("In a terminal", "terminal:" .. host, { icon = "terminal", variant = "quiet", size = "sm" }),
			button("Forget", "disconnect:" .. host, { icon = "x", variant = "quiet", size = "sm" }),
		}
	else
		meta = span("  checking…", "muted")
		buttons = {}
	end
	local children = { head_row(tern.ui.text({ span(host, "strong"), meta }), buttons) }
	local scan = scans[host]
	if st.state == "up" and scan then
		if scan.error then
			table.insert(children, tern.ui.text(span("Couldn't list listening ports: " .. scan.error, "error")))
		elseif scan.ports then
			local rows = {}
			for _, l in scan.ports do
				local f = forward_of(host, l.target, l.port)
				table.insert(rows, {
					id = host .. "|" .. l.port,
					cells = {
						span(tostring(l.port), "mono"),
						span(table.concat(l.addrs, " "), "mono muted"),
						l.process or "",
						if f
							-- Green (ports.css) and opens like a link: Tern's "Open links in" setting picks the browser.
							then { button = { text = "localhost:" .. f.lport, act = "open:" .. f.lport, icon = "globe" } }
							else { button = { text = "Forward", act = "fwd:" .. host .. "|" .. l.target .. "|" .. l.port, icon = "swap", variant = "quiet" } },
					},
				})
			end
			local t = tern.ui.table({
				{ id = "port", head = "Port", align = "end", mono = true },
				-- Program grows too: "Listening on" hides first when narrow, and with no growing column left
				-- the table would shrink to its content instead of filling the pane.
				{ id = "addr", head = "Listening on", mono = true, grow = 2, truncate = "end", priority = -1 },
				{ id = "proc", head = "Program", align = "center", grow = 1 },
				{ id = "act", head = "", align = "center" },
			}, rows, { empty = "Nothing listens on TCP there" })
			t.p = t.p or {}
			;(t.p :: any).key = "scan:" .. host
			;(t.p :: any).role = "ports.listening"
			table.insert(children, t)
		end
	end
	-- 10px between the host's head row and its ports.
	return tern.ui.node("col", { key = "host:" .. host, gap = "md" }, children)
end

local function view(): Node
	local list = forwards()
	local hosts = all_hosts()
	local up = 0
	for _, f in list do
		if fwd_state[key_of(f)] == "up" then
			up += 1
		end
	end
	local meta = if #list == 0
		then "no forwards"
		else string.format("%d forwarded%s", #list, if up < #list then string.format(", %d up", up) else "")
	local children: { Node } = {
		head_row(tern.ui.text({ span(meta, "muted"), if VERSION then "  ·  ports " .. VERSION else "" }), {
			button("Forward port…", "add", { icon = "plus", variant = "primary" }),
			button("Refresh", "refresh", { icon = "repeat", variant = "quiet" }),
		}),
	}
	if #list == 0 and #hosts == 0 then
		table.insert(children, tern.ui.node("empty", {
			icon = "swap",
			title = "No ports forwarded",
			text = "Forward a port on a host you reach with ssh to localhost here.",
		}, { button("Forward port…", "add", { icon = "plus" }) }))
		return tern.ui.node("col", { gap = "lg" }, children)
	end
	if #list > 0 then
		table.insert(children, forwards_table(list))
	end
	for _, host in hosts do
		table.insert(children, host_block(host))
	end
	-- 16px between the head row, the forwards and each host.
	return tern.ui.node("col", { gap = "lg" }, children)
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

local function render(cx: WindowCx)
	local panes = panels(cx)
	if #panes > 0 then
		local v = view()
		for _, pane in panes do
			local ok, err = pcall(cx.canvas.set, cx.canvas, pane, { view = v })
			if not ok then
				tern.log.warn("ports: canvas update failed", err)
			end
		end
	end
	tern.chrome.refresh()
end

---------------------------------------------------------------------------
-- Connections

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
		-- No master answered, so a socket file left there is stale and would
		-- make the new master give up multiplexing.
		local sock = ssh.socket(host)
		if tern.fs.exists(sock) then
			pcall(tern.fs.remove, sock)
		end
		run(ssh.master(host), 25000, function(res2, cx2)
			if res2.status ~= 0 then
				local err = if res2.timed_out then "timed out connecting" else ssh.error_line(res2.stderr)
				host_state[host] = { state = "down", error = err }
				render(cx2)
				finish_start(host, false, err, cx2)
				return
			end
			remember_host(host)
			run(ssh.check(host), 5000, function(res3, cx3)
				local pid3 = ssh.master_pid(res3.stderr .. res3.stdout)
				if pid3 then
					host_state[host] = { state = "up", pid = pid3 }
					finish_start(host, true, nil, cx3)
				else
					local err = ssh.error_line(res3.stderr)
					host_state[host] = { state = "down", error = err }
					finish_start(host, false, err, cx3)
				end
				render(cx3)
			end)
		end)
	end)
end

local forward_flow: (cx: WindowCx, host: string?) -> ()

-- Opens a terminal on this machine where ssh can prompt, then polls until
-- the host is connected and runs `after`. The terminal runs the master, or
-- in direct mode one login (to accept a host key; a password can't carry
-- over to the forwards, which log in without prompts). Always "local": ssh
-- must run where the window does, and a tab on the current session would
-- run it on whatever host that session lives on. If no local terminal
-- opens, the command goes to the clipboard.
local function connect_in_terminal(cx: WindowCx, host: string, after: ((cx: WindowCx) -> ())?)
	local command = if ssh.MULTIPLEX then ssh.master_shell(host) else ssh.probe_shell(host)
	local ok, err = pcall(cx.hosts.terminal, cx.hosts, "local", { command = command })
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

local function connect_failed(cx: WindowCx, host: string, err: string?, after: ((cx: WindowCx) -> ())?)
	cx:pick({
		placeholder = "Couldn't connect to " .. host,
		icon = "warn",
		action = "connect",
		items = {
			{
				label = "Connect in a terminal",
				detail = (err or "ssh failed") .. ": ssh can ask for a password, passphrase or host key there",
				icon = "terminal",
			},
		},
	}):next(function(item, _err, cx2)
		if item and cx2 then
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
		if not claim or claim.by ~= ME or claim.tries ~= tries or starting[host] then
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

local function taken(port: number): boolean
	if local_ports and local_ports[port] then
		return true
	end
	for _, f in forwards() do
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

-- Direct mode: starts f's ssh process; cb(true) once ssh holds its port
-- here, cb(false, err) if it exits first. A later exit (the link died)
-- marks the forward and its host down, unless we ended it on purpose.
local function start_tunnel(f: Forward, cb: (ok: boolean, err: string?, cx: WindowCx) -> ())
	local k = key_of(f)
	local t: Tunnel = { settled = false, stopping = false }
	tunnels[k] = t
	run(ssh.tunnel(f), 0, function(res, cx)
		if tunnels[k] == t then
			tunnels[k] = nil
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
		tern.timer(500, function(_cx: WindowCx?)
			if t.settled then
				return
			end
			refresh_local(function(cx)
				if t.settled then
					return
				end
				if #ssh_holders(f.lport) > 0 then
					t.settled = true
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

-- Direct mode: ends f's ssh process, found by the port it holds.
local function kill_tunnel(f: Forward)
	local t = tunnels[key_of(f)]
	if t then
		t.stopping = true
	end
	for _, pid in ssh_holders(f.lport) do
		run(ssh.kill(pid), 5000, function() end)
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
			local tries: { number }
			if lport then
				if taken(lport) then
					cx2:toast("error", string.format("localhost:%d is already in use", lport), "Pick another local port")
					return
				end
				tries = { lport }
			else
				tries = {}
				for _, p in candidates(rport) do
					if not taken(p) then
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
					local list = forwards()
					table.insert(list, f)
					set_forwards(list)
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
	local kept = {}
	for _, g in forwards() do
		if key_of(g) ~= k then
			table.insert(kept, g)
		end
	end
	set_forwards(kept)
	fwd_state[k] = nil
	fwd_error[k] = nil
	unseen[k] = nil
end

-- Stops forwarding k and forgets it. `why` explains a stop the user didn't
-- ask for (retire_idle): the toast gives it instead of ssh's answer.
local function stop_forward(k: string, why: string?)
	local f = find_forward(k)
	if not f then
		return
	end
	local fwd = f :: Forward
	-- Forgotten before ssh is asked, so no reconcile restores it meanwhile
	-- and another window stopping it too finds it gone.
	remove_forward(k)
	local function stopped(cx: WindowCx, err: string?)
		if why then
			cx:toast("info", "Stopped forwarding localhost:" .. fwd.lport, why)
		elseif err then
			cx:toast("error", "ssh didn't confirm stopping localhost:" .. fwd.lport, err)
		else
			cx:toast("success", "Stopped forwarding localhost:" .. fwd.lport)
		end
		render(cx)
	end
	if not ssh.MULTIPLEX then
		refresh_local(function(cx)
			kill_tunnel(fwd)
			stopped(cx, nil)
		end)
		return
	end
	run(ssh.cancel(fwd), 8000, function(res, cx)
		local up = host_state[fwd.host]
		stopped(cx, if res.status ~= 0 and up and up.state == "up" then ssh.error_line(res.stderr) else nil)
	end)
end

-- Ends host's connection and its forwards and forgets it.
local function close_host(host: string, cb: (cx: WindowCx) -> ())
	if not ssh.MULTIPLEX then
		refresh_local(function(cx)
			for _, f in forwards() do
				if f.host == host then
					kill_tunnel(f)
				end
			end
			forget_host(host)
			cb(cx)
		end)
		return
	end
	run(ssh.exit(host), 8000, function(_res, cx)
		forget_host(host)
		pcall(tern.fs.remove, ssh.socket(host))
		cb(cx)
	end)
end

local function disconnect(host: string)
	close_host(host, function(cx)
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
local function scan(host: string, cb: (cx: WindowCx) -> ())
	local first: ssh.ScanKind = scan_kind[host] or "posix"
	local second: ssh.ScanKind = if first == "posix" then "windows" else "posix"
	local function attempt(kind: ssh.ScanKind, first_error: string?)
		run(ssh.scan(host, kind), 15000, function(res, cx)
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

-- Stops forwards whose remote port nothing has listened on for IDLE_STOP_S,
-- so a forward doesn't outlive its server. A scan of the connected host
-- finding the port empty starts the clock, kept in kv so windows and
-- reloads share it; a scan listing the port again, or the host going down,
-- clears it. When it runs out, one connection through ssh has the last
-- word: refused stops the forward; taken means the scan can't see the
-- port (see unseen); anything else starts the clock over. Forwards through
-- the host to another machine are never judged: a scan can't see there.
local function retire_idle()
	local was = idles()
	local now = os.time()
	local idle: { [string]: number } = {}
	for _, f in forwards() do
		local k = key_of(f)
		local hs = host_state[f.host]
		local s = scans[f.host]
		if not hs or hs.state ~= "up" or unseen[k] then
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
					unseen[k] = true
					set_idle(k, nil)
					render(cx)
				elseif ssh.refused(res.stderr) then
					stop_forward(k, string.format("Nothing has listened on %s %s for %d min", f.host, remote_label(f), IDLE_STOP_S // 60))
				elseif find_forward(k) then
					set_idle(k, os.time())
				end
			end)
		end
	end
	local changed = false
	for k, t in idle do
		changed = changed or was[k] ~= t
	end
	for k in was do
		changed = changed or idle[k] == nil
	end
	if changed then
		set_idles(idle)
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
	local hosts = all_hosts()
	local pending = #hosts + 1

	local function apply(cx: WindowCx)
		reconciling = false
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
			-- connected when ssh still holds one of its forwards.
			for _, f in forwards() do
				if host_state[f.host] == nil then
					host_state[f.host] = if #ssh_holders(f.lport) > 0 then { state = "up" } else nil
				end
			end
			for _, host in hosts do
				host_state[host] = host_state[host] or { state = "down" }
			end
		end
		for _, f in forwards() do
			local k = key_of(f)
			local hs = host_state[f.host]
			local up = hs ~= nil and hs.state == "up"
			if local_ports == nil then
				fwd_state[k] = if up then "up" elseif hs and hs.state == "connecting" then "unknown" else "down"
				continue
			end
			-- Ours is the master's pid, or in direct mode any ssh. Up only when
			-- ours alone holds the port: ssh binds 127.0.0.1 and ::1 and
			-- succeeds if either binds, so another program can hold the other
			-- one and catch the connections.
			local ours = false
			local others = {}
			for pid in (local_ports :: ssh.LocalPorts)[f.lport] or {} do
				local mine = if ssh.MULTIPLEX then up and pid == (hs :: HostState).pid else ssh.is_ssh(local_names[pid])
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
			elseif up and fwd_state[k] ~= "restoring" and not tunnels[k] then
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
		retire_idle()
		-- Down hosts carrying forwards reconnect on their own. A host leaves
		-- the schedule once one of its forwards is up, or when it carries
		-- none: `forwarding` is nil then, else whether one is up.
		local forwarding: { [string]: boolean } = {}
		for _, f in forwards() do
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
					reconcile({ scan = #panels(rcx) > 0 })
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
	for _, host in hosts do
		if starting[host] then
			pending -= 1
		else
			check(host, function(cx)
				local hs = host_state[host]
				local last = scans[host]
				if (opts.scan or carries(host)) and hs and hs.state == "up" and (opts.force or not last or tern.now() - last.at >= SCAN_EVERY_MS) then
					scan(host, done)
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
	local items = {}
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
		table.insert(items, {
			label = host,
			detail = if alias then "same machine as " .. alias .. (if up then ", connected" else "") elseif up then "connected" else detail,
			group = group,
			icon = icon,
			host = host,
			current = up,
		})
	end
	for _, h in strings(KV_RECENT) do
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
	table.insert(items, { label = "Another host…", detail = "user@host, an ssh alias or ssh://user@host:port", icon = "plus", other = true })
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

local function pick_port(cx: WindowCx, host: string)
	local items = {}
	local s = scans[host]
	for _, l in (s and s.ports) or {} do
		local f = forward_of(host, l.target, l.port)
		if not f then
			table.insert(items, {
				label = tostring(l.port),
				detail = (l.process or "") .. "  " .. table.concat(l.addrs, " "),
				group = "Listening on " .. host,
				icon = "plug",
				listener = l,
			})
		end
	end
	table.insert(items, {
		label = "Another port…",
		detail = "8080, local:remote (3000:8080) or [local:]host:port (5432:db:5432)",
		group = if s and s.error then "Couldn't list ports: " .. s.error else "Other",
		icon = "pen",
		other = true,
	})
	cx:pick({ items = items, placeholder = "Forward which port on " .. host .. "?", icon = "swap", action = "forward" })
		:next(function(item, _err, cx2)
			if not item or not cx2 then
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

forward_flow = function(cx: WindowCx, host: string?)
	if not host then
		pick_host(cx, function(h, cx2)
			canonical(h, function(c, cx3)
				if c ~= h then
					cx3:toast("info", h .. " is " .. c, "Same machine: using that connection")
				end
				forward_flow(cx3, c)
			end)
		end)
		return
	end
	local h = host :: string
	ensure_connected(h, function(ok, err, cx2)
		if not ok then
			connect_failed(cx2, h, err, function(cx3)
				forward_flow(cx3, h)
			end)
			return
		end
		render(cx2)
		scan(h, function(cx3)
			pick_port(cx3, h)
		end)
	end)
end

local function pick_forward(cx: WindowCx, placeholder: string, icon: string, cb: (f: Forward, cx: WindowCx) -> ())
	local items = {}
	local idle = idles()
	for _, f in forwards() do
		local st = status_of(f, idle)
		table.insert(items, {
			label = "localhost:" .. f.lport,
			detail = f.host .. " " .. remote_label(f) .. " · " .. st.text,
			icon = "swap",
			fkey = key_of(f),
		})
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
	local panes = panels(cx)
	if #panes > 0 then
		cx.layout:focus(panes[1])
	else
		local pane, err = cx.canvas:open({
			title = TITLE,
			about = "Ports forwarded from ssh hosts to localhost. Forward port… adds one, Stop ends one, "
				.. "Open shows it in the browser, Forward on a listening port forwards it.",
			view = view(),
			how = "beside",
			ratio = 0.42,
		})
		if not pane then
			cx:toast("error", "Ports panel not opened", err)
			return
		end
	end
	reconcile({ scan = true, force = true })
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
		forward_flow(cx, nil)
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
		local items = {}
		for _, h in all_hosts() do
			local n = 0
			for _, f in forwards() do
				if f.host == h then
					n += 1
				end
			end
			table.insert(items, { label = h, detail = string.format("%d forward%s", n, if n == 1 then "" else "s"), icon = "server", host = h })
		end
		cx:pick({ items = items, placeholder = "Disconnect which host? Its forwards stop.", icon = "log-out", action = "disconnect" })
			:next(function(item, _err, _cx2)
				if item then
					disconnect(item.host)
				end
			end)
	end,
})

tern.on("canvas_action", function(ev: CanvasAction, cx: WindowCx): boolean?
	local act, arg = string.match(ev.act, "^(%a+):?(.*)$")
	if act == "add" then
		forward_flow(cx, nil)
	elseif act == "refresh" then
		reconcile({ scan = true, force = true })
	elseif act == "open" then
		open_port(cx, tonumber(arg) :: number)
	elseif act == "stop" then
		stop_forward(arg :: string)
	elseif act == "fwd" then
		local host, rhost, rport = string.match(arg :: string, "^([^|]+)|([^|]+)|(%d+)$")
		if host then
			add_forward(cx, host, rhost :: string, tonumber(rport) :: number, nil)
		end
	elseif act == "scan" then
		scan(arg :: string, render)
	elseif act == "connect" then
		local host = arg :: string
		hold_retries(host, 60)
		ensure_connected(host, function(ok, err, cx2)
			if ok then
				reconcile({ scan = true, force = true })
			else
				connect_failed(cx2, host, err, nil)
			end
		end)
	elseif act == "terminal" then
		connect_in_terminal(cx, arg :: string, nil)
	elseif act == "disconnect" then
		disconnect(arg :: string)
	else
		return false
	end
	return true
end)

tern.chrome.status(function(_pane: StatusPaneInfo): { StatusSegment }?
	local list = forwards()
	if #list == 0 then
		return nil
	end
	local bad = 0
	for _, f in list do
		local st = fwd_state[key_of(f)]
		if st == "down" or st == "conflict" then
			bad += 1
		end
	end
	local text = if #list == 1 then "localhost:" .. list[1].lport else string.format("%d ports", #list)
	if bad > 0 then
		text ..= string.format(" · %d down", bad)
	end
	return { { text = text, icon = "swap", tone = if bad > 0 then "error" else "muted", command = SHOW } }
end)

---------------------------------------------------------------------------
-- Ticking

local function tick()
	tern.timer(TICK_MS, function(cx: WindowCx?)
		local open = cx ~= nil and #panels(cx :: WindowCx) > 0
		if open or #all_hosts() > 0 then
			reconcile({ scan = open })
		end
		tick()
	end)
end

-- First reading right after load (a reload runs no window_start), then every TICK_MS.
tern.timer(0, function(cx: WindowCx?)
	if cx and #all_hosts() > 0 then
		reconcile({ scan = #panels(cx :: WindowCx) > 0 })
	end
end)
tick()
