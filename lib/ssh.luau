--!strict
-- OpenSSH plumbing for the window half. Pure functions here: argv builders
-- and parsers. Two ways to hold forwards, by what this machine's ssh can do:
--
-- * Multiplexed (macOS, Linux): one control master per host, kept on a
--   control socket, carries every forward. Each step is a short `ssh -O …`
--   command, so nothing the plugin starts outlives it except the master,
--   which `ssh -O exit` ends.
-- * Direct (Windows): Win32-OpenSSH has no control sockets (`ControlMaster`
--   fails with "getsockname failed: Not a socket"), so each forward is its
--   own `ssh -N -L …` process, ended with taskkill.

local M = {}

-- A forward the user asked for: localhost:lport → rhost:rport as seen from host.
export type Forward = { host: string, lport: number, rhost: string, rport: number }

-- A TCP port listening on the remote host.
export type Listener = {
	port: number,
	-- Addresses it listens on, as the remote reports them (`0.0.0.0`, `[::]`, `127.0.0.1`).
	addrs: { string },
	-- The owning program, when the remote tells us.
	process: string?,
	-- Where a forward should connect to on the remote side.
	target: string,
}

-- Hosts are passed to ssh as one argv element after `--`; reject what ssh
-- would read differently (options, whitespace) and our action separator.
function M.valid_host(host: string): boolean
	return host ~= "" and string.find(host, "^[%w%._@%-%[%]:/]+$") ~= nil and string.sub(host, 1, 1) ~= "-"
end

function M.valid_port(n: number?): boolean
	return n ~= nil and n >= 1 and n <= 65535 and n == math.floor(n)
end

-- FNV-1a, 32 bits, as 8 hex digits: a short stable name per host, so the
-- socket path stays under the 104-byte limit of macOS Unix sockets.
function M.host_id(host: string): string
	local h = 2166136261
	for i = 1, #host do
		h = bit32.bxor(h, string.byte(host, i))
		-- h * 16777619 (2^24 + 403) mod 2^32, without leaving exact doubles.
		h = (bit32.lshift(h, 24) + h * 403) % 4294967296
	end
	return string.format("%08x", h)
end

local SOCKET_DIR: string? = nil

local function trim_slashes(dir: string): string
	return (string.gsub(dir, "/+$", ""))
end

-- A private directory for control sockets: XDG_RUNTIME_DIR, a per-user TMPDIR,
-- or a cache directory under HOME. Never a shared /tmp: another local user
-- could squat the predictable socket path (OpenSSH's ssh_config(5) asks for
-- a directory not writable by others).
local function socket_dir(): string
	if SOCKET_DIR then
		return SOCKET_DIR
	end
	local xdg = tern.getenv("XDG_RUNTIME_DIR")
	if xdg and xdg ~= "" then
		local dir = trim_slashes(xdg)
		SOCKET_DIR = dir
		return dir
	end
	local tmp = tern.getenv("TMPDIR")
	if tmp and tmp ~= "" then
		local t = trim_slashes(tmp)
		if t ~= "/tmp" and t ~= "/var/tmp" then
			SOCKET_DIR = t
			return t
		end
	end
	local base = tern.getenv("XDG_CACHE_HOME")
	if not base or base == "" then
		local home = tern.getenv("HOME") or tern.getenv("USERPROFILE")
		if home and home ~= "" then
			base = trim_slashes(home) .. "/.cache"
		end
	end
	local dir = if base and base ~= "" then trim_slashes(base) .. "/tern-ports" else tern.plugin.data .. "/sockets"
	local ok, exists = pcall(tern.fs.exists, dir)
	if not (ok and exists) then
		pcall(tern.fs.mkdir, dir)
	end
	SOCKET_DIR = dir
	return dir
end

function M.socket(host: string): string
	return socket_dir() .. "/tern-ports-" .. M.host_id(host) .. ".sock"
end

-- Whether this machine's ssh shares one connection per host (see the top).
M.MULTIPLEX = tern.runtime.os ~= "windows"

-- `ssh [-o ControlPath=…] <options> -- <host> [<remote command>]`; no
-- ControlPath in direct mode, where ssh would try the socket and fail.
local function argv(host: string, options: { string }, command: string?): { string }
	local out = { "ssh" }
	if M.MULTIPLEX then
		table.insert(out, "-o")
		table.insert(out, "ControlPath=" .. M.socket(host))
	else
		table.insert(out, "-o")
		table.insert(out, "ControlMaster=no")
		table.insert(out, "-o")
		table.insert(out, "ControlPath=none")
	end
	table.move(options, 1, #options, #out + 1, out)
	table.insert(out, "--")
	table.insert(out, host)
	if command then
		table.insert(out, command)
	end
	return out
end

local function shell_quote(s: string): string
	return "'" .. string.gsub(s, "'", "'\\''") .. "'"
end

-- A command line from argv for a terminal pane on this machine: quote every
-- argument for the local shell, so sh, zsh and fish read it literally and
-- cmd/PowerShell get the Windows double-quote form. No bare words: a host
-- like [::1] would otherwise be a shell glob.
local function command_line(args: { string }): string
	local parts = {}
	for _, a in args do
		if tern.runtime.os == "windows" then
			table.insert(parts, '"' .. string.gsub(a, '"', '\\"') .. '"')
		else
			table.insert(parts, shell_quote(a))
		end
	end
	return table.concat(parts, " ")
end

-- Options of the master: no prompts (a terminal handles those, see
-- `master_shell`), dead links noticed within ~45 s, forwards that fail to
-- bind reported to the `-O forward` that asked instead of killing the master.
local MASTER_OPTS = {
	"-o", "ControlMaster=yes",
	"-o", "ControlPersist=no",
	"-o", "ConnectTimeout=10",
	"-o", "ServerAliveInterval=15",
	"-o", "ServerAliveCountMax=3",
	"-o", "ExitOnForwardFailure=no",
	"-f", "-N",
}

function M.master(host: string): { string }
	local opts = { "-o", "BatchMode=yes" }
	table.move(MASTER_OPTS, 1, #MASTER_OPTS, #opts + 1, opts)
	return argv(host, opts)
end

-- The master in a terminal pane on this machine, where ssh can ask for
-- passwords, passphrases and unknown host keys; `-f` backgrounds it once
-- authenticated, so the pane's command ends and the master stays.
function M.master_shell(host: string): string
	return command_line(argv(host, MASTER_OPTS))
end

-- Direct mode: whether host lets us in without prompts (keys, an agent, a
-- known host key); every forward process logs in the same way.
function M.probe(host: string): { string }
	return argv(host, { "-o", "BatchMode=yes", "-o", "ConnectTimeout=10" }, "exit")
end

-- Direct mode, in a terminal pane: one login where ssh can ask (above all,
-- to accept a new host key), then out. Passwords don't carry over: each
-- forward logs in again, without prompts.
function M.probe_shell(host: string): string
	return command_line(argv(host, { "-o", "ConnectTimeout=10" }, "exit"))
end

-- Direct mode: one forward as its own process, up while it runs. It exits
-- when the port can't be bound (ExitOnForwardFailure) or the link dies.
function M.tunnel(f: Forward): { string }
	return argv(f.host, {
		"-N", "-n",
		"-o", "BatchMode=yes",
		"-o", "ExitOnForwardFailure=yes",
		"-o", "ConnectTimeout=10",
		"-o", "ServerAliveInterval=15",
		"-o", "ServerAliveCountMax=3",
		"-L", M.spec(f),
	})
end

-- Direct mode: ends a forward process.
function M.kill(pid: number): { string }
	return { "taskkill", "/PID", tostring(pid), "/F" }
end

-- Whether a program name from parse_local is ssh (`ssh`, `ssh.exe`).
function M.is_ssh(name: string?): boolean
	local n = name and string.lower(name)
	return n == "ssh" or n == "ssh.exe"
end

function M.check(host: string): { string }
	return argv(host, { "-O", "check" })
end

function M.exit(host: string): { string }
	return argv(host, { "-O", "exit" })
end

local function bracket(addr: string): string
	if string.find(addr, ":", 1, true) and string.sub(addr, 1, 1) ~= "[" then
		return "[" .. addr .. "]"
	end
	return addr
end

function M.spec(f: Forward): string
	return string.format("%d:%s:%d", f.lport, bracket(f.rhost), f.rport)
end

function M.forward(f: Forward): { string }
	return argv(f.host, { "-O", "forward", "-L", M.spec(f) })
end

function M.cancel(f: Forward): { string }
	return argv(f.host, { "-O", "cancel", "-L", M.spec(f) })
end

-- One connection to f's remote end, made as the forward makes them: ssh
-- opens it from the host (`-W`) and, stdin being empty (`-n`), ends it at
-- once. Exits 0 once something accepted it; see refused.
function M.reach(f: Forward): { string }
	return argv(f.host, {
		"-n",
		"-o", "ControlMaster=no",
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=10",
		"-W", bracket(f.rhost) .. ":" .. f.rport,
	})
end

-- The remote's listening TCP sockets, through the master, in two flavors
-- since ssh hands the command to the remote's login shell. A marker line
-- names the tool used, and parse_scan reads any of them.
--
-- POSIX: one sh script, whatever the login shell (bash, zsh, fish…).
-- BusyBox's lsof (Alpine) ignores its options and lists every open file, so
-- it is passed over for netstat, which BusyBox has. `netstat -ltnp` names
-- the programs on Linux; BSD and macOS read `-p` differently and get `-an`.
local SCAN_POSIX = "if command -v ss >/dev/null 2>&1; then echo @ss; ss -ltnpH; "
	.. "elif command -v lsof >/dev/null 2>&1 && ! readlink -f \"$(command -v lsof)\" 2>/dev/null | grep -q busybox; "
	.. "then echo @lsof; lsof -nP -iTCP -sTCP:LISTEN; "
	.. "else echo @netstat; netstat -ltnp 2>/dev/null || netstat -an; fi"
-- Windows: OpenSSH's default shell there is cmd or PowerShell; both run
-- `cmd /c "…"` the same way, and `&` chains inside cmd. tasklist maps the
-- pids netstat prints to program names.
local SCAN_WINDOWS_BODY = "echo @win& netstat -ano & tasklist /fo csv /nh"
local SCAN_WINDOWS = 'cmd /c "' .. SCAN_WINDOWS_BODY .. '"'

export type ScanKind = "posix" | "windows"

function M.scan(host: string, kind: ScanKind): { string }
	local command = if kind == "windows" then SCAN_WINDOWS else "sh -c " .. shell_quote(SCAN_POSIX)
	return argv(host, { "-o", "ControlMaster=no", "-o", "BatchMode=yes" }, command)
end

-- The same scan of this machine, for the host half: no ssh, no login shell.
M.LOCAL_SCAN = if tern.runtime.os == "windows" then { "cmd", "/c", SCAN_WINDOWS_BODY } else { "sh", "-c", SCAN_POSIX }

local SCAN_MARKERS: { [string]: boolean } = { ss = true, lsof = true, netstat = true, win = true }

-- The marker line the scan script prints first: @ss, @lsof, @netstat or @win.
-- A banner or MOTD can contain an email like admin@example.com, so only a
-- whole marked line counts.
local function scan_tool(out: string): string?
	for line in string.gmatch(out, "[^\r\n]+") do
		local tool = string.match(line, "^@(%a+)%s*$")
		if tool and SCAN_MARKERS[tool] then
			return tool
		end
	end
	return nil
end
-- Whether a scan's output came from a script that ran (it may list no ports).
-- A shell that didn't understand the command prints no marker line.
function M.scanned(out: string): boolean
	return scan_tool(out) ~= nil
end

-- This machine's listening TCP sockets with their pids and program names.
-- Linux has `ss` from iproute2 almost everywhere, so try it before lsof;
-- macOS uses its bundled lsof first. Windows uses netstat and tasklist.
M.LOCAL_SCANS = if tern.runtime.os == "windows"
	then { { "cmd", "/c", "netstat -ano -p TCP & tasklist /fo csv /nh" } }
	elseif tern.runtime.os == "linux"
	then {
		{ "ss", "-ltnpH" },
		{ "lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-Fpcn" },
	}
	else {
		{ "lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-Fpcn" },
		{ "ss", "-ltnpH" },
	}

-- `Master running (pid=N)` from `-O check`; nil when no master answers.
function M.master_pid(out: string): number?
	local pid = string.match(out, "Master running %(pid=(%d+)%)")
	return if pid then tonumber(pid) else nil
end

-- The last line ssh printed, without its `mux_client_…:` prefixes.
function M.error_line(stderr: string): string
	local last = ""
	for line in string.gmatch(stderr, "[^\r\n]+") do
		if not string.find(line, "^%s*$") then
			last = line
		end
	end
	last = string.gsub(last, "^[%w_]+: ", "")
	return if last == "" then "ssh failed" else last
end

-- Whether ssh's error says the login needs a prompt that BatchMode can't
-- show: a refused key or password login, an unknown or changed host key.
-- Trying again without prompts fails the same way, and repeated failed
-- logins get an address banned (fail2ban, sshguard).
function M.needs_prompt(err: string): boolean
	local e = string.lower(err)
	for _, s in { "permission denied", "host key verification failed", "too many authentication failures", "no supported authentication methods" } do
		if string.find(e, s, 1, true) then
			return true
		end
	end
	return false
end

-- Whether reach's error says nothing on the host took the connection, not
-- that ssh failed: "Session open refused by peer" through a master,
-- "channel 0: open failed: connect failed: …" on a connection of its own.
function M.refused(stderr: string): boolean
	local e = string.lower(stderr)
	return string.find(e, "open refused", 1, true) ~= nil or string.find(e, "open failed", 1, true) ~= nil
end

local function split_addr(s: string, sep: string): (string?, number?)
	local addr, port = string.match(s, "^(.*)" .. sep .. "(%d+)$")
	if not addr then
		return nil, nil
	end
	addr = string.gsub(addr, "%%.*$", "") -- `127.0.0.53%lo` → `127.0.0.53`
	return addr, tonumber(port)
end

type WindowsRow = { addr: string, port: number, pid: number }

-- Listeners in Windows `netstat -ano` output, and the program names that
-- `tasklist /fo csv /nh` rows (`"name.exe","1234",…`) give their pids.
-- Rows read `TCP 0.0.0.0:135 0.0.0.0:0 LISTENING 1012`; the state word is
-- localized, so a listener is what has no foreign port.
local function windows_listeners(out: string): ({ WindowsRow }, { [number]: string })
	local names: { [number]: string } = {}
	for line in string.gmatch(out, "[^\r\n]+") do
		local name, pid = string.match(line, '^"([^"]*)","(%d+)"')
		if name and pid then
			names[tonumber(pid) :: number] = name
		end
	end
	local rows: { WindowsRow } = {}
	for line in string.gmatch(out, "[^\r\n]+") do
		local proto, laddr, faddr, pid = string.match(line, "^%s*(%u+)%s+(%S+)%s+(%S+)%s+%S+%s+(%d+)%s*$")
		if proto == "TCP" and string.find(faddr :: string, ":0$") then
			local addr, port = split_addr(laddr :: string, ":")
			if addr and port then
				table.insert(rows, { addr = addr, port = port, pid = tonumber(pid) :: number })
			end
		end
	end
	return rows, names
end

export type LocalPorts = { [number]: { [number]: boolean } }

-- Port → set of pids, and pid → program name, from LOCAL_SCANS' output:
-- `ss -ltnpH`, `lsof -Fpcn`, or Windows netstat/tasklist. A listener whose
-- pid isn't visible to us gets pid 0 so the port still counts as taken.
function M.parse_local(out: string): (LocalPorts, { [number]: string })
	local ports: LocalPorts = {}
	local function add(port: number, pid: number)
		ports[port] = ports[port] or {}
		ports[port][pid] = true
	end
	if tern.runtime.os == "windows" then
		local rows, names = windows_listeners(out)
		for _, r in rows do
			add(r.port, r.pid)
		end
		return ports, names
	end
	local names: { [number]: string } = {}
	for line in string.gmatch(out, "[^\r\n]+") do
		local f = {}
		for w in string.gmatch(line, "%S+") do
			table.insert(f, w)
		end
		if f[1] == "LISTEN" and f[4] then
			local port = tonumber(string.match(f[4], ":(%d+)$") or "")
			if port and port >= 1 and port <= 65535 then
				local any = false
				for name, pid in string.gmatch(line, '%("([^"]+)",pid=(%d+)') do
					local n = tonumber(pid)
					if n then
						names[n] = name
						add(port, n)
						any = true
					end
				end
				if not any then
					add(port, 0)
				end
			end
		end
	end
	local pid: number? = nil
	for line in string.gmatch(out, "[^\n]+") do
		local tag, rest = string.sub(line, 1, 1), string.sub(line, 2)
		if tag == "p" then
			pid = tonumber(rest)
		elseif tag == "c" and pid then
			names[pid] = rest
		elseif tag == "n" and pid then
			local port = tonumber(string.match(rest, ":(%d+)$") or "")
			if port and port >= 1 and port <= 65535 then
				add(port, pid)
			end
		end
	end
	return ports, names
end

local WILDCARD: { [string]: boolean } = { ["0.0.0.0"] = true, ["*"] = true, ["::"] = true, ["[::]"] = true }

-- Where a forward connects to on the remote side to reach a listener
-- bound to addrs (not empty).
function M.target_of(addrs: { string }): string
	local v6loop = false
	for _, a in addrs do
		if WILDCARD[a] or a == "127.0.0.1" then
			return "127.0.0.1"
		end
		v6loop = v6loop or a == "::1" or a == "[::1]"
	end
	if v6loop then
		return "::1"
	end
	return (string.gsub(addrs[1], "^%[(.*)%]$", "%1"))
end

-- Listeners from the scan script's output, one per port, sorted by port.
function M.parse_scan(out: string): { Listener }
	local tool = scan_tool(out)
	local byport: { [number]: Listener } = {}
	local function add(addr: string?, port: number?, process: string?)
		if not addr or not port or port < 1 or port > 65535 then
			return
		end
		local l = byport[port]
		if not l then
			l = { port = port, addrs = {}, process = process, target = "" }
			byport[port] = l
		end
		if not table.find(l.addrs, addr) then
			table.insert(l.addrs, addr)
		end
		l.process = l.process or process
	end
	local rows, names = windows_listeners(out)
	for _, r in rows do
		add(r.addr, r.port, names[r.pid])
	end
	for line in string.gmatch(out, "[^\r\n]+") do
		local f = {}
		for w in string.gmatch(line, "%S+") do
			table.insert(f, w)
		end
		if tool == "ss" and f[1] == "LISTEN" and f[4] then
			local addr, port = split_addr(f[4], ":")
			add(addr, port, string.match(line, 'users:%(%("([^"]+)"'))
		elseif tool == "lsof" and string.find(line, "%(LISTEN%)%s*$") and #f >= 3 then
			local addr, port = split_addr(f[#f - 1], ":")
			add(addr, port, f[1])
		elseif tool == "netstat" and string.find(f[1] or "", "^tcp") and string.find(line, "LISTEN") and f[4] then
			-- Linux writes `0.0.0.0:22`, BSD and macOS `*.22` / `127.0.0.1.631`.
			local addr, port = split_addr(f[4], ":")
			if not addr then
				addr, port = split_addr(f[4], "%.")
			end
			-- `-ltnp` ends a row with `<pid>/<program>` (`-` when hidden from us).
			add(addr, port, string.match(f[7] or "", "^%d+/(.+)$"))
		end
	end
	local list: { Listener } = {}
	for _, l in byport do
		l.target = M.target_of(l.addrs)
		table.insert(list, l)
	end
	table.sort(list, function(a: Listener, b: Listener): boolean
		return a.port < b.port
	end)
	return list
end

local function unbracket(addr: string): string
	return string.lower((string.gsub(addr, "^%[(.*)%]$", "%1")))
end

local function is_loopback(addr: string): boolean
	local a = unbracket(addr)
	return a == "localhost" or a == "::1" or string.find(a, "^127%.") ~= nil or string.find(a, "^::ffff:127%.") ~= nil
end

local function addr_matches(target: string, addr: string): boolean
	local a = unbracket(addr)
	if WILDCARD[a] == true then
		return true
	end
	if target == "localhost" then
		return is_loopback(a)
	end
	return a == target
end

-- What a scan's listeners say about forward f: true when something listens
-- on f's port at an address f can reach, false when nothing does and f goes
-- to the host itself (loopback, a wildcard, or an address the host listens
-- on), nil when f goes through the host to another machine, which a scan
-- can't see.
function M.listening(f: Forward, ports: { Listener }): boolean?
	local rhost = unbracket(f.rhost)
	local here = rhost == "localhost" or is_loopback(rhost) or WILDCARD[rhost] == true
	for _, l in ports do
		for _, a in l.addrs do
			here = here or unbracket(a) == rhost
		end
	end
	if not here then
		return nil
	end
	for _, l in ports do
		if l.port == f.rport then
			for _, a in l.addrs do
				if addr_matches(rhost, a) then
					return true
				end
			end
		end
	end
	return false
end

-- A typed forward: `8080`, `3000:8080` (local:remote), `db.internal:5432`
-- (remote host:port) or `3000:db.internal:5432`; IPv6 hosts in brackets.
-- lport and rhost are nil when the user left them to us.
function M.parse_spec(s: string): ({ lport: number?, rhost: string?, rport: number }?, string?)
	s = (string.gsub(s, "^%s*(.-)%s*$", "%1"))
	local parts: { string } = {}
	local rest: string = s
	while rest ~= "" do
		local part: string? = nil
		local after: string? = nil
		if string.sub(rest, 1, 1) == "[" then
			part, after = string.match(rest, "^%[([^%]]*)%]:?(.*)$")
		else
			part, after = string.match(rest, "^([^:]*):?(.*)$")
		end
		if part == nil then
			return nil, "Unbalanced [ in " .. s
		end
		table.insert(parts, part)
		rest = after or ""
	end
	local function port(p: string?): number?
		local n = tonumber(p or "")
		return if M.valid_port(n) then n else nil
	end
	local lport: number? = nil
	local rhost: string? = nil
	local rport: number? = nil
	if #parts == 1 then
		rport = port(parts[1])
	elseif #parts == 2 then
		lport = port(parts[1])
		if lport then
			rport = port(parts[2])
		else
			if string.find(parts[1], "^%d+$") then
				return nil, "Not a local port: " .. parts[1]
			end
			rhost, rport = parts[1], port(parts[2])
		end
	elseif #parts == 3 then
		lport, rhost, rport = port(parts[1]), parts[2], port(parts[3])
		if not lport then
			return nil, "Not a local port: " .. parts[1]
		end
	end
	if not rport then
		return nil, "Write a port (8080), local:remote (3000:8080) or [local:]host:port"
	end
	if rhost == "" then
		rhost = nil
	end
	if rhost and not string.find(rhost, "^[%w%._:%-]+$") then
		return nil, "Not a host name: " .. rhost
	end
	return { lport = lport, rhost = rhost, rport = rport }, nil
end

-- `Host` names in an ssh config text, without patterns; `Include` lines go
-- to `include` (expanded by the caller, which can read files).
function M.parse_config(text: string, include: (string) -> ()): { string }
	local hosts = {}
	for line in string.gmatch(text, "[^\r\n]+") do
		local key, value = string.match(line, "^%s*(%a+)%s*=?%s*(.-)%s*$")
		key = key and string.lower(key)
		if key == "host" and value then
			for name in string.gmatch(value, "%S+") do
				if not string.find(name, "[%*%?!]") then
					table.insert(hosts, name)
				end
			end
		elseif key == "include" and value then
			for path in string.gmatch(value, "%S+") do
				include(path)
			end
		end
	end
	return hosts
end

-- What ssh makes of host without connecting: `ssh -G` applies the config
-- (aliases, `User`, `HostName`, `Port`, `HostKeyAlias`) and prints the result.
function M.resolve(host: string): { string }
	return { "ssh", "-G", "--", host }
end

-- From `ssh -G` output: the login user, the address as `host` or
-- `[host]:port`, the name its host keys are filed under in known_hosts,
-- and the known_hosts files ssh reads.
export type Resolved = { user: string, addr: string, keyname: string, known_hosts: { string } }

function M.parse_resolved(out: string): Resolved?
	local opts: { [string]: string } = {}
	for line in string.gmatch(out, "[^\r\n]+") do
		local key: string?, value: string? = string.match(line, "^(%S+)%s+(.-)%s*$")
		if key and value then
			local name = string.lower(key)
			if opts[name] == nil then
				opts[name] = value
			end
		end
	end
	local user: string? = opts["user"]
	local hostname: string? = opts["hostname"]
	local port_text: string = opts["port"] or "22"
	local port = tonumber(port_text)
	if not user or not hostname or not port or not M.valid_port(port) then
		return nil
	end
	local addr: string = if port == 22 then hostname else string.format("[%s]:%d", hostname, port)
	local alias: string? = opts["hostkeyalias"]
	local files: { string } = {}
	for _, key in { "userknownhostsfile", "globalknownhostsfile" } do
		local list: string = opts[key] or ""
		for path in string.gmatch(list, "%S+") do
			if path ~= "none" then
				table.insert(files, path)
			end
		end
	end
	return { user = user, addr = string.lower(addr), keyname = alias or addr, known_hosts = files }
end

-- The keys file holds for name (hashed entries included); exits 1 when none.
function M.known_keys(name: string, file: string): { string }
	return { "ssh-keygen", "-F", name, "-f", file }
end

-- The key blobs in `ssh-keygen -F` output: `<hosts> <type> <base64>` lines,
-- skipping its `# Host … found` comments and `@cert-authority`/`@revoked` lines.
function M.parse_known_keys(out: string): { string }
	local keys = {}
	for line in string.gmatch(out, "[^\r\n]+") do
		local blob = string.match(line, "^[^#@%s]%S*%s+%S+%s+(%S+)")
		if blob and not table.find(keys, blob) then
			table.insert(keys, blob)
		end
	end
	return keys
end

-- The ssh destination behind a Tern remote host's address: Tern's own port
-- is not ssh's, so `user@host:port` becomes `user@host`, `user@[::1]:port`
-- becomes `user@::1`, and a bare IPv6 address stays. "" when ssh can't use
-- it: not a valid destination, or a relay-only endpoint id (66 hex digits).
function M.from_tern_address(address: string): string
	local user: string = ""
	local rest: string = address
	local u: string?, r: string? = string.match(address, "^([^@]+)@([^@]+)$")
	if u and r then
		if not string.find(u, "^[%w%._%-]+$") then
			return ""
		end
		user = u
		rest = r
	elseif string.find(address, "@", 1, true) then
		return ""
	end

	local host: string = ""
	local port: string? = nil
	local bare: string? = string.match(rest, "^%[([%x:%.]+)%]$")
	local bracketed: string?, bracketed_port: string? = string.match(rest, "^%[([%x:%.]+)%]:(%d+)$")
	if bare or bracketed then
		host = bare or bracketed or ""
		port = bracketed_port
		if not string.find(host, ":", 1, true) then
			return ""
		end
	elseif string.find(rest, "[%[%]]") then
		return ""
	else
		local _, colons = string.gsub(rest, ":", "")
		if colons >= 2 then
			if not string.find(rest, "^[%x:%.]+$") then
				return ""
			end
			host = rest
		elseif colons == 1 then
			local name: string?, p: string? = string.match(rest, "^([^:]+):(%d+)$")
			if not name then
				return ""
			end
			host = name
			port = p
		else
			host = rest
		end
	end

	if host == "" or string.find(host, "[^%w%._:%-]") then
		return ""
	end
	if port and not M.valid_port(tonumber(port)) then
		return ""
	end
	if #host == 66 and not string.find(host, "%X") then
		return ""
	end
	local dest = if user ~= "" then user .. "@" .. host else host
	return if M.valid_host(dest) then dest else ""
end

return M
