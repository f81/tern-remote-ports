--!strict
-- Small self-checks for the pure ssh plumbing (parsers and validation).
-- Run from Tern by loading this file as a window script (it needs the Tern VM).

local ssh = require("../lib/ssh")

local passed = 0
local function check(ok: boolean, msg: string)
	passed += 1
	if not ok then
		error("FAIL: " .. msg, 2)
	end
end

local function eq(actual: any, expected: any, msg: string)
	passed += 1
	if actual ~= expected then
		error(string.format("FAIL: %s (got %s, want %s)", msg, tostring(actual), tostring(expected)), 2)
	end
end

-- Host and port validation: ssh options must never be reachable through input.
check(ssh.valid_host("example.com"), "plain host")
check(ssh.valid_host("user@host"), "user@host")
check(ssh.valid_host("ssh://user@host:2222"), "ssh URL")
check(not ssh.valid_host(""), "empty host")
check(not ssh.valid_host("-oProxyCommand=x"), "leading dash")
check(not ssh.valid_host("host with space"), "space in host")
check(not ssh.valid_host("host;id"), "shell separator in host")
check(not ssh.valid_host("host$(id)"), "command substitution in host")
eq(ssh.valid_port(1), true, "port 1")
eq(ssh.valid_port(65535), true, "port 65535")
eq(ssh.valid_port(0), false, "port 0")
eq(ssh.valid_port(65536), false, "port 65536")
eq(ssh.valid_port(22.5), false, "fractional port")

-- Typed forward specs.
local spec = ssh.parse_spec("8080")
check(spec ~= nil, "single port spec")
eq(spec.rport, 8080, "single port value")
eq(spec.lport, nil, "single port lport nil")
spec = ssh.parse_spec("3000:8080")
eq(spec.lport, 3000, "local:remote lport")
eq(spec.rport, 8080, "local:remote rport")
spec = ssh.parse_spec("db.internal:5432")
eq(spec.rhost, "db.internal", "host:port rhost")
eq(spec.rport, 5432, "host:port rport")
spec = ssh.parse_spec("3000:[::1]:5432")
eq(spec.lport, 3000, "ipv6 lport")
eq(spec.rhost, "::1", "ipv6 rhost")
eq(spec.rport, 5432, "ipv6 rport")
local bad, err = ssh.parse_spec("70000:8080")
eq(bad, nil, "out-of-range local port rejected")
check(type(err) == "string", "out-of-range local port has error")
bad, err = ssh.parse_spec("0:8080")
eq(bad, nil, "zero local port rejected")
bad, err = ssh.parse_spec("[::1")
eq(bad, nil, "unclosed ipv6 bracket rejected")
bad = ssh.parse_spec("1:2:3:4")
eq(bad, nil, "too many spec parts rejected")

-- Forward spec formatting brackets IPv6.
local f = { host = "host", lport = 3000, rhost = "::1", rport = 5432 }
eq(ssh.spec(f), "3000:[::1]:5432", "ipv6 forward spec")

-- Scan markers: a banner email must not become the tool name.
check(ssh.scanned("@ss\nLISTEN 0 128 127.0.0.1:3000 0.0.0.0:*\n"), "scanned @ss")
check(not ssh.scanned("Contact admin@example.com for help\n"), "email alone is not a marker")
local listeners = ssh.parse_scan("Welcome admin@example.com\n@ss\nLISTEN 0 128 127.0.0.1:3000 0.0.0.0:* users:((\"node\",pid=123,fd=4))\n")
eq(#listeners, 1, "ss listener after email banner")
if #listeners == 1 then
	eq(listeners[1].port, 3000, "ss port")
	eq(listeners[1].target, "127.0.0.1", "ss target")
	eq(listeners[1].process, "node", "ss process")
end

listeners = ssh.parse_scan("@lsof\nnode 123 user 20u IPv4 1 0t0 TCP 127.0.0.1:3000 (LISTEN)\n")
eq(#listeners, 1, "lsof listener")
if #listeners == 1 then
	eq(listeners[1].port, 3000, "lsof port")
	eq(listeners[1].process, "node", "lsof process")
end

listeners = ssh.parse_scan("@netstat\nProto Recv-Q Send-Q Local Address Foreign Address State\ntcp 0 0 127.0.0.1:3000 0.0.0.0:* LISTEN\n")
eq(#listeners, 1, "linux netstat listener")
if #listeners == 1 then
	eq(listeners[1].port, 3000, "linux netstat port")
end

listeners = ssh.parse_scan("@netstat\ntcp4 0 0 *.3000 *.* LISTEN\n")
eq(#listeners, 1, "bsd netstat listener")
if #listeners == 1 then
	eq(listeners[1].port, 3000, "bsd netstat port")
	eq(listeners[1].target, "127.0.0.1", "bsd wildcard target")
end

listeners = ssh.parse_scan("@win\nTCP 0.0.0.0:135 0.0.0.0:0 LISTENING 1012\n\"svc.exe\",\"1012\",\"Services\",\"0\",\"1 K\"\n")
eq(#listeners, 1, "windows listener")
if #listeners == 1 then
	eq(listeners[1].port, 135, "windows port")
	eq(listeners[1].process, "svc.exe", "windows process on first csv row")
	eq(listeners[1].target, "127.0.0.1", "windows wildcard target")
end
-- Invalid ports from remote output are ignored.
listeners = ssh.parse_scan("@ss\nLISTEN 0 128 127.0.0.1:70000 0.0.0.0:*\n")
eq(#listeners, 0, "invalid port ignored")

-- Local listeners: ss (with and without visible pid) and lsof.
if tern.runtime.os ~= "windows" then
	local ports, names = ssh.parse_local("LISTEN 0 10 0.0.0.0:57621 0.0.0.0:* users:((\"spotify\",pid=863341,fd=137))\nLISTEN 0 4096 *:5432 *:*\n")
	eq(ports[57621] and ports[57621][863341], true, "ss local pid port")
	eq(names[863341], "spotify", "ss local process name")
	eq(ports[5432] and ports[5432][0], true, "ss local listener without pid gets sentinel")
	ports, names = ssh.parse_local("p2099\ncnode\nf17\nn*:1716\n")
	eq(ports[1716] and ports[1716][2099], true, "lsof local port")
	eq(names[2099], "node", "lsof local process name")
else
	local ports, names = ssh.parse_local("TCP 0.0.0.0:135 0.0.0.0:0 LISTENING 1012\n\"svc.exe\",\"1012\",\"Services\",\"0\",\"1 K\"\n")
	eq(ports[135] and ports[135][1012], true, "windows local port")
	eq(names[1012], "svc.exe", "windows local process name")
end

-- Whether a forward's target can reach a listener at that address.
local ports_list = {
	{ port = 3000, addrs = { "192.168.1.5" }, target = "192.168.1.5", process = nil },
}
local fwd = { host = "host", lport = 3000, rhost = "127.0.0.1", rport = 3000 }
eq(ssh.listening(fwd, ports_list), false, "port on another address is not listening for loopback")
ports_list = { { port = 3000, addrs = { "127.0.0.1" }, target = "127.0.0.1", process = nil } }
eq(ssh.listening(fwd, ports_list), true, "loopback listener matches")
ports_list = { { port = 3000, addrs = { "0.0.0.0" }, target = "127.0.0.1", process = nil } }
eq(ssh.listening(fwd, ports_list), true, "wildcard listener matches loopback")
fwd = { host = "host", lport = 3000, rhost = "db.internal", rport = 5432 }
ports_list = { { port = 5432, addrs = { "127.0.0.1" }, target = "127.0.0.1", process = nil } }
eq(ssh.listening(fwd, ports_list), nil, "through-host forward is not judged")

-- ssh -G parsing and known_hosts keys.
local resolved = ssh.parse_resolved("user agigena\nhostname Example.COM\nport 2222\nhostkeyalias alias\nuserknownhostsfile ~/.ssh/known_hosts /etc/ssh/kh\nglobalknownhostsfile none\n")
check(resolved ~= nil, "parse resolved")
if resolved then
	eq(resolved.user, "agigena", "resolved user")
	eq(resolved.addr, "[example.com]:2222", "resolved addr")
	eq(resolved.keyname, "alias", "resolved host key alias")
	eq(#resolved.known_hosts, 2, "resolved known_hosts files")
end
local keys = ssh.parse_known_keys("# Host foo found\nfoo ssh-ed25519 AAAAB3Nza==\n@cert-authority *.example ssh-ed25519 CERT\n@revoked foo ssh-rsa REV\n")
eq(#keys, 1, "known keys count")
if #keys == 1 then
	eq(keys[1], "AAAAB3Nza==", "known key blob")
end
local config_hosts = {}
local includes = {}
for _, h in ssh.parse_config("Host foo bar\n  HostName x\nHost *.wild\nInclude conf.d/* config\n", function(p: string)
	table.insert(includes, p)
end) do
	table.insert(config_hosts, h)
end
eq(#config_hosts, 2, "config host count")
if #config_hosts == 2 then
	eq(config_hosts[1], "foo", "config host foo")
	eq(config_hosts[2], "bar", "config host bar")
end
eq(#includes, 2, "config includes")

-- Error and prompt classification.
eq(ssh.master_pid("Master running (pid=4321)\n"), 4321, "master pid")
eq(ssh.master_pid("no master\n"), nil, "no master pid")
check(ssh.needs_prompt("Permission denied (publickey)."), "permission denied needs prompt")
check(not ssh.needs_prompt("Connection refused"), "connection refused no prompt")
check(ssh.refused("channel 0: open failed: connect failed: Connection refused"), "open failed is refused")
check(not ssh.refused("Connection timed out"), "timeout not refused")
eq(ssh.from_tern_address("user@host:1234"), "user@host", "tern address user@host:port")
eq(ssh.from_tern_address("host:22"), "host", "tern address host:port")

-- Terminal commands quote every argument, including bracket hosts.
local master = ssh.master_shell("[::1]")
if tern.runtime.os == "windows" then
	check(string.find(master, '"[::1]"', 1, true) ~= nil, "windows terminal command quotes bracket host")
else
	check(string.find(master, "'[::1]'", 1, true) ~= nil, "unix terminal command quotes bracket host")
	check(string.find(master, " [::1]", 1, true) == nil, "bracket host is not left bare")
	if tern.getenv("XDG_RUNTIME_DIR") == nil and tern.getenv("TMPDIR") == nil then
		local sock = ssh.socket("[::1]")
		check(string.find(sock, "^/tmp/tern%-ports%-") == nil, "socket does not fall back to shared /tmp")
	end
end

return passed
