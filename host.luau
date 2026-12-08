--!strict
-- Tern Ports, host half: the `listening` block, the TCP ports listening on
-- the machine whose panes it runs beside, each with an Open button.
--
-- It is how Ports works where the window half can't: Tern on iOS starts no
-- processes, so no ssh and no forwards there. This half runs in the host's
-- session daemon, which can, and needs no ssh to list its own listeners.
-- Open asks the window that tapped it to open the port's address as a link
-- clicked in this block: a browser block on a remote host loads the host's
-- localhost through Tern's link, on iOS too, so nothing is forwarded.

local ssh = require("./lib/ssh")

type Listener = ssh.Listener

local ui = tern.ui
local SCAN_EVERY_MS = 10000

type State = {
	ports: { Listener }?,
	error: string?,
	scanning: boolean,
}

-- Whether pane is still running this block: a block has no close handler,
-- so its scan loop stops once the pane leaves the host's list.
local function running(pane: number): boolean
	for _, p in tern.pane.list() do
		if p.pane == pane then
			return true
		end
	end
	return false
end

-- The address l answers on from this host: loopback for wildcard and
-- loopback listeners, which a remote host's browser block loads through the
-- link wherever the window runs; else the one address it listens on.
local function url_of(l: Listener): string
	local host = if l.target == "127.0.0.1"
		then "localhost"
		elseif string.find(l.target, ":", 1, true) then "[" .. l.target .. "]"
		else l.target
	return "http://" .. host .. ":" .. l.port
end

local function scan(state: State, cx: BlockCx)
	if state.scanning then
		return
	end
	state.scanning = true
	tern.process.run(ssh.LOCAL_SCAN, { timeout_ms = 15000 }, function(res: ProcessResult)
		state.scanning = false
		if not running(cx.pane) then
			return
		end
		if ssh.scanned(res.stdout) then
			state.ports, state.error = ssh.parse_scan(res.stdout), nil
		else
			state.error = if res.timed_out then "timed out" else ssh.error_line(res.stderr)
		end
		cx:render()
	end)
end

local function tick(state: State, cx: BlockCx)
	tern.timer(SCAN_EVERY_MS, function()
		if running(cx.pane) then
			scan(state, cx)
			tick(state, cx)
		end
	end)
end

local listening: BlockDef<State> = {
	font = "sans",

	init = function(cx, _args, _saved)
		local state: State = { ports = nil, error = nil, scanning = false }
		scan(state, cx)
		tick(state, cx)
		return state
	end,

	view = function(state, _cx)
		local meta = if state.ports
			then string.format("%d listening", #(state.ports :: { Listener }))
			elseif state.error then "Couldn't list listening ports"
			else "Scanning…"
		local rescan = ui.button("Rescan", {
			icon = "search",
			variant = "quiet",
			size = "sm",
			busy = state.scanning,
			actions = { click = "rescan" },
		})
		local children: { Node } = {
			ui.node("row", { justify = "between", align = "center" }, {
				ui.text({ ui.span(meta, "muted") }),
				ui.node("buttons", nil, { rescan }),
			}),
		}
		if state.error then
			table.insert(children, ui.text({ ui.span(state.error :: string, "error") }))
		end
		if state.ports then
			local rows: { TableRow } = {}
			for _, l in state.ports :: { Listener } do
				local url = url_of(l)
				table.insert(rows, {
					id = tostring(l.port),
					title = url,
					cells = {
						ui.span(tostring(l.port), "mono"),
						ui.span(table.concat(l.addrs, " "), "mono muted"),
						l.process or "",
						{ button = { text = "Open", act = "open", icon = "globe", variant = "quiet" } },
					},
				})
			end
			table.insert(children, ui.table({
				{ id = "port", head = "Port", align = "end", mono = true },
				{ id = "addr", head = "Listening on", mono = true, grow = 2, truncate = "end", priority = -1 },
				{ id = "proc", head = "Program", grow = 1 },
				{ id = "open", head = "", align = "end" },
			}, rows, { empty = "Nothing listens on TCP here" }))
		end
		return { main = ui.node("col", { gap = "lg" }, children) }
	end,

	event = function(state, ev, cx)
		if ev.ev ~= "action" then
			return
		end
		if ev.act == "rescan" then
			scan(state, cx)
		elseif ev.act == "open" and state.ports then
			for _, l in state.ports :: { Listener } do
				if tostring(l.port) == ev.item then
					cx:open(url_of(l))
				end
			end
		end
	end,
}

tern.block.define("listening", listening)
