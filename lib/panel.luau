--!strict
-- Ports panel: a pure view of the window's state. window.luau builds the Model
-- and handles the actions these buttons send.
--
-- Top to bottom: a masthead (name, summary, actions), the forwards, then one
-- block per host: its session and ssh state and the TCP ports listening there.
-- Long lists are paged (`page:KEY|N`, KEY a host or "" for the forwards) so a
-- host with hundreds of listeners stays inside the canvas' size limits.

local ssh = require("./ssh")

local M = {}

export type ForwardRow = { f: ssh.Forward, key: string, status: string, dot: string, bad: boolean, why: string? }

export type HostRow = {
	host: string,
	-- ssh: unknown, connecting, up or down.
	state: string,
	-- The preferred Tern session's host.
	session: boolean?,
	-- Listeners come from a Tern session, so they exist while ssh is not up.
	native: boolean?,
	loading: boolean?,
	-- Connection problem and when it is tried again.
	error: string?,
	retry: string?,
	ports: { ssh.Listener }?,
	scanError: string?,
}

export type Model = {
	version: string?,
	forwards: { ForwardRow },
	hosts: { HostRow },
	sessionCount: number,
	-- 1-based page per list: a host's name, or "" for the forwards.
	pages: { [string]: number },
}

local ui = tern.ui
local span = ui.span

local FORWARD_LIMIT = 60
local LISTENER_LIMIT = 50
local LISTENER_BUDGET = 150
local NOTE_LIMIT = 6

-- The window's text for a down host with no error of its own.
local NOT_CONNECTED = "not connected"

local function button(text: string, act: string, props: { [string]: any }?): Node
	local p: { [string]: any } = props or {}
	p.actions = { click = act }
	p.role = "ports." .. act
	p.key = act
	return ui.button(text, p)
end

local function text(spans: { any }, props: { [string]: any }?): Node
	local p: { [string]: any } = props or {}
	p.spans = spans
	return ui.node("text", p)
end

local function badge(label: string, tone: string, key: string): Node
	local b = ui.badge(label, tone)
	b.p = b.p or {}
	;(b.p :: { [string]: any }).key = key
	return b
end

local function remote_label(f: ssh.Forward): string
	local rhost = if string.find(f.rhost, ":", 1, true) then "[" .. f.rhost .. "]" else f.rhost
	return rhost .. ":" .. f.rport
end

local function plural(n: number, one: string, many: string): string
	return string.format("%d %s", n, if n == 1 then one else many)
end

local function is_up(r: ForwardRow): boolean
	return r.dot == "success"
end

local function target_key(host: string, rhost: string, rport: number): string
	return host .. "|" .. rhost .. "|" .. rport
end

local function table_node(cols: { any }, rows: { any }, opts: { [string]: any }?, key: string, role: string?): Node
	local t = ui.table(cols, rows, opts)
	t.p = t.p or {}
	local p = t.p :: { [string]: any }
	p.key = key
	p.role = role
	return t
end

-- The page wanted, clamped to the list: page, page count, first and last index.
local function paged(total: number, size: number, want: number?): (number, number, number, number)
	local pages = math.max(1, math.ceil(total / size))
	local page = math.min(pages, math.max(1, math.floor(want or 1)))
	return page, pages, (page - 1) * size + 1, math.min(total, page * size)
end

local function pager(key: string, page: number, pages: number, first: number, last: number, total: number): Node
	return ui.node("row", { key = "pager", wrap = true, align = "center", justify = "between", gap = "sm" }, {
		text({ span(string.format("%d–%d of %d", first, last, total), "muted") }, { key = "range", grow = 1 }),
		ui.node("row", { key = "turn", gap = "xs" }, {
			button("Previous", "page:" .. key .. "|" .. (page - 1), { variant = "quiet", size = "sm", disabled = page <= 1 }),
			button("Next", "page:" .. key .. "|" .. (page + 1), { variant = "quiet", size = "sm", disabled = page >= pages }),
		}),
	})
end

local function checking(h: HostRow): boolean
	if h.loading then
		return true
	end
	-- The Tern session's host is asked as soon as the panel shows.
	return h.session == true and h.state == "unknown" and h.ports == nil and h.scanError == nil and h.error == nil
end

---------------------------------------------------------------------------
-- Masthead

local function masthead(m: Model, bad: number, listening: number, busy: boolean): Node
	local parts: { { any } } = {}
	if #m.forwards > 0 then
		table.insert(parts, { span(plural(#m.forwards, "forward", "forwards"), "muted") })
	end
	if bad > 0 then
		table.insert(parts, { span(string.format("%d not forwarding", bad), "warning") })
	end
	if listening > 0 then
		table.insert(parts, { span(plural(listening, "port", "ports") .. " listening", "muted") })
	elseif busy then
		table.insert(parts, { span("Checking…", "muted") })
	end
	if #m.hosts > 1 then
		table.insert(parts, { span(plural(#m.hosts, "host", "hosts"), "muted") })
	end
	local meta: { any } = {}
	for i, p in parts do
		if i > 1 then
			table.insert(meta, span("  ·  ", "dim"))
		end
		for _, s in p do
			table.insert(meta, s)
		end
	end

	local title: { any } = { span("Ports", "strong") }
	if m.version then
		table.insert(title, span("  " .. m.version, "dim"))
	end
	local who: { Node } = { text(title, { key = "title", role = "ports.title" }) }
	if #meta > 0 then
		table.insert(who, text(meta, { key = "meta" }))
	end
	return ui.node("row", { key = "masthead", role = "ports.masthead", wrap = true, justify = "between", align = "center", gap = "md" }, {
		ui.node("col", { key = "who", gap = "xs", grow = 1 }, who),
		ui.node("row", { key = "acts", wrap = true, gap = "sm" }, {
			button("Forward port…", "add", { icon = "plus", variant = "primary" }),
			button("Choose host…", "choose", { icon = "server" }),
			button("Refresh", "refresh", { icon = "repeat", variant = "quiet" }),
		}),
	})
end

---------------------------------------------------------------------------
-- Forwarded

local function forwarded(list: { ForwardRow }, want: number?): Node
	local children: { Node } = {
		text({ span("Forwarded", "strong"), span("  " .. #list, "dim") }, { key = "head" }),
	}
	local page, pages, first, last = paged(#list, FORWARD_LIMIT, want)

	-- A host column only tells forwards apart when there is more than one host.
	local one_host = true
	for _, r in list do
		if r.f.host ~= list[1].f.host then
			one_host = false
			break
		end
	end

	local rows: { any } = {}
	local notes: { Node } = {}
	for i = first, last do
		local r = list[i]
		local f = r.f
		local up = is_up(r)
		local cells: { any } = {
			{
				text = { span("localhost:" .. f.lport, "mono strong") },
				dot = r.dot,
				title = remote_label(f) .. " · " .. f.host .. " · " .. r.status,
			},
			{ span(remote_label(f), "mono") },
		}
		if not one_host then
			table.insert(cells, f.host)
		end
		table.insert(cells, r.status)
		table.insert(cells, if up then { button = { text = "Open", act = "open:" .. f.lport } } else "")
		table.insert(cells, if up then { button = { text = "Copy", act = "copy:" .. f.lport, variant = "quiet" } } else "")
		table.insert(cells, { button = { text = "Stop", act = "stop:" .. r.key, variant = "quiet" } })
		table.insert(rows, { id = r.key, title = r.why, cells = cells })
		if (r.why or r.bad) and #notes < NOTE_LIMIT then
			table.insert(
				notes,
				text(
					{ span("localhost:" .. f.lport, "mono strong"), span("  " .. (r.why or r.status), "muted") },
					{ key = "why:" .. r.key, role = "ports.note", tone = if r.dot == "error" or r.dot == "warning" then r.dot else "muted" }
				)
			)
		end
	end

	-- Tern hides the lowest priority first, the rightmost on a tie. The
	-- endpoint never hides and takes the spare width; then the buttons stay
	-- (Stop, Open, Copy) while the remote end, status and host go as the pane
	-- narrows. The endpoint's title still carries what a hidden column held.
	local cols: { any } = {
		{ id = "local", head = "Local", grow = 1, priority = 10 },
		{ id = "remote", head = "Remote", truncate = "middle", priority = 4 },
	}
	if not one_host then
		table.insert(cols, { id = "host", head = "Host", priority = 2 })
	end
	table.insert(cols, { id = "status", head = "Status", priority = 3 })
	table.insert(cols, { id = "open", head = "", align = "end", priority = 8 })
	table.insert(cols, { id = "copy", head = "", align = "end", priority = 7 })
	table.insert(cols, { id = "stop", head = "", align = "end", priority = 9 })
	table.insert(children, table_node(cols, rows, nil, "forward-table", nil))
	for _, n in notes do
		table.insert(children, n)
	end
	if pages > 1 then
		table.insert(children, pager("", page, pages, first, last, #list))
	end
	return ui.node("col", { key = "forwards", role = "ports.section", gap = "sm" }, children)
end

---------------------------------------------------------------------------
-- Hosts

local function ssh_badge(h: HostRow, nfwd: number): Node?
	if h.state == "up" then
		return badge("SSH connected", "success", "ssh")
	elseif h.state == "connecting" then
		return badge("SSH connecting…", "pending", "ssh")
	elseif h.state == "down" and h.error == nil and nfwd > 0 then
		return badge("SSH disconnected", "error", "ssh")
	end
	return nil
end

local function host_actions(h: HostRow, nfwd: number, busy: boolean, many: boolean): { Node }
	local host = h.host
	local out: { Node } = {
		button("Another port…", "port:" .. host, { icon = "plus", variant = "quiet", size = "sm" }),
	}
	if many and (h.native or h.state == "up") then
		table.insert(out, button("Rescan", "scan:" .. host, { icon = "search", variant = "quiet", size = "sm", busy = h.loading == true }))
	end
	local live = h.state == "up" or h.state == "connecting"
	if not live and not busy and (nfwd > 0 or h.error ~= nil or not h.native) then
		local urgent = nfwd > 0 or h.error ~= nil
		table.insert(out, button("Connect", "connect:" .. host, { icon = "log-in", size = "sm", variant = if urgent then "default" else "quiet" }))
		table.insert(out, button("In a terminal", "terminal:" .. host, { icon = "terminal", variant = "quiet", size = "sm" }))
	end
	if live then
		table.insert(out, button("Disconnect", "disconnect:" .. host, { icon = "log-out", variant = "quiet", size = "sm" }))
	elseif not busy and not h.session and not h.native then
		table.insert(out, button("Forget", "disconnect:" .. host, { icon = "x", variant = "quiet", size = "sm" }))
	end
	return out
end

-- What the user can do about a failed connection, by what ssh said.
local function recovery(err: string): string
	local e = string.lower(err)
	if string.find(e, "host key", 1, true) then
		return "The host key isn't trusted or has changed. Check it with the host's owner before trusting it; In a terminal shows the fingerprint of a new host."
	end
	return "SSH needs a password, passphrase or another key, so Ports stopped trying. Sign in with In a terminal, then Connect."
end

local function problem(h: HostRow): Node?
	local err = h.error
	if err == nil then
		return nil
	end
	local head: { any } = if err == NOT_CONNECTED
		then { span("Not connected", "strong") }
		else { span("Couldn't connect", "strong"), span("  " .. err, "muted") }
	local lines: { Node } = { text(head, { key = "what" }) }
	if h.retry then
		table.insert(lines, text({ span(h.retry, "muted") }, { key = "retry" }))
	elseif ssh.needs_prompt(err) then
		table.insert(lines, text({ span(recovery(err), "muted") }, { key = "why" }))
	end
	return ui.node("col", { key = "problem", role = "ports.note", tone = "error", gap = "xs" }, lines)
end

-- A host's listening ports, one page of them.
local function listening(h: HostRow, ports: { ssh.Listener }, forwards: { [string]: ForwardRow }, size: number, want: number?): Node
	local page, pages, first, last = paged(#ports, size, want)
	local rows: { any } = {}
	for i = first, last do
		local l = ports[i]
		local fr = forwards[target_key(h.host, l.target, l.port)]
		local action: any
		if fr == nil then
			action = { button = { text = "Forward", act = "fwd:" .. h.host .. "|" .. l.target .. "|" .. l.port, icon = "swap", variant = "quiet" } }
		elseif is_up(fr) then
			-- Green (ports.css); opens like a link in Tern's "Open links in" browser.
			action = { button = { text = "localhost:" .. fr.f.lport, act = "open:" .. fr.f.lport, icon = "globe" } }
		else
			action = { text = fr.status, dot = fr.dot, title = fr.why }
		end
		table.insert(rows, {
			id = h.host .. "|" .. l.port,
			cells = {
				span(tostring(l.port), "mono strong"),
				span(table.concat(l.addrs, " "), "mono muted"),
				l.process or "",
				action,
			},
		})
	end
	local t = table_node({
		{ id = "port", head = "Port", align = "end", mono = true, priority = 9 },
		{ id = "addr", head = "Listening on", mono = true, truncate = "end", priority = 1 },
		{ id = "proc", head = "Program", grow = 1, priority = 8 },
		{ id = "act", head = "", align = "end", priority = 10 },
	}, rows, { empty = "No TCP listeners" }, "scan:" .. h.host, "ports.listening")
	if pages <= 1 then
		return t
	end
	return ui.node("col", { key = "listeners", gap = "sm" }, { t, pager(h.host, page, pages, first, last, #ports) })
end

local function host_block(h: HostRow, nfwd: number, forwards: { [string]: ForwardRow }, size: number, many: boolean, want: number?): Node
	local busy = checking(h)
	local who: { Node } = { text({ span(h.host, "strong") }, { key = "name", role = "ports.host-name" }) }
	if h.session or h.native then
		table.insert(who, badge("Tern session", if h.session then "accent" else "info", "session"))
	end
	local ssh_state = ssh_badge(h, nfwd)
	if ssh_state then
		table.insert(who, ssh_state)
	end
	local children: { Node } = {
		ui.node("row", { key = "head", wrap = true, justify = "between", align = "center", gap = "sm" }, {
			ui.node("row", { key = "who", wrap = true, align = "center", gap = "sm" }, who),
			ui.node("row", { key = "acts", wrap = true, gap = "xs" }, host_actions(h, nfwd, busy, many)),
		}),
	}
	local p = if busy then nil else problem(h)
	if p then
		table.insert(children, p)
	end

	local ports = h.ports
	if ports then
		local via = if h.native then "from the Tern session" elseif h.state == "up" then "over ssh" else nil
		local head: { any } = { span("Listening", "muted"), span("  " .. #ports, "dim") }
		if via then
			table.insert(head, span("  ·  " .. via, "dim"))
		end
		local line: { Node } = { text(head, { key = "label" }) }
		if h.loading then
			table.insert(line, ui.node("shimmer", { key = "loading", text = "Updating…" }))
		end
		table.insert(children, ui.node("row", { key = "listening-head", wrap = true, align = "center", gap = "md" }, line))
		table.insert(children, listening(h, ports, forwards, size, want))
	elseif busy then
		local what = if h.session or h.native then "Asking the Tern session for ports…" else "Looking for listening ports…"
		table.insert(children, ui.node("shimmer", { key = "loading", text = what }))
	elseif h.scanError == nil and p == nil then
		local hint
		if h.native or h.state == "up" then
			hint = "No ports read yet. Refresh reads them."
		elseif h.state == "connecting" then
			hint = "Listening ports show once connected."
		else
			hint = "Connect to list its listening ports, or forward one with Another port…."
		end
		table.insert(children, text({ span(hint, "muted") }, { key = "hint" }))
	end
	if h.scanError and not h.loading then
		table.insert(
			children,
			ui.node("col", { key = "scan-error", role = "ports.note", tone = "warning", gap = "xs" }, {
				text({ span("Couldn't list listening ports", "strong"), span("  " .. h.scanError, "muted") }, { key = "what" }),
				text({ span("Refresh tries again; Another port… still forwards any port.", "muted") }, { key = "retry" }),
			})
		)
	end
	return ui.node("col", { key = "host:" .. h.host, role = "ports.host", gap = "sm" }, children)
end

---------------------------------------------------------------------------

function M.view(m: Model): Node
	local bad = 0
	local forwards: { [string]: ForwardRow } = {}
	local per_host: { [string]: number } = {}
	for _, r in m.forwards do
		if r.bad then
			bad += 1
		end
		forwards[target_key(r.f.host, r.f.rhost, r.f.rport)] = r
		per_host[r.f.host] = (per_host[r.f.host] or 0) + 1
	end
	local listed, total = 0, 0
	local busy = false
	local picked = false
	for _, h in m.hosts do
		if h.ports then
			listed += 1
			total += #h.ports
		end
		busy = busy or checking(h)
		picked = picked or h.session == true
	end
	local ambiguous = m.sessionCount > 1 and not picked
	local size = math.min(LISTENER_LIMIT, math.max(8, math.floor(LISTENER_BUDGET / math.max(1, listed))))
	local pick = string.format("%d Tern sessions are open and none is focused. Choose host… picks the one to list.", m.sessionCount)

	local children: { Node } = { masthead(m, bad, total, busy) }
	if #m.forwards == 0 and #m.hosts == 0 then
		local why = if ambiguous then pick else "Pick a host to list its listening ports, or forward one directly."
		table.insert(children, ui.node("empty", { key = "empty", icon = "swap", title = "No ports forwarded", text = why }))
		return ui.node("col", { key = "ports", gap = "md" }, children)
	end
	if ambiguous then
		table.insert(children, ui.node("empty", { key = "pick", variant = "inline", frame = true, icon = "info", text = pick }))
	end
	if #m.forwards > 0 then
		table.insert(children, forwarded(m.forwards, m.pages[""]))
	end
	for _, h in m.hosts do
		table.insert(children, host_block(h, per_host[h.host] or 0, forwards, size, #m.hosts > 1, m.pages[h.host]))
	end
	return ui.node("col", { key = "ports", gap = "md" }, children)
end

return M
