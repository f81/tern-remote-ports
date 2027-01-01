--!strict
-- The window's chrome: the status segment and the widget-bar button. Both
-- say the same thing about the forwards `rows()` returns, a click opens the
-- panel, and the widget's hover card carries buttons that go back to the
-- window through `act`. Rendering only reads `rows()`; clicks are looked up
-- again in the rows of the moment, never by position.

local panel = require("./panel")
local ssh = require("./ssh")

local M = {}

local TITLE = "Ports"
local WIDGET = "ports"
-- All the rows a card keeps.
local CARD_ROWS = 32
-- Longest host and longest status a card shows: a row is about 270px wide.
local HOST_CHARS = 30
local STATUS_CHARS = 24
-- The card's one row without a forward: the empty state's button.
local NEW_ROW = "new"

-- A forward's dot tone as a card row's tone.
local CARD_TONE: { [string]: string } = {
	muted = "muted",
	success = "ok",
	pending = "accent",
	error = "error",
	warning = "warn",
}

-- What the status segment and the widget say about `list`: the one
-- forward's port or how many there are, and how many are down.
local function summary(list: { panel.ForwardRow }): (string, number)
	local bad = 0
	for _, r in list do
		if r.bad then
			bad += 1
		end
	end
	local text = if #list == 1 then "localhost:" .. list[1].f.lport else string.format("%d ports", #list)
	if bad > 0 then
		text ..= string.format(" · %d down", bad)
	end
	return text, bad
end

-- A row id is at most 64 characters, or Tern leaves the row out. A forward's
-- key (host|port) is its id; with a host too long for that the id is the
-- host's hash and the local port, which has no `|` and so never meets a key
-- or `NEW_ROW`.
local function row_id(r: panel.ForwardRow): string
	if #r.key <= 64 then
		return r.key
	end
	return string.format("h%s:%d", ssh.host_id(r.f.host), r.f.lport)
end

-- `s` cut to `n` characters, without splitting one.
local function cut(s: string, n: number): string
	local len, badpos = utf8.len(s)
	if len == nil then
		-- Invalid UTF-8: keep the valid prefix, which is cut the same way.
		return cut(string.sub(s, 1, (badpos :: number) - 1), n)
	end
	if len <= n then
		return s
	end
	return string.sub(s, 1, (utf8.offset(s, n + 1) :: number) - 1) .. "…"
end

-- The hover card: a section per host with a row per forward, or a button to
-- make the first one when there is none.
local function card(list: { panel.ForwardRow }): { WidgetCardRow }
	if #list == 0 then
		return { {
			id = NEW_ROW,
			text = "No ports forwarded",
			tone = "muted",
			actions = { { id = "add", label = "Forward" } },
		} }
	end

	-- Group by host, in the order hosts first appear.
	local order: { string } = {}
	local groups: { [string]: { panel.ForwardRow } } = {}
	for _, r in list do
		local g = groups[r.f.host]
		if not g then
			g = {}
			groups[r.f.host] = g
			table.insert(order, r.f.host)
		end
		table.insert(g, r)
	end

	-- A section costs a heading row; past the limit one row says how many
	-- forwards are left out.
	local limit = CARD_ROWS
	if #list + #order > CARD_ROWS then
		limit = CARD_ROWS - 1
	end
	local out: { WidgetCardRow } = {}
	local shown = 0
	for _, host in order do
		if #out + 2 > limit then
			break
		end
		local g = groups[host]
		local down = 0
		for _, r in g do
			if r.bad then
				down += 1
			end
		end
		table.insert(out, {
			text = cut((string.gsub(host, "^ssh://", "")), HOST_CHARS),
			label = if down > 0 then down .. " down" else nil,
			heading = true,
		})
		for _, r in g do
			if #out == limit then
				break
			end
			local f = r.f
			local ok = r.dot == "success"
			-- The host is the heading's, the remote end the panel's: a row
			-- is its local address, and for a forward that isn't up, why.
			local text = if ok
				then "localhost:" .. f.lport
				else string.format("localhost:%d · %s", f.lport, cut(r.status, STATUS_CHARS))
			-- Open only where something answers; the row's buttons are the
			-- forward's own key, so a click names the forward it was drawn for.
			local actions: { WidgetCardButton } = {}
			if ok then
				table.insert(actions, { id = "open", label = "Open" })
			end
			table.insert(actions, { id = "copy", label = "Copy" })
			table.insert(actions, { id = "stop", label = "Stop" })
			table.insert(out, { id = row_id(r), text = text, tone = CARD_TONE[r.dot] or "muted", actions = actions })
			shown += 1
		end
	end
	if shown < #list then
		table.insert(out, { text = string.format("+%d more in Ports", #list - shown), tone = "muted" })
	end
	return out
end

-- Installs the status segment and, where this Tern has widgets, the widget.
-- `show` is the command that opens the panel. `act` is the window's action
-- handler: "add", "open:LPORT", "copy:LPORT" and "stop:KEY".
function M.install(show: string, rows: () -> { panel.ForwardRow }, act: (action: string, cx: WindowCx) -> ())
	tern.chrome.status(function(_pane: StatusPaneInfo): { StatusSegment }?
		local list = rows()
		if #list == 0 then
			return nil
		end
		local text, bad = summary(list)
		return { { text = text, icon = "swap", tone = if bad > 0 then "error" else "muted", command = show } }
	end)

	-- Tern from before the widget bar has no `tern.chrome.widget`; there the
	-- segment is all there is.
	if not tern.chrome.widget then
		return
	end

	tern.chrome.widget(WIDGET, {
		name = TITLE,
		description = "Ports forwarded from ssh hosts to localhost",
		icon = "swap",
		render = function(_pane: StatusPaneInfo?): WidgetView?
			local list = rows()
			if #list == 0 then
				return { text = TITLE, tone = "muted", command = show, card = card(list) }
			end
			local text, bad = summary(list)
			return { text = text, tone = if bad > 0 then "error" else "muted", command = show, card = card(list) }
		end,
	})

	-- The card stays open after a click, so what it shows changes in place.
	tern.on("widget_action", function(ev: WidgetActionEvent, cx: WindowCx): boolean?
		if ev.widget ~= WIDGET then
			return false
		end
		if ev.row == NEW_ROW then
			if ev.act == "add" then
				act("add", cx)
			end
			return true
		end
		-- The forward the row was drawn for, if it is still there; the rows
		-- may have been reordered or changed since the card was drawn.
		for _, r in rows() do
			if row_id(r) == ev.row then
				if ev.act == "open" then
					if r.dot == "success" then
						act("open:" .. r.f.lport, cx)
					end
				elseif ev.act == "copy" then
					act("copy:" .. r.f.lport, cx)
				elseif ev.act == "stop" then
					act("stop:" .. r.key, cx)
					-- The forward is forgotten already; redraw the card now
					-- rather than when ssh has answered.
					tern.chrome.refresh()
				end
				break
			end
		end
		return true
	end)
end

return M
