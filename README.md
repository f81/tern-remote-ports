# Tern Remote Ports

![Ports topology](https://i.ibb.co/YTRLsNcz/port-stream-topology.png)

Forward a listening port from your Tern session or an SSH host to
`localhost`. In a remote session, open **Show forwarded ports** and click
**Forward** next to the port. There's no separate host selection step.

## Install

```sh
tern plugin install github.com/f81/tern-remote-ports
```

To work on the plugin itself, link a checkout (Tern reloads on save):

```sh
tern plugin link ~/Documents/tern-plugins/ports
```

## Use

Ports uses the focused remote session. From a local session it uses the
only connected remote with an open session, or asks you to choose if there
are several. **Choose host…** always lets you switch to a different host,
an SSH alias, or `user@host`.

Palette commands:

- **Forward a port from an ssh host…** — pick a listening TCP port.
  **Another port…** accepts `8080`, `3000:8080` (local:remote), or
  `db.internal:5432` / `5432:db.internal:5432` (through the host).
- **Show forwarded ports** — open, copy, or stop forwards; browse
  listening ports by host; refresh the list or disconnect SSH without
  closing your Tern session.
- **Stop forwarding a port…** / **Open a forwarded port in the browser…** /
  **Disconnect an ssh host from Ports…**

Opening a port follows Tern's `link_target` (`Browser` or `Tern`).

The **Ports** widget (palette › **Edit widgets…**) summarizes forwards;
click opens the panel, hover offers Open / Copy / Stop by host. The same summary appears
in the **Plugin segments** widget.

Local port matches remote; ports below 1024 get 10000 added (80 → 10080).
If the local port is taken, the next free one is used.

## iPhone and iPad

iOS can't run ssh, so nothing is forwarded on the phone. Install Ports on
the host (`tern remote serve`), then on the phone open **New Listening
ports block** (or **Show listening ports** if Ports is also in the phone's
plugins folder) while that host's session is shown. **Open** loads
`http://localhost:<port>` in a Tern browser block on the host. Use Tern
(not Safari) for links; only HTTP works this way.

## Behavior

- **macOS/Linux:** one OpenSSH control master per host; forwards via
  `ssh -O forward` / `cancel`. **Windows:** one `ssh -N -L` per forward
  (no multiplexing); keys/agent required.
- Duplicate host names that resolve to the same machine share one
  connection.
- With Ports also installed on the remote, the listener list travels over
  the existing Tern session. Otherwise Ports tries SSH without prompting.
  Actual desktop forwards always use OpenSSH, so TCP clients such as `curl`
  and database tools can use them too.
- Checks every 10 s; remotes with forwards are scanned every 30 s. A
  remote port with nothing listening for 5 minutes is stopped (not for
  through-host targets like `db.internal:5432`).
- Connections use `BatchMode=yes`. Password / host-key prompts use
  **Connect in a terminal**. Hosts with forwards reconnect automatically
  (backoff 10 s → 5 min) until a prompt is needed.

## Versions

Version is in `plugin.toml` and shown in the panel. Install follows the
default branch tip; pin a release by cloning its tag:

```sh
git clone --branch v0.1.0 --depth 1 https://github.com/f81/tern-remote-ports
tern plugin install ./tern-remote-ports
```

Update with `tern plugin install github.com/f81/tern-remote-ports --force`,
or `git pull` in a linked checkout.

## Requirements

- Tern 1.0.8 or later. For desktop forwarding, OpenSSH 7.7+ (for `ssh://`
  and `-O forward`).
- Local: `ss` or `lsof` on Linux; `lsof` on macOS; built-in
  `netstat`/`tasklist`/`taskkill` on Windows.
- Remote (to list ports): `ss`, `lsof`, or `netstat` on Unix; nothing
  extra on Windows.
