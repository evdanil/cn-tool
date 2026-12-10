# Configuration

[Documentation](README.md) · [Project README](../README.md)

`cn-tool` reads ini-style configuration from these files, in this order (a later file overrides an
earlier one):

1. `.cn` in the root of a zip or a clone, next to `main.py` (a pip install has none)
2. `~/.cn` (`%USERPROFILE%\.cn` on Windows), the file `cn init` creates
3. a file passed with `-c`

Save `.cn` as UTF-8; a byte-order mark is fine. A file in another encoding (a Windows ANSI code page
with an accented letter in it) is not read: `cn` logs the parse error and runs on its defaults.
Paths may start with `~`, and on Windows may be drive paths such as `D:\configs`. The log, the
report, the cache, the GPG file and the Ping Monitor's history default to `~/cn.log`,
`~/report.xlsx`, `~/.cn-cache`, `~/cn-tool.gpg` and `~/.cn-ping-history.db`, in your home directory
on every system; the keys below move them.

Example:

```ini
[api]
# the WAPI base URL of your grid, with the WAPI version; the trailing slash is optional
endpoint = https://gm.example.com/wapi/v2.12/
verify_ssl = true
timeout = 10
# Default network view for Infoblox lookups. Use --view or --all-views to override it.
# network_view = prod

[logging]
logfile = ~/cn.log
level = INFO

[report]
filename = ~/report.xlsx
auto_save = true

[config_repo]
directory = /opt/data/configs
excluded_dirs = old,history
history_dir = history

[cache]
enabled = true
directory = ~/.cn-cache

[theme]
theme = default
```

Optional sections (all keys may be omitted):

```ini
[ssh]
config_file = ~/.ssh/config
# device_name_filter = (sw|rtr|core)\d+   ; only query hosts whose reverse-DNS name matches

[site]
# code_pattern = ^[A-Za-z0-9]{3}(?:-[A-Za-z0-9]{1,4})?$   ; shape of a site code (default: any 2-64 char token)
# ea_name = Site                                          ; Infoblox extensible attribute that holds the site code (default: none)
# comment_pattern = ^[^;]+;\s*{site}\s*(;|$)              ; where the site appears in Infoblox subnet comments
# hostname_pattern = \b{country}{site_compact}[-_\w]*\b    ; how a site's device names look in configs

[ping]
# The Ping Monitor's history (cn monitor, menu m): one SQLite file per machine
# history_file = ~/.cn-ping-history.db
# Days a recorded round is kept; a run removes older rounds when it starts. A list of IPs that never
# replied (cn monitor --available) rests on the rounds kept, so cover the period you want to judge
# history_days = 180
# The most hosts Ping and the Ping Monitor ping, and TCP-probe, at the same time: 1 to 1024
# parallel_probes = 100

[webui]
# The optional Start box of the browser interface's Subnets page; off unless set to true
# omnibox = false
# Seed Add Infoblox names when starting a Monitor in the browser
# monitor_names = false
```

`[webui] omnibox = true` shows the browser interface's optional [Start box](webui.md#the-start-box-optional): one box
that offers the tools which fit what you type and opens the one you choose with the text filled in. It is off by
default, and nothing else reads it.

The browser's **Add Infoblox names** uses `[api] network_view` for its **Default** choice when configured, or
Infoblox's default view when the setting is empty. Choose **All network views** to search across the grid.
The IP, Subnets, FQDN and Site tools search every view when the setting is empty. The browser's Monitor start form
and `cn monitor --names` reuse the saved run's view when one is available, ahead of the configured default.

`[webui] monitor_names = true` starts a browser tab with **Add Infoblox names** ticked for a new Monitor. It is off by
default. The lookup starts after the first complete round while the Monitor page is open. See
[Monitor](webui.md#monitor).

`[ping] parallel_probes` sets how many hosts `cn ping`, `cn monitor`, the menu's Bulk PING and Ping Monitor and the
browser's Ping and Monitor probe at once (100 by default, as before it existed). A value that is not a whole number from
1 to 1024 is not used: a run says `cn: ping: [ping] parallel_probes must be a whole number from 1 to 1024; using 100`
(`cn: monitor:` for the Monitor) on stderr and in the log, `cn doctor` shows a `Ping probes` error and exits 2, and the
browser's Settings page refuses to save it. The number is an upper bound. On Linux and macOS each ping keeps a file open
and each TCP probe another, and the system limits the files a process may open (often 1,024 on Linux and 256 on macOS
for a new shell, under a higher hard limit). A run raises its own limit as far as it needs and the hard limit allows;
when that is still not enough it probes as many as fit and says so once when it starts, on stderr and in the log (in
the browser, only in the log file); the default, 100, is never lowered. Windows has no such limit. A high value can also
meet the system's process or thread limits: a ping that cannot start is that host's `ERROR`, and a TCP probe that gets
no thread is an `error` cell. A Monitor run reads the setting when it starts, so a
change applies to its next run.

From 0.10.0 the Ping Monitor history keeps 180 days of rounds unless `history_days` says otherwise (it kept
30, and a configuration that sets a value keeps it). A run deletes older rounds, and they do not come back, so a long watch
for [never-seen IPs](ping-monitor.md#never-seen-ips-show-available) needs a `history_days` that covers it.

Site codes and device naming differ between organisations, so by default cn-tool accepts
any short token as a site code, matches it as a whole word anywhere in a subnet comment,
looks for devices whose names start with it, and queries every host you give it.

With `ea_name` set, a site code is looked up in that extensible attribute first (IPv4 and IPv6
networks), and subnet comments are searched only when no subnet carries it; the menu and
`cn site` then say so (`No subnet has the extensible attribute Site = DNS; matched DNS in subnet
comments instead.`). If the attribute query fails there is no fallback, so a wrong name is an
error that points to `cn doctor`. An attribute defined for IPv4 objects only gives the warning
`IPv6 subnets not searched: <reason>`. Keyword search (`-k`) never uses the attribute.

## Reports and setup

Reports are written to `~/report.xlsx` by default. `[report] auto_save` controls automatic
saving in the menu and browser interface. Command-line runs save only with `--report`
or `-r FILE`; see [Output and exit status](cli.md#exit-status).

The Application Setup menu (`s`) edits the configuration file setting by setting and keeps
its comments: only the line of the setting you change is rewritten. It edits the file given
with `cn -c FILE`, otherwise `~/.cn` (`%USERPROFILE%\.cn` on Windows); with `-c FILE` the
screens name the file. When the file does not exist, the first save creates it: the commented
`cn init` template, or a short file with only your setting when an earlier file is read first.

- The menu first lists the common settings by plugin, as before. A setting that is switched
  on or off changes as soon as you select it; any other asks for the new value.
- **`a`, All settings** lists every setting the terminal uses, by section, with its value and
  where the value comes from: `this file`, `earlier file` or `default`. Type a section's
  number, or part of a setting's name to find it (`probes`; a `/` first makes a number a search, `/1024`).
- At a setting's prompt, Enter keeps the value, `-` removes the setting from this file (so the
  earlier file or the default applies again) and `""` sets it to empty where an empty value
  means something. Any other answer is checked as the browser's Settings page checks it. A
  setting that is switched on or off is typed here: `t` or `f`.
- A setting from the first list is used at once, except where the menu says a restart is
  needed. Any other setting is saved, and `cn` uses it from its next start.
- Passwords are never shown or asked for here; the SMTP password in `[email]` is not listed,
  and its line in the file is kept as it is.
- The browser's [Settings](webui.md#settings) page offers `[webui] omnibox` and `[webui] monitor_names`.

Report and GPG settings accept file targets when their parent directory is accessible.
The status block uses configuration-only checks; `cn doctor` adds live Infoblox checks.
A configured network view is validated by a lookup after login, rather than when saved.

Configure credential sources as described in [Credentials](credentials.md).
The `[api]` and `[auth]` sections contain account names or environment-variable names,
not an Infoblox password. Optional SMTP authentication has separate settings in
[Email](integrations.md#email).
