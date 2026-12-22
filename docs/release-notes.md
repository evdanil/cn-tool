# Release highlights and upgrade notes

[Documentation](README.md) · [Project README](../README.md)

## Documentation at release time

Before publishing a new version, review the README's **Browser interface**
paragraph, this guide's release list, the documentation index's version scope and
the WebUI guide's version table and current-source sections. Mark only the
features included in that release as released; keep the 0.8.4 behavior available
as historical guidance. Review credential, draft and report behavior as well as
the list of tools. An implementation merge alone does not change package availability.

README links to `main` intentionally follow current source. A release-specific
reference must use a tag containing those documents. Do not point the new guides
at an older tag that contains only the original README. Validate local staged
files and fragments before publishing, and check their public URLs after publication.

## 0.18.2

**Quit no longer shows a misleading startup error.** The Windows shortcut could say
“The web interface could not start” after the browser showed “cn-tool has quit”.
A browser disconnect during shutdown now closes quietly. Genuine startup failures still show an error.

Quit the WebUI before upgrading. For a Windows installation made with pip, use the same Python
interpreter you used to install cn-tool and run `py -m pip install --upgrade "cn-tool[webui]"`.
For pipx, run `pipx upgrade cn-tool`. Reopen the existing shortcut or run `cn-web`.
Your configuration and Monitor history carry over.

## 0.18.1

**The WebUI opens faster when the browser is slow to connect.** Previously, the page could stay
on “Attaching…” with the form disabled until a WebSocket connection timed out. The browser now
connects to the local application over HTTP first. You can start a lookup while it switches to
WebSocket in the background.

To upgrade, select **Quit application**, run `pipx upgrade cn-tool`, then reopen `cn-web`.
Your configuration and Monitor history carry over.

## 0.18.0

**Subnets now warns about partial Infoblox results.** If you request a /22 and Infoblox returns only
one /23, the results identify the uncovered /23. Check the submitted prefix or look up a known IP
in that range. An uncovered range may still contain registered networks.

For automatic checks, set `subnet_discovery_requests = 4` under `[api]` in Settings or `.cn`.
Subnets and `cn subnet` use up to eight extra Infoblox requests per lookup, depending on your limit.
They check uncovered prefixes and sample progressively smaller halves without contacting hosts.
The default of zero keeps discovery off. See [Infoblox lookups](infoblox.md).

On desktop, Ping uses the space below the port help for the Run controls when there is no validation error.
This keeps results closer to the form after you paste a long target list.

To upgrade, quit the WebUI and run `pipx upgrade cn-tool`. Existing configurations need no changes.

## 0.17.3

**Delete saved targets in Monitor History.** Use **Delete target** on one row or **Select targets** to mark several.
One confirmation shows the selected count before removing the targets and all their runs and rounds.
Open **View runs** to select runs within a target. **Select runs** is also available while **Group by day** is on.
See [Monitor History](webui.md#monitor-history).

To upgrade an existing pipx installation, select **Quit** in the browser and run `pipx upgrade cn-tool`.
Your existing configuration and Monitor history carry over.

## 0.17.2

**Delete selected runs and rounds in Monitor History.** Choose **Select runs** from a saved target's run list or
**Select rounds** inside a run. You can select up to 100 items across pages of the list. Before deleting, a
confirmation shows the count. Deleting rounds keeps the run and preserves recorded names and network views for
the remaining rounds. Active runs and their rounds are protected. See [Monitor History](webui.md#monitor-history).

To upgrade an existing pipx installation, select **Quit** in the browser and run `pipx upgrade cn-tool`.
Your existing configuration and Monitor history carry over.

## 0.17.1

**Add Infoblox names before running Ping.** Tick the box in the Ping form, then select **Run Ping**.
When the scan finishes, the browser looks up names and descriptions for its addresses. You can also
tick the box above an existing results table. See [Ping in the browser](webui.md#ping).

To upgrade an existing pipx installation, select **Quit** in the browser and run `pipx upgrade cn-tool`.
The upgrade uses your existing configuration and Monitor history.

## 0.17.0

Choose which Infoblox network view to search for names on Ping and Monitor. A Monitor can look up names at the
start in the browser or from the command line, and History remembers which view applied to each round.

### Browser interface

**Choose the network view for Infoblox names.** Ping and Monitor now use a single default view when there is
no saved choice. It comes from `[api] network_view` or, when that setting is empty, from Infoblox's default.
Choose **All network views** to search across the grid. **List views** loads the choices. See
[Ping](webui.md#ping).

**History remembers each run's view.** A Monitor saves the network view with its recorded names. **Look up current
names** starts with the view that applied to the round you opened. For an older round with no saved view, choose one.
cn-tool 0.16.0 can still read and write the history and its extra file. 0.17.0 clears leftover view rows
the next time it cleans up runs deleted by an older version. See
[Infoblox names on a saved round](webui.md#infoblox-names-on-a-saved-round).

**Add Infoblox names when a Monitor starts.** Tick the box and choose the network view in **Start a monitor**.
The browser looks up names once after the first round while the page is open. For matching saved targets, the
picker starts with the latest saved choice. Set `[webui] monitor_names = true` to start with the box ticked.
See [Monitor](webui.md#monitor).

**Rounds in the Monitor's saved targets.** The list of saved targets on the Monitor's **History** tab gains
**Rounds**, between **Hosts** and **Last ping (UTC)**: how many rounds the history keeps for the target, all its runs
together, the number `cn monitor --list` shows. Like **Answered**, **Quiet** and **Unseen**, it counts the rounds kept
(`[ping] history_days`), it sorts as a number and the filter looks at it, and the line above the table says what it
means. A target with no round kept shows `0`. The browser reads this count in the same pass as the other counts.
See [The list of saved targets](webui.md#the-list-of-saved-targets).

### Command line

**`cn monitor --names`.** Look up Infoblox names once before the first round and include them in the final output.
The lookup records names with the run for History. Use `--view` or `--all-views` to override a saved or default view. See
[Infoblox names from the command line](ping-monitor.md#infoblox-names-from-the-command-line).

### Fixes

- **Add Infoblox names on a subnet that is not a network in Infoblox.** On the Ping page and the live Monitor,
  **Add Infoblox names** showed `no record` for every address of a target subnet that Infoblox does not have as a
  network, such as a /25 inside a /23 network, including the addresses Infoblox has names for. cn-tool now asks
  Infoblox which network holds the subnet's addresses, reads that network and takes the subnet's addresses from it.
  A target that spans several networks (a /22 holding four /24 networks) is read network by network, and the
  addresses are asked one by one when no network in Infoblox holds them or when that takes fewer requests. Reading a
  subnet by network takes one request more than before, to find its network; cn-tool remembers the network until it
  quits or the settings are reloaded, so a Monitor does not ask again. Rounds that a Monitor recorded with 0.16.0 keep
  the names it recorded; **Look up current names** on the Monitor's **History** tab shows the names Infoblox has.
  See [Ping](webui.md#ping) in the web interface guide.
- **Infoblox names on a saved round.** Keep the **Add Infoblox names** checkbox selected when a background
  refresh coincides with a click, so the round's names appear.

## 0.16.0

The Monitor's History in the browser says more about what you monitor: each saved target's description from Infoblox,
when it was last pinged and how many of its hosts answered, and the Infoblox names of a saved round, as its run recorded
them or as Infoblox has them now. Two fixes in the browser interface: switching tools, and Clear results. The command
line and the menu are unchanged.

One new file, `<history file>-extra` beside the Monitor's history (`~/.cn-ping-history.db-extra` by default), made the
first time the browser interface saves something in it. The history file itself is not changed, so `cn monitor`,
earlier versions of cn-tool and cn-mon open it as before, and cn-mon needs no update. No configuration change or
migration is needed, and no dependency changed.

### Browser interface

**Descriptions, last ping and counts in the Monitor's saved targets.** The list of saved targets on the Monitor's
**History** tab gains **Description**, **Last ping (UTC)**, **Answered**, **Quiet** and **Unseen**. **Get
descriptions**, above the list, asks Infoblox for the description of each saved target's subnets and keeps it in a file
beside the history file; it may ask you to sign in, and a target with a subnet that could not be read keeps the
description it had. Answered counts the hosts that replied in the target's newest round, Quiet those that replied only
in an earlier round kept, and Unseen those that were probed but never replied in the rounds kept; a dash means not
known. Every column sorts, and the filter finds a target by its description. The counts are read from the history and
nothing new is stored for them. The history file itself is never changed: descriptions are in `<history file>-extra`
(`~/.cn-ping-history.db-extra` by default), made the first time something is saved in it, so `cn monitor`, earlier
versions, cn-mon and other programs that read the history open it as before. Move or copy the two files together.
`cn monitor` on the command line is unchanged.
See [The list of saved targets](webui.md#the-list-of-saved-targets).

**Infoblox names on a saved round.** **View rounds** on the Monitor's **History** tab gains **Add Infoblox names**.
Ticked, a round's table shows **Infoblox name** and **Description** as its run recorded them: a monitor whose names
were looked up with **Add Infoblox names** now records them with its rounds, only when they change, in the same
`-extra` file beside the history. **Look up current names** asks Infoblox for the names it has today, without writing
them, and **Show recorded names** goes back; a lookup that adds nothing says why and leaves the recorded names on
screen. Runs recorded before this version, by `cn monitor`, or without names show a dash. The history file is still
not changed.
See [Infoblox names on a saved round](webui.md#infoblox-names-on-a-saved-round).

### Fixes

- **Switching tools.** A second click on a tool's link in the navigation, or a second press of its `g` key, at the
  moment the tool appeared could hide the tool for about ten seconds and put its view (a table's filter, sort and
  page) back to the tool's defaults; another click did not bring it back. The tool now stays shown, with its view.
- **Clear results.** On a busy computer, **Clear results** (Subnets, IP and Ping) pressed just after a result appeared,
  before its table was drawn, could still answer "Not cleared: the results changed." although nothing had changed; a
  second click worked. It now clears the result the outcome line shows. A screen reader also heard a refused click's
  "Not cleared" again with the next result, and while the focus stayed on the outcome's buttons that result was not
  announced. The refusal is now said once, and the next result is announced as usual.

### Guides

The WebUI guide said that after any **Add Infoblox names** lookup that added nothing, the next Ping result or Monitor
run waits for you to select the button. Only a lookup that never reached Infoblox (an error before it began, **Stop**,
a cancelled sign-in) does that; one where addresses only failed one by one is tried again with the next result or run.
The guide now says so.

## 0.15.1

Three fixes in the browser interface. The command line and the menu are unchanged. No configuration change or
migration is needed, and no dependency changed.

### Fixes

- **Settings.** A second click on **Save changes** that a busy server took only after the first click's save had
  ended found nothing to save, and hid **Use the new settings now** and **Quit now** while the page still said to
  choose **Use the new settings now**. A click that finds nothing to save now leaves the last save's line and buttons
  as they are.
- **Monitor.** When a run ends, the page puts the form above the round, and the **Map** / **Table** switch moves down
  the page with the round: a click on the switch at that moment could land on the form and be lost. The switch is now
  off for that moment: a press on it changes nothing, and the focus stays where it is. **Show in table** in a host's
  details on the Map and **Show on map** in the **Changes** list still change the view. The page shows the end of the
  run half a second later than before.
- **Clear results** (Subnets, IP and Ping), pressed at the moment the page was replacing the result with a newer one
  that another tab of the session had run, could clear the newer result, which the page had not shown yet. It now
  clears nothing and says "Not cleared: the results changed.", as it does when another tab ran the tool before the
  press.

## 0.15.0

The browser interface gets a command palette (Ctrl+K), recent and pinned target sets, port chips, row actions and Copy,
an export of several networks at once, what changed since the last Ping run, Infoblox names beside a Ping result and a
Monitor, the Monitor's history by day, an optional Start box and Check setup. The IP and Subnet results show Infoblox comments everywhere (the menu, the command line, the report and the
browser), which changes what `ip` and `subnet` send and adds a cause of exit status 3: see the upgrade notes under
[Infoblox comments](#infoblox-comments-in-the-ip-and-subnet-results). The menu's Application Setup offers every setting the
terminal uses and keeps the comments of your configuration file: see
[Application Setup in the menu](#application-setup-in-the-menu). Apart from those comments and Application Setup, the
command line and the menu are unchanged.

One new setting, `[webui] omnibox` (off by default), and one new file, `.cn-web-state.json` in your home folder, written
only when you pin or unpin a set of targets. No migration is needed, and no dependency changed.

### Browser interface

**Command palette.** **Ctrl+K** (**Cmd+K** on a Mac) opens a box with a list of what you can do from where you are, in a
text box too: start the page's form, stop the page's own job (a Monitor asks first), copy or download a table by its
name, open another page, put a pinned or recent target set in the box, open the Report menu or Help. Type a few letters,
choose with the arrow keys and press Enter; Escape closes it and you are back where you were. Every command is also a
button on the page, and one whose button is off is listed with the reason. A set only fills the box: nothing runs.

**Recent and pinned target sets.** Every Targets box (Subnets, IP, Ping and the Monitor) has a **Recent and pinned**
button under it. It opens a short list of the last ten sets of targets the tool was run with in this session, newest
first ("12 targets · 10:34 UTC · 10.20.30.0/24, …"), and the sets you pinned. Choosing one puts its text in the box,
as you typed it, and the line under the box reads it as usual; nothing runs. If the box holds other text you are
asked before it is replaced. **Pin what the box holds** keeps the text under a name you give it (up to twenty per tool,
16 KiB a set, 192 KiB for all pinned sets together; when that is full, unpin a set first); **Unpin** removes it. Recent
sets go when cn-tool quits; pinned sets are kept in `.cn-web-state.json` in your home folder, which survives a
restart; the file is saved to disk before it replaces the old one. A text with a link that carries a user name or a
password, or a `user:password@host` target, is not pinned. If the file cannot be read, the panel names its full path.

**Port chips.** Under **TCP ports** on Ping and Monitor, the chips 22 SSH, 23 Telnet, 80 HTTP, 443 HTTPS and 3389 RDP add a
port to the box and take it out again. A chip is pressed while its port is in the box, so typing in the box moves the chips
too; the box stays what is sent, the limit of five ports holds (the chips you have not pressed switch off, and a line says
why) and a draft, a reload and Run again keep the box as before. The command line and the menu are unchanged.

**Row actions and Copy.** Every address, subnet and name in a result table has an **Actions** button: **Ping**, **Monitor**,
**Look up in IP**, **Look up in Subnets**, **Search configurations** and **Copy**. Each action opens the other tool with that value
in its box and starts nothing. Each column heading has **Copy column** (one value per line, or comma separated). The Monitor map's
popup gains **Look up**. On the Ping results table, a selected group names the buttons after it ("Monitor the 30 that did not answer").

**Several networks at once.** On the Subnets summary, **Download all** and **Copy all** give one table with the detail rows of every network,
with a **Subnet** column and the network view; tick networks (the checkboxes work from the keyboard and are announced) for **Download
selected** and **Copy selected**. Download takes up to 250,000 rows and Copy up to 100,000.

**Ping says what changed since the last run.** When you run Ping again with the same targets and TCP ports in the same
session, the result says which hosts changed: "Since the last run (10:20 UTC): 3 now answer, 2 no longer answer." Two more
buttons above the table, **Now answering** and **No longer answering**, narrow it to those hosts, and **Ping these** and
**Monitor these** then send only them ("Monitor the 2 that no longer answer"). A host answers when it replies to ICMP or when a
TCP port is open or closed; a probe that failed is not counted as a change. A run that was stopped or did not probe every host is not compared, **Clear results**
forgets the earlier runs, and nothing is kept after cn-tool quits. No response times are shown.

**Add Infoblox names on Ping and Monitor.** A checkbox above the Ping results and beside the Monitor's Map / Table switch,
**Add Infoblox names**, asks Infoblox for the name and the
description of each address of the result and adds the columns **Infoblox name** and **Description** to the table, to its CSV and
to its copy; on the Monitor the Map's popup gains the same two lines, and the Table's filter and sort cover both columns. It is off every time the page loads and is never stored: nothing is sent to Infoblox until you tick it, and it may
ask you to sign in. The lookup is a job of its own, with **Stop** beside the box and in the header; other lookups wait while it
runs (two minutes at most) and a Monitor keeps running. A whole subnet is asked as one list, and cn-tool keeps the names until it
quits, so the same addresses cost no second request; **Refresh names** asks again. `no record`, `unused` and `no name` say what
Infoblox has when there is no name. A Monitor that you start with the box ticked is looked up once, at its first complete
round, and never again for a round: later rounds read what cn-tool already knows and send nothing to Infoblox. A Monitor whose box
was never ticked looks and behaves as before. The names are not written to the report workbook or the ping history, the Ping
result, the Monitor's rounds and their outcomes never change because of Infoblox, and `cn ping` and `cn monitor` are unchanged.
See [Ping](webui.md#ping) and [Monitor](webui.md#monitor) in the web interface guide.

**Monitor history by day.** A Monitor started from cron for one round every few minutes leaves hundreds of
runs a day under one saved target. The list of a target's runs on the Monitor's **History** tab now has **Group by
day**, ticked for you above 100 runs: one row a day with its runs, the hosts up, the runs with hosts down and the runs
with a change; **From** and **To** dates; **With a change** and **With hosts down**; and **All (up to 1,024)** rows per
page. **View day** shows every host over the day as a strip of characters (`!` up, `.` down, `~` both, `-` no round),
or the day's single runs with what each saw and **View rounds**. **All days together** reads the whole date range as
one long run. The history file is unchanged and nothing new is stored. See
[Runs grouped by day](webui.md#runs-grouped-by-day) in the web interface guide.

**An optional Start box in the browser, off by default.** The Subnets page can show one box above its form for
whatever you have: addresses, subnets, ranges, host names, a site code or search text. It reads the text and offers the
tools that fit, each with a count ("Ping 9 addresses", "Look up 3 subnets in Subnets", "Search configurations for
SYD01", "Check site SYD01"). Choosing one opens that tool with the text filled in and the focus on its own button;
nothing runs until you select that button. Ctrl+Enter chooses the first offer, and Enter stays a new line.

It is off unless you turn it on, and with it off the page is exactly as in 0.14.1. To turn it on: **Settings**, **Show
all settings**, **Web interface**, set `omnibox` to `true`, **Save changes**, then **Use the new settings now**; or put
`omnibox = true` under `[webui]` in your configuration file. See
[The Start box](webui.md#the-start-box-optional) in the web interface guide. No migration is needed: a configuration
file without the setting keeps the box off.

**Check setup in the browser.** Settings has a **Check setup** section that runs the checks of `cn doctor` in the
running window and lists each one with its status and detail; an error or a warning opens its section of Settings. The
**Connect cn-tool to Infoblox** card lists the checks that fail, with links into Settings. It asks for no login, shows
no password, waits while a lookup runs and runs beside a Monitor. `cn doctor`'s output and exit status are unchanged.

### Infoblox comments in the IP and Subnet results

In the menu, on the command line, in the report
and in the browser:

- `ip` ends every row with `Comment` (the comments of the fixed address, host record and DNS
  records at the address, joined by `; `) and `Subnet description` (the comment of its network).
  JSON keys: `comment` and `subnet_description`.
- `subnet` ends the `DHCP range`, `fixed addresses` and `IP addresses` detail tables with
  `comment`. A used address shows the comments of the fixed address, host record, A or AAAA record and
  PTR record at it, each text once, for every row of the subnet.
- The report: "IP Data" gets the two columns last; "Subnet Data Detail" gets `Comment` and
  `DHCP Scope Comment` after `Notes`. Earlier rows of a workbook keep their own header row.
- The browser's IP table and a network's detail tables show the same columns, and so do
  **Copy table** and **Download table (CSV)**; a comment column with no text in any row is not drawn.

Upgrade notes:

- **Keys and positions.** Scripts that read `ip` or `subnet` JSON by key are unaffected (keys were
  added, none changed); scripts that read rows by column position should check the new last columns.
  In "Subnet Data Detail" the `Inherited Fields` and AD columns move two columns to the right, and in
  "IP Data" a column added by a plugin now follows `Subnet description`.
- **Plugins.** The `process_data` payload of `ip` gains an `objects` section (the references of the
  objects at the address) when the grid names any.
- **Requests.** `subnet` sends the same five lookups for each subnet (its used-address lookup now
  also asks for `objects`), then reads the host, A/AAAA and PTR comments of the used addresses in
  batches of 100: 3 more requests for a /24 with 250 used addresses, up to 100 more for a subnet at
  the 10,000 row paging limit. A failed comment read keeps the rows, adds an `IP address comments: …`
  warning and makes `subnet` exit 3; it does not make the `--available` list incomplete. `ip` now asks each address for its
  `objects` too, reads the comments in one batch request per 100 objects (a POST to the WAPI `request`
  object that holds only reads) and sends one request per subnet. This is a deliberate change to what an
  IPv4-only `ip` run sends. If the grid refuses the batch (an account that may not POST), cn-tool falls
  back to one read per object and does not try a batch again while it runs.
- **Fewer requests on WAPI v2.13.1 and newer.** When `[api] endpoint` names WAPI v2.13.1 or a newer version,
  `ip` and `subnet` also ask each IPv4 address for its own comment, and an address used by exactly one object
  (one fixed address, one host record, one DNS record) takes its comment from that answer instead of a separate
  read. The output is the same; a /24 whose used addresses each have one object needs no comment request at all.
  An endpoint at v2.12 or older sends what it sent before, and IPv6 addresses are read as before.
- **A new cause of exit status 3.** A comment or subnet-description read that fails (a timeout, a
  server error) keeps the row, adds a `warnings` row for the address and makes `ip` exit 3, as a failed
  PTR lookup does. A script that treats 3 as "incomplete" needs no change; one that treats it as fatal
  may now stop on a result whose addresses were all found.
- **No permission is not an error.** If the account may not read the comments of an object type (the
  grid answers 401 or 403), those cells stay empty, the exit status does not change, and one `warnings`
  row whose `object` is `comments` says which types.

See [Infoblox lookups](infoblox.md#comments).

### Application Setup in the menu

Application Setup (menu `s`) offered 30 of the 92 settings of the browser's Settings page, and each save rewrote
`~/.cn` without its comments. Now:

- The list of plugins ends with **`a`. All settings (89, by section)**. It lists every setting the terminal uses, by
  section and in the order of the `cn init` template, with each setting's value and where it comes from (`this file`,
  `earlier file` or `default`). Type a section's number, or part of a setting's name to find it: `probes` finds
  `[ping] parallel_probes` (a `/` first makes a number a search). A search shows 20 settings and says how many more
  match.
- A setting shows its help, the template's example, what it is now and what it would be without this file. Enter
  keeps the value, `-` removes the setting from this file, `""` sets it to empty where empty means something, and
  anything else is checked by the rules of the browser's Settings page: whole numbers (`[ping] parallel_probes` from 1
  to 1024), an `http://` or `https://` endpoint, valid regular expressions, variable names in `[auth]`. An on/off
  setting is typed there: `t` or `f`.
- Three settings of the page are not offered: `[webui] omnibox`, which only the browser interface reads, and two
  `[ssh]` settings that nothing in cn-tool reads.
- Every save, from the first list too, rewrites only the line that changes. Your comments, the order of the file, a
  byte-order mark, Windows line ends and settings cn-tool does not know stay as they are. A file that changed on disk
  while you typed is not overwritten: it is read again and you enter the value once more.
- A setting of the first list is used at once, as before (or says that a restart is needed). A setting that is only
  in **All settings** is saved, and `cn` uses it from its next start; two are also used at once, `[ad] uri` and
  `[ping] parallel_probes`.
- Passwords are never shown, asked for or written: the SMTP password is not listed and its line is kept, and an
  `[auth]` value that is neither the default name nor a variable that exists is shown as "a value that is not shown"
  on the screen and written as `***` in the log.

Upgrade notes (what a menu user sees that 0.14.1 did not show; the first list's prompts and messages are otherwise
unchanged):

- **The plugin list has one more line**, `a. All settings (89, by section)`, and Setup stays open when no plugin has
  settings.
- **The saved file keeps its comments.** A text editor is no longer the only way to keep them, and `cn init --help`
  says so: "Edit ~/.cn in a text editor, or in the menu's Application Setup (s): both keep its comments."
- **With `cn -c FILE`, Setup edits `FILE`**, as the browser's Settings page does; it used to write `~/.cn`, where
  `FILE` could silently override the value. The plugin list and each plugin's screen then start with `Editing FILE`
  (a run without `-c` prints no such line), and a `FILE` that does not exist says "not there yet: the first save
  creates it". A change made this way no longer reaches the runs without `-c`. A read-only `FILE` is refused ("The
  file is read-only") and nothing else is written: Setup does not fall back to `~/.cn`.
- **The first save creates the `cn init` template** when no configuration file exists (mode `0600`), where Setup used
  to write a file with only your setting. Eight of the template's values are not the built-in defaults. One acts at
  once: `[cache] version = 6` (built-in 2) discards the configuration cache, which is indexed again at the next
  start. The others act only when the feature is switched on: `[config_repo] vendors`, `regions` (empty, built-in
  `ap,eu,am`) and `excluded_dirs`; the placeholders `[ad] uri`, `user` and `search_base`; and `[email] to`. It is the
  file `cn init` writes. When an earlier file is read first (the `.cn` of a checkout, or `~/.cn` under `-c FILE`),
  the new file holds a two-line comment and your setting only.
- **Four values are now refused** in the first list, with the reason: an `[api] endpoint` that is not an `http://`
  or `https://` URL, a negative number, an existing folder given for `[report] filename` or `[gpg] credentials`, and
  a control character in any text. None of them ever worked. `API_URL` is still accepted for the endpoint: it
  switches Infoblox off, as before.
- **A save that fails is said.** "Could not write the file: …. Nothing was saved." or, for a file that does not parse
  or is not UTF-8, "Nothing was saved: …", and the setting in use stays; before, Setup said "Setting updated and
  applied." after a failed write and stopped with an error on a file it could not parse.
- **The log.** The lines `CONFIG_WRITER: Attempting to set …` and `CONFIG_WRITER: Successfully saved configuration.`
  and the error line `CONFIG_WRITER: Failed to write to config file …` are unchanged; the debug line
  `CONFIG_WRITER: Creating new section […]` is no longer written. A removed setting is logged as `= removed`.

See [Configuration](configuration.md#reports-and-setup).

### What changes for a Linux or macOS run

The command line and the menu change in these ways only. Each was made on purpose and is described above; in
everything else a run that worked in 0.14.1 sends the same requests and prints the same prompts, messages, exit codes,
report sheets, hook payloads and log lines.

Infoblox comments, in `ip` and `subnet` (the command line and the menu):

1. **Output.** Every `ip` row ends with `Comment` and `Subnet description` (JSON keys `comment` and
   `subnet_description`), and the `DHCP range`, `fixed addresses` and `IP addresses` detail tables of `subnet` end
   with `comment`.
2. **Report sheets.** "IP Data" gets the two columns last, and a column added by a plugin follows them; "Subnet Data
   Detail" gets `Comment` and `DHCP Scope Comment` after `Notes`, which moves `Inherited Fields` and the AD columns
   two columns to the right.
3. **Requests.** `ip` asks each address for its `objects`, reads the comments in one batch request per 100 objects
   (a POST to the WAPI `request` object that holds only reads; one read per object when the grid refuses the batch)
   and sends one request per subnet. The used-address lookup of `subnet` asks for `objects` too, and the host, A/AAAA
   and PTR comments of the used addresses are read in batches of 100. On WAPI v2.13.1 or newer both also ask each IPv4
   address for its own comment.
4. **Exit status and warnings.** A comment or subnet-description read that fails adds a `warnings` row and makes `ip`
   or `subnet` exit 3; comments the account may not read (401 or 403) add one `warnings` row and leave the exit
   status as it was.
5. **Hook payloads.** The `process_data` payload of `ip` gains an `objects` section when the grid names any.

Application Setup (menu `s`), for a person who never opens **All settings**:

1. **The plugin list** has one more line, `a. All settings (89, by section)`, and Setup stays open when no plugin has
   settings.
2. **The saved file.** A save rewrites one line and keeps the comments and the order of the file; the first save,
   when no configuration file exists, creates the `cn init` template, or a two-line comment and your setting when an
   earlier file is read first.
3. **With `cn -c FILE`** Setup writes `FILE`, not `~/.cn`, its screens start with one line, `Editing FILE`, and a
   read-only `FILE` is refused.
4. **Four values are refused** that were written before: an `[api] endpoint` that is not an `http://` or `https://`
   URL (`API_URL` is still accepted), a negative number, an existing folder given for `[report] filename` or
   `[gpg] credentials`, and a control character.
5. **A save that fails is said**: "Could not write the file: …. Nothing was saved." or "Nothing was saved: …", where
   Setup said "Setting updated and applied." or stopped with an error.
6. **The log.** The debug line `CONFIG_WRITER: Creating new section […]` is no longer written.
7. **`cn init --help`.** One sentence changed: "Edit ~/.cn in a text editor, or in the menu's Application Setup (s):
   both keep its comments."

### Fixes

- On Python 3.10, a Subnets, IP or Ping tab whose first connection was slow could lose its draft, or the targets
  handed over by **Ping these**, and leave the Targets box switched off until a reload. The box now gets its text.
- **Edit** on a folded form, pressed at the moment the result arrived, could leave the focus on the result's heading
  instead of in the Targets box. The box now gets it.
- **Clear results** selected the moment a result appeared could answer "Not cleared: the results changed." although
  nothing had changed. It now waits until the result is drawn.
- After **Stop**, the Monitor page said "Stopping… waiting for probes to finish" for as long as the stopped run was
  saving its rounds to the report, which can take a while with a large report, and **Run monitor** stays off until
  that is done. The line now says "Stopping… saving the report" once the probes are over.
- A Monitor page opened by a link into its History (or reloaded there) did not follow the session until the link's
  saved target and run had been read: a run stopped meanwhile left **Run monitor** off and **Stop** on the page. The
  page now follows the session while it reads them.
- A recent or pinned target set chosen just after the Targets box took the focus could do nothing: the lists were
  drawn again at that moment. They are now drawn again only when they change.
- A date set or cleared in History's Group by day just after Refresh history could do nothing: the dates and the day
  table were drawn again at that moment. They now stay as they are, and the tables are read again.
- **Group by day** in History, unticked in the moment History was read again, could tick itself again and go on
  drawing the days and the flat list in turn. The box's change is now taken in as it arrives.
- A new result could replace the table you were in, and take the focus from it, on a busy machine: the page asks the
  browser whether the focus is in the results, and an answer that did not come within a second was read as "no". The
  page now waits for the answer, and the new result waits with it (Subnets, IP and Ping).
- On the Ping page, the focus on **Stop** of the Infoblox names lookup could fall to the page, and not go to the
  results, when the result was cleared in another tab while the machine was busy.
- Enter on a command of the palette, let go after the palette had closed, also acted on the button that had the
  focus before: from the Report button it opened the Report menu over what was chosen (over Help, for example).
- On the Ping page, when a run that followed an earlier result sent its first hosts, the progress bar and the hosts
  so far stood above the earlier result for a moment, longer on a busy machine, and pushed it down the page. They now
  take its place in one step.
- A Targets box that was full refused text typed through an input method or a dead key (digits or Latin letters),
  but the first characters of it, which still fitted, could come back into the box a moment later, and the next Run
  sent them as a target. The box, and what Run sends, now stay the list the box held before.
- On the Monitor page, a box of the form that was being typed into when the run ended lost the focus (the form
  moves above the round then), and what was typed next went nowhere: Targets typed at that moment could stay empty
  and **Run monitor** answered "Enter at least one target." The focus now stays in the box.

### README and guides

The README is a front page now: a short opening, a screenshot of the browser interface (light, and dark where your
theme is dark), a four-line quick start, one command-line example with its output, a short feature list, the
requirements and a table of the guides. On Windows it names the **cn-tool Web** shortcut, and `python -m cn_tool.webui`
and `python -m cn_tool` for a PC whose policy blocks `cn.exe` and `cn-web.exe`. The detail it carried is in the guides and in these release notes, and links to
the sections of earlier READMEs still land.

A new guide, [Install with your own Python](install-own-python.md), covers a Linux or macOS machine where the Python
to use is not the system Python: a Python under `/opt` and a virtual environment in your home folder.

## 0.14.1

The browser tools get **Clear results** and text boxes you can resize. The command line and the menu are unchanged.

**Clear results.** On Subnets, IP, Ping, Configuration Search and Site Demobilization, **Clear results** among the
outcome's buttons removes the result from the page once nothing of it runs: the tables, the summary and the outcome line
go, the form opens with what you typed and takes the focus, and the page says "Results cleared." The report keeps what
was saved and nothing is stopped; a reload or Back finds the page cleared, and a new run shows its result as usual. If
another tab ran the tool since, nothing is cleared and the page says "Not cleared: the results changed." The Monitor
offers it once the run has stopped or has failed before its first round; its history files stay.

**Text boxes you can resize.** On a desktop, the Targets boxes (Subnets, IP, Ping and Monitor) and Configuration
Search's Search terms have a handle to drag them up to 70% of the window and down to three lines; a size you dragged is
kept while you type. Phones and windows under 600 pixels have no handle (Configuration Search's box had one at any width
before). The Monitor's Targets box used to grow without limit while typing; on a desktop it now stops at ten lines like
the others. See [Resizing the text boxes](webui.md#resizing-the-text-boxes) in the web interface guide.

No configuration change or migration is needed, and no dependency changed.

## 0.14.0

A Monitor can now run beside one other tool in the browser, every Targets box reads pasted lists the same way, and the
Monitor says what changed. The command line and the menu are unchanged, except for the new `[ping] parallel_probes`
setting.

**A Monitor runs beside one other tool in the browser.** Start a Subnets, IP or Ping lookup, a configuration search or a
Site Demobilization check while a Monitor runs, and the Monitor's rounds go on; each job stops, saves and ends alone.
Two lookups still do not run together, and a second Monitor does not start. The header shows both jobs, each with a
pill and, on a page that does not own the job, **Stop…**, which asks first. The banner on a page that cannot start a
lookup says "Other lookups wait until it finishes." (a Monitor makes nothing wait). A job that is only waiting to save
its report, because the other job is saving, can be stopped, and then it is not saved. **Delete report…** and **Use the
new settings now** wait until both jobs have ended and say which job is in the way. A Ping beside a Monitor is two
sweeps at once, so up to twice the `ping` processes and TCP probes of either alone; `[ping] parallel_probes` limits
each. See [Reports, Stop and Quit](webui.md#reports-stop-and-quit).

**Every Targets box reads what you paste the same way.** On Subnets, IP, Ping and Monitor, items may be separated by
lines, commas, semicolons or spaces; `10.20.40.0 255.255.255.192` is one network, `192.0.2.10-20` is a range (not on
Subnets), a URL or `host:port` gives its host, and `#` starts a comment. A line under the box says what it holds and
lists what was not understood. The box keeps your text, what is sent is one item per line, and the command line is
unchanged. A Targets box holds what it can send, about 900 KB (roughly 75,000 addresses, one per line): a paste or an edit that
would pass that is refused whole, the box keeps what it had, and a message under it says to split the list, use ranges or
CIDR, or use a file with the command line (before, a paste of about a megabyte was silently lost). **Ping these** and
**Monitor these** write a long run of consecutive addresses as one range, which reads the same, and say so when a list
cannot be written to fit.

**The Monitor lists what changed.** A closed **Changes** box beside the Map and Table buttons shows the hosts that started or
stopped answering in each complete round, newest first, with the time (UTC), the host and its address and the Map's
words for the old and new state; **Show on map** puts the Map's cursor on the host. The last 200 changes are kept, and a
gap is said, not guessed. While the tab is in the background its title counts the hosts that stopped answering
("(3↓) Monitor – cn-tool"). **Notify me about changes** is an opt-in desktop notification, one per changed round, with
counts and no host names, sent only while the page is not visible and focused. See
[Changes and notifications](webui.md#changes-and-notifications).

**Subnets: Show Available as a table.** On a lookup of several networks, **Show Available** shows the unused addresses of
all of them in a table on the page, above the summary (paged, with a filter), as well as the **Download available IPs**
button; before, the table was only inside each network's details.

**A new setting, `[ping] parallel_probes`,** sets how many hosts Ping and the Ping Monitor ping, and TCP-probe, at the same
time: in `cn ping`, `cn monitor`, the menu and the browser. It takes a whole number from 1 to 1024; the default is 100,
the number every earlier version used, so a configuration without it behaves as before. It is an upper bound: on Linux
and macOS every ping keeps a file open and every TCP probe another, and when the system's open-file limit is too low
even after cn has raised its own, fewer run at once and the run says so when it starts (on the command line; in the
browser only in the log file). A value outside 1 to 1024 is reported and 100 is used; `cn doctor` shows it as an error,
and the browser's **Settings** page does not save it. A Monitor run uses the value it started with. A ping that cannot
start because no file or process is left now reads `ERROR` for that host, and a TCP probe that gets no thread reads
`error`, instead of ending the run with an error. The default, 100, is never lowered. See
[Configuration](configuration.md).

**A restored Targets box no longer stays empty on a slow machine.** After **Ping these**, **Monitor these**, a reload or
a return to a tab, the box could be enabled but left empty when the browser's answer took more than five seconds, and
text typed then replaced the kept list. The page now writes the kept text as soon as it can.

No configuration change or migration is needed, and no dependency changed.

## 0.13.0

The web interface is reworked so that every tool reads the same way and the results are on the first screen. The command
line and the menu are unchanged.

- Every tool opens inside one browser page, without a load: the header and the running-job pill stay, and **Back** and
  **Forward** move between tools. After **Look up**, **Run Ping** or **Run monitor** the form folds into one line with
  **Run again** and **Edit**. See [Moving between pages](webui.md#moving-between-pages) and
  [After you run: the form folds](webui.md#after-you-run-the-form-folds).
- The address in the browser names the view (a network's details, how a table is filtered, sorted and paged, a Monitor
  round), a reload opens it again, and **Copy view link** copies it. It never holds targets, search terms or passwords.
- Every table has one **Filter** box over all columns (there is no field to choose, no **Apply filter** and no **Clear
  filter**) and one footer, and **Download table (CSV)** and **Copy table** are on every table. Ping tables start at 25
  rows per page. Configuration matches are grouped by device with the match highlighted and **Copy path**.
- A running Ping shows a progress bar and the hosts probed so far. The Monitor has a line giving the round, the next
  round's countdown and the run's settings in UTC, and its Map has **Previous block with answers** and **Next block with
  answers**.
- Keys: a skip link, `/`, `?`, `g` then a letter, and Ctrl+Enter; **Single-key shortcuts** in **Help** turns the single
  keys off. The pages follow the system's light or dark setting.
- A password that Infoblox refuses keeps the sign-in dialog open, for up to three passwords in one lookup, and the lookup
  then offers **Sign in again**. **Stop** is on the page of the tool that owns the job, **Quit** says what it will do
  before it does it, and the **Report** menu in the header downloads or deletes the accumulated workbook.
- A page with no session, an expired launch link and an unknown address each get one plain card, and a port that is in use
  is named.

No configuration change or migration is needed.

## 0.12.3

In the web interface, Monitor's latest complete round opens as a **Map**: the grid of `cn monitor`,
one character for each address (`!` replied, `R` rejected, `T` TCP only, `x` gone, `U` unreachable,
`E` error, `?` unresolved name, `.` silent; reverse video for a change in the last round). Point at
a character, tap it, or move to it with the arrow keys for the host's details; the times in them
are in UTC. **Table** above the Map switches to the paged table, and the tab remembers the choice.
The Map always shows the whole round: filters and sorting apply to the Table only. Up to 65,536
addresses are drawn; a larger run shows one counter line for each subnet, with **Show this block**.
See [Map and Table](webui.md#map-and-table).

- On Windows, the **cn-tool Web** shortcut has an icon. Run
  `py -m cn_tool.webui --create-shortcut` again to give it to a shortcut you already have.
- Every page of the web interface ends with the cn-tool version in use and the copyright holder,
  and `cn --version` prints the copyright holder on a second line. A script that reads the version
  should read the first line.
- pandas is pinned to 3.1.0 on Python 3.11 and later. On Python 3.10, which pandas 3 does not
  support, cn-tool keeps the pandas 2.x line (2.2.2 or later).
- **Download accumulated report** on the Subnets, IP, Ping and Monitor pages is off until the page
  has its first status, so a click made while the page is still settling is no longer lost.
  **New lookup** puts the cursor in **Targets** at once, and Settings puts it at once in the first
  setting to correct after a save that was refused.

No configuration change or migration is needed.

## 0.12.2

In the web interface, the IP results table, the Subnets summary and the Subnets detail tables that
list addresses (in use, fixed, DNS records, **Unused addresses**) have **Ping these (N)** and
**Monitor these (N)** above them. They open Ping or Monitor with the table's addresses, as it is
filtered, in **Targets**; nothing is started until you select **Run Ping** or **Run monitor**. The
Subnets summary sends its subnets, which Ping and Monitor test host by host. You are asked to
confirm before unsent text in Targets is replaced, for more than 1,024 addresses, and for a subnet
larger than a /16. See [Ping these and Monitor these](webui.md#ping-these-and-monitor-these).
No configuration change or migration is needed.

## 0.12.1

On Windows, `py -m cn_tool.webui` and `py -m cn_tool` start cn through the signed Python
interpreter instead of the unsigned `cn-web.exe` and `cn.exe` launchers that application
control may block; see [Starting on a managed Windows PC](windows.md#starting-on-a-managed-windows-pc).
`py -m cn_tool.webui --create-shortcut` writes a **cn-tool Web** shortcut to the Start menu and
the Desktop that opens the interface without a console window (`--console` keeps one), and
programs cn runs, such as `ping.exe`, no longer open console windows of their own. Starting the
web interface again while it runs reopens the browser on the running session instead of
starting a second one. A start without a console now works, and a failed one shows its error in
a **cn-tool Web** message box. No configuration change or migration is needed.

## 0.12.0

**Settings** creates and edits the configuration file (`-c FILE`, else `~/.cn`) in the
browser. Saving rewrites only the changed lines and keeps comments, refuses a file that
changed on disk since it was loaded, and never shows or saves a password.
**Use the new settings now** applies them without a relaunch when no work is running, and
**Retry setup** reads the configuration again. Ping and Monitor tables offer
**All (up to 1,024)** rows per page, **Download table (CSV)** (UTF-8 with a byte-order
mark, for Excel) and **Copy table** (tab-separated, for pasting into a sheet), over the
whole table as filtered and sorted. On the Monitor's History tab, **Show Available**
keeps the keyboard focus on its box while a page of its table is still being read.
No configuration change or migration is needed.

## 0.11.1

On Windows, Ctrl+C in the console window that runs `cn-web` ends the web interface
quietly again, with exit code 130. Since 0.9.0 it also printed a `KeyboardInterrupt`
traceback from the background process behind Configuration Search. A Ctrl+C while
credentials are read from or saved to the system's credential store no longer prints
a traceback either.

## 0.11.0

Every web tool offers **Delete report** beside the download button. After a
confirmation that names the report file, it deletes the whole accumulated report that
all the tools share, including the sheets of the other tools; results on screen,
Monitor history and copies already prepared or downloaded stay, and the next saved
results start a fresh report. Deletion is offered only while nothing else is running
or saving, and it never removes the workbook when it cannot take the report's locks:
a workbook that is open in Excel or another program stays, and the message says to
close it and try again. **Show Available** downloads do not read the workbook and are
not affected. See the [WebUI guide](webui.md#reports-stop-and-quit).

The menu's **Delete report** follows the same rule: when another process holds the
report's lock for more than ten seconds, it now keeps the file and prints the error,
where it used to delete the file anyway. It also waits for saves that are still
queued before it takes the lock, which it did not do before.

`cn monitor --format csv` now writes the `Online` column with a plain hyphen
(`09:00-09:41`), so Excel shows it as written; the table, Markdown, JSON and the
workbook keep the en dash. A script that matches the en dash in CSV output needs updating.

When `cn-web` cannot start, its message reaches stderr once, and it no longer hangs
when stderr is redirected. The error box at a desktop closes itself after 60 seconds;
on macOS no box appears when stderr exists. Closing a page while a download is being
prepared no longer leaves the prepared file behind until Quit. Monitor's rows-per-page
menus open and close without animation, so they no longer take focus back when
reopened quickly. `cn monitor --show ID --available` exits 3 and says so when the run
is deleted while it is being read.

## 0.10.0

Monitor's latest-round and saved-round host tables use a bottom pagination bar
with a rows-per-page selector and arrow navigation. The Windows WebUI extra pins
Pydantic to 2.14.2, whose matching pydantic-core 2.50.2 worked on a workstation
where application control blocked the newer 2.50.4 binary. Local policy still
determines which binaries may run.

**Show Available** lists IPs that nothing seems to use, in the browser (a checkbox on
Subnets and on Monitor's History tab) and on the command line (`--available` on
`cn subnet` and `cn monitor`). On Subnets it lists the IPv4 addresses with no record of
any type in Infoblox, from the lookup already made; a subnet that cannot be listed with
certainty is named with its reason and, on the command line, ends the run with status 3.
On Monitor it lists the IPs of a target line that never replied in any round kept. Each
web table has a **Download available IPs** button that saves a CSV. Neither list proves
an address is free: check it before you reuse the address or delete its record. See
[Unused addresses](infoblox.md#unused-addresses-show-available) and
[Never-seen IPs](ping-monitor.md#never-seen-ips-show-available).

The default of `[ping] history_days` is now **180** days instead of 30, so a long watch
keeps the evidence an Unseen list needs. A configuration that sets a value keeps it. The
history file can grow to as much as six times its old size, and rounds already deleted
do not come back; see [Configuration](configuration.md).

## 0.9.3

Result tables support column sorting and case-insensitive field filtering across
all pages. Ping and Monitor offer compact outcome summaries. Filtering a Site
Demobilization preview does not change the networks included in its scan. See the
[WebUI guide](webui.md).

## 0.9.2

The browser interface uses compact, paged results for Monitor, Ping, IP,
Subnets, Configuration Search and Site Demobilization. Monitor separates live
and history views and adds a round inspector. An interrupted browser asset
request no longer triggers a `No response returned` error. See the
[WebUI guide](webui.md).

## 0.9.1

Monitor shows live round progress and clearer run history in the browser. Use a
past run's targets and TCP ports to fill the form, delete an individual run, or
clear history. The CLI adds `cn monitor --runs REQUEST_ID` and
`cn monitor --delete-run RUN_ID`. The SQLite schema remains compatible with
cn-mon. See the [Monitor guide](ping-monitor.md#ping-monitor-cn-monitor) and
[WebUI guide](webui.md).

## 0.9.0

Version 0.9.0 adds IP, Ping, Monitor, Configuration Search and Site Demobilization
to the local WebUI alongside Subnets. These additions are not part of 0.8.4.
Configuration scans currently require Linux or Windows; macOS can still show the Site
Demobilization network preview. Windows-native verification remains deferred. Review the
[WebUI guide](webui.md#version-scope) for consent, cache, YAML integration and report limits.

## Recent releases

- [0.8.4](https://github.com/evdanil/cn-tool/releases/tag/v0.8.4): `python -m cn_tool.webui`
  launch support and clean Windows Ctrl+C shutdown of the local WebUI.
- [0.8.3](https://github.com/evdanil/cn-tool/releases/tag/v0.8.3): optional local Subnets UI,
  native credential storage, explicit Quit and configurable loopback port.
- [0.8.2](https://github.com/evdanil/cn-tool/releases/tag/v0.8.2): package-description and
  documentation fixes describing changes already present in 0.8.1.

The [Releases page](https://github.com/evdanil/cn-tool/releases) holds the full tagged
release notes and downloadable artifacts. See the
[WebUI version table](webui.md#version-scope) for browser tool availability.

## What's new in 0.8.1

The Ping Monitor can now delete from its history and run a recorded request again. `cn monitor
--delete ID` removes one recorded request with its runs and rounds, and `cn monitor --clear` removes
every one; both ask first (`[y/N]`; without a terminal they need `-y/--yes`), refuse while a run of
the request goes on, and `--clear` gives the space back to the file system. `cn monitor --rerun ID`
starts a new run of a recorded request with its stored targets and TCP ports and the interval and
length of its newest run that had an interval; `--every` and `--for` change them, and a request with
a run going on is refused. In the menu (`m`), a request's summary has `r` (run it again) and `d`
(delete it), and the list has `c` (clear the history). The live table that `v` shows now has a `Flag`
column, one `TCP <port>` column for each `--tcp` port, and `Latest ping` in place of `Latest`: `OK` is
the ICMP result alone, whatever the ports did. Typing objects at a terminal (`cn ip -`) now says on
stderr how to end the input (Ctrl-Z, then Enter, on Windows), and Ctrl-C there prints `cn:
interrupted` and exits 130 instead of a Python traceback. No command, configuration key or
dependency is added, and the history's format is unchanged. See
[Ping monitor](ping-monitor.md#ping-monitor-cn-monitor), [Command line](cli.md#command-line) and the release notes
of 0.8.1 on the [Releases page](https://github.com/evdanil/cn-tool/releases).

## What's new in 0.8.0

The Ping Monitor, menu item `m` and the command `cn monitor`, pings a set of targets round after
round for as long as you choose and records every round in a history file
(`~/.cn-ping-history.db`; SQLite from Python's standard library, so no new dependency). Its summary
says which hosts were seen, when first and last, and when they stayed online; running the same
targets again adds the earlier rounds. While a run goes on, a small network is drawn as a live grid,
one character per address. The recorded requests, running ones included, can be listed, shown and
followed from another terminal without pinging (`cn monitor --list`, `--show ID`, `--follow ID`).
Two configuration keys are new, `[ping] history_file` and `[ping] history_days`. `cn ping` and Bulk
PING (item 6) are unchanged, except that on macOS an IPv6 ping to an address without a route now
reads `NO ROUTE`, as on Linux. See [Ping monitor](ping-monitor.md#ping-monitor-cn-monitor) and the release notes
of 0.8.0 on the [Releases page](https://github.com/evdanil/cn-tool/releases).

## What's new in 0.7.0

cn-tool runs natively on Windows 10 and 11 and installs from PyPI: `pipx install cn-tool` puts the
commands `cn` and `cn-tool` on your PATH (`python -m cn_tool` works too). A new command, `cn init`,
writes a commented starting configuration to `~/.cn`, and `cn doctor`, the menu and a refused lookup
point to it while no configuration file exists. On Windows, Bulk PING uses the system's `ping`, the
device login's user name comes from `USERNAME`, Bulk Network Trace is not available (it needs
`mtr`), and the command line writes UTF-8. Bulk PING also works on macOS now. `.cn` is read as UTF-8
(a byte-order mark is fine). Nothing else changes for an install that has a configuration file. The
details, and what to do when you upgrade a zip or a clone, are in the release notes of 0.7.0 on the
[Releases page](https://github.com/evdanil/cn-tool/releases). Version 0.6.0 let Infoblox log in
with its own account, for example a read-only service account (`INFOBLOX_USER` or `[api] user`, and
`INFOBLOX_PW` or a GPG file in `[gpg] infoblox_credentials`; the variable names are configurable in
`[auth]`). Version 0.5.0 added IPv6 to the Infoblox lookups and the bulk tools and a faster start,
version 0.4.1 made a command load only the libraries it uses, version 0.4.0 added Infoblox network
views, and version 0.3.0 the command line, `cn diff`, `cn doctor` and Config Analyzer 0.2.0; their
notes are on the same page.
