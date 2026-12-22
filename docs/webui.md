# Local browser interface

[Documentation](README.md) · [Project README](../README.md)

The optional WebUI runs on your computer and shares cn-tool's configuration, lookup
logic, enrichment and accumulating Excel workbook. It binds only to `127.0.0.1` and
serves its assets locally. It is intended for a local desktop session.

Infoblox lookups in the browser require the same WAPI-enabled account as the
command line. Grid Manager GUI access is not required. Check the [Infoblox access
and setup](infoblox.md#access-and-setup) requirements before using them.

## Version scope

| Version | Available browser tools |
| --- | --- |
| Released 0.8.4 | Subnets |
| 0.9.0 | Subnets, IP, Ping, Monitor, Configuration Search and Site Demobilization |
| 0.9.1 | The same tools, with live Monitor progress and history management |
| 0.9.2 | The same tools, with compact results and improved navigation |
| 0.9.3 | Column sorting and field filters, with Ping and Monitor outcome summaries |
| 0.10.0 | Monitor host page-size selection, Show Available lists on Subnets and Monitor, and a Windows Pydantic compatibility pin |
| 0.11.0 | Report deletion on every tool |
| 0.12.0 | Settings (edit the configuration and use it without a relaunch), and All rows, CSV download and copy for the Ping and Monitor tables |
| 0.12.1 | The same tools; on Windows, a start through signed Python and a shortcut without a console window, and one session per user |
| 0.12.2 | The same tools; **Ping these** and **Monitor these** on the IP and Subnets result tables |
| 0.12.3 | The same tools; the Monitor **Map** view of the latest round, an icon for the Windows shortcut, and the version on every page |
| 0.13.0 | The same tools in one browser page: results first with **Run again**, one table style with a quick filter, Ping progress, view links, single-key shortcuts, a dark theme that follows the system, a sign-in that stays open, and a clearer **Stop** and **Quit** |
| 0.14.0 | The same tools; a Monitor beside one other tool with both jobs in the header and **Stop…** for each, smart paste on every Targets box, the Monitor's **Changes** list, tab-title count and opt-in desktop notification, the unused addresses of several networks in a table on the Subnets summary, and `[ping] parallel_probes` |
| 0.14.1 | The same tools; **Clear results** on Subnets, IP, Ping, Configuration Search, Site Demobilization and a stopped Monitor, and Targets and Search terms boxes you can resize on a desktop |
| 0.15.0 | The same tools; the command palette (Ctrl+K), recent and pinned target sets, port chips, row actions and **Copy**, an export of several networks at once, what changed since the last Ping run, **Add Infoblox names** on Ping and Monitor, the Monitor's history by day, an optional Start box and **Check setup** on Settings |
| 0.16.0 | The same tools; on the Monitor's **History** tab, saved targets with **Description** (**Get descriptions**), **Last ping (UTC)**, **Answered**, **Quiet** and **Unseen**, and **Add Infoblox names** on a saved round, as its run recorded them or as Infoblox has them now |
| 0.17.0 | Choose the **Network view** for Infoblox names on Ping and Monitor. Enable names before running a Monitor. History remembers each round's view and shows **Rounds** on saved targets. |
| 0.17.1 | Enable **Add Infoblox names** in the Ping form before running a scan. |
| 0.17.2 | Select runs and rounds in Monitor History and confirm deletion of the selected items together. |
| 0.17.3 | Delete one or more saved targets in Monitor History and open run selection directly from Group by day. |
| 0.18.0 | Subnets warns about partial matches and can [check uncovered ranges](infoblox.md) in Infoblox. |
| 0.18.1 | The WebUI can accept input while the browser establishes a WebSocket connection. |
| 0.18.2 | The Windows shortcut no longer reports a startup failure after the WebUI confirms Quit. |

The browser tools beyond Subnets are available in 0.9.0 and are not part of 0.8.4.
The menu and CLI have their own established workflows.

From 0.12.3, every page ends with one small line: the cn-tool version in use and the copyright holder.

## Sorting and filtering results in 0.9.3

Select a column heading to sort and select it again to reverse the order. Sorting and
filtering apply across all result pages without changing reports.

Every table of the web UI (Subnets, IP, Ping, Configuration Search, Site Demobilization and the
Monitor's host tables) of eight rows or more has one **Filter** box above it. It
matches text, without regard to case, in any column of the table and acts while you type:
there is no field to choose and no **Apply filter** or **Clear filter** button. Empty the
box, or press **Escape** in it, to see every row again. A line beside the box says how many
rows are left ("12 of 340 rows", or "No rows match this filter."). Under a table of more
than five rows are **Rows per page** (5 to 100, or **All (up to 1,024)**; 25 at first), the
rows shown ("26–50 of 340") and **First**, **Previous**, **Next** and **Last**. A column
that holds nothing in any row is left out, a long value is cut short and shown whole when
you point at it, a status is a small label, and on a screen of 600 px or wider the first
column (the network or the address) stays in view while the table scrolls sideways.

The Monitor's History lists (saved targets, runs, rounds) have the same box and the same
footer. Ping and the Monitor's host tables have buttons above the table that narrow it to
one outcome ("Answered (12)"); their counts follow the filter. Filtering a Site
Demobilization preview changes only the display; the configuration scan still uses
all eligible discovered networks.

## Installation and launch

```console
pipx install "cn-tool[webui]"
cn-web
```

For an existing pipx installation, use `pipx upgrade "cn-tool[webui]"`.
In a virtual environment you manage, use `python -m pip install "cn-tool[webui]"`.
To try upcoming features from a source checkout containing them, install that source
with `python -m pip install ".[webui]"`; check its revision and this guide's scope.

`cn-web -c FILE` adds a configuration file using the normal
[configuration precedence](configuration.md). `cn-web --port 8123` selects a predictable
local port; otherwise the launcher chooses an available one. When that port is in use the
launcher says so ("cn-tool Web could not listen on port 8123: it is in use. Try again in a minute or
start without --port."); on Linux and macOS a restart right after **Quit** works. If the executable is
not on PATH, use `python -m cn_tool.webui` with the same options in the Python
environment where cn-tool is installed. A system Python does not automatically see
a pipx environment's packages.

From 0.12.1, on Windows, `py -m cn_tool.webui --create-shortcut` writes a **cn-tool Web** shortcut to
the Start menu and the Desktop; `-c FILE` makes it open that configuration. From 0.12.3 the shortcut has
the cn-tool icon (run the command again for a shortcut written by an earlier version). It
starts the interface through the signed Python interpreter (`pythonw.exe`) without a
console window, so stop it with **Quit application**; `--console` writes one that keeps a
console window, where Ctrl+C also stops it. Run the command again after upgrading or moving
Python. On a managed PC, where application control blocks the unsigned `cn-web.exe` that pip
writes, see [Starting on a managed Windows PC](windows.md#starting-on-a-managed-windows-pc).

Keep the launcher running. A one-use launch link attaches the browser. From 0.12.1 there is one
session per user: starting `cn-web` (or its shortcut) again while it runs reopens the
browser on that session with a new link, and a different `-c FILE` is refused until the
running session is quit. Tabs share one
runtime, account and running jobs (a Monitor runs beside one other tool; see
[Reports, Stop and Quit](#reports-stop-and-quit)). Closing or refreshing a tab leaves the application
running; use **Quit application** to finish the session. **Settings** edits the
configuration file and can apply it without a relaunch; see [Settings](#settings).

## Released interface (0.8.4)

Configure `[api] endpoint` and the existing credential sources before using Subnets;
`cn init` creates a starting configuration if needed. Without an API endpoint, Subnets, IP and
Site Demobilization show a card, **Connect cn-tool to Infoblox**, in place of their form; its
**Open Settings** button leads to [Settings](#settings). Ping and Monitor do not need
Infoblox and never show it. If the session cannot start (for example the configuration cannot be read), Subnets, IP,
Ping and Site Demobilization show **Setup required** with the reason, **Retry setup** and a
link to Settings (see [Settings](#settings)). Missing credentials open the sign-in dialog
(below). Environment and GPG values retain precedence.

Paste IPv4/IPv6 addresses or subnets, one per line or separated by commas, semicolons or spaces, and select
**Look up**. Every Targets box (Subnets, IP, Ping and Monitor) reads what you type the same way: a mask pair such as
`10.20.40.0 255.255.255.192` (or a wildcard mask) is one network, a range `192.0.2.10-20` is each address (not in
Subnets), a URL or `host:port` gives its host, and `#` starts a comment. A line under the box says what it holds
("14 targets: 3 subnets (766 hosts), 9 addresses · 2 not understood") and lists what was not understood, or counts
them when there are more than five. The box keeps your text; what is sent is one item per line, and an item that
is not understood is sent as typed, so the tool reports it as before. A text over 64 KiB gets no line ("Too long to preview") but is read
the same way when you run it. A Targets box holds what the page can send to the server in one message, about 900 KB (roughly 75,000 addresses one per
line; the size counts a line break as three bytes and a control character as seven): a paste or an edit that would pass it
is refused whole, the box keeps what it had, and a message under it says "Too long: this list is larger than a Targets box
can send (about 900 KB). Split the list, use ranges or CIDR, or use a file with the command line. The box keeps what it
had." (the command line reads a list of any size with `--file`). With TCP ports set, Ping and Monitor warn when the box holds more hosts than the tool tests
with ports (1,024). On Ping and Monitor a hostname on a line that also holds an address is ignored. A box of comments only
asks for a target. The configured
network view applies, or every view when none is selected. Inputs and resolved networks
are deduplicated per applicable view. One network opens details directly; several open
a summary. **View details**, **Back to summary** and **Show all details** reuse fetched
data. The result is headed by what it found (for example "9 networks found", or "3 addresses
found · 2 lines not understood" on IP): counts of zero are left out, a failed lookup is headed by
its reason, and lines the tool did not understand are listed under the heading (open when five
or fewer). While the page's own lookup runs, the results on screen are labelled "Results of the
earlier lookup". Refresh restores completed results and keeps an unsent Targets draft (see below).

When native storage is available, **Remember credentials on this computer** starts
unchecked. After startup succeeds, a manually entered password can be saved in the
current OS user's secure store for this server and account. **Forget saved credentials**
removes that saved login while the current session stays signed in. After a saved login
is refused, the outcome says "Infoblox did not accept the password for <name>." with
**Sign in again**; see [Signing in](#signing-in-to-infoblox).

Windows Credential Manager, macOS Keychain and Linux Secret Service are supported in a
local desktop session. Headless Linux and a locked or unavailable store fall back to
manual entry. Store operations time out after 15 seconds. A timed-out or canceled save
or delete may already have reached the OS store, so its outcome is unknown. Passwords
are not stored in the browser; environment and GPG sources take precedence.

## Interface in 0.9.0

This section describes changes since 0.8.4. Missing configuration is explained
when a lookup needs it. Subnets and IP require Infoblox; Ping and Monitor do not.

A missing credential opens the sign-in dialog for that lookup; see
[Signing in](#signing-in-to-infoblox). The secure-store rules described above still apply.

Each tab retains separate unsent drafts for Subnets, IP, Ping and Monitor across refresh,
including Ping ports. A new independent tab starts with what the tool was last asked in
this session (for Monitor: its targets, ports, interval and duration), or with empty
boxes (Monitor: an interval of 60) when it has not run yet. The example under a box
("For example 192.0.2.1 or 2001:db8::/64") is a line of text read with the box, not a
placeholder.

### Signing in to Infoblox

A lookup that needs a login opens one dialog. Its title says which login: "Sign in to Infoblox
as alice" or, for the device login, "Sign in with your network login" (the user name is shown
only when it is known and fixed; otherwise there is a Username box). It has **Username**,
**Password**, and, when the computer has a secure store, **Remember credentials on this
computer** (unchecked); **Forget saved credentials** appears only while a login is saved.
**Enter** in a box signs in (in Username, while Password is empty, it moves to Password),
**Escape** or **Cancel** cancels, and Tab stays inside the dialog, also when it opened over
another one. A box that is asked for cannot be sent empty: it says "Enter the password." (or
"Enter the user name.") and keeps the focus. Cancel ends the lookup and leaves the application ready for another; focus returns to
the control you used. What you type is read by the browser when you submit and the boxes
are emptied.

After **Sign in** the dialog stays open while Infoblox checks the password ("Checking the
password…"; the boxes cannot be edited then, and **Cancel** or **Escape** stops the lookup).
If Infoblox does not accept the password, the same dialog asks again: it says "Password not
accepted.", the Password box is empty and has the focus, and the user name is kept. A lookup
takes three passwords at most, and the dialog counts them down: "You can try 2 more times in
this lookup. A new password is a sign-in at Infoblox. Repeated refusals can lock the account."
cn-tool does not know your grid's lockout rule, so it says no more than that. **Cancel** in
that dialog ends the lookup like any cancelled sign-in.

After the third password that Infoblox does not accept, the lookup ends with "Infoblox did
not accept the password for alice." and the login is dropped. It ends the same way, without
asking, when the refused login was a saved one (remove it with **Forget saved credentials**)
or one that you typed for an earlier lookup. **Sign in again**, beside that headline on
Subnets, IP and Site Demobilization, puts that lookup back into the form and starts it
again, which asks for a login again, with three tries. Once a login has been accepted, on any page, **Sign in again** is no longer
offered. Remember saves a manually entered login only after a successful lookup, also when
**Forget saved credentials** was selected in the same dialog first.

### Keyboard and Help

**Tab** reaches a skip link first on every page: **Skip to results** moves the focus to the
results (or to the setup card while that shows), and on a page that shows no results it reads
**Skip to content** and moves to the start of the page's content.
The header's **?** button opens **Help**: the page's own notes, the keys, what Stop and Quit
do, and how the report works.

| Key | Does |
| --- | --- |
| `/` | Moves to the first filter field of the page |
| `?` | Opens Help |
| `g` then `s`, `i`, `p`, `m`, `c`, `d` or `t` | Opens Subnets, IP, Ping, Monitor, Configuration Search, Site Demobilization or Settings |
| **Escape** | In a filter's text box that has text: clears the filter; the focus stays in the box. In a menu, a dialog, the Map's details or the command palette: closes it |
| **Ctrl+Enter** (**Cmd+Enter** on a Mac) | In Targets, TCP ports, the Monitor form, the search terms or the site: starts, like the button; on the folded line of a form (after Run), runs the same request again, like **Run again** (nothing if the button is disabled); in the [Start box](#the-start-box-optional), chooses the first offer |
| **Ctrl+K** (**Cmd+K** on a Mac) | From 0.15.0: opens [the command palette](#the-command-palette); pressed again, closes it. In it, **Down** and **Up** move, **Enter** chooses and **Escape** closes |
| Arrow keys, **Home**, **End** | From 0.15.0, on a table's **Actions** and **Column actions** buttons: move from button to button (see [Row actions and Copy](#row-actions-and-copy)); **Enter** or **Space** opens the menu, and the same keys move inside it |
| Arrow keys, **Home**, **End**, **Page Up**, **Page Down** | On the Monitor's Map: move the cursor (see [Map and Table](#map-and-table)); **Enter** or **Space** keeps the details open |

`/`, `?` and `g` act only while the focus is not in a box, no dialog or menu is open, and no
Ctrl, Alt or Cmd key is held (AltGr, which some keyboard layouts need for `/` and `?`, is
fine, and Caps Lock makes no difference). After `g`, a key that is not a page's letter does
what it does alone. They are off on the card of a session that has quit or stopped. **Single-key
shortcuts** in Help is a switch that turns them off; it is remembered for the tab (until it is
closed), and Escape, Ctrl+Enter and Ctrl+K are not affected.

#### The command palette

From 0.15.0, **Ctrl+K** (**Cmd+K** on a Mac) opens the **Command palette**: one box and, under
it, a list of what you can do from where you are. It works while you are typing in a text box, and what you were
typing is not changed. Type a few letters to shorten the list (every word you type must be in the command's name, in
any order), move with **Down** and **Up**, and press **Enter**, or select a line. **Escape**, **Close** or Ctrl+K again
closes it and puts you back exactly where you were.

| Command | What it does |
| --- | --- |
| The page's own button: **Look up**, **Run Ping**, **Run monitor**, **Search configurations**, **Look up site networks** | Starts the form, exactly as the button does, with the same checks and messages |
| **Run again**, **Edit the form** | On a form that has folded after a run: the two buttons of its line |
| **Stop lookup**, **Stop Ping**, **Stop search**, **Stop site check** | Stops the job of the page you are on |
| **Stop this session's monitor…** | On Monitor: asks first, then stops the Monitor |
| **Copy table: …**, **Download table (CSV): …** | One pair for each table the page shows, named after the table |
| **Open Subnets**, **Open IP**, … | Opens another page, like its link or its `g` key |
| **Pinned set: …**, **Recent set: …** | On Subnets, IP, Ping and Monitor: puts that set of targets in the Targets box, as **Recent and pinned** does. Nothing runs, and you are asked before other text in the box is replaced |
| **Open the Report menu**, **Help** | Opens the header's menu or Help |

The list holds only what the page offers at that moment: a command appears while its button is on the page, and when
that button is off the command is listed, dimmed, with the reason (for example, that another lookup is running), and
Enter does nothing on it. Everything in the palette is also a button on the page or in the header, so nothing needs
the keyboard. It does not offer **Quit application**, **Clear results**, **Delete report…** or stopping a job of
another page: use their buttons (the header's **Stop…** is beside that job).

Ctrl+K does nothing while a dialog or a menu is open, or on the card of a session that has quit. On a Mac it is
Cmd+K only, because Ctrl+K deletes to the end of the line in a text box there. While cn-tool's page has the focus the
browser's own Ctrl+K (searching from the address bar) is not available; Ctrl+L or F6 still reaches the address bar.
With a screen reader the box is a combobox: the arrow keys read the commands one by one, and "No command matches." is
read when nothing fits.

### Moving between pages

Every page (Subnets, IP, Ping, Monitor, Configuration Search, Site Demobilization and Settings)
opens inside the same browser page, without loading it again: the header, the running-job pill
and a message about a job that ended stay where they are, the focus moves to the page's heading
(a screen reader says its name), and **Back** and **Forward** move between them.

- With unsaved changes, Settings asks **Leave Settings and lose your unsaved changes?** before
  a link, a `g` key or **Back** takes you to another page; **Cancel** keeps you on Settings
  with your edits. Choosing the page you are already on asks nothing and keeps your edits.
  If the connection to cn-tool is lost, your browser asks the same question itself, and **OK** loads the other page.
  Reloading the page or closing the tab asks your browser's own question.
- Coming back to Settings in the same tab opens the sections you had open and, after a `g`
  key, scrolls to where you were. Configuration Search shows the same result's table on the
  page, with the filter and the sort you left.
- Coming back to Subnets, IP or Ping in the same tab shows the latest result again with the
  tables as you left them (filter, sort, page) and, on Subnets, the details you had open and
  **Show Available**. What you typed in a form stays too, also after a reload.
- Coming back to the Monitor in the same tab shows the run as it is now (the latest round on
  the Map or the Table, whichever you had, and the round in the pill) and, if you left it on
  **History**, the same list, the same run and the round you had chosen, with the tables'
  filters and **Show Available** as you left them (Show Available's table starts again at its
  first page). The Table's filter and a **Show in table** host stay while the same run is on
  screen. Your form, its folded line and the Map or Table choice stay after a reload too.
- The address in the browser's address bar says what you are looking at: a network's details
  on Subnets, how a result table is filtered, sorted and paged, the Monitor's **History** with
  its saved target, run and round, and an arranged **Table** of the latest round. **Back** and
  **Forward** move between these views inside a page (from a network's details back to the
  summary, from a round back to the run's list, from **History** back to **Live monitor**), and
  a reload opens the same view. Selecting the link of the page you are on keeps its view (on
  Subnets it goes from a network's details back to the summary). The address holds no form
  input: no targets, search terms, site codes or passwords. A table's **Filter** text is part of
  it, since it arranges the table. Opening an address never starts a lookup or a monitor.
- **Copy view link** (on a network's details, beside a run's rounds in History, and beside
  **Copy table** on the result tables of Subnets, IP, Ping, Configuration Search and Site
  Demobilization) copies that address. Opened in another tab
  of the same cn-tool session, it shows the same view of the session's latest result. When the
  result it points to is no longer there (a newer lookup, a deleted run), the page opens plainly
  and says **This link points to a result that is no longer here.** A table that cn-tool pages
  in its worker (Configuration Search, Site Demobilization, a saved round) shows the page the
  address names when you come back to it with **Back** in the same tab. From a link or a reload
  it opens on its first page, with its filter and sort, and the address then says page one. A
  link to a round opens it on whichever page of the run's rounds holds it.
- A lookup, a Ping or a Monitor goes on while you are on another page: the pill and the message
  under the header say that it runs, and coming back to Ping shows the hosts probed so far and
  the progress bar. Leaving a page never stops its job; **Stop** on its page or **Quit** does.
- Leaving Subnets, IP, Ping or Site Demobilization while it asks for a password closes the
  question. If this tab started the lookup and no other tab shows the question, the sign-in is
  cancelled, as **Cancel** in the dialog would. Otherwise the lookup keeps waiting: another tab
  that shows the question can still sign in (this tab does not ask again meanwhile), and when
  none does, the next page that needs the password asks for it again; **Stop** ends the lookup.

### Recent and pinned target sets

From 0.15.0, under each Targets box (Subnets, IP, Ping and the Monitor) the button **Recent and pinned** opens a panel with two
lists. **Recent** holds the last ten sets of targets that tool was run with since cn-tool started, newest first, each
as "12 targets · 10:34 UTC · 10.20.30.0/24, …"; running the same text again moves it to the top, and the lists of the
tabs of one session are the same. **Pinned** holds the sets you named. Choosing one puts its text in the Targets box
exactly as you typed it (a range stays a range) and the line under the box describes it as for any text; it does not
start the tool, and the TCP ports and the Monitor's interval stay as they are. If the box holds other text, a question
asks before it is replaced. A set larger than a Targets box can send is refused with the box's usual message and the box
keeps its text.

To pin, put the targets in the box, type a name in **Name for this set** and select **Pin what the box holds**; the
focus moves to the new set. A name is up to 60 characters and unused for that tool, a set is up to 16 KiB, one tool
keeps up to twenty, and all pinned sets together (every tool) keep up to 192 KiB, so that the state file always has room
for your other settings; when that is full, pinning says "Unpin a set first". **Unpin** next to a set removes it. A text
with a link that carries a user name or a password (`https://user:secret@host/`), or a `user:password@host` target, is
not pinned, because pinned sets are written to a file; a plain `user@host` is fine.

Recent sets are kept in memory and go when you quit cn-tool. Pinned sets are in
`.cn-web-state.json` in your home folder (UTF-8 JSON, readable only by you on Linux and macOS, at most 256 KiB,
saved to disk before it replaces the old file), so they are there after a restart on any port. An empty file counts as no file. If the file cannot be read (not
valid JSON, for instance) the panel says so and gives its full path, pinning says why it cannot save, and the file is
left as it is for you to repair or delete. Pin and Unpin change only your sets for that tool and leave anything else in
the file as it is.

### Resizing the text boxes

On a desktop (a mouse or trackpad, and a window at least 600 pixels wide) every box you type a list
into (the Targets boxes of Subnets, IP, Ping and the Monitor, and Configuration Search's Search
terms) has a handle at its bottom-right corner. Drag it down to make the box taller, up to 70% of
the window's height, or up to make it shorter, down to three lines. While you type, the box still
grows by itself up to ten lines; once you have dragged it, it keeps the size you gave it whatever
you type, paste or restore into it (the text scrolls inside when it is longer), until the page is
loaded again. The fold and **Edit** keep the size too. On a phone, or in a window under 600
pixels, the box is as before, with no handle; that now includes Configuration Search's Search
terms, which had a handle in any width before. The Monitor's Targets box grew without limit as
you typed; on a desktop it now stops growing at ten lines like the others (it scrolls inside), and
you can drag it taller. There are no other multi-line boxes: Site
Demobilization's Site code and Settings use one-line fields.

### After you run: the form folds

On Subnets, IP, Ping and the Monitor, **Look up**, **Run Ping** and **Run monitor** fold the
form into one line so that the results are on the first screen: how many targets, the first
two of them, then the TCP ports (Ping and Monitor) and, for the Monitor, how often and for how
long ("3 targets: 10.0.0.1, 10.1.0.0/24, … · TCP 22"). The line has:

- **Run again**: starts the same request again, the one the line shows, with the same checks
  as **Run** (it asks for a password when a lookup needs one, and does nothing while another
  job runs or while Run is disabled). **Ctrl+Enter** (**Cmd+Enter** on a Mac) while the focus
  is on the line does the same. If the run cannot start, the form opens and says why.
- **Edit**: opens the form again with what you typed, and puts the focus in Targets.
- **Stop** while the page's own run is going, and **View results** (Subnets, IP and Ping).
  On the Monitor, **Stop** stays in the row above the tabs.

The form folds only when there is something beside it to look at (a result, the hosts probed
so far, or a run of this tool); a run that ends with nothing to show gives you the form back.
The fold belongs to the browser tab: a reload keeps it, a new tab starts with the form open,
and **Ping these** / **Monitor these** open the tool with the form open and the targets in it.
On the Monitor, the latest round is above the form while a run is going.

Pages scroll as a whole, with no box of their own around a table: a table's tools stay at the
top of the window (when the window is at least 600 pixels wide and 500 high) and its header row
stays under them while the rows pass. The Map keeps its own box.

### Light and dark

The pages follow your system's setting: light when the system is light, dark when it is dark.
There is no switch in the page. With Windows high-contrast colours (forced colours) the
buttons, notices, chips and the current page keep an outline, and with "reduce motion" set in
the system nothing on the page moves.

### What a run did

Each tool page says what its latest run did in one banner above the results: a mark, the
headline and, when there is something to do about it, buttons. The mark is an icon and a
word, so it does not depend on colour: **Information** (a result, "Nothing found", nothing
run yet), **Attention** (a run that was stopped, or one with lines not understood, lookup
errors, warnings or probe errors) and **Error** (the run failed). The buttons:

- **Retry** (Subnets, IP, Ping, Configuration Search and Site Demobilization, after an
  error): runs the last request again as it was, Ping with its TCP ports, and puts it back
  into the form. It is not offered once the request is no longer known.
- **Open Settings** (after an error on Subnets, IP, Configuration Search and Site
  Demobilization): opens [Settings](#settings).
- **Sign in again** (see [Signing in](#signing-in-to-infoblox)): offered instead of the two
  above when Infoblox did not accept the login.
- **Show the N lines not understood** (Subnets, IP and Ping): opens the list of the input
  lines that were not understood and moves the focus to it.

- **Clear results** (Subnets, IP, Ping, Configuration Search, Site Demobilization, and the
  Monitor once it has stopped): removes the result from the page, as on a first visit. The
  tables, the summary and the outcome line go, the form opens with what you typed (Subnets, IP,
  Ping and Monitor unfold it) and the focus goes to its first field, and the page says "Results
  cleared." The report keeps what was saved (the line beside the button says so), the Monitor's
  history files are not touched, and nothing is stopped. It is not offered while a job of that
  page runs, saves or waits (for the Monitor, until the run has stopped and saved). A reload, or
  Back to the page, finds it cleared, because the session has forgotten the page's last result:
  another tab of the same session sees the page empty too. Clear results clears
  what the page showed: if another tab ran the tool since, nothing is cleared and the page says
  "Not cleared: the results changed." The Monitor offers it also after a run that failed before
  its first round. A new run shows its result as usual.
  **Retry**, the form's typed text and the last request are kept; **Run again** is offered again
  with the next result.

The Monitor shows its probe-error line and the notice of a run that has ended in the same form;
that notice has **Clear results** only.

### Subnets and IP

Subnets keeps the summary and detail workflow described above. Both lookup tools follow
the configured network-view scope and existing IPv4/IPv6 validation and enrichment.
Subnets summaries keep network, status, view and **Details** together in a paged table;
returning from details restores the summary position. **View results** jumps past setup.

From 0.10.0, a **Show Available** checkbox beside the result's buttons lists the addresses that have no record of
any type in Infoblox. It is unticked on every page load and works on the result on screen, so ticking it sends no
request. Each subnet's details gain **Unused addresses (N)**: a table of `network view` (where the other tables show
one, and first, as they do) and `IP address` (there is no status column, because every row would say the same) with the
usual text filter and paging. When a lookup found several networks, the summary shows the same addresses of all of them
in one table (`network view`, `network`, `IP address`; text filter, sorting, paging and a CSV of the table), so a quick look
needs no spreadsheet. A line above the results gives the total (`Unused addresses: 344 in 2 networks`), says that
Unused means no record of any type in Infoblox and does not prove that nothing answers there, and names every input that
could not be listed, with its reason: not a network in Infoblox, records that could not all be read (a stopped lookup
included), network views that could not be listed, a container, an IPv6 subnet, or a network over 65,536 addresses.
**Download available IPs** saves a CSV of every listed subnet, with the columns of `cn subnet --available`, and a
`warnings` section with a row for each input that could not be listed, as `cn subnet --available --format csv` writes
them, so a short file cannot pass for a complete one; it is separate from **Download accumulated report** and does not
change it, and it is disabled while there are no rows. Unused means no record in Infoblox, not that nothing answers on
the address: see [Unused addresses](infoblox.md#unused-addresses-show-available).

IP accepts individual IPv4/IPv6 addresses (and ranges such as `192.0.2.10-20`), read as in every Targets box (above). Results show address, network
status, network view and available data and plugin columns in a compact paged table.
Narrow screens scroll within the table to reach remaining fields. Invalid inputs, misses, request failures, PTR warnings
and unchecked work are shown separately. The latest attempt remains visible if it
produces no rows, alongside labelled previous useful results. Switching tools or
refreshing does not run a lookup again.

### The Start box (optional)

From 0.15.0, the Subnets page can show a **Start** box above its form: one box
for whatever you have, which offers the tools that fit it. It is **off by default**, and with it off the page is
exactly as before. To turn it on, open **Settings**, select **Show all settings**, open **Web interface**, set
`omnibox` to `true`, select **Save changes** and then **Use the new settings now** (or quit and start `cn-web`
again). In the file it is:

```ini
[webui]
omnibox = true
```

Set it to `false`, or back to **Not set (default: false)**, to turn it off again. The choice is kept in your configuration file, so it
lasts across reloads and restarts.

Type or paste addresses, subnets, ranges, host names, a site code or any text. A line under the box says how it was
read ("Read as 4 targets: 1 subnet (254 hosts), 2 addresses, 1 name."), and buttons under it name the tools that fit,
best fit first, each with what it would take:

| You type | Offered |
| --- | --- |
| Addresses | **Look up N addresses in IP**, then Subnets, Ping, Monitor and Configuration Search |
| A subnet (CIDR, or an address and a mask) | **Look up N subnets in Subnets**, then Ping, Monitor and Configuration Search |
| Host names | **Ping N names**, then Monitor and Configuration Search |
| Words or a line of configuration | **Search configurations for ...**, then Ping and Monitor when the words could be host names |
| One site code | **Check site CODE**: first when `[site] code_pattern` is set and matches, otherwise last |

With mixed text each tool is offered only what it takes, and the line beside its button says how many items it leaves
out ("Leaves out 2 items that Subnets does not take."). A MAC address in one of its three common spellings
(`aa:bb:cc:dd:ee:ff`, `AA-BB-CC-DD-EE-FF`, `aabb.ccdd.eeff`) is read as search text: only Configuration Search is
offered for it, never Ping, Monitor or Check site. An empty box, or text that no tool takes, offers nothing.

While Infoblox is not set up, Subnets, IP and Check site are not offered (their pages show **Setup required** instead
of a form), and a line under the buttons says so. On macOS, where Configuration Search is unavailable, it is not
offered either. Without `[site] code_pattern`, Check site is offered only for one word that has no dot and is not a
number.

Choosing a button opens that tool with the text filled in, exactly as **Ping these** does (below): the tool says "3
targets from the Start box. Review them, then select Run Ping." and puts the focus on its own button. **Nothing runs
until you select that button.** If the tool's Targets box already holds different unsent text you are asked first. The
Subnets offer fills the form of the page you are on.

Keyboard: **Enter** is a new line, because lists are pasted and edited here. **Ctrl+Enter** (Cmd+Enter on a Mac)
chooses the first button, the filled one, which has **Ctrl+Enter** written beside it; **Tab** moves from the box through the buttons, and Enter or Space chooses
the one that has the focus. The box never takes the focus by itself, and the tool links stay where they are.

The box reads up to 64 KiB of text; for more, paste into the tool's own Targets box, which reads any size. It keeps
its text while you visit another tool in the same tab.

### Ping these and Monitor these

From 0.12.2, the IP results table, the Subnets summary and every Subnets detail table that lists
addresses (in use, fixed, DNS records, **Unused addresses**) have **Ping these (N)** and **Monitor these (N)** above
them. N is the number of targets in the table as it is filtered, on every page: type in the table's **Filter** box
first to send fewer; the numbers follow as you type.
The targets are the rows' addresses, each once, in the table's order; the Subnets summary sends its subnets, one
per line, which Ping and Monitor test host by host as they do for a typed subnet. A row without an address or
subnet is left out and the line beside the buttons says how many; when the filter leaves no row, or no row holds
an address, the buttons stay where they are, disabled, as **Ping these (0)** and **Monitor these (0)**, and the line
says "No row of this table, as filtered, holds an address or a subnet."

Selecting a button opens Ping or Monitor in the same tab, without loading the page again, with the
targets in **Targets** (the Monitor on **Live monitor**, where its form is). Nothing is started:
review the list, add TCP ports or an interval, and select **Run Ping** or **Run monitor**. The list is never
shortened: when it is too long for a Targets box to send (see above; about 75,000 addresses), consecutive
addresses are written as ranges such as `10.0.0.1-10.0.253.232`, which the box reads as every address in them, and
when that is not enough the buttons say so on the line beside them and open nothing. You are asked to confirm first when the tab already holds different unsent text in that Targets box
(it is replaced), when the targets cover more than 1,024 addresses (the most that TCP ports can be tested for),
or when a subnet is larger than a /16, which Ping and Monitor refuse.

The tool then says, once, in a line under its heading: "9 targets from IP results. Review them,
then select Run Ping." (or **Run monitor**), and puts the focus on the Run button when
nothing else has it. The line goes away when you edit the targets or start the run, and
reloading the page does not show it again.

### Ping

Paste IP addresses, hostnames or subnets, one per line, and optionally enter up to five
comma-separated TCP ports. Hostnames use system DNS with IPv4 preferred over IPv6.
From 0.15.0, under **TCP ports**, the chips 22, 23, 80, 443 and 3389 (SSH, Telnet, HTTP, HTTPS, RDP) add a port to the box and
take it out again; the box is what runs, so you can type any other port beside them. A chip is pressed while its port
is in the box (a range such as `20-25` is not accepted by the box, so it presses nothing), and once the box holds five
ports the chips that are not pressed are off, with the reason beside them. The Monitor has the same chips.
ICMP uses the system `ping`; if it is unavailable, a TCP selection still runs and marks
ICMP as not run. The [ping limits](ping-monitor.md#bulk-ping-cn-ping) also apply here.

Invalid targets and DNS failures are separate from completed rows. Results show 25 rows a
page at first and keep the rows per page you choose for the next result; **Rows per page**
offers 5 to 100 and **All (up to 1,024)**. Diagnostic lists use pages of up to 50 items, with
page-number entry.

While a Ping runs, a progress bar says how many hosts have been probed ("300 of 1,024"; it moves after each batch of
`[ping] parallel_probes` hosts, 100 by default), and the hosts probed so far appear below it in a table, **Ping hosts so far**, under the
line "Hosts probed so far. The final result replaces these rows." The rows arrive in place,
so a filter or a sort you set there stays. They are not a result: the table has no
download or copy, and when the run ends its result takes their place. A run that is
stopped before a row was kept, or that fails, leaves none of them behind, in this tab, in
another tab or after a reload, and the earlier result, if any, is shown again. Stop waits for DNS and active probes to drain and distinguishes incomplete from
unattempted hosts. Earlier useful results remain available when a new attempt yields none.

Ping results use one compact table on desktop and narrow screens, with the target,
ICMP result and TCP results (each a small label: OK, NO RESPONSE, open, closed, timeout)
grouped together; the buttons above it narrow it to one outcome. Scroll inside the table for additional
columns, or use **View results** to jump past setup.

**What changed since the last run (from 0.15.0).** Run Ping again with the same targets and the same TCP ports (in any order) and the
line under the outcome says what changed: "Since the last run (10:20 UTC): 3 now answer, 2 no longer answer.", or "the
same hosts answer." The time is when the earlier run ended, in UTC. Two more buttons join the outcome buttons above the
table, **Now answering (3)** and **No longer answering (2)**, each only when it has a host; choosing one narrows the
table to those hosts and names **Ping these** and **Monitor these** after it ("Monitor the 2 that no longer answer"),
which fill in the other tool and start nothing. A host counts as answering when it replies to ICMP or when one of the
TCP ports is open or closed; a host whose probe failed in either run is not counted as changed. The comparison is with
the last run that probed every host: a run that was stopped, that failed while probing or that left hosts unprobed is not
compared and is not what the next run is compared with. Nothing is said either when one run used ICMP and the other
could not, or when no host was probed successfully in both runs. Upper and lower case in a name make no difference.
The first run of a list says nothing. cn-tool remembers the last eight lists in memory only: **Clear results** forgets them, and so
does **Quit**. No response times are shown.

**Add Infoblox names (from 0.15.0).** Tick the box above an existing results table to look up names and descriptions.
From 0.17.1, you can also tick it in the Ping form before **Run Ping** to look up names when the scan
finishes. The lookup adds **Infoblox name** and **Description** after **Address**. The choice is off on each page
load, and the lookup may ask you to sign in. The lookup is a job of its own: the line beside
the box says "Looking up names… 300 of 1,024" with **Stop**, the header names it, and other lookups wait until it has
finished (a Monitor keeps running beside it). The Ping result, its outcome and its report do not change, whatever
Infoblox answers.

| The line beside the box | What it means |
| --- | --- |
| Asks Infoblox for the name and description of each address. It may ask you to sign in. | The box is off. Nothing is sent. |
| Looking up names… 300 of 1,024 | The lookup runs. **Stop** ends it and keeps what was answered. |
| Names added · looked up 10:34 UTC | Every address was looked up; the time is that of the oldest answer on screen. **Refresh names** asks again for the whole result. |
| Names for 310 of 1,024 addresses · looked up 10:34 UTC. | Part of the result, with the reason when there is one (Infoblox answered slowly, could not be reached, no longer accepts the login, the lookup was stopped, some addresses failed, descriptions that are not read yet or that your login may not read). **Look up the rest** asks for what is missing. |
| Names were not added: … | The lookup failed before it asked, was stopped, or the sign-in was cancelled. **Look up names** (or **Sign in again**) tries again. |
| Subnets lookup is running. Names can be looked up when it has finished. | Another lookup holds the place; the button is on again when it has ended. Nothing starts by itself. |
| Infoblox is not set up. | With a link to **Settings**. |
| Names were cleared: the settings were read again. | cn-tool forgets the names when the settings are reloaded. |

- **Network view.** After ticking the box, choose a view for the lookup. **Default** uses the configured
  `[api] network_view` or, when that is empty, Infoblox's default view. **List views** loads the grid's choices and
  may ask you to sign in. **All network views** requires permission to list the grid’s views. With one available view, the page shows
  its name directly. If the default lookup finds no records and there are other views, the status suggests choosing
  another one. Changing the selection looks up the current result in that view.
- **The cells.** A name is the name Infoblox has for the address; with several network views each value names its view
  ("gw-1 (default); gw-1-lab (lab)"). Three words stand in for a name, in grey: `no record` (Infoblox does not know the
  address), `unused` (Infoblox knows it and nothing uses it) and `no name` (something uses it and has no name). An
  empty cell means the address has not been looked up yet. **Description** is the comment of the objects at the
  address, the text the IP page shows as **Comment**; the column is left out when no row has one.
- **Sorting, filtering, the row menu.** Both columns sort, and the filter finds a name, one of the three words or a
  word of a description. A name has the **Actions** button of every name column; the three words have **Copy** only.
- **How much is asked.** One lookup asks for up to 1,024 single addresses and runs for two minutes at most. A target
  that is a whole subnet is read from the Infoblox network that holds it, one list for each network, whether the
  subnet is that network, a part of it or larger than it; its addresses are asked one by one when no network in
  Infoblox holds them or when that takes fewer requests. A larger result shows the count and **Look up the rest**;
  nothing repeats by itself. **Refresh names** asks again the names looked up longest ago first, so a large result
  is refreshed in turns.
- **Several network views.** A subnet is read from each view's networks, stepping over the parts where a view has
  none. A small network of one view inside such a part can be missed: its addresses then show the other views' names
  only. The IP page (**Look up in IP** from the address's **Actions** button, see
  [Row actions and Copy](#row-actions-and-copy)) or a Ping of that address alone shows every view's name;
  **Refresh names** reads the subnet the same way again. Each part of a subnet is read in every view before the next,
  so a large result answered in turns keeps what each turn read and **Look up the rest** goes on from there. A part
  too large to read in every view in one lookup (many views holding the same large network, or an Infoblox that
  answers slowly) is asked one address at a time instead, up to 1,024 addresses a lookup.
- **Once per result.** With the box ticked, the result of a Ping you run in this tab is looked up once, when it is
  drawn; a result that another tab ran is not, and after a lookup that never reached Infoblox (an error before it
  began, Stop, a cancelled sign-in) the next results wait for you to select the button. A lookup where addresses only
  failed one by one is tried again with the next result. cn-tool keeps the names until it quits or the settings
  are reloaded, so the same addresses cost no second request, and a reload or a new tab finds the box off and the names
  still known.
- **What does not change.** The names are not written to the report workbook or to the ping history, and `cn ping`
  is unchanged. To keep them, use **Download table (CSV)** or **Copy table** while the box is ticked.

The target input scrolls when a
large list is pasted. Diagnostic sections show their counts and can be expanded; they
open automatically when the latest attempt has no completed results. Expanding or
paging diagnostics preserves the other sections' state.

### Monitor

Monitor repeatedly probes the same kinds of targets. Interval defaults to 60 seconds;
leave duration blank to continue until stopped. Both supplied values must be at least
10 seconds, and duration must be at least the interval.

In **Start a monitor**, tick **Add Infoblox names** and choose a **Network view** before selecting **Run monitor**.
When the targets match a saved request, the picker starts with the newest run's last recorded choice, skipping
runs without a view. Otherwise it offers the configured or Infoblox default view. **Set the default in Settings**
opens the `[webui] monitor_names` setting. The box is off by default. Your choice applies to your browser tab.

The browser asks Infoblox once after the first complete round, while this page is open. Visiting another tool can
delay the lookup until you return. Closing or reloading the tab before the lookup starts ends that automatic lookup.
If Infoblox is unavailable in the configuration, **Open Settings** opens the API settings.

A line above the live view gives the run: the latest complete round and when it began
("Round 31 · 10:39:50 UTC"), then, while it runs, what it does now (a countdown, "next in", while
it waits, or its stage and count, "probing 120 of 320"), then its start, its hosts, its
TCP ports and its interval ("since 10:34 UTC · 320 hosts · TCP 22 · every 10 s"). All times
are UTC; a date comes first when it is not today. When a run has ended, a line says how:
"Stopped 10:43:18 UTC after 52 rounds. Showing the last round." (**Finished** for a run that
reached its planned end).

The latest complete round uses bounded pages. This run's and earlier round counts are
shown separately; an incomplete first round is not an outage. History is a changing view
of recorded requests, runs, rounds and hosts, and refreshing it starts at page one.

**Add Infoblox names (from 0.15.0).** Once a run has a complete round, a checkbox **Add Infoblox names** stands beside the
**Map** / **Table** switch. It shares the Start form's setting and view for this tab. Ticking it asks Infoblox for
the name and description of each address of the latest round. While ticked, the line shows the state of the lookup
with its **Stop** or retry button. The table under [Ping](#ping) lists the possible statuses.

- **Once per run, never per round.** With the box ticked, a monitor you start in this tab is looked up once, when its
  first round is complete. Later rounds send nothing to Infoblox: the table and the popup read what cn-tool already
  knows. A host whose address changed since then has an empty name, the line counts it ("Names for 310 of 320
  addresses") and **Look up the rest** asks for it. A run that another tab started is not looked up by itself, and
  neither is the next run after a lookup that never reached Infoblox (an error before it began, **Stop**, a cancelled
  sign-in). A lookup where addresses only failed one by one is tried again with the next run.
- **Network view.** The live Monitor uses the same picker as Ping. A completed names lookup in a different view
  changes the view for the run. The Monitor saves that choice and the names with the next round or when the run ends.
- **The Table.** **Infoblox name** and **Description** stand after **Address**; **Description** is left out when no
  host has one. Both sort, the filter finds a name or a word of a description, and **Download table (CSV)** and
  **Copy table** hold them. **Show in table** still lists exactly one host.
- **The Map.** The cells, the legend and the counters do not change. The popup of a host gains the lines **Infoblox
  name** and **Description** after its address, each only when it has a value.
- **The lookup runs beside the monitor.** The monitor keeps probing while Infoblox is asked, and its **Stop** is its
  own; other one-time lookups wait until the names lookup has finished. A sign-in, when Infoblox asks for one, opens on
  this page; **Cancel** ends the lookup and leaves the monitor and the box as they are.
- **Recorded names.** A run whose names were looked up records them beside the history, with its rounds. The
  change list, notifications and workbook still show probe results. The command line also offers
  [`cn monitor --names`](ping-monitor.md#infoblox-names-from-the-command-line).

#### Map and Table

From 0.12.3, the latest complete round has two views, chosen with **Map** and **Table** above it. The page
opens on the **Map**; a tab remembers the view it was given, across a refresh, and a new tab
starts on the Map again. **Add Infoblox names**, beside the switch, serves both views (above).

The Map is the live view of [`cn monitor`](ping-monitor.md#ping-monitor-cn-monitor) in the
page: one character for each address, in address order, one block for each subnet line (rows
of 64, 32 or 16 addresses, in groups of 8, each row labelled with its first address) and a
`Hosts` block for single addresses and names. It shows every host of the round. Filters, sorting
and paging belong to the Table, and what is chosen there does not hide anything on the Map.

| Character | Meaning |
| --------- | ------- |
| `!` | replied; underlined, in the warning colour, when only some echo requests were answered |
| `R` | rejected: the host itself sent an ICMP error, so it is up, behind its own firewall |
| `T` | silent to ping, but a TCP port answered |
| `x` | gone: not seen in this round, but seen earlier |
| `U` | unreachable: never seen, and an ICMP error came from another address; it stays until the host is seen |
| `E` | the probe failed |
| `?` | the name did not resolve |
| `.` | silent: no answer |
| blank | not probed yet, or not a host of the run (a network or broadcast address) |

A character in reverse video changed in the last round (the host came or went). The characters
carry the meaning and the colours only add to it; the legend under the Map lists all of them.
The counters line above it reads as on the command line, for example
`12 replying · 1 unreachable · 2 gone · 15 seen of 254`.

- **Details.** Point at a character for its address and state at once, then its latest result,
  TCP ports, **Last seen**, **First seen**, the rounds it answered and since when it has been
  seen or gone. Click or tap the character to keep the details open: they then have **Copy IP**,
  **Show in table** (opens the Table filtered to that host) and **Close**. Escape, or a click or
  tap elsewhere, closes them. The times in the details are in UTC.
- **Keyboard.** The Map is one stop in the tab order. The arrow keys move a cursor from
  character to character and show its details, Home and End go to the ends of a row, Page Up
  and Page Down to the neighbouring block, Enter or Space keeps the details open and Escape
  closes them. The details are announced to a screen reader as they are shown, and again after
  a round only when something other than **Last seen** and **Answered** has changed; the Table
  holds the same round as rows and columns.
- **Rounds.** The Map shows complete rounds only, like the Table, so it changes once per
  interval and never shows a round in progress. A new round redraws only the rows that changed:
  the scroll position, the cursor and open details stay.
- **Blocks with answers.** When the Map has two blocks or more, **Previous block with answers** and **Next
  block with answers** stand above it. They go to the nearest block in which a host answered (`!`, `R` or `T`),
  passing over the silent ones; nothing is hidden. In a block that is drawn the cursor lands on the first host
  that answered; a block that is only a counter line is outlined. A line beside the buttons says where you are,
  for example "Block 3 of 3, 10.3.0.0/28: 1 of 14 answering. Cursor on 10.3.0.2.", or "No later block has
  answers."
- **Large runs.** Up to 65,536 addresses are drawn (one /16). Beyond that, each subnet line is
  one counter line, as on the command line when the grid does not fit the terminal
  (`10.0.0.0/16: 3 ! · 61,102 .`), with **Show this block** to draw that subnet alone. The `Hosts`
  block is drawn up to 2,048 names, and a long name makes the Map wider.
- The Map is text: it can be selected, copied, searched with the browser's find, and printed.
  Round-trip times are not measured, so none is shown.

#### Changes and notifications

**Changes**, a closed box on the line of the **Map** and **Table** buttons (select it to open it), lists the hosts whose state a complete round changed, newest first: the
time the round began (UTC), the host and its address, and what it went from and to, in the words of the Map's legend
("10:39:50 UTC · gw-vlan30 (10.20.30.1) · replied → gone"). Only changes between answering (`!`, `R`, `T`) and not
answering are listed; the first round of a run changes nothing. The list shows the last 20; **Show all** shows the last
200, which is all the Monitor keeps. When some were let go (more than 200 in a run, or changes made before this page
first looked at a long run), a line in the list says how many are not available; they are not guessed. **Show on map**
beside an entry opens the Map if the Table is shown, draws the block if it is only a counter line, and puts the one
cursor on that host with its details open. Nothing is filtered or hidden. After a Stop the list stays until the next
Monitor starts; reloading the page lists the changes again.

The list is not read out as it changes. The summary line says "3 changes in the latest round." once per round.

While the tab is in the background, its title counts the hosts that went to no answer since you last looked:
"(3↓) Monitor – cn-tool". A host whose probe failed or whose name did not resolve is not counted; the notification names those separately ("could not be probed"). The count goes when the tab is visible again.

**Notify me about changes** turns on one desktop notification for each round that changed hosts. It is off until you
select it, and only then does the browser ask for its permission. A notification says how many hosts changed ("3 hosts
changed: 2 stopped answering, 1 answers again") and never which; none is sent while this page is visible and has the
focus. Select the button again to turn it off. If the browser refuses or blocks notifications, the page says so and none
are sent; a browser without notifications has no button. The choice is kept for this browser and this session of
cn-tool (the address changes at each start).

The latest-round, saved-round and Show Available host tables are tables like the others
(see [Sorting and filtering](#sorting-and-filtering-results-in-093)): one **Filter** box over
every column, buttons for each outcome with their counts, **Rows per page** (5 to 100 and
**All (up to 1,024)**; 25 at first) and **First**, **Previous**, **Next** and **Last**
(a saved round has no **Last**: it is read page by page). Changing the page size returns to
the first page and keeps the sort and the filter; each table keeps its own size. Each new
round updates the latest-round table while you are in it: the focus, the scroll position,
a selection in a row that did not change, the sort and the page stay. If a new round has
fewer matching hosts, the table moves to its last page.

### Row actions and Copy

From 0.15.0, next to each address, subnet or name in a result table (Subnets, IP, Ping, Monitor) is a small **Actions for
<value>** button (a row of dots). Selecting it opens one menu with the actions that fit the value:
**Ping**, **Monitor**, **Look up in IP** (an address), **Look up in Subnets** (an address or a subnet),
**Search configurations** and **Copy**. The tool you are in is left out. Each action opens the other tool in the same
tab with that one value in **Targets** (in **Search terms** for Configuration Search) and starts nothing: review it,
then select the tool's Run button. The tool says, once, "1 target from IP results. Review it, then select Look up."
You are asked first when the tab already holds different unsent text in that box. Use the arrow keys, **Home** and **End**
to move in the menu, **Escape** to close it and give the focus back to the button; the menu also closes when the focus leaves it,
and the single-key shortcuts wait while it is open. The buttons are one Tab stop in the table body (and one in the headings): once on
them, **Up** and **Down** move to the same column's button in the next or previous row, **Left** and **Right** to the next button of
the row, **Home** and **End** to the first and last, and **Enter** or **Space** opens the menu. A handoff to the tool you are already on
(for example **Ping these** on the Ping page) puts the targets in its box in place. On the Monitor's map, the popup of a
host has **Look up** as well as **Copy IP**.

**Copy** puts the cell's value on the clipboard and the table's status line says what was copied ("Copied 192.0.2.7.").
Each column heading has a **Column actions for <heading>** button with **Copy column, one per line** and **Copy column,
comma separated**: they copy the non-blank values of that column in every row as filtered, on every page, up to 100,000 rows.
Selecting text in a cell is unchanged: only the buttons act.

On the Ping results table, choosing a group (for example **ICMP no response**) names the two buttons after it, for example
**Monitor the 30 that did not answer**; the numbers on **Ping these** and **Monitor these** follow the filter as before.

### Several networks at once (Subnets)

From 0.15.0, when a lookup finds more than one network, the summary has a checkbox in front of each row (and one in the heading for
every row as filtered) and four buttons above it: **Download all** and **Copy all** (the detail rows of every network
of the result), **Download selected** and **Copy selected** (only the ticked networks; off until you tick one). Each makes
one table: **Subnet**, **Network view** (when a network has one), **Section** (the detail section the row came from: for
example DNS records), then the columns of the sections. The file is CSV and the copy is tab-separated, like Copy table. Download takes up
to 250,000 detail rows and Copy up to 100,000; a larger choice is refused at once with the count and "select fewer networks".
Unused addresses are not included (use **Download available IPs**). The checkboxes work with the keyboard (Tab, Space),
the heading's checkbox, named "Select all 12 networks as filtered", is off when no row matches and shows a mixed state when only some of
the matching rows are ticked, the page announces "3 of 12 networks selected.", and the choice stays while you open a network's details and
come back. **Download selected** and **Copy selected** include every ticked network, also one that the filter currently hides.
Each network's own details keep their **Download table (CSV)** and **Copy table**.

### Download table (CSV) and Copy table

From 0.12.0, the Ping results table and the Monitor latest-round, saved-round and Show Available host
tables have **Download table (CSV)** and **Copy table** above them, and so has every table of Subnets and IP. Both take the whole
table as it is filtered and sorted, every page, with the columns and headings on screen
(Ping has one column per TCP port; Monitor one TCP column). While **Add Infoblox names** is ticked on Ping, on the Monitor's
latest round or on a saved round, the file and the copy hold **Infoblox name** and **Description** too; with the box off
they are what they were.

- **Download table (CSV)** saves a comma-separated file that Excel opens with a
  double-click (UTF-8 with a byte-order mark, so `—` and `09:00–09:41` read correctly).
  Its name says which table and when, for example `cn-ping-20261112-090507.csv` or
  `cn-monitor-round-20261112-090507.csv`.
- **Copy table** puts the same rows on the clipboard as tab-separated text, so that they
  paste into separate cells of an existing sheet. If the browser does not allow the copy
  (for example because another window had the focus), return to the tab and select
  **Copy table** again. A table too large to copy says so at once; download it instead.
- The configuration matches table has one more column in the file than on screen: **Search**, the term
  or network that found the row (the screen says it once, in the line above the table).
- A cell that starts like a formula (`=`, `+`, `-`, `@`) and is not a number gets a
  leading `'`, so a host name never runs as a formula.
- For a Ping run that was stopped or is still running, the export includes the completed
  results and says so.
- On Monitor, a large table is read page by page: progress is shown and **Cancel** stops it
  ("Cancelled. Nothing was downloaded."). The file holds the table as it was when you
  selected the button, and the table stays in use meanwhile. A new live round arriving
  meanwhile stops it with a message; download again. **Download available IPs**
  stays as it was: every Unseen IP, whatever the filter.

<a id="monitor-history"></a>

Use the **Live monitor** tab for setup and current results, or **History** to browse saved
targets and runs in compact tables. **View rounds** opens a round selector alongside the
selected round's target/status table. **Earlier round** and **Later round** move through
rounds without returning to the run list, including across round pages. Host pages have
separate controls. On narrow screens, choose a round from **Round (UTC)**; targets and
statuses stay in adjacent columns. Rounds are ordered oldest first, and all timestamps
are UTC. **Back to runs** returns to the same run-list page.

It uses `[ping] history_file` and `[ping] history_days` (180 days by default from 0.10.0); viewing history
never prunes it.
Starting with 0.9.1, the live view shows progress during a round. Under a request's runs, **Use settings** loads the saved targets and TCP ports into the
form on the Live monitor tab without starting a monitor. Review the interval and duration before starting: a
finite duration is estimated from the saved schedule, and some older schedules need a
new interval. Very large saved requests may need to be entered manually.

From 0.17.3, use **Delete target** or **Select targets** under **Saved targets** to delete one or more
saved targets with their runs and rounds. Open **View runs** to manage the runs of one target. **Delete run**
removes one run, and **Select runs** marks several. In the **Group by day** view, **Select runs** opens the flat
list in selection mode. Open **View rounds** and choose **Select rounds** to mark individual rounds.
You can select across pages of the same list, up to 100 items per batch. The delete button opens a confirmation
with the selection count.
Deleting rounds keeps their run and the recorded names and view of its remaining rounds. **Delete all history**
clears all requests and runs after confirmation. A recorded active run blocks deletion of its saved target, run,
or rounds, and blocks clearing all history.

Closing a tab or navigating away leaves this session's monitor running. **Stop this session’s monitor**
ends its own run; Quit stops it and waits for cleanup. History and workbook failures are
reported separately. Completed rounds from a stopped monitor can be included in the workbook.
See [monitor history](ping-monitor.md#ping-monitor-cn-monitor) for storage and retention details.

### The list of saved targets

From 0.16.0, the list of saved targets on the **History** tab has, beside **Targets**, **TCP ports** and
**Hosts**:

- **Description**: what Infoblox has as the description (comment) of the target's subnet, once you have asked for
  it with **Get descriptions**. A target of several subnets shows each one that has a description
  (`10.1.2.0/24: Office; 10.1.3.0/24: Lab`). A dash means there is none: an address or a name, a subnet Infoblox
  does not know or has no description for, or a target not looked up yet.
- **Rounds**, from 0.17.0: how many rounds the history keeps for the target, all its runs together (the
  sum of **Rounds** in its runs, and the number `cn monitor --list` shows). Rounds older than `[ping] history_days`
  are deleted, so it counts the rounds kept, as the counts below do. `0` means the target has no round kept; a dash,
  that its rounds do not all have the same hosts.
- **Last ping (UTC)**: when the target's newest round kept in the history started. A dash means it has none.
- **Answered**, **Quiet** and **Unseen**: how many of its hosts replied in that newest round; replied in an
  earlier round kept, but not in the newest; and were probed but never replied in the rounds kept. A failed probe
  or a name that did not resolve is not a probe, so a host with only those is in none of the three (it is
  **Not tested** under **Show Available**). A line above the table says what **Rounds** and the three words mean.
  A dash means the target has no round yet, or its rounds do not all have the same hosts.

Every heading but **Actions** sorts, both ways, with the dashes last (**Rounds** and the counts as numbers), and the
filter finds a target by a word of its description.
The counts are read from the history and kept while the browser interface runs: the first sort on a history of a million
rounds takes a few seconds, and later pages and a new round take well under a second. Nothing is stored for
them, and `[ping] history_days` decides the rounds they cover.

**Get descriptions**, above the table, asks Infoblox once for each distinct subnet of the saved targets (up to
512 in one go; the line says how many were left out) and keeps the answers under the targets in a file beside the
history file (its name with `-extra` after it; see [the extra file](ping-monitor.md#ping-monitor-cn-monitor)), so the
list shows them without asking again. The history file itself is not changed, so `cn monitor`, earlier versions and
other programs that read it open it as before. It may ask you to sign in, and it runs beside a monitor, like
**Add Infoblox names**; while another lookup runs, the button waits and the line says why. The line beside it
says what was saved (`3 saved targets have a description, of 4 targets with subnets.`). A subnet Infoblox could
not answer is counted on the line, and its targets keep the description they had. When the account may not read
networks, or the history file cannot be read or written, the line says so and nothing is changed. **Stop** ends it,
and nothing is changed. Ask again whenever a description has changed in Infoblox. `cn monitor` on the command line
does not show the descriptions or the counts; its list of saved targets already shows the rounds and the last round.

### Infoblox names on a saved round

From 0.16.0, a saved round (**View rounds** on the **History** tab) has the checkbox **Add Infoblox names**
above its table, off every time the page loads. Ticked, the table gains **Infoblox name** and **Description** after
**Address**, and a line beside the box says where the names come from and for how many of the round's addresses
(`Names recorded while this run ran, as of this round, for 310 of 320 addresses.`).

- **The names the run recorded, by default.** A monitor whose names were looked up with **Add Infoblox names** records
  the names and the view with its rounds. It records the first lookup and saves later changes to names, descriptions
  or view. A lookup requested after the first round can be recorded from that first round. A saved round reads
  its recorded names and view from the history's extra file. Once a run's names were
  looked up, it continues recording changes until it ends, even if you untick the display box.
- **A run that recorded none** shows a dash,
  and the line says "This run recorded no names for this round." If the browser interface stops just after a round,
  before its names were written, that round shows the names of the round before it (or none).
- **Current names, when you ask.** Choose a **Network view**, then select **Look up current names**. History preselects
  the view the run recorded for this round. For a round with no saved view, choose one first, or use the only view
  when the grid lists one. You can also choose **All network views**. The lookup asks Infoblox for the current name
  and description of every address of the round. It may ask you to sign in, it runs beside a monitor, other
  lookups wait, and **Stop** ends it. The table then shows the names Infoblox has today, and **Show recorded names**
  goes back. Nothing is written to the history for it. **Stop** keeps the names found so far. When the lookup adds
  nothing (Infoblox could not be reached, no address could be looked up, the sign-in was cancelled, it was stopped
  before any answer, the round is no longer in the history), the line says why and the recorded names stay on screen.
- Both columns sort, the filter finds a name or a word of a description, and **Download table (CSV)** and **Copy
  table** hold them. A name target that did not reply in a round has no address in it, so no name.
- The names are kept in the extra file beside the history (see
  [the extra file](ping-monitor.md#ping-monitor-cn-monitor)). Programs that read the history open it as before.
  Recorded names and view choices go with their run (**Delete
  run**, **Delete all history**, or `[ping] history_days`), removed from the extra file by the next delete, clear or
  run.

### Runs grouped by day

A Monitor started from cron for one round every few minutes leaves hundreds of runs a day under one saved
target. From 0.15.0, the list of a saved target's runs has a **Group by day** checkbox. It is ticked for
you when the target has more than 100 runs as you open it (a list that grows past 100 while you read it stays
as it is), and the tab keeps what you choose. Ticked, a table of days takes the place of the list of runs:
for each day (UTC) the runs, the rounds, the hosts, the fewest and the most hosts up in a round ("250–254"),
the runs with hosts down and the runs with a change. A day holds the rounds that started in it: a run that
goes on past midnight is counted in both days, each with its own rounds. Untick the box for the list of
single runs, with **Use settings**, **Details** and **Delete run**.

- **From** and **To** are two dates that bound the days shown (both included); **Clear dates** shows them
  all again. A **From** after **To** holds no day, and a line says so. **With a change** and **With hosts down**, above the table, keep only the days that had one,
  and say how many they are. The footer has **Rows per page** up to **All (up to 1,024)**, and **Download
  table (CSV)** and **Copy table** hold the days as filtered.
- **View day** opens the day under the table. **Hosts over time** lists every host of the target with the
  rounds it was down in, its changes and a strip of characters, oldest on the left: `!` up, `.` down,
  `~` both in the same slot, `-` no round or nothing known. A line above the table says what one character
  is (15 minutes for a day of runs every 5 or 10 minutes, with a gap every hour). The strips run from
  midnight to midnight UTC, so a run that cron missed shows as `-`. The numbers of a row count the rounds
  its strip shows. **With a change** and **With rounds down** keep the hosts that had one.
- **Runs** lists the single runs with a round that day, newest first, each with its rounds of that day, the
  hosts up and down in the newest of them and its changes;
  the same two buttons keep the runs with a change or with hosts down, and **View rounds** opens the run's
  rounds as from the list of runs. **Back to runs** returns to the day as you left it.
- **All days together** opens the same two views over every day the dates allow: a cron-driven Monitor read
  as one long run. A character is then a longer slot (two hours for a week).

A host is up when it replied, rejected or answered on a TCP port; a failed probe and a name that did not
resolve count as neither up nor down. A change is a host that was seen in one round and not in the round
before it in time, or the reverse, also when the two rounds belong to two runs; a host that replied and then
could not be probed (`!` then `E`) counts as a change, as on the command line. The tables are read from the
history as it is at that moment: a run recorded while you turn pages can move a row to the next page until
**Refresh history**. Nothing is stored for this: it is
read from the history as it is, and `cn monitor --show ID` reads the same runs as one series on the command
line. On a very large history the page says that older runs are not shown; set **To** to an earlier day to
see them.

From 0.10.0, a saved target on the **History** tab has a **Show Available** checkbox, unticked whenever you
open a target. Nothing extra is read until you tick it. The page then reads the target line's whole history in the
background and stays usable, under the heading **Available IPs (whole history)**, which says what Unseen and Not tested
mean. It shows the rounds the list rests on (`2,880 rounds since 2026-07-09`), one notice listing each subnet in which no
IP ever replied (this machine may not reach it) and a table of every IP with its status (**Seen**, **Unseen** or **Not
tested**), first and last seen, rounds answered (`0 of 2,880`), failed rounds and a note. The **All**, **Seen**,
**Unseen** and **Not tested** buttons (with counts for the whole history) and the field filter narrow the rows, the
headings sort, and the bottom footer chooses rows per page as in the other host tables. **Download available IPs** saves a
CSV of every Unseen row of the target line with its note, whatever page, sort or filter is showing, and says how many
rows that is (`344 Unseen IPs, whatever filter is showing.`); it is separate from **Download accumulated report**, and
disabled until the table has loaded and while no IP is Unseen. **Refresh history** reads the list again. The box stays
ticked when you go into a run's rounds (**View rounds**) and back to the same target's runs, and the table is read again
then; another target, or the list of targets, starts with it unticked. The Live monitor tab does not change. Unseen means no reply to this machine in
the rounds kept, so a firewalled or sleeping host looks the same, and `history_days` must cover the period being
judged: see [Never-seen IPs](ping-monitor.md#never-seen-ips-show-available).

## Configuration tools in 0.9.0

These workflows are available in 0.9.0 and are not part of 0.8.4.
Configuration Search does not require Infoblox; Site Demobilization does. Configuration
Search and the Site Demobilization configuration scan currently run on Linux and Windows
only. On macOS, the Site Demobilization network lookup and the other WebUI tools remain
available. Both configuration searches need a configured local repository. Their inputs
and results are not saved in browser storage or URLs (the address holds only how the matches table is
filtered, sorted and paged, never a search term or a match); the Site Demobilization confirmation
token stays session-owned.

### Configuration Search

Search the local repository configured in `[config_repo]`. Enter one IPv4 network,
address, site code or keyword per line. Keywords are regular expressions and need at
least five characters unless recognized as site codes. A site code searches configuration
text as a regular expression; it does not run a site demobilization check.

The WebUI supports live search. A repository explicitly disabled in `[config_repo]`
cannot be searched; enable it and relaunch. If no usable repository is configured,
check its directory and relaunch. A Site Demobilization network preview remains available
independently, but its configuration scan is refused until the repository is usable.
If a configured cache is active, the WebUI refuses the search and explains how to use
the menu or configure live search. If SD-WAN YAML search is enabled, Configuration
Search refuses the search; this integration is not supported in
the WebUI. Use the menu to include YAML results. Site Demobilization follows the menu's
core search and does not include YAML results. Inputs are limited to 200 lines, 1,024
characters per line and 64 KiB total. Search work is bounded to 10,000 entries and matches, 8 MiB of work and results, and 16 KiB per line. A limit, unreadable
file or detected source change makes the search incomplete. Narrow the search and retry.
The matches are a table with the **Filter** box and the footer of every table (up to
**All (up to 1,024)** rows a page): **Device**, **Line (from 0)** (line numbers start at
zero, as in the workbook and on the command line), **Matching configuration**, with what
matched highlighted (the search worked it out, so a long line or an odd pattern never slows the page), and **File**, with **Copy path**, which copies the file's full path
("Path copied."). While the table is in the search's order or sorted by device, a line
before each device's matches names it and counts them ("EDGE-1 · 12 matches", under the
filter, on every page). One line above the table says what was searched
("Search: 192.0.2.0/24, router-name"). On a screen of 600 px or wider the device stays in
view while the table scrolls sideways. **View matches** jumps past setup. The header's **Help** button (?) explains syntax and limits; Ctrl+Enter starts the search. Diagnostic counts expand into
invalid-input and unmatched-network lists; they start open when there are no matches.

Source identity and containment are checked, and detected changes are rejected. The
search does not take an atomic filesystem snapshot or protect against another local
process deliberately swapping and restoring paths between checks. Stop waits for search
cleanup. Earlier completed results remain labelled when a later attempt is incomplete.

Search reports may include whole configurations. Treat their contents as sensitive.

### Site Demobilization

Enter a site code and select **Look up site networks**. The first stage authenticates to
Infoblox and shows the returned networks, views, utilization and notices. Review the
preview, then select **Search configurations** to search the configured live repository,
or **Cancel** to end the check without scanning. Consent is available after a preview
page has loaded; the browser does not choose the networks or repository paths for the scan.

A check can search at most 200 distinct IPv4 networks. IPv6 and invalid network records
are skipped with notices. If discovery is incomplete, the warning remains visible during
the search and with the results; the check is partial and its report is not saved.
The preview's networks and the matches are tables with the **Filter** box and the footer of
every table (up to **All (up to 1,024)** rows a page). The matches are the table of
[Configuration Search](#configuration-search): by device, **Line (from 0)**, the match
highlighted, **Copy path** for the file. Result headings identify the site and earlier
results when available.
Cached configuration mode is unavailable in this interface and is refused on confirmation.

The configured network view applies. If no view is configured, the search uses the
views available to the account; if the view list is denied, the preview warns that access
is limited and retains available view labels. Incomplete view discovery and a denied
configured view stop the preview. The preview remains available across navigation or
reload in the same live session for up to five minutes. Cancel, a replacement lookup,
Stop, Quit or expiration invalidates it; confirmation can be used once. Automatic
reports and accumulated workbooks can contain full device configurations and earlier
results, so handle them as sensitive.

## Settings

From 0.12.0, **Settings** (in every page's tool links, and under **Setup required** on the pages that show it)
creates and edits your configuration file without a text editor. It edits the file given with
`cn-web -c FILE`, otherwise `~/.cn` (`%USERPROFILE%\.cn` on Windows), and lists every file cn
reads, in order: a later file overrides an earlier one.

- The common settings come first (the ones the terminal **Application Setup**, menu `s`, lists
  first), followed by the settings this file already sets. The terminal's **All settings**
  offers the rest too, except `[webui] omnibox`. **Show all settings** lists the rest,
  and **Find a setting** searches all of them. Each setting shows its help, its value if this
  file does not set it (inherited from an earlier file, or the default), and the template's
  example.
- **Remove** takes a setting out of the file, so the inherited value applies again. Emptying a
  box sets the setting to empty in this file; **Set empty** does the same for a setting the
  file does not have yet. An empty value overrides an earlier file; for example, an empty
  `[ssh] config_file` turns the SSH config off.
- **Create file** writes the commented `cn init` template when no earlier configuration file
  exists. Otherwise it writes only the settings you set, so that the earlier files stay in
  effect. **Save changes** rewrites only the lines that change, and keeps your comments and
  every setting the page does not show.
- Values are checked when you leave a box and when you save. Numbers must be whole (`[ping] parallel_probes` from 1
  to 1024: how many hosts Ping and the Monitor probe at once; a Monitor run uses the value it started with), an
  endpoint must be an `http://` or `https://` URL, and `[auth]` entries must be variable
  names. Patterns must be valid regular expressions.
- **Web interface** (from 0.15.0) holds `omnibox`, which turns on the optional [Start box](#the-start-box-optional) of the Subnets
  page. It is off unless set to `true`. This one is not in the terminal's Application Setup.
- If the file changed on disk after the page loaded it, nothing is saved. Reload, with or
  without your edits.
- Passwords are never shown or saved here, including the SMTP password in `[email]`. Keep them
  in the environment or a GPG file.
- After saving, **Use the new settings now** reads the configuration again in the running
  window, when no work is running (a login you typed in this window is asked for again; saved,
  environment and GPG credentials are found again). **Quit now** and starting `cn-web` again
  works too. `cn` commands use the new settings from their next run. In **Setup required**,
  **Retry setup** also reads the configuration again.

**Check setup** (from 0.15.0, at the top of Settings) runs the checks of `cn doctor` in the running window: the configuration file,
Infoblox, the credentials and, when Infoblox is set up, a sign-in, the WAPI version, the site attribute and the network
view, then the configuration repository, Active Directory, the cache and the theme. It checks the settings the window
uses now, so select **Use the new settings now** first to check what you just saved. Each check shows its status as a
word (OK, Warning, Error, Off, Info, Skipped) and its detail, as `cn doctor` prints it; an error or a warning has a
button that opens the section of Settings that holds its setting. The status line says what the check found.

- It asks for nothing. Where the sign-in dialog would ask for a login, the Infoblox checks are **Skipped** with "needs
  a sign-in": run a Subnets or IP lookup and sign in, then check again (a login this window already has is used; a
  saved login is not read). The Credentials row says "will be asked for (sign-in dialog)" where `cn doctor` says
  "(terminal)", a missing configuration file says "select Create file in Settings" where `cn doctor` names `cn init`,
  and a network view row names the setting (`[api] network_view`) where `cn doctor` names `--view`. A login this window
  already saw Infoblox refuse is not sent again: the WAPI check is **Skipped** and says to select **Sign in again** on a
  Subnets or IP page first. If a GPG credentials file is read, gpg itself may still show its passphrase prompt
  (pinentry), as for a lookup.
- No password is shown: a login written inside a URL is shown as `…@`, and a password the window knows is shown as
  `(hidden)` wherever a detail would contain it.
- It waits while Subnets, IP, Ping, Configuration Search or Site Demobilization runs (the reason is shown beside the
  button) and runs beside a Monitor. A lookup started while it runs is refused with "Check setup is running. Try again
  when it finishes." It sends at most five requests to Infoblox, each once (no retry), and each takes at most
  `[api] timeout` to connect and as long again to answer; reading a GPG file can take gpg up to 90 s, and the TACACS
  file may be read twice. A clock beside the button says how long it has run. It has no Stop, and **Quit** waits for
  it. It never saves to the report and never runs the exit actions.

While Subnets, IP or Site Demobilization show **Connect cn-tool to Infoblox**, the card runs Check setup once and lists
under "Check setup also found:" the checks that are an error or a warning, each with a link to its section of Settings
(for example **Configuration repository settings**, which opens Settings with that section open and focused).

## Reports, Stop and Quit

**The Report menu** is a button in the header of every page, between the running-job pill and **Quit
application**. It opens a small panel with one line about the workbook (`cn-report.xlsx · contains earlier data`,
`No report yet`, `Reporting is off`), the sentence "Download copies the report as it is once pending saves have
finished.", **Download accumulated report**, **Delete report…** and one status line for what the download or the
deletion is doing. The workbook is shared by all the tools, so the menu is the same on every page; a page says about the
report only what its own latest run did to it, inside its result: nothing when no save was due, **Saved to the report.**
after a save and **Not saved: <reason>.** when a save was due and did not happen (a Ping with a probe that ended in
error is not saved, and says so). **Escape** closes the menu and focus returns to the Report button.

**Delete report…** (from 0.11.0) closes the menu and asks first. Its confirmation names the report file (the file name
only) and says that it removes the whole accumulated report shared by all the tools,
including the sheets of the other tools. Results on screen, Monitor history and the
copies already prepared or downloaded stay. So do the **Download available IPs**
lists, which come from Infoblox results and the Ping history, never from the
workbook. The next saved results create a new report.

Deletion is offered only while nothing is running, no report write is pending and no
report download is being prepared. The application checks again when you confirm and
refuses if work has started in another tab meanwhile. While it runs, every open tab
shows its progress (the banner under the navigation, and **Deleting report…** in the menu), operation starts and report
downloads are disabled in all of them, and **Quit** stays available. When it ends the tab that asked shows a message
(**Accumulated report deleted.**, **No accumulated report exists.** or the reason it failed) and the menu of every tab
says **No report yet**; no tool shows an older save again until a later operation saves; that save enables download and
delete again.

The workbook is removed only after the application has taken the report's locks. If
another program holds it (Excel keeps a workbook open on Windows) or another process
holds its lock, the report stays, the message tells you to close it and try again, and
you can retry at once. If the session ends before the application confirms the
deletion, the page says so.

Automatic reporting follows `[report] auto_save`. Completed reportable lookups append
once to the configured accumulating workbook. Navigation does not save again, and
stopped one-shot or unreportable lookups add no report. Save failures leave results
available. Version 0.9.0 shows the effective report directory and warns if an
inaccessible configured directory causes startup to fall back to another directory.

**Download accumulated report** (in the Report menu) waits for pending writes and downloads a consistent copy of the
existing workbook. It does not enable reporting or save a selected view. After a failed
or disabled save, the downloaded file may contain only earlier results. The accumulated
workbook may hold earlier sensitive information as well as the current result.

**Two jobs at most: a Monitor beside one lookup.** The Monitor has a place of its own, so a Monitor and one
other job run together, and nothing else does. What may run beside what:

| Running | Can start beside it |
| --- | --- |
| nothing | any tool |
| a Subnets, IP or Ping lookup, a configuration search or a Site Demobilization check | a Monitor; no other lookup (the other four tools wait) |
| a Monitor | any one lookup (Subnets, IP, Ping, configuration search, Site Demobilization); no second Monitor |
| a Monitor and a lookup | nothing until one of them ends |

A Ping beside a Monitor means two sweeps at once, up to twice as many `ping` processes and TCP probes as either alone
(`[ping] parallel_probes` is the limit of each); lower it if the machine or the network feels it. Report downloads
work at any time. **Delete report…**, **Use the new settings now** and **Retry setup** wait until both jobs have ended,
and each says so where it is: the Report menu shows under its buttons, and Settings under **Use the new settings
now**, "Monitor is running. Delete report is available once nothing is running or saving." (a lookup is named the same
way). A report deletion in progress holds every start, the Monitor's included.

A **pill in the header** of every page names each running job, how far it is (a Ping's hosts probed, a Monitor's round)
and how long it has run, one pill for the lookup and one for the Monitor, each leading to its tool. A page that does not
own a running lookup shows a banner under the navigation: what runs, since when (UTC), and that other lookups wait until
it finishes, for example "Ping is running: 1,024 hosts, since 10:34 UTC. Other lookups wait until it finishes." A
Monitor has no banner, because it makes no tool wait. The page's start button stays disabled while a lookup runs, and
the page says once when a job of another tool has ended. The status line of the page that owns a job reads **Running:**
with the stage (and the count, for Ping and Monitor), with the elapsed time beside it. While a Monitor runs, its rounds
go on and its page stays live whatever else runs.

**Stop** is on the page of the tool that owns the running job, and it ends only that job: **Stop lookup** on Subnets
and IP, **Stop Ping**, **Stop search**, **Stop site check** and **Stop this session's monitor**. From any other page
the header's pill has **Stop…** beside each job that page does not own (**Stop Monitor…**, **Stop Ping…** to a screen
reader): it asks first, naming the run ("The Monitor is running: 320 hosts, 30 rounds. Stop ends it once the probes in
flight have finished, and saves what it has."), with **Cancel** selected, and then stops that job alone; the other job
runs on. If the job ended while the question was open, nothing is stopped. Stop cooperatively prevents new work after
in-flight requests finish within configured timeouts. It is disabled during saving, with one exception: a lookup that waits to save because the other job holds the
report (the status line says "Waiting to save the report…", the pill "waiting to save") can be stopped, and then it
is not saved. A Monitor that saves cannot be stopped again: it saves what it has. From 0.15.0 the Monitor's
status line says which of the two it is doing after **Stop**: "Stopping… waiting for probes to finish" while the probes
in flight end, then "Stopping… saving the report" while its rounds are written to the report. The save can take a while
with a large report, or while another cn-tool process uses the report, and **Run monitor** is offered again when it is
done. In 0.9.0, Subnets and IP can retain
completed fetch-stage data. Their resolution is collected per input, so stopping during
multi-view resolution can omit an input even if one view has answered. Existing completed
results and reports remain available. A stopped
configuration search or Site Demobilization check does not publish unfinished matches
or save a report. A stopped Monitor saves the rounds it has.

**Quit application** runs configured exit actions once (including email and
delete-after-send when enabled), then closes the worker and server. In 0.9.0,
Quit stops Monitor and waits for cleanup and any report save already in progress; other
active work drains. Quit also stops active configuration searches, including Site
Demobilization.

Quit closes at once when nothing would be lost. Otherwise it asks first, with **Cancel**
selected, and names each thing it will do:

- a running Subnets, IP or Ping lookup is finished and saved before the application closes;
- a running Monitor is stopped and saves what it has (with a lookup running too, one question names both);
- a running configuration search or Site Demobilization check is stopped, and its results
  are not saved;
- a report save in progress is waited for;
- a report download that is being prepared is cancelled;
- a report deletion that has not finished is cancelled, so the report can stay;
- unsaved changes on Settings are lost;
- then the configured exit actions run (for example the report e-mail) and the
  application closes.

After Quit every open tab shows one card: cn-tool has quit, the tab can be closed, and
`cn-web` or the cn-tool Web shortcut starts it again. No tab offers to reconnect.

Closing a tab does not run exit actions. An unexpected worker failure is displayed
without rerunning work or replaying email: the tools show one card with the reason and
**Quit application** (a failed session still runs until Quit, and starting `cn-web` would
reopen it), while Settings stays usable. Ctrl+C also stops a local WebUI session
cleanly on Windows (from 0.8.4; 0.9.0 to 0.11.0 also printed a traceback from a
background process as they ended, which 0.11.1 removes); interruption skips normal
exit actions inappropriate for a canceled session.
