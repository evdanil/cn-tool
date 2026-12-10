# Ping and monitoring

[Documentation](README.md) · [Project README](../README.md)

## Bulk ping (`cn ping`)

```bash
cn ping 10.1.2.3 web01.example.net
cn ping 10.1.2.0/28 --tcp 22,443 --format md
cn ping db01 --tcp 5432 && echo '5432 is open'
cn ping 2001:db8:20::5 --format md
```

Targets are IP addresses of either family, host names and networks (IPv4 up to a /16, IPv6 up to a
/112). A single address is pinged as given, `127.0.0.1` and `::1` too. Names are resolved once, to
an IPv4 address or, only when the name has none, to an IPv6 address, and ICMP and TCP use that
address; a name that does not resolve is listed in `not_found` as `no such host`. A link-local
IPv6 address needs its interface (`cn ping fe80::1%eth0`), and an IPv4-mapped one is refused with
the IPv4 address to use. `--tcp PORTS` also connects to up to 5 TCP ports (1-65535) and allows at
most 1,024 hosts (a /22, or an IPv6 /118). Every probe gives up after 3 seconds. Hosts are probed 100 at a time;
`[ping] parallel_probes` (1 to 1024, see [Configuration](configuration.md)) changes how many for `cn ping`, the menu, the
Ping Monitor and the browser. It is an upper bound: on Linux and macOS every ping keeps a file open and every TCP probe
another, so when the system's open-file limit is too low even after `cn` has raised its own, fewer run at once and a
line on stderr says how many (`cn: ping: this system's open-file limit (256) allows 104 probes at once, ...`); the
default, 100, is never lowered. A high value can also meet process and thread limits: a ping that cannot start for want
of a file or a process is that host's `ERROR`, and a TCP probe that gets no thread is an `error` cell. ICMP runs the
system's `ping`: on Linux `ping -n -w3 -c2` for both families, so `ping` must take IPv6 literals
(current iputils does); on macOS `ping -n -c 2 -t 3`, and `ping6 -n -c 2` for IPv6 (it has no
deadline flag, so `cn` stops a ping still running after 7 seconds); on Windows `ping -n 2 -w 1500`. On
Windows cn counts the reply lines instead of reading Windows' summary, which is in the user's language,
so the answer is the same in every language.

Columns: `host`, `address`, `result` (the ICMP result alone, whatever the ports did: `OK`,
`OK (1/2 replies)`, `NO RESPONSE`, `NO ROUTE`, `ERROR`,
or `not run` when ICMP was skipped) and one `tcp_<port>` column per port: `open`, `closed` (refused
or reset; a firewall that rejects connections looks the same), `timeout`, `unreachable` or
`error`. `NO ROUTE` is an IPv6 ping from a Linux or macOS host that has no route to the address or
no IPv6 (`ping` printed no counts and says `Network is unreachable`, `Address family not supported`
or, from macOS `ping6`, `No route to host`); it is the ICMP side of `unreachable`, so a run in which
nothing else answered exits 1, not 3. (On Windows the same case reads `NO RESPONSE`: the exit status
is 1 either way.) The columns follow the arguments: `--tcp 22,443` always gives `tcp_22` and
`tcp_443`. Without a `ping` command `cn ping` exits 2; with `--tcp` it skips ICMP and the ports
decide the status.

## Ping monitor (`cn monitor`)

```bash
cn monitor 10.1.2.0/24 --for 2h --every 1m        # watch for 2 hours, then print the summary
cn monitor 10.1.2.0/28 --every 30s                # until q or Ctrl+C
cn monitor --file sites.txt --tcp 22              # one round, recorded, with the earlier rounds
cn monitor --list                                 # the recorded requests, running ones included
cn monitor --show a3f9 --since 24h --format md    # a summary from the history; nothing is pinged
cn monitor --show a3f9 --available                # also the IPs that never replied (see below)
cn monitor --follow a3f9                          # the live view of a run another process records
cn monitor --rerun a3f9 --for 8h                  # a3f9's targets and ports again, its interval, 8 hours
cn monitor --runs a3f9                            # list the full run IDs for a request
cn monitor --delete-run RUN_ID                    # delete one run (asks first)
cn monitor --delete a3f9                          # delete a recorded request (asks first)
cn monitor --clear --yes                          # empty the history, without asking
```

`cn monitor` (menu item `m`, "Ping Monitor") pings `cn ping`'s targets, with the same limits and
`--tcp`, round after round, and records every round in the ping history. Its summary says which
hosts were seen, when first and last, in how many rounds, and when they stayed online
(`09:00–09:41, 09:55–now`, UTC). A crontab line that records one round every 5 minutes:

```
*/5 * * * * cn monitor --file sites.txt --since 0m --format json >/dev/null
```

- **How long.** Without `--every` and `--for` a run is one round. `--every INTERVAL` (`30s`, `5m`,
  `1h`; at least `10s`) starts a round every INTERVAL, until `q` or Ctrl+C unless `--for DURATION`
  (`30m`, `2h`, `1d`) ends it; `--for` alone pings every minute. Rounds start on a grid of slots
  (the start plus a whole number of intervals): a round that overruns skips the slots it covered,
  and the next round starts at the next slot, never right after the late one. Names are resolved
  again in every round.
- **Earlier rounds.** The summary adds the rounds of the same request that the history already
  holds, so a second run continues the record. `--since WHEN` (`24h`, `7d`, `2026-10-01`, UTC)
  keeps the earlier rounds from WHEN on; `--since 0m` takes this run's rounds only. The same request
  means the same targets, normalised and sorted (`10.1.2.5/24` is `10.1.2.0/24`, a name is lower
  case, order and duplicates do not matter), the same TCP ports and the same expanded host list. An
  edited `--file` is a new request, and so are the same targets with other ports.
- **The live view.** While a run goes on, and stderr is a terminal, every address of a small
  network is one character, one block per subnet and a `Hosts` block for single addresses and
  names; when they do not fit the terminal, one counter line per target replaces them. A host that
  comes or goes prints a change line above the view.

  | Character | Meaning |
  | --------- | ------- |
  | `!` | replied (in the warning colour when only some echo requests did) |
  | `R` | rejected: the host itself sent an ICMP error, so it is up, behind its own firewall |
  | `T` | silent to ping, but a TCP port answered (only with `--tcp`) |
  | `x` | gone: not seen now, but seen earlier in the window |
  | `U` | unreachable: never seen, and an ICMP error came from another address (a router, a firewall, this host), or IPv6 `NO ROUTE`; it stays until the host is seen |
  | `E`, `?` | the probe failed; the name did not resolve |
  | `.` | silent: no answer (a firewall that drops looks the same) |

- **The table** (`v`) has a row for each host seen so far: `Host`, `Flag` (its character in the
  grid, in the grid's colour; the legend under the table lists the flags that its rows show),
  `Latest ping`, one `TCP <port>` column for each `--tcp` port (the port's state in the latest
  round: `open`, `closed`, `timeout`, `unreachable` or `error`; empty for a host that was not seen
  in it), `Last seen` and `Seen`. `Latest ping` is the ICMP result alone: `OK` means the echo
  requests were answered, whatever the ports did, so a host can be `OK` and have a `closed` port,
  and a `T` host reads `NO RESPONSE` with its open port beside it. A narrow terminal drops the
  columns `Last seen`, `Seen` and the ports (the last first), in that order.
- **Keys**, read only when stdin is a terminal: `q` or the first Ctrl+C ends the run, drops the
  round in flight and prints the summary of the finished rounds; a second Ctrl+C stops at once
  (exit 130 on the command line); `v` switches between the grid and the table. On Linux and macOS,
  SIGTERM and SIGHUP end a run as `q` does. Without a terminal (cron), or in the background
  (`cn monitor ... &`, or Ctrl+Z and `bg`), nothing is drawn and no key is read, and stdout gets
  only the result.
- **`REJECTED` and `UNREACHABLE`**, read by the monitor only: when `cn ping` reads `NO RESPONSE`,
  the monitor looks for an ICMP error in the ping's output, and its sender decides: the pinged
  address is `REJECTED`, any other address (or, on macOS, a local send error) `UNREACHABLE`. A
  reply always wins, and a line that cannot be placed stays `NO RESPONSE`. Windows prints an IPv6
  ICMP error without its sender, so an IPv6 target there is only ever `!` or `.`. `cn ping` is
  unchanged.
- **`--list`** lists the recorded requests, newest first: `ID` (8 hex digits, the same in every
  run), `Targets` (the newest run's `--file` name, then the targets), `TCP`, `Runs`, `Rounds`,
  `Last round` and `State`: `running: round 14 of up to 120, next at 09:15:00`, `finished`,
  `stopped early`, `failed`, or `lost at 09:14:00` (the process ended without saying so: killed, a
  reboot, a closed console on Windows; a run is lost when it has given no sign of life for 2.5
  intervals or 60 seconds, whichever is longer, or its process on this machine is gone).
  **`--show ID`** prints a recorded request's summary from the history; `ID` may be a prefix of at
  least 4 hex digits that only one request starts with. **`--follow ID`** draws the live view of a
  run that another process records, until it ends or `q`, then prints the summary (at once, with a
  note on stderr, when nothing records the request); it needs a terminal on stderr. **`--rerun ID`**
  runs a recorded request again: its stored targets and TCP ports (a `--file` is not read again),
  with the interval and length of its newest run that pinged round after round (one round if none
  did); `--every` and `--for` change them, each alone. On a terminal one line says what is reused. A
  request with a run going on is refused (exit 2), so a crontab line such as `0 8 * * 1-5 cn monitor
  --rerun a3f9 --for 8h --format json > /var/tmp/a3f9.json` never starts a second run. An override
  sticks: the run a rerun starts is the newest run that pinged round after round, so it is the next
  template, and `--rerun ID --for 8h` makes a later plain `--rerun ID` run for 8 hours too (the
  one-round runs that cron feeds never replace it). **`--runs ID`** lists the full run IDs for a
  request; **`--delete-run RUN_ID`** removes one exact run and its rounds, preserving other runs of
  the request. If deletion exceeds its SQLite execution budget, it rolls back and leaves the run
  intact; stop other monitors and use `cn-mon --delete-run RUN_ID` for an oversized run.
  **`--delete ID`** deletes one recorded request, a
  row of `--list`, with every run, round and result of it, and **`--clear`** deletes every request.
  All three ask first (`... Delete it from <file>? This cannot be undone. [y/N]`): only `y` or `yes`
  deletes, anything else leaves the history alone (exit 1). Without a terminal they exit 2 and say so;
  `--yes` (`-y`) deletes without asking, and goes with `--delete-run`, `--delete` or `--clear` only.
  Deletion is refused (exit 2) if a selected run is active or its owner cannot be verified. A stale
  heartbeat alone does not establish that a local or remote process has stopped.
  None creates the history file, and `--clear` gives the space back but keeps the file (`--list`
  then exits 1).
- **The menu.** Item `m` opens at the list of recorded requests (at the target prompt when nothing
  is recorded). A number shows that request's summary, where a window (`24h`, `2026-10-08`) narrows
  it, `g` draws the grid of the last round, `f` follows the run going on, `n` starts a new run of the
  same targets, `r` runs the request again with the plan its keys line names, asking nothing, and `d`
  deletes the request after the `--delete` question (`r` and `d` are offered while no run of it goes
  on). At the list, `c` clears the history after the `--clear` question. A new run asks item 6's
  questions, whether to include the earlier rounds, then `Run for how long` (Enter: one round) and
  `Ping every` (Enter: 1m). With `[report] auto_save` the "Ping Monitor" sheet gets every host seen,
  with every online period.
- **The history** is an SQLite file, `[ping] history_file` (default `~/.cn-ping-history.db`), kept
  for `[ping] history_days` days (default 180 from 0.10.0, 30 before; an Unseen list rests on
  it, see below). It is one file per machine: SQLite's WAL journal does
  not work over a network file system, so a home directory on NFS or SMB works for one machine at a
  time. `--list`, `--show`, `--follow`, `--rerun` (before its run) and the menu's list never create or
  change it. Only a run (and its prune), `--delete`, `--clear` and the menu's `d` and `c` write, and
  the last four never create the file. A killed run keeps every round it finished and shows as
  `lost`. A history that cannot be written is reported once (`cn: monitor: history: ...`) and the run
  goes on without it, with exit status 3; so does a Python built without `sqlite3`.
- **The extra file.** From 0.16.0, what the browser interface keeps about saved targets and
  runs (the descriptions of **Get descriptions** and the Infoblox names a monitor recorded with its
  rounds) is in a second SQLite file beside the history, its name with `-extra` after it
  (`~/.cn-ping-history.db-extra`). The history file itself keeps the format that `cn monitor`,
  earlier versions and other programs reading it know, and nothing is added to it. The extra file is
  made the first time something is saved in it, and what it holds about a deleted target or run is
  removed by the next delete, clear or run. Move, copy or remove the two files together; without the
  extra file the history works as before, with no descriptions or recorded names. From 0.17.0, a
  names lookup also saves the network view in that file. Version 0.16.0 can still use the same files.

### Infoblox names from the command line

```bash
cn monitor 10.1.2.0/24 --every 1m --names --view prod
cn monitor --rerun a3f9 --names
```

From 0.17.0, `--names` asks Infoblox for names and descriptions once before the first round. After sign-in, the
two-minute lookup budget covers network view discovery, target resolution and the names requests. Requests already
underway can finish after that limit. **Infoblox name** and **Description** appear in the final
**seen**, **latest** and **unseen** output when those sections are present. The Monitor records the names and view
with the run, so you can open its recorded names in the browser's History. The live view and workbook keep their probe
columns.

`--view NAME` and `--all-views` override the saved or configured choice. `--rerun ID --names` uses the first view its
template run recorded. For matching targets, a new run uses the latest view from the newest run that recorded one.
Without a saved choice, the lookup uses `[api] network_view` or Infoblox's default view.

For cron, use a configured Infoblox account and a credential source available without a prompt, such as
`INFOBLOX_USER` and `INFOBLOX_PW`. See [Credentials](credentials.md).
For options and status codes, see [Command line](cli.md).

## Never-seen IPs (Show Available)

From 0.10.0, `cn monitor TARGETS --available` and `cn monitor --show ID --available` list the IPs of a target
line that never replied in **any** round the history holds. The browser's **Show Available** checkbox on the History tab
of Monitor shows the same list (see the [WebUI guide](webui.md#monitor)). A scheduled job that pings a few subnets every
hour has, after three or four months, the evidence to find the IPs nothing ever answered from, and their Infoblox records
can then be checked and the unused ones cleaned up.

```bash
cn monitor --show a3f9 --available                  # the IPs that never replied, with the evidence
cn monitor --show a3f9 --available --format csv     # the same as rows for a spreadsheet
cn monitor --file sites.txt --every 1h --for 1d --available   # run, then list them
```

**A list is a lead, not proof.** Unseen means no reply to **this machine** during the rounds kept. A host that is
firewalled, asleep or unplugged looks the same, so check with the owner or the Infoblox record before you delete anything.

**One target line, one history.** A target line is a request: its targets (normalised and sorted, so `10.1.2.5/24` is
`10.1.2.0/24`), its TCP ports and the hosts they expand to. History is not shared between lines. If you add a subnet to
a `--file`, edit a target or change `--tcp`, the new line starts with an empty history for every subnet in it, and an
IP that replied under the old line is Unseen in the new one until it replies there. The `Since` column shows how far back
the evidence goes.

| Status | Meaning | The IP's observations |
| ------ | ------- | --------------------- |
| `Seen` | replied in at least one round kept | any `!`, `R` or `T` |
| `Unseen` | never replied, in at least one round where the probe ran | only `.` and `U`, perhaps with some `E` or `?` |
| `Not tested` | no round could test it | only `E` and `?` |

A failed probe (`E`) and a name that did not resolve (`?`) are not evidence of silence, so they are not counted as
rounds for that IP: `Seen` reads `0 of 2,880 rounds` (the rounds that tested it) and `Failed rounds` counts the others.

`--available` adds the section `unseen` with the `Unseen` and `Not tested` rows, in host order; the other sections keep
their meaning. Its columns are `Host`, `Status`, `Seen`, `Failed rounds`, `Since` (the oldest round kept for the line,
UTC) and `Note`; in JSON `seen_rounds` and `rounds` are numbers instead of `Seen`'s text. With targets the list is read
after the run, so the run's own rounds count. An empty section does not print in the table, markdown or CSV formats, so
when the history holds the request and no IP is Unseen or Not tested, stderr says `cn: monitor: no never-seen IPs: every
host of this target line replied at least once`; stdout and the exit status stay as they are.

**Silent subnets.** If no IP of a subnet in the line ever replied, this machine may simply be unable to reach it. Its IPs
stay Unseen, each of those rows carries the `Note` `no IP in this subnet ever replied`, and stderr says `cn: monitor: no
IP in 10.1.2.0/24 ever replied; this machine may not be able to reach it`. Treat them as untested, not unused.

**Combinations and exit status.** `--available` goes with targets or `--show`. `--available` with `--since` exits 2, because
never seen means the whole history, and so does `--available` with `--list`, `--runs`, `--follow`, `--delete`,
`--delete-run`, `--clear` or `--rerun`. It changes no other exit status, no prompt and no report. Exit status 3 means the history could not be read
for the list (the summary is still printed).

**Retention.** The list rests on the rounds kept. Every run deletes the rounds older than `[ping] history_days`, which is
180 from 0.10.0 unless you set it (30 before; a configuration that sets a value keeps it), and deleted rounds do not come back. Set it
to cover the period you want to judge: with 30 days, an IP that last replied five weeks ago looks never seen. The
configuration a run loads applies to the whole history file, so two schedules with different `history_days` prune to the
shorter one. A longer history takes more disk: a /16 pinged hourly for 180 days, with 500 hosts replying in each round,
measured 406 MB and 3.3 s to read for the list.
