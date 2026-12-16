# Infoblox lookup reference

[Documentation](README.md) · [Project README](../README.md)

## Access and setup

Infoblox lookups use the NIOS Web API (WAPI) over HTTPS. Before using them, ask
your Infoblox administrator to confirm the following:

1. **Account and API access:** You have an active Infoblox administrator account,
   local or remotely authenticated, with a username and password accepted by WAPI.
   Browser SSO/SAML sign-in alone cannot be used by cn-tool; ask your administrator
   for credentials accepted by WAPI. The account's admin group must allow API access.
   For a limited-access group in Grid Manager, check **Administration →
   Administrators → Groups**, then the group's **Allowed Interfaces → API**
   setting. GUI access alone does not grant API access. Group settings and labels
   can vary by NIOS version; see Infoblox's [NIOS 9.0 admin-group documentation](https://infoblox-docs.atlassian.net/wiki/spaces/nios90/pages/1471316391/Creating%2BLimited-Access%2BAdmin%2BGroups).
2. **Permissions:** The group or its roles grant read access to the relevant network
   views and IPAM, DNS and DHCP objects. The data and details returned depend on
   those permissions. cn-tool's Infoblox lookups read grid data, so a suitably
   scoped read-only account is appropriate; superuser access is not required.
3. **Connectivity:** Your computer can reach the grid's WAPI endpoint over HTTPS,
   and any firewall or Infoblox access-control rules permit your connection.
   Trust the server certificate using the appropriate CA for your environment.

Run `cn init` if you do not already have a configuration, then set `[api] endpoint`
to your grid's WAPI URL and supported version, for example:

```ini
[api]
endpoint = https://gm.example.com/wapi/v2.12/
verify_ssl = true
```

Configure the account and password using the [credentials guide](credentials.md),
then run `cn doctor` to check the connection. A successful connection does not
guarantee access to every view or object; try a lookup for data you expect the
account to see. If authentication is refused, check the credentials and the
group's API access with your administrator before retrying. If a lookup is empty
or incomplete, also check the account's object permissions and network-view scope.
Ping and local configuration tools can run without Infoblox.

## PTR, DHCP utilization and child containers

`fqdn` returns one row per address: `ip`, `name`, `type` (`A`, `AAAA`, `HOST` or `CNAME`),
`canonical` (a CNAME's target), `DNS view` (only on a grid with several DNS views, or with a view
selected), `zone`, `TTL` (empty = the zone default) and `PTR`. Rows are sorted by name, type,
address and DNS view, and a record held in several DNS views is listed once per view. Five requests
run for each prefix: the four record types and the PTR records of the same names.

| `PTR` | Meaning |
| ----- | ------- |
| `ok` | a PTR record on the grid at this address, in the record's DNS view, points back to the name (in any DNS view for a row without one) |
| `missing` | no such PTR record does, in the record's DNS view (in any DNS view for a row without one); `cn ip <address>` shows the PTR the address has |
| `host record` | the host record is configured for DNS, so it publishes its own PTR; not checked |
| *(empty)* | a CNAME row, or the PTR check could not run (a warning says why) |

A host record that is not configured for DNS (DHCP/IPAM only) is checked like an A record: `ok` or
`missing`. A record type whose search fails adds a `warnings` row and makes the status 3; the other types are
still listed. `ip` adds `PTR name` (one extra request per address that has a PTR record; a failed
lookup is a warning and status 3); on a grid with several network views a row shows only the PTR
records of its own network view.

### Comments

`ip` ends every row with two columns (JSON `comment` and `subnet_description`):

- `Comment`: the comments of the objects at the address, in the order fixed address (a reservation
  is one), host record, A or AAAA record, PTR record; each text once, joined by `; `. At most four
  objects are read for an address in a network view (the cell then ends with ` (+N more)`, or reads
  `(no comment; N more not read)` when none of those read has one), and leases are never requested.
- `Subnet description`: the comment of the network that holds the address, in the row's network view.

The object comments of a run are read in one batch for every 100 distinct objects: a POST to the WAPI
`request` object whose entries are all reads (cn-tool sends no other POST and changes nothing on the
grid). Each distinct network adds one request. If the grid does not answer the batch, for example
because the account may not POST, cn-tool reads each object with a request of its own, within
`[api] max_workers`, and the result is the same; that grid is not asked for a batch again while cn-tool
runs. One lookup reads at most 1,000 objects, and stops asking after eight failed requests in a row.
When `[api] endpoint` names WAPI v2.13.1 or newer, `ip` and `subnet` also ask each IPv4 address for its own
comment, and an address used by exactly one object takes its comment from that answer, so that object is
not read; the cells are the same and fewer requests are sent. Older versions do not have that field.

- A comment read that fails (a timeout, a server error) leaves an empty cell and a `warnings` row for the
  address (`comment lookup failed: …` or `subnet description lookup failed: …`), status 3, as a failed PTR
  lookup does.
- An account without permission to read an object type (the grid answers 401 or 403 to the read) is not a
  failure: the cells stay empty, the status does not change, and one `warnings` row for the run names the
  types, for example `comments of host records not readable (permission)` (its `object` is `comments`).

`subnet` ends three detail tables with `comment`: `DHCP range` and `fixed addresses` show the
object's own comment, and `IP addresses` the comments of every object at the address, as `ip` shows
them: the fixed address first, then the host record, the A or AAAA record and the PTR record, each text
once. The five lookups of a subnet stay five (the used-address lookup also asks for `objects`); the
host, A/AAAA and PTR comments are then read in batches of 100, for every row: 3 more requests for a /24
with 250 used addresses, 100 more for a subnet at the 10,000 row paging limit. A failed read keeps the
rows and adds the `warnings` row `IP address comments: not read for N addresses: …` (status 3);
comments the account may not read are one `warnings` row and no change of status. Neither affects the
`unused addresses` list.

In the report, "IP Data" has `Comment` and `Subnet description` as its last columns, and "Subnet
Data Detail" has `Comment` and `DHCP Scope Comment` after `Notes`. Rows saved by an earlier
version keep their own header row; new rows follow under the new header.

`subnet` and `site` show `DHCP utilization %`: the WAPI `dhcp_utilization` value taken as per mille,
so divided by 10, with one decimal. `subnet` leaves it empty for a subnet without a DHCP range and
adds `utilization %`, `utilization status`, `leases`, `static` and `total` to each DHCP range;
`site` does not read ranges, so a subnet without one shows `0.0` there and IPv6 rows are empty.
Infoblox has no DHCP utilization for an IPv6 network or range, so those cells are empty for an IPv6
subnet too, and it has no `DHCP failover` rows. An input shorter than /30 (IPv6: /126) also lists
its child containers (`container`, `child container`, `comment`, `utilization %`); they are not
expanded, so query one to see its subnets.

When Infoblox returns child networks without an exact network match for the submitted CIDR, both Subnets and
`cn subnet` keep the child results and show a warning. If those results leave a gap, the warning names one uncovered
prefix. Verify the CIDR, try a smaller prefix, or look up a few known host IPs in the uncovered range to find their
subnets. The warning reflects the records returned by Infoblox and the network views searched.

To check coverage gaps automatically, set `subnet_discovery_requests = 4` under `[api]` in `.cn`, or search for
`subnet_discovery_requests` in Settings. The limit applies to the whole Subnets lookup across
its inputs and views. Use `0` to disable discovery (the default), or set a limit up to `8`. The lookup checks
uncovered prefixes directly, then samples their midpoints with Infoblox's containing-network lookup. It splits
the largest remaining prefixes into halves, skipping branches covered by a confirmed subnet. A missed sample
leaves both halves eligible for discovery. Any remaining gaps are still reported.

## Unused addresses (Show Available)

From 0.10.0, `cn subnet --available` lists the addresses of each IPv4 subnet that have **no record of any
type** in Infoblox, and the **Show Available** checkbox on the browser's Subnets page shows the same list as **Unused
addresses**. Both work from the lookup that is already made and send no extra request.

```bash
cn subnet 10.1.2.0/24 --available
cn subnet 10.1.2.0/24 --available --format json | jq -r '.unused_addresses[].ip_address'
```

An address is unused when it is a host address of the subnet (never the network or broadcast address) and is in none of
four lists: `fixed addresses` (reservations included), `DNS records`, `DHCP range` (every address from its start to its
end, so a reserved range is never listed) and `IP addresses` (every other used address). cn-tool does not use the grid's
own `UNUSED` status, because it also marks reserved-range addresses. Each network in each network view has its own
list: `10.1.2.0/24` in `default` and in `lab` are judged apart.

**Unused means no record in Infoblox.** It does not mean that nothing answers on the address: a device can use an address
that nobody recorded, so ping it or monitor it before you assign it.

`--available` adds the section `unused addresses` before `warnings`, with the columns `network view` (in the runs that
show it, see [Network views](#network-views)), `network` and `IP address`; without the option the section, JSON key
included, does not exist. `--format csv` carries it as the rows whose `section` is `unused addresses`, and a report is
unchanged. An empty section does not print in the table, markdown or CSV formats, so that "nothing is unused" would look
like "the option was ignored": when a subnet was found, nothing was refused and no address is unused, stderr says
`cn subnet: no unused addresses`. Stdout and the exit status stay as they are. In the browser the table has a `network view` column where the other tables show it, then `IP address`,
the text filter and paging apply, and **Download available IPs** saves a CSV of every subnet in the result, with
the same columns as the command line section, followed by a `warnings` section with a row (`network view`, `network`,
`warning`) for every input that could not be listed, as `--format csv` writes them. A refused subnet is named beside the
button with its reason, and so it is in the file: a short file cannot pass for a complete one. The panel counts networks
(`Unused addresses: 344 in 2 networks`) and says what the list means.

**When there is no list.** An empty answer looks exactly like an empty subnet, so a list is given only with positive
proof: the lookup confirmed that exact network in that view, and neither it nor the lookups of its four lists failed or
reached the 10,000-row limit. Each of the four lists answered for that view: a list request that answers "does not
match any network" (a network split or deleted while it was being read) is not an empty list, and neither are rows that
name no view beside rows that do. Each was asked of that view (the grid's views could be listed, or a view was selected
with `--view` or `[api] network_view`), and the subnet is IPv4 with at most 65,536 addresses (a /16). Otherwise the subnet
is **refused**: it is named with one of these reasons, and shows no rows. A failed lookup is checked first, so a network
lookup that failed reads `its records could not all be read`, never `not a network in Infoblox`.

| Reason shown | When |
| ------------ | ---- |
| `not a network in Infoblox` | the prefix is not itself a network that Infoblox holds in that view, often a mistyped mask (a `10.1.2.0/25` inside a managed /24) |
| `its records could not all be read` | a lookup of the subnet failed (the one that confirms the network included), was cut at the 10,000-row limit, or answered that the network does not exist after the network lookup had found it, or (in the browser) the lookup was stopped |
| `the network views could not be listed, so records in other views may be missing` | the grid's view list could not be read, and no view was selected (`--view` or `[api] network_view`) |
| `a container, not a network` | a child container: it is listed in `child containers`, never expanded |
| `IPv6 subnets are not listed` | the subnet is IPv6 |
| `too large to list` | the network has more than 65,536 addresses |

A list is only as complete as what your Infoblox account can read, so use an account that can read every record type in
the network.

On the command line a refusal is a `warnings` row (`no unused addresses listed: <reason>`), a line on stderr that names the
input, and exit status 3, so that a script cannot take "could not tell" for "nothing is free". That includes a prefix that
exits 1, and a container-only prefix that exits 0, without the option. The other subnets of the run are still listed. A
failed lookup gives no list for its input, and a stopped lookup in the browser gives none at all, because a half-read
subnet cannot be shown to hold no records.

## Network views

A network view is an Infoblox partition of the IP space: the same network, address or name can
exist in several views, each with its own data. A grid with one view has nothing to choose, and
nothing changes there.

By default `ip`, `subnet`, `fqdn` and `site` search every network view and list one row per view
that holds the object. Searches by network or record name can span views in one request.
Address-keyed searches and requests for a network's objects need an explicit view to avoid
default-view-only answers. On a grid with several views, cn repeats those requests for each
applicable view and joins the results. Choose one view instead with:

| Choice | Effect |
| ------ | ------ |
| `--view NAME` | search only this network view (matched exactly; `cn doctor` lists the names) |
| `--all-views` | search every view, even when `[api] network_view` is set |
| `[api] network_view = NAME` | the view every lookup searches when no option is given, in the menu too; empty (the default) searches every view |

`--view` and `--all-views` work on `ip`, `subnet`, `fqdn`, `site` and `doctor` (the last one given
wins), then `[api] network_view`, then every view. `--view ""` is refused (exit 2); `ping` and
`diff` take neither option. One view can be named at a time.

```bash
cn ip 10.20.0.5 --view lab
cn ip 2001:db8:20::5 --view lab
cn subnet 10.20.0.0/24 --all-views --format json
cn site syd --view prod --format md
cn fqdn web01 --view lab
cn doctor --view lab
```

**The view column.** `ip` shows `Network view` first; `subnet` shows `Network view` in the summary
(after `Original Input(s)`) and `network view` first in its detail sections; `site` shows
`network view` first; `fqdn` shows `DNS view` before `zone`. In `table`, `md`, `csv`, the menu and
the xlsx report the column shows when a view is selected, when the grid has more than one network
view (`fqdn`: more than one DNS view), when the rows of a run name two views, or when the grid's
list of views could not be read. Otherwise it is left out, so a grid with one view prints what
0.3.0 printed. JSON always carries `network_view` (`fqdn`: `dns_view`) in these rows, on every
grid, so a script that counts rows on a multi-view grid should key on it:

```bash
cn ip 10.20.0.5 --format json | jq -r '.ip_information[] | "\(.network_view) \(.subnet)"'
```

- **`ip`**: one row per address and network view. Address and applicable PTR requests use the
  same view scope, and PTR results stay with that view's row. A record from another view does
  not populate a row for the selected view.
- **`subnet`**: five requests per network on a grid with one view, and `1 + 4k` on a grid with k
  views (the network lookup once, the DNS records, ranges, fixed addresses and used IP addresses
  once for each view). The answers are split by view into one summary row and one set of details per
  view. The 10,000-row cap of a list is per view and per list, and the warning says which list was
  cut. The menu names the view (`Details [2/2] for: 10.20.0.0/24 in network view lab`), and the "Subnet Data
  Detail" sheet gets `Network view` on every row.
- **`site`**: one row per network and view, in the grid's order.
- **`fqdn`**: rows are sorted by name, type, address and DNS view, and a record in two DNS views is
  two rows, also on a grid with one network view and split-horizon DNS (`internal`, `external`).
  The `PTR` verdict is checked in the record's own DNS view, so an `external` record with no PTR
  in `external` reads `missing`.
- **`fqdn` with a view**: A, AAAA, CNAME and PTR records are searched in each DNS view of the
  network view and host records by network view, `1 + 4k` requests for k DNS views (5 without a
  view). If the PTR search of one DNS view fails, only that view's `PTR` is left empty, and an
  IPAM-only host may then read `missing`. A view with no DNS view searches host records only, and
  stderr says so.

A selected view is checked after the login and before the first lookup (in the menu, before any
input, with a banner naming the view). A view that is not on the grid exits 2 with
`no network view 'prd' on the grid (--view); network views: default, prod, lab`; a name that is a
DNS view's says `use --view <network view>`, and a name that differs only in case says
`did you mean 'prod'?`. If the list of views cannot be read while one is selected, the exit is 3
with `check with: cn doctor`. With no view selected an unreadable list is not a failure: the lookup
runs without a view and the column shows.

`cn doctor` adds a `Network view` row after `Site attribute`: the grid's views, the view the lookups
search and, for a selected view, its DNS views. On a grid with several views and none selected it
runs a probe (two requests): it asks the first non-default view for one network, then asks for that
network without a view; if the answer does not name that view, the row is a `warning`. The Setup
menu status block has an offline `Network view` row (`every view ([api] network_view not set)`).

The list of views is one small request, read at most once per lookup and only when `[api] endpoint`
is set and the answer needs it. Selecting one view bounds the address-keyed requests to that
view. With every view selected, request counts can grow with the grid's view count; the
`subnet` and `fqdn` counts above describe their collection requests.

## IPv6

`ip`, `subnet`, `ping` and Bulk DNS Lookup take IPv6 addresses and prefixes, in the menu and on the
command line, and so do bare objects. `fqdn` and `site` always did. Network views work unchanged.

```bash
cn 2001:db8:20::5 2001:db8:20::1:a --format md
cn subnet 10.20.0.0/24 2001:db8:20::/64 --format json
cn ping 2001:db8:20::5 web06.example.net --tcp 443
cn ping fe80::1%eth0
```

An IPv4-only run sends the same requests and prints the same output as 0.4.x, except that `subnet`
also lists every used address in its `IP addresses` section (one more request for each network).

- **Forms.** Any spelling Python's `ipaddress` accepts works, and cn sends the compressed
  lower-case form, so two spellings of one address are one lookup and one row. Rows show the
  address as the grid returns it: to join them to your own list, compare addresses, not text.
  `not_found` keeps each object as typed.
- **Refused before any lookup,** with the form to type instead: an IPv4-mapped address
  (`::ffff:10.20.0.5`: `IPv4-mapped IPv6 address; use 10.20.0.5`; also in Bulk DNS Lookup and
  `ping`) and a zone ID in `ip`, `subnet` and Bulk DNS Lookup (`2001:db8::5%eth0`: `Infoblox
  stores no zone ID (%eth0); use 2001:db8::5`). `ip` refuses `::`, `::1` and link-local addresses
  as reserved, as for IPv4.
- **Columns.** There is no family column; the address says which family a row is. IPv6 rows share
  each section and sheet with the IPv4 rows, and a field IPv6 lacks is an empty cell: `MAC`,
  `DHCP utilization %`, the range counts and `DHCP failover`. `DUID` (JSON `duid`) is the DHCPv6
  identity. It appears in `ip` and in the `fixed addresses` and `IP addresses` of `subnet` whenever
  the run looks up an IPv6 object, empty for an IPv4 row, and an IPv4-only run has none. Like `tcp_<port>`, it
  follows the input, not the data: read it with `.duid // ""`. DHCPv6 options are shown as
  returned, not decoded.
- **Unused addresses and PTR names.** `ip` shows a row for each IPv6 address for which the grid
  returns an object (whatever its status) and a `not_found` line `No matching IPv6 record found`
  when it returns none, or `No Infoblox network contains this address` when no network holds it
  (the reason an IPv4 address has too). `PTR name` comes from `record:ptr?ipv6addr=`, asked for each IPv6 address
  whose record types include `PTR`. These behaviours follow the WAPI reference and have not been
  compared with a live grid.
- **Containers.** An input shorter than /126 can be a container; the request counts are IPv4's.
  A container with more than 1,000 direct child networks fails with `more than 1,000 records
  match` (status 3), as in IPv4.
- **`ping`** expands an IPv6 prefix up to a /112, and with `--tcp` up to a /118. A name resolves to
  its IPv4 address first, and to an IPv6 address only when it has no IPv4 one. A link-local
  address needs its interface (`fe80::1%eth0`). `NO ROUTE` means that this host has no route to
  the address, or no IPv6: it is neither an answer nor a failure.
- **Bulk DNS Lookup** takes IPv6 addresses and prefixes up to a /112.
