"""
What the subnet lookup shows: the summary table, the sections of ``cn subnet``, the question which subnet to show in
detail, a subnet's detail tables, the child containers of a container and the inputs that could not be resolved.

A part of ``cn_tool/modules/subnet_request.py``, the home: the one namespace that the tests, the web UI and the
loader know. The methods here were moved out of ``SubnetRequestModule``, which lists this class as a base, so each is
still its method. They read every module-level name of the home through the home module when they run
(``pm.print_table_data(…)``, ``pm._cache_key(…)``): a name a test replaces on ``subnet_request`` is then the one this
code sees. So this file imports nothing but ``typing`` names and, in its last line, the home, and it uses ``pm.``
inside methods only (either file can be imported first). The annotations are text (``from __future__ import
annotations``); their names are imported for the type checker alone. The rules are held by
``tests/test_subnet_request_layout.py`` (docs/plans/release-speed.md, section 10.2).
"""
from __future__ import annotations

from typing import TYPE_CHECKING, Any, Dict, List, Optional, Sequence, Tuple

if TYPE_CHECKING:
    from cn_tool.core.base import ScriptContext
    from cn_tool.modules.subnet_request import Network, QueryTarget, SubnetSummaryState


class SubnetDisplay:
    """What ``SubnetRequestModule`` prints and asks."""

    @staticmethod
    def _print_resolution_errors(ctx: ScriptContext, errors: Dict[str, str]) -> None:
        """One line per input that could not be resolved, with the reason."""
        colors = pm.get_global_color_scheme(ctx.cfg)
        for original_input, message in errors.items():
            ctx.console.print(f"[{colors['warning']}]{pm.escape(original_input)}[/] - [{colors['error']}]{pm.escape(message)}[/]")

    @staticmethod
    def _print_coverage_warnings(ctx: ScriptContext, warnings: Sequence[Dict[str, str]]) -> None:
        color = pm.get_global_color_scheme(ctx.cfg)["warning"]
        for row in warnings:
            ctx.console.print(f"[{color}]{pm.escape(row['warning'])}[/]")

    @staticmethod
    def _print_child_containers(ctx: ScriptContext, containers: List[Dict[str, Any]]) -> None:
        """The child containers table, then one line per input saying they are listed, not expanded."""
        if not containers:
            return
        colors = pm.get_global_color_scheme(ctx.cfg)
        pm.print_table_data(ctx, {pm.CHILD_CONTAINERS: containers})
        for prefix, count in pm.Counter(row["container"] for row in containers).items():
            if count == 1:
                note = "1 child container (not expanded; query it to see its subnets)."
            else:
                note = f"{count} child containers (not expanded; query one to see its subnets)."
            ctx.console.print(f"[{colors['description']}]{prefix}: {note}[/]")

    @staticmethod
    def _child_container_rows(container: str, items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        ``networkcontainer`` and ``ipv6networkcontainer`` records as ``child containers`` rows, sorted by
        address family, address, prefix length and view (a container prefix's children are all of one
        family, so IPv4 lists sort as they always did). A container that exists in two views is listed
        once for each (a row names its view in a leading ``network view`` column when the record does);
        within one view the first of a repeated network wins.
        """
        children: Dict[Tuple[Network, str], Dict[str, Any]] = {}
        for item in items:
            if "network" in item:
                children.setdefault((pm.ipaddress.ip_network(item["network"]), str(item.get("network_view") or "")), item)
        rows: List[Dict[str, Any]] = []
        for child, view in sorted(children, key=lambda key: (key[0].version, int(key[0].network_address), key[0].prefixlen, key[1])):
            item = children[(child, view)]
            row = {
                "container": container,
                "child container": str(child),
                "comment": item.get("comment", ""),
                "utilization %": pm.utilization_percent(item.get("utilization"), pm.CONTAINER_UTILIZATION_SCALE),
            }
            rows.append({pm.NETWORK_VIEW: view, **row} if view else row)
        return rows

    def _display_results(self, ctx: ScriptContext, query_targets: List[QueryTarget], subnet_data_cache: Dict[str, Dict], grouped_by_network: Dict[Network, List[str]], subnet_warning_cache: Optional[Dict[str, List[str]]] = None) -> None:
        """Handles the logic for displaying summary and/or detailed views in order."""
        subnet_warning_cache = subnet_warning_cache or {}

        # Preserve insertion order so summary and details use the user-provided sequence.
        unique_networks_for_display = list(grouped_by_network.keys())
        if len(unique_networks_for_display) > 1:
            while True:
                selected_networks, return_to_summary = self._prompt_for_detail_selection(
                    ctx,
                    unique_networks_for_display,
                    grouped_by_network,
                    subnet_data_cache,
                    subnet_warning_cache,
                )
                if not selected_networks:
                    return
                self._print_selected_subnet_details(
                    ctx,
                    selected_networks,
                    grouped_by_network,
                    subnet_data_cache,
                    subnet_warning_cache,
                )
                if not return_to_summary:
                    return
        else:
            self._print_selected_subnet_details(
                ctx,
                unique_networks_for_display,
                grouped_by_network,
                subnet_data_cache,
                subnet_warning_cache,
            )

    def _build_summary_rows(
        self,
        ctx: ScriptContext,
        networks: List[Network],
        grouped_by_network: Dict[Network, List[str]],
        subnet_data_cache: Dict[str, Dict],
        subnet_warning_cache: Dict[str, List[str]],
    ) -> List[Dict[str, str]]:
        """
        One summary row per network, in the order given: the menu's selection list and ``cn subnet``'s
        ``subnets``. When any of the networks belongs to a view, every row has a ``Network view`` column
        between the input and the resolved subnet (blank for a network without a view).
        """
        summary_data: List[Dict[str, str]] = []
        any_inherited = False
        show_view = any(pm._view_of(network) for network in networks)
        for network in networks:
            net_info = subnet_data_cache.get(pm._cache_key(network), {})
            warnings = subnet_warning_cache.get(pm._cache_key(network), [])
            summary_state = self._build_summary_state(net_info, warnings)
            summary_net: Dict[str, str] = {"Original Input(s)": ", ".join(grouped_by_network[network])}
            if show_view:
                summary_net[pm.NETWORK_VIEW_TITLE] = pm._view_of(network)
            summary_net["Resolved Subnet"] = str(network)
            summary_net["Status"] = summary_state.status

            if net_info and net_info.get("general"):
                description = net_info["general"][0].get("description", "N/A")
                summary_net["Description"] = description
                ext_attrs_list = net_info.get("Extensible Attributes", [])
                ea_map = {attr.get("Attribute"): attr.get("Value") for attr in ext_attrs_list if attr.get("Attribute")}
                inherited_fields = self._collect_summary_inherited_fields(net_info)
                summary_net.update({
                    "Location": ea_map.get("Location", "N/A"),
                    "Region": ea_map.get("Region", "N/A"),
                    "Country": ea_map.get("Country", "N/A"),
                    "VLAN": ea_map.get("VLAN", "N/A"),
                    "DHCP utilization %": net_info["general"][0].get("DHCP utilization %", ""),
                })
                if inherited_fields:
                    summary_net["inherited"] = ", ".join(inherited_fields)
                    any_inherited = True
                ad_info = net_info.get("Active Directory", [{}])[0]
                if ad_info:
                    summary_net["AD Site"] = ad_info.get("AD Site", "N/A")
            else:
                summary_net["Description"] = summary_state.description

            summary_data.append(summary_net)

        if any_inherited:
            for row in summary_data:
                row.setdefault("inherited", "")
        return summary_data

    def _build_cli_sections(
        self,
        ctx: ScriptContext,
        networks: List[Network],
        grouped_by_network: Dict[Network, List[str]],
        subnet_data_cache: Dict[str, Dict],
        subnet_warning_cache: Dict[str, List[str]],
        misses: Sequence[str] = (),
        containers: Sequence[Dict[str, Any]] = (),
        fallback_view: str = "",
        duid: bool = False,
        coverage_warnings: Sequence[Dict[str, str]] = (),
    ) -> Dict[str, List[Dict[str, Any]]]:
        """
        The sections of a ``cn subnet`` result: ``subnets`` (the summary, then a "No data" row with no
        resolved subnet for each of ``misses``, the well-formed inputs that are in no network),
        ``child containers`` (``containers``: the containers inside a container prefix, listed and not
        expanded), each detail table over all networks with the network as its first column, then ``warnings``.

        Detail tables come in the menu's order, the rest alphabetically; the ones every run has (see
        ``CLI_DETAIL_SECTIONS``) are present even when empty. When any of the networks belongs to a
        network view, every detail and ``warnings`` row leads with ``network view`` (before ``network``)
        and the ``subnets`` rows, the misses included, have ``Network view`` (see ``_build_summary_rows``).

        ``fallback_view`` is the requested view (``ViewScope.requested``). A requested view always shows
        the column, even when no network is left to carry it (every input missed), and it is the view a
        miss row names; without one a miss row's view is blank.

        ``duid`` (the run has an IPv6 object) gives every ``fixed addresses`` and ``IP addresses`` row a ``DUID``
        column, empty for an IPv4 address; without it an IPv4 run has no such column.
        """
        show_view = pm._shows_view(fallback_view, networks)
        details: Dict[str, List[Dict[str, Any]]] = {name: [] for name in pm.CLI_DETAIL_SECTIONS}
        for network in networks:
            net_str = str(network)
            lead = {pm.NETWORK_VIEW: pm._view_of(network), "network": net_str} if show_view else {"network": net_str}
            for name, rows in subnet_data_cache.get(pm._cache_key(network), {}).items():
                details.setdefault(name, []).extend(
                    {**lead, **{key: value for key, value in row.items() if key not in lead}} for row in rows
                )

        no_data = self._build_summary_state({}, [])
        details["fixed addresses"] = pm._with_duid(details["fixed addresses"], duid)
        details["IP addresses"] = pm._with_duid(details["IP addresses"], duid)

        miss_rows = [
            {
                "Original Input(s)": item,
                **({pm.NETWORK_VIEW_TITLE: fallback_view} if show_view else {}),
                "Resolved Subnet": "",
                "Status": no_data.status,
                "Description": no_data.description,
            }
            for item in misses
        ]
        sections: Dict[str, List[Dict[str, Any]]] = {
            "subnets": [
                *self._build_summary_rows(ctx, networks, grouped_by_network, subnet_data_cache, subnet_warning_cache),
                *miss_rows,
            ],
            pm.CHILD_CONTAINERS: list(containers),
        }
        ordered = [*pm.DETAIL_TABLE_ORDER, *sorted(name for name in details if name not in pm.DETAIL_TABLE_ORDER)]
        sections.update({name: details[name] for name in ordered})
        sections["warnings"] = [
            {
                **({pm.NETWORK_VIEW: pm._view_of(network)} if show_view else {}),
                "network": str(network),
                "warning": warning,
            }
            for network in networks
            for warning in subnet_warning_cache.get(pm._cache_key(network), [])
        ]
        sections["warnings"].extend(
            {key: value for key, value in row.items() if show_view or key != pm.NETWORK_VIEW}
            for row in coverage_warnings
        )
        return sections

    def _prompt_for_detail_selection(
        self,
        ctx: ScriptContext,
        networks: List[Network],
        grouped_by_network: Dict[Network, List[str]],
        subnet_data_cache: Dict[str, Dict],
        subnet_warning_cache: Dict[str, List[str]],
    ) -> tuple[List[Network], bool]:
        colors = pm.get_global_color_scheme(ctx.cfg)
        summary_rows = self._build_summary_rows(ctx, networks, grouped_by_network, subnet_data_cache, subnet_warning_cache)
        summary_data = [{"#": str(index), **row} for index, row in enumerate(summary_rows, start=1)]

        pm.print_table_data(ctx, {"Subnet Summary": summary_data})

        while True:
            console = ctx.console
            console.print(
                f"\n[{colors['description']}]Detail view: "
                f"[{colors['success']}][Enter][/]/[{colors['success']}]A[/]=all, "
                f"[{colors['success']}]1-{len(networks)}[/]=one subnet, "
                f"[{colors['error']}][{colors['bold']}]Q[/]=return[/]"
            )
            choice = pm.read_user_input(ctx, "Selection: ").strip().lower()
            if choice in ("", "a", "all"):
                return networks, False
            if choice == "q":
                return [], False
            if choice.isdigit():
                index = int(choice)
                if 1 <= index <= len(networks):
                    return [networks[index - 1]], True
            console.print(f"[{colors['error']}]Invalid selection. Use Enter, A, a result number, or Q.[/]")

    def _print_selected_subnet_details(
        self,
        ctx: ScriptContext,
        selected_networks: List[Network],
        grouped_by_network: Dict[Network, List[str]],
        subnet_data_cache: Dict[str, Dict],
        subnet_warning_cache: Dict[str, List[str]],
    ) -> None:
        colors = pm.get_global_color_scheme(ctx.cfg)
        console = ctx.console
        total_selected = len(selected_networks)
        for index, network in enumerate(selected_networks, start=1):
            if total_selected > 1:
                console.print(f"\n[{colors['description']}]{'-' * 72}[/]")
            self._print_subnet_details(
                ctx,
                network,
                grouped_by_network[network],
                subnet_data_cache.get(pm._cache_key(network), {}),
                subnet_warning_cache.get(pm._cache_key(network), []),
                index=index,
                total=total_selected,
            )

    def _print_subnet_details(
        self,
        ctx: ScriptContext,
        network: Network,
        original_inputs: List[str],
        data: Dict[str, Any],
        warnings: List[str],
        *,
        index: int,
        total: int,
    ) -> None:
        colors = pm.get_global_color_scheme(ctx.cfg)
        console = ctx.console
        inputs_str = ", ".join(f"'{inp}'" for inp in original_inputs)

        in_view = pm._in_view(network)  # " in network view lab" when the network belongs to a view
        if total > 1:
            console.print(
                f"[{colors['description']}]Details [{index}/{total}] for: [{colors['header']} bold]{network}[/]{pm.escape(in_view)}[/]"
            )
        else:
            console.print(f"[{colors['description']}]Details for: [{colors['header']} bold]{network}[/]{pm.escape(in_view)}[/]")
        console.print(f"[{colors['description']}] (Resolved from input(s): {inputs_str})[/]\n")

        if warnings:
            issues = pm.format_partial_results_message(f'{len(warnings)} lookup issue(s) for {network}{in_view}.')
            console.print(f"[{colors['warning']}]{pm.escape(issues)}[/]")
            for warning in warnings:
                console.print(f"[{colors['warning']}]Warning:[/] [{colors['error']}]{pm.escape(warning)}[/]")  # may name the account

        if data:
            pm.print_table_data(
                ctx,
                data,
                suffix=pm.DETAIL_TABLE_SUFFIX,
                table_order=list(pm.DETAIL_TABLE_ORDER),
            )
            return

        if warnings:
            console.print(f"[{colors['warning']}]No subnet details available because one or more Infoblox lookups failed.[/]")
            return

        no_match = pm.format_no_match_message('subnet records', str(network))
        if in_view:  # the view goes before the closing period
            no_match = f"{no_match[:-1]}{in_view}."
        console.print(f"[{colors['error']}]{pm.escape(no_match)}[/]")

    def _build_summary_state(self, data: Dict[str, Any], warnings: List[str]) -> SubnetSummaryState:
        has_primary_details = bool(data.get("general"))
        has_secondary_details = bool(data) and not has_primary_details
        has_warnings = bool(warnings)

        if has_primary_details and has_warnings:
            return pm.SubnetSummaryState(status="Data with warnings", description="General subnet data with lookup warnings")
        if has_primary_details:
            return pm.SubnetSummaryState(status="Data found", description="Subnet data available")
        if has_secondary_details and has_warnings:
            return pm.SubnetSummaryState(status="Partial data with warnings", description="Partial subnet detail without general metadata")
        if has_secondary_details:
            return pm.SubnetSummaryState(status="Partial data", description="Partial subnet detail without general metadata")
        if has_warnings:
            return pm.SubnetSummaryState(status="Warnings only", description=warnings[0])
        return pm.SubnetSummaryState(status="No data", description="No matching subnet records found")


from cn_tool.modules import subnet_request as pm  # noqa: E402  (last: the home imports this file while it is itself imported)
