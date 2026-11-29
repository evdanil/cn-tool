"""
What the subnet lookup saves to the report: the rows of each subnet, with the fields it inherits, and the save itself.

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

from typing import TYPE_CHECKING, Any, Dict, List

if TYPE_CHECKING:
    from cn_tool.core.base import ScriptContext
    from cn_tool.modules.subnet_request import Network, QueryTarget, RowDict


class SubnetSave:
    """What ``SubnetRequestModule`` saves to the report."""

    def _collect_save_data(
        self,
        ctx: ScriptContext,
        grouped_by_network: Dict[Network, List[str]],
        subnet_data_cache: Dict[str, Dict],
        *,
        save_view: bool = False,
    ) -> List[List[RowDict]]:
        """
        The report rows of every network with data, after the ``pre_save`` hook; empty unless saving is
        on. ``save_view`` names the network view on every row of a network that has one.
        """
        all_data_to_save: List[List[RowDict]] = []
        for network, original_inputs in grouped_by_network.items():
            data = subnet_data_cache.get(pm._cache_key(network), {})

            if ctx.cfg["report_auto_save"] and data:
                combined_input_str = ", ".join(original_inputs)
                save_data = self._prepare_subnet_save_data(
                    combined_input_str, data, pm._view_of(network) if save_view else ""
                )
                save_data = self.execute_hook('pre_save', ctx, save_data)
                if save_data:
                    all_data_to_save.append(save_data)
        return all_data_to_save

    def _prepare_subnet_save_data(
        self, original_input: str, processed_data: Dict[str, Any], network_view: str = ""
    ) -> List[RowDict]:
        """
        Prepares data for saving. The Original Input is only added to the main 'Subnet' row
        for improved report readability. A ``network_view`` is named in the ``Network view`` column of
        every row of the subnet (before ``IP``, so right after ``Original Input``), which keeps a filter
        on that column from splitting a subnet. A DNS-record or fixed-address row has the mask of its
        address (``/32``, or ``/128`` for an IPv6 address), and an IPv6 fixed address row also carries
        its ``DUID`` (the sheet puts that column after ``MAC``). Each used address of the "IP addresses"
        section is one more row, shaped like those, with its record types, usage and lease state in
        ``Notes`` (``IP address: HOST; usage DNS,DHCP``). A fixed-address and a used-address row carry the
        object's Infoblox comment in ``Comment``, and the subnet row the comment of the range whose start and
        end it shows in ``DHCP Scope Comment``; ``Notes`` of the subnet row stays the network's description.
        """
        data_rows: List[RowDict] = []
        general_info = processed_data.get("general", [{}])[0]
        subnet_parts = general_info.get("subnet", "/").split("/")
        ip_part, mask_part = (subnet_parts[0], f"/{subnet_parts[1]}") if len(subnet_parts) == 2 else (subnet_parts[0], "")
        dhcp_members = processed_data.get("DHCP members", [])
        dhcp_options = processed_data.get("DHCP options", [])
        dhcp_ranges = processed_data.get("DHCP range", [])
        dhcp_failover = processed_data.get("DHCP failover", [])
        dns_records = processed_data.get("DNS records", [])
        fixed_addrs = processed_data.get("fixed addresses", [])
        used_addrs = processed_data.get("IP addresses", [])
        ext_attrs = processed_data.get("Extensible Attributes", [])
        ad_info = processed_data.get("Active Directory", [{}])[0]
        inherited_fields = self._collect_save_inherited_fields(processed_data)
        has_decoded_options = any(option.get("decoded value") for option in dhcp_options)

        is_dhcp = "Y" if dhcp_members or dhcp_ranges else "N"
        main_row = {
            "Original Input": original_input,  # This is the main row, so it gets the input
            "IP": ip_part, "Mask": mask_part, "Name": "Subnet", "MAC": "",
            "DHCP": is_dhcp, "DHCP Scope Start": dhcp_ranges[0].get("start address", "") if dhcp_ranges else "",
            "DHCP Scope End": dhcp_ranges[0].get("end address", "") if dhcp_ranges else "",
            "DHCP Servers": "\n".join([f"{m['name']} - {m['IP Address']}" for m in dhcp_members]),
            "DHCP Options\nOption - Value": "\n".join([f"{o['name']} - {o['value']}" for o in dhcp_options]),
            "DHCP Options\nOption - Decoded Value": "\n".join([
                f"{o['name']} - {o.get('decoded value', '')}" for o in dhcp_options
            ]) if has_decoded_options else "",
            "DHCP Failover Association": dhcp_failover[0].get("dhcp failover", "") if dhcp_failover else "",
            "Notes": general_info.get("description", ""),
            pm.SCOPE_COMMENT_TITLE: dhcp_ranges[0].get(pm.COMMENT, "") if dhcp_ranges else "",
            "Inherited Fields": ", ".join(inherited_fields),
        }

        if ad_info:
            main_row.update({"AD Site": ad_info.get("AD Site", ""), "AD Location": ad_info.get("AD Location", ""), "AD Description": ad_info.get("AD Description", "")})
        data_rows.append(main_row)

        # **FIX:** Secondary rows no longer have the "Original Input" key.
        if ext_attrs:
            data_rows.append({
                "IP": ip_part, "Mask": mask_part,
                "Name": "\n".join([f"{a['Attribute']}:{a['Value']}" for a in ext_attrs]),
                "Notes": "Extensible Attributes Data"
            })
        for rec in dns_records:
            data_rows.append({
                "IP": rec.get("IP address"), "Mask": pm._host_mask(rec.get("IP address")),
                "Name": rec.get("A Record"), "Notes": "DNS record"
            })
        for fa in fixed_addrs:
            data_rows.append({
                "IP": fa.get("IP address"), "Mask": pm._host_mask(fa.get("IP address")),
                "Name": fa.get("name"), "MAC": fa.get("MAC"),
                **({pm.DUID: fa[pm.DUID]} if pm.DUID in fa else {}),  # an IPv6 fixed address; an IPv4 row has no key
                "Notes": "Fixed IP", pm.COMMENT_TITLE: fa.get(pm.COMMENT, ""),
            })
        for used in used_addrs:
            what = "; ".join(part for part in (
                used.get("types", ""),
                f"usage {used['usage']}" if used.get("usage") else "",
                f"lease {used['lease state']}" if used.get("lease state") else "",
            ) if part)
            data_rows.append({
                "IP": used.get("IP address"), "Mask": pm._host_mask(used.get("IP address")),
                "Name": used.get("names", ""), "MAC": used.get("MAC", ""),
                **({pm.DUID: used[pm.DUID]} if pm.DUID in used else {}),
                "Notes": f"IP address: {what}" if what else "IP address", pm.COMMENT_TITLE: used.get(pm.COMMENT, ""),
            })
        if network_view:
            data_rows = pm.present_rows(data_rows, pm.NETWORK_VIEW_TITLE, True, fallback=network_view, before="IP")
        return data_rows

    def _collect_summary_inherited_fields(self, processed_data: Dict[str, Any]) -> List[str]:
        inherited_fields: List[str] = []
        general_info = processed_data.get("general", [{}])[0]
        if general_info.get("inherited"):
            inherited_fields.append("Description")

        for attr in processed_data.get("Extensible Attributes", []):
            if attr.get("inherited") and attr.get("Attribute") in {"Location", "Region", "Country", "VLAN"}:
                inherited_fields.append(str(attr.get("Attribute")))

        # Preserve display order while removing duplicates.
        return list(dict.fromkeys(inherited_fields))

    def _collect_save_inherited_fields(self, processed_data: Dict[str, Any]) -> List[str]:
        inherited_fields = self._collect_summary_inherited_fields(processed_data)

        if any(row.get("inherited") for row in processed_data.get("DHCP options", [])):
            inherited_fields.append("DHCP options")
        if any(row.get("inherited") for row in processed_data.get("DHCP members", [])):
            inherited_fields.append("DHCP members")

        return list(dict.fromkeys(inherited_fields))

    def _save_subnet_data(
        self,
        ctx: ScriptContext,
        query_targets: List[QueryTarget],
        all_data_to_save: List[List[RowDict]],
        duid: bool = False,
    ) -> None:
        """
        Saves collected data, ensuring no pandas index is added to the output file.
        NOTE: Requires the `queue_save` utility to handle the `index=False` parameter.

        ``duid`` (the run has an IPv6 object, see ``_has_ipv6_object``) puts a ``DUID`` column after ``MAC`` in
        "Subnet Data Detail", empty for every row that has no identity to show: the column follows the
        input, not the rows, so a run whose IPv6 object missed still has it next to an IPv4 fixed address.
        """
        # --- Save Summary Sheet ---
        summary_results: List[List[str]] = []
        seen_inputs = set()
        for target in query_targets:
            # Handle cases where one input resolves to multiple subnets (supernets)
            # but we only want one summary line per original input.
            if target.original_input in seen_inputs:
                continue
            status = "Data Found" if any(ds[0].get("Original Input") == target.original_input for ds in all_data_to_save) else "No Match / No Data"
            # Show the first resolved network for simplicity in summary
            summary_results.append([target.original_input, str(target.resolved_network), status])
            seen_inputs.add(target.original_input)

        if summary_results:
            columns_common = ["Original Input", "Resolved Subnet", "Status"]
            pm.queue_save(ctx, columns_common, summary_results, sheet_name="Subnet Search Summary", force_header=True, index=False)

        # --- Save Detailed Data Sheet ---
        if all_data_to_save:
            all_row_dicts = [row for sublist in all_data_to_save for row in sublist]
            base_columns = [
                "Original Input", "IP", "Mask", "Name", "MAC", "DHCP", "DHCP Scope Start", "DHCP Scope End",
                "DHCP Servers", "DHCP Options\nOption - Value", "DHCP Options\nOption - Decoded Value",
                "DHCP Failover Association", "Notes", pm.COMMENT_TITLE, pm.SCOPE_COMMENT_TITLE,
            ]
            discovered_headers = {}
            for row in all_row_dicts:
                for key in row.keys():
                    discovered_headers[key] = True
            if duid:
                base_columns.insert(base_columns.index("MAC") + 1, pm.DUID)  # next to the MAC it stands beside
            if any(pm.NETWORK_VIEW_TITLE in row for row in all_row_dicts):
                base_columns.insert(1, pm.NETWORK_VIEW_TITLE)  # right after Original Input
            final_columns = list(base_columns)
            for header in discovered_headers.keys():
                if header not in final_columns:
                    final_columns.append(header)
            data_to_write = [[row_dict.get(col, "") for col in final_columns] for row_dict in all_row_dicts]
            pm.queue_save(ctx, final_columns, data_to_write, sheet_name="Subnet Data Detail", force_header=True, index=False)


from cn_tool.modules import subnet_request as pm  # noqa: E402  (last: the home imports this file while it is itself imported)
