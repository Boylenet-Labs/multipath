#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check offline USB-C ring OSPF/BFD snapshots. No commands run on the nodes.

Supply JSON file paths. Every object at the document root requires schema_version
(integer 1). Combine checks freely. A missing member of a pair blocks the run.

--expected-topology: ring in downstream order (names or objects with name),
optional mtu. Required for --ring-state and --reboot-target (unless --expected-costs
provides ring).
--ring-state: links array, one per downstream hop, including the return hop.
  {"src":"a","dst":"b","driver":"xhci_dbc","device":"ttyDBC0","carrier":true,
   "tx_gbps":10,"rx_gbps":10,"mtu":1500,"usb_power_share":true,"vbus_v":5}
--expected-costs: ring (or supply --expected-topology), router_ids mapping
names to IPv4 IDs, and costs array of {src,dst,cost} in BOTH directions.
--ospf-neighbors: neighbors array of normalized FRR rows, e.g.
  {"src":"a","dst":"b","router_id":"192.0.2.2","cost":10,"state":"Full",
   "lsa_age_sec":42}
--peer-units-json: units mapping canonical node names to unit state maps.
Both configured peer units (default: usbc-mesh.service, usbc-ring-healer.timer)
must be inactive or paused on the target and its successor.

Exit 0 for healthy evidence, 1 for drift, 2 for invalid or unavailable evidence.
"""

import argparse
import ipaddress
import json
import os
import re
import stat
import tempfile
from pathlib import Path

DEFAULT_UNITS = ("usbc-mesh.service", "usbc-ring-healer.timer")


class InvalidEvidence(ValueError):
    """Safe diagnostic with no raw snapshot values."""


def require(condition, reason):
    if not condition:
        raise InvalidEvidence(reason)


def integer(value, minimum=0, maximum=None):
    return (
        type(value) is int
        and value >= minimum
        and (maximum is None or value <= maximum)
    )


def unique_object(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate JSON key")
    return obj


def read_document(path):
    data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)
    require(isinstance(data, dict), "expected JSON object")
    require(integer(data.get("schema_version"), 1, 1), "invalid schema_version")
    return data


def ring_order(doc):
    rows = doc.get("ring")
    require(isinstance(rows, list) and len(rows) >= 3, "invalid ring")
    names = tuple(row.get("name") if isinstance(row, dict) else row for row in rows)
    require(
        all(
            isinstance(n, str) and re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,62}", n)
            for n in names
        ),
        "invalid ring name",
    )
    require(len(set(names)) == len(names), "duplicate ring node")
    return names


def edges(ring):
    return set(zip(ring, ring[1:] + ring[:1]))


def index_rows(doc, key):
    rows = doc.get(key)
    require(isinstance(rows, list), "missing or invalid " + key)
    result = {}
    for row in rows:
        require(isinstance(row, dict), "invalid " + key + " row")
        pair = row.get("src"), row.get("dst")
        require(all(isinstance(n, str) and n for n in pair), "invalid endpoints")
        require(pair not in result, "duplicate " + key + " edge")
        result[pair] = row
    return result


def compare_rows(kind, expected, actual, issues):
    for src, dst in sorted(expected - actual.keys()):
        issues.append(f"{kind} {src}->{dst} missing")
    if extra := len(actual.keys() - expected):
        issues.append(f"{kind} unexpected edges: {extra}")
    for pair in sorted(expected & actual.keys()):
        yield pair, actual[pair]


def check_ring(topology, state, issues):
    ring = ring_order(topology)
    mtu = topology.get("mtu")
    if "mtu" in topology:
        require(integer(mtu, 68, 65535), "invalid expected mtu")
    links = index_rows(state, "links")
    for (src, dst), row in compare_rows("link", edges(ring), links, issues):
        label = f"link {src}->{dst}"
        for field, required in (
            ("driver", "xhci_dbc"),
            ("device", "ttyDBC0"),
            ("carrier", True),
            ("usb_power_share", True),
            ("vbus_v", 5),
        ):
            value = row.get(field)
            if type(value) is not type(required) or value != required:
                issues.append(f"{label} {field}")
        for field in ("tx_gbps", "rx_gbps"):
            if not integer(row.get(field), 10):
                issues.append(f"{label} {field}")
        observed = row.get("mtu")
        if not integer(observed, 68, 65535) or (mtu is not None and observed != mtu):
            issues.append(f"{label} mtu")
        elif mtu is None:
            mtu = observed


def check_ospf(ring, manifest, snapshot, max_age, issues):
    require(integer(max_age), "invalid max LSA age")
    ids = manifest.get("router_ids")
    require(isinstance(ids, dict) and set(ids) == set(ring), "incomplete router IDs")
    for value in ids.values():
        require(
            isinstance(value, str) and int(ipaddress.IPv4Address(value)) != 0,
            "invalid router ID",
        )
    require(len(set(ids.values())) == len(ids), "duplicate router ID")
    expected = edges(ring)
    expected |= {(b, a) for a, b in expected}
    costs = index_rows(manifest, "costs")
    require(costs.keys() == expected, "incomplete or unexpected cost edges")
    require(
        all(integer(row.get("cost"), 1, 65535) for row in costs.values()),
        "invalid expected cost",
    )
    neighbors = index_rows(snapshot, "neighbors")
    for (src, dst), row in compare_rows("ospf", expected, neighbors, issues):
        label = f"ospf {src}->{dst}"
        if row.get("router_id") != ids[dst]:
            issues.append(f"{label} router_id")
        if row.get("state") not in (
            "Full",
            "Full/DR",
            "Full/Backup",
            "Full/DROther",
            "Full/-",
        ):
            issues.append(f"{label} state")
        if not integer(row.get("cost")) or row["cost"] != costs[src, dst]["cost"]:
            issues.append(f"{label} cost")
        if not integer(row.get("lsa_age_sec"), 0, max_age):
            issues.append(f"{label} lsa_age_sec")


def check_reboot(ring, target, snapshot, issues, units=DEFAULT_UNITS):
    require(target in ring, "unknown reboot target")
    unit_map = snapshot.get("units")
    require(isinstance(unit_map, dict), "invalid units")
    peer = ring[(ring.index(target) + 1) % len(ring)]
    for node in (target, peer):
        states = unit_map.get(node)
        for unit in units:
            if not isinstance(states, dict) or states.get(unit) not in (
                "inactive",
                "paused",
            ):
                issues.append(f"{node} {unit} pause unconfirmed")


def evaluate(args):
    issues = []
    require(
        args.ring_state or args.ospf_neighbors or args.reboot_target is not None,
        "no check selected",
    )
    require(
        bool(args.ospf_neighbors) == bool(args.expected_costs), "incomplete OSPF inputs"
    )
    require(
        (args.reboot_target is not None) == bool(args.peer_units_json),
        "incomplete reboot inputs",
    )
    require(
        args.max_lsa_age_sec is None or args.ospf_neighbors, "age requires OSPF inputs"
    )
    topology = read_document(args.expected_topology) if args.expected_topology else None
    manifest = read_document(args.expected_costs) if args.expected_costs else None
    if topology is not None:
        ring = ring_order(topology)
    elif manifest is not None and "ring" in manifest:
        ring = ring_order(manifest)
    else:
        raise InvalidEvidence("missing expected topology")

    if args.ring_state:
        require(topology, "missing expected topology")
        check_ring(topology, read_document(args.ring_state), issues)
    if args.ospf_neighbors:
        assert manifest is not None
        if "ring" in manifest:
            order = ring_order(manifest)
            require(
                (not topology and args.reboot_target is None)
                or edges(order) == edges(ring),
                "conflicting ring manifests",
            )
            ring = order
        age = 1800 if args.max_lsa_age_sec is None else args.max_lsa_age_sec
        check_ospf(ring, manifest, read_document(args.ospf_neighbors), age, issues)
    if args.reboot_target is not None:
        units = tuple(args.peer_unit) if args.peer_unit else DEFAULT_UNITS
        check_reboot(
            ring, args.reboot_target, read_document(args.peer_units_json), issues, units=units
        )
    return sorted(issues)


def write_metrics(path, ok):
    require(not any(os.path.islink(p) for p in (path, *path.parents)), "symlink output")
    if path.exists():
        require(stat.S_ISREG(path.stat().st_mode), "invalid output")
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", delete=False) as stream:
        temp = Path(stream.name)
        try:
            stream.write("# TYPE usbc_ospf_ring_ok gauge\n")
            stream.write(f"usbc_ospf_ring_ok {int(ok)}\n")
            stream.close()
            temp.chmod(0o644)
            temp.replace(path)
        finally:
            temp.unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
    )
    for flag in (
        "ring-state",
        "expected-topology",
        "ospf-neighbors",
        "expected-costs",
        "peer-units-json",
    ):
        parser.add_argument("--" + flag, type=Path)
    parser.add_argument("--reboot-target")
    parser.add_argument("--peer-unit", action="append")
    parser.add_argument(
        "--max-lsa-age-sec", type=int, help="inclusive limit (default 1800)"
    )
    parser.add_argument("--prom-out", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        issues = evaluate(args)
        code = int(bool(issues))
    except (OSError, ValueError, RecursionError) as exc:
        issues = [
            str(exc)
            if isinstance(exc, InvalidEvidence)
            else "invalid or unreadable input"
        ]
        code = 2
    if args.prom_out:
        try:
            for source in vars(args).values():
                if isinstance(source, Path) and source is not args.prom_out:
                    require(
                        source.resolve() != args.prom_out.resolve(),
                        "output overlaps input",
                    )
            write_metrics(args.prom_out, code == 0)
        except (OSError, ValueError, RuntimeError):
            issues.append("metrics output refused")
            code = 2
    outcome = ("FOUND NONE", f"FOUND {len(issues)}", "COULD NOT LOOK")[code]
    if args.json:
        print(
            json.dumps(
                {"schema_version": 1, "ok": code == 0, "outcome": outcome, "issues": issues},
                sort_keys=True,
            )
        )
    else:
        print(outcome, *issues, sep="\n")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
