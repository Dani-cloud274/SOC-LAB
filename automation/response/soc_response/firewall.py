import json
import subprocess
from .protocol import Rejected, TABLE, SET, IFACE

POLICY = '''table inet soc_lab_isolation {
    set isolated_ifaces {
        type ifname;
        flags timeout;
        timeout 60s;
        gc-interval 1s;
        size 1;
    }
    chain input {
        type filter hook input priority -10; policy accept;
        iifname @isolated_ifaces counter drop
    }
    chain output {
        type filter hook output priority -10; policy accept;
        oifname @isolated_ifaces counter drop
    }
    chain forward {
        type filter hook forward priority -10; policy accept;
        iifname @isolated_ifaces counter drop
        oifname @isolated_ifaces counter drop
    }
}
'''
START = 'create element inet soc_lab_isolation isolated_ifaces { "enp0s8" timeout 60s }\n'


def element_value(item):
    if isinstance(item, str):
        return item
    if isinstance(item, dict) and set(item) == {"elem"} and isinstance(item["elem"], dict):
        return item["elem"].get("val")
    raise Rejected("unrecognized_set_element")


def inspect_policy(document):
    """Fail closed if anything in our reserved table differs from the fixed policy."""
    objects = document.get("nftables") if isinstance(document, dict) else None
    if not isinstance(objects, list):
        raise Rejected("bad_firewall_json")
    tables, sets, chains, rules = [], [], [], []
    for obj in objects:
        if not isinstance(obj, dict) or len(obj) != 1:
            raise Rejected("bad_firewall_json")
        kind, value = next(iter(obj.items()))
        if kind == "metainfo":
            continue
        if kind == "table" and value.get("family") == "inet" and value.get("name") == TABLE:
            tables.append(value)
        elif isinstance(value, dict) and value.get("family") == "inet" and value.get("table") == TABLE:
            if kind == "set": sets.append(value)
            elif kind == "chain": chains.append(value)
            elif kind == "rule": rules.append(value)
            else: raise Rejected("unexpected_firewall_object")
    if not tables:
        if sets or chains or rules: raise Rejected("bad_firewall_structure")
        return None
    if len(tables) != 1 or tables[0].get("flags") or len(sets) != 1 or len(chains) != 3 or len(rules) != 4:
        raise Rejected("firewall_policy_mismatch")
    item = sets[0]
    if (item.get("name"), item.get("type"), item.get("flags"), item.get("timeout"), item.get("size"), item.get("gc-interval")) != (SET, "ifname", ["timeout"], 60, 1, 1):
        raise Rejected("firewall_set_mismatch")
    values = item.get("elem", [])
    if not isinstance(values, list) or len(values) > 1 or any(element_value(v) != IFACE for v in values):
        raise Rejected("unexpected_isolated_interface")
    if {c.get("name") for c in chains} != {"input", "output", "forward"}:
        raise Rejected("firewall_chain_mismatch")
    for chain in chains:
        if (chain.get("type"), chain.get("hook"), chain.get("prio"), chain.get("policy")) != ("filter", chain["name"], -10, "accept"):
            raise Rejected("firewall_chain_mismatch")
    expected = [("input", "iifname"), ("output", "oifname"), ("forward", "iifname"), ("forward", "oifname")]
    seen = []
    for rule in rules:
        expr = rule.get("expr")
        if not isinstance(expr, list) or len(expr) != 3 or set(expr[1]) != {"counter"}:
            raise Rejected("firewall_rule_mismatch")
        matched = False
        for chain, interface_key in expected:
            match = {"match": {"op": "==", "left": {"meta": {"key": interface_key}}, "right": "@" + SET}}
            if rule.get("chain") == chain and expr[0] == match and expr[2] == {"drop": None}:
                seen.append((chain, interface_key)); matched = True; break
        if not matched:
            raise Rejected("firewall_rule_mismatch")
    if sorted(seen) != sorted(expected):
        raise Rejected("firewall_rule_mismatch")
    return bool(values)


class Firewall:
    def __init__(self, runner=subprocess.run):
        self.runner = runner

    def run(self, args, data=None):
        result = self.runner(["/usr/sbin/nft", *args], input=data, capture_output=True, text=True, timeout=4)
        if result.returncode:
            raise Rejected("nft_command_failed")
        return result.stdout

    def state(self):
        return inspect_policy(json.loads(self.run(["-j", "list", "ruleset"])))

    def setup(self):
        if self.state() is None:
            self.run(["--check", "-f", "-"], POLICY)
            self.run(["-f", "-"], "create " + POLICY)
        if self.state() is not False:
            raise Rejected("firewall_busy_or_invalid")

    def isolate(self):
        if self.state() is not False:
            raise Rejected("firewall_busy_or_invalid")
        self.run(["-f", "-"], START)
        if self.state() is not True:
            raise Rejected("activation_not_observed")

    def release(self):
        # Emergency rollback is limited to the single fixed element.
        if self.state() is True:
            self.run(["-f", "-"], 'delete element inet soc_lab_isolation isolated_ifaces { "enp0s8" }\n')
