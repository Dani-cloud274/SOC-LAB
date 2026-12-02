import copy
import importlib.util
import json
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from soc_response.protocol import Rejected, signed, verified, validate_body, decode, stamp
from soc_response.firewall import inspect_policy, Firewall, START
from soc_response.endpoint import Endpoint
from soc_response.repository import Repository, claim_body
from soc_response.worker import Worker, Channel

NOW = datetime(2026, 12, 1, 18, 0, tzinfo=timezone.utc)
KEY = b"synthetic-key-for-tests-only-32bytes"


def body():
    return dict(version=1, operation="isolate", execution_id="a" * 32,
                decision_id=101, incident_id=201, agent_id="001", target_ip="192.168.56.20",
                interface="enp0s8", duration_seconds=60, created_at=stamp(NOW), expires_at=stamp(NOW+timedelta(minutes=5)))


def policy(active=False):
    objects = [{"metainfo": {"json_schema_version": 1}}, {"table": {"family": "inet", "name": "soc_lab_isolation"}}]
    s = dict(family="inet", table="soc_lab_isolation", name="isolated_ifaces", type="ifname", flags=["timeout"], timeout=60, size=1)
    s["gc-interval"] = 1
    if active: s["elem"] = [{"elem": {"val": "enp0s8", "timeout": 60, "expires": 58}}]
    objects.append({"set": s})
    for name in ("input", "output", "forward"):
        objects.append({"chain": dict(family="inet", table="soc_lab_isolation", name=name, type="filter", hook=name, prio=-10, policy="accept")})
    for chain, interface in [("input", "iifname"), ("output", "oifname"), ("forward", "iifname"), ("forward", "oifname")]:
        objects.append({"rule": dict(family="inet", table="soc_lab_isolation", chain=chain, expr=[{"match": {"op": "==", "left": {"meta": {"key": interface}}, "right": "@isolated_ifaces"}}, {"counter": {"packets": 7, "bytes": 700}}, {"drop": None}])})
    return {"nftables": objects}


class ProtocolTests(unittest.TestCase):
    def test_signed_current_approval(self):
        self.assertEqual(verified(signed(body(), KEY), KEY, NOW), body())

    def test_mac_tampering(self):
        envelope = signed(body(), KEY)
        envelope["body"]["duration_seconds"] = 600
        with self.assertRaises(Rejected): verified(envelope, KEY, NOW)

    def test_wrong_secret(self):
        with self.assertRaises(Rejected): verified(signed(body(), KEY), b"wrong", NOW)

    def test_policy_rejects_all_alternate_targets(self):
        for field, value in [("agent_id", "1"), ("agent_id", "002"), ("target_ip", "192.168.56.10"), ("interface", "enp0s3"), ("duration_seconds", 61), ("duration_seconds", True), ("operation", "shell")]:
            item = body(); item[field] = value
            with self.subTest(field=field, value=value), self.assertRaises(Rejected): validate_body(item, NOW)

    def test_expired_and_future_approvals(self):
        for now in (NOW-timedelta(seconds=1), NOW+timedelta(minutes=5)):
            with self.assertRaises(Rejected): validate_body(body(), now)

    def test_window_must_equal_five_minutes(self):
        item = body(); item["expires_at"] = stamp(NOW+timedelta(minutes=6))
        with self.assertRaises(Rejected): validate_body(item, NOW)

    def test_extra_fields_and_boolean_identifiers(self):
        for extra in ({"shell": "id"}, {"decision_id": True}, {"version": True}):
            item = body(); item.update(extra)
            with self.assertRaises(Rejected): validate_body(item, NOW)

    def test_duplicate_json_and_oversized_requests(self):
        for raw in (b'{"mac":"a","mac":"b"}', b"x"*8193, b"not json"):
            with self.assertRaises(Rejected): decode(raw)

    def test_health_and_status_have_exact_fields(self):
        for value in (dict(version=1, operation="health"), dict(version=1, operation="status", execution_id="a"*32)):
            self.assertEqual(verified(signed(value,KEY),KEY),value)
            value["command"] = "id"
            with self.assertRaises(Rejected): verified(signed(value,KEY),KEY)


class FirewallTests(unittest.TestCase):
    def test_empty_and_active_set(self):
        self.assertIs(inspect_policy(policy()), False)
        self.assertIs(inspect_policy(policy(True)), True)
        self.assertIsNone(inspect_policy({"nftables": [{"metainfo": {}}]}))

    def test_any_other_interface_is_rejected(self):
        value = policy(True); value["nftables"][2]["set"]["elem"][0]["elem"]["val"] = "enp0s3"
        with self.assertRaises(Rejected): inspect_policy(value)

    def test_longer_timeout_or_missing_gc_is_rejected(self):
        for field, value in [("timeout",600), ("gc-interval",None), ("size",100)]:
            document = policy(); document["nftables"][2]["set"][field] = value
            with self.assertRaises(Rejected): inspect_policy(document)

    def test_accept_rule_or_wrong_hook_is_rejected(self):
        value = policy(); value["nftables"][-1]["rule"]["expr"][-1] = {"accept":None}
        with self.assertRaises(Rejected): inspect_policy(value)
        value = policy(); value["nftables"][3]["chain"]["policy"] = "drop"
        with self.assertRaises(Rejected): inspect_policy(value)

    def test_extra_or_duplicate_rule_is_rejected(self):
        value = policy(); value["nftables"].append(copy.deepcopy(value["nftables"][-1]))
        with self.assertRaises(Rejected): inspect_policy(value)
        value = policy(); value["nftables"][-1] = copy.deepcopy(value["nftables"][-2])
        with self.assertRaises(Rejected): inspect_policy(value)

    def test_unrelated_firewall_tables_are_preserved(self):
        value = policy(); value["nftables"].append({"chain":dict(family="inet",table="administrator",name="guard",policy="drop")})
        self.assertFalse(inspect_policy(value))

    def test_activation_is_fixed_create_element_without_shell(self):
        calls=[]
        class Fake(Firewall):
            count=0
            def state(self):
                self.count += 1
                return self.count > 1
        def runner(args, **kw):
            calls.append((args,kw)); return subprocess.CompletedProcess(args,0,stdout="")
        Fake(runner).isolate()
        self.assertEqual(calls[0][0],["/usr/sbin/nft","-f","-"])
        self.assertEqual(calls[0][1]["input"],START)
        self.assertNotIn("shell",calls[0][1])
        self.assertIn('"enp0s8" timeout 60s',START)


class FakeFirewall:
    def __init__(self): self.t=0; self.started=None; self.starts=0; self.fail=False
    def state(self): return self.started is not None and self.t-self.started < 60
    def setup(self): pass
    def isolate(self):
        if self.fail: raise Rejected("nft_command_failed")
        self.starts += 1; self.started=self.t
    def release(self): self.started=None


class EndpointTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.fw=FakeFirewall()
        self.endpoint=Endpoint(Path(self.temp.name)/"state.sqlite",self.fw,
          probe=lambda:not self.fw.state(),clock=lambda:NOW+timedelta(seconds=self.fw.t),
          monotonic=lambda:float(self.fw.t),boot_id="synthetic-boot")

    def test_start_then_kernel_expiry_and_recovery(self):
        result=self.endpoint.handle(body())
        self.assertTrue(result["blocked_probe"])
        self.assertEqual(self.fw.starts,1)
        self.fw.t=61
        result=self.endpoint.handle(dict(version=1,operation="status",execution_id="a"*32))
        self.assertEqual(result["phase"],"recovered")

    def test_replay_does_not_extend_active_isolation(self):
        self.endpoint.handle(body()); self.fw.t=30
        with self.assertRaises(Rejected): self.endpoint.handle(body())
        self.assertEqual(self.fw.starts,1)
        self.assertEqual(self.fw.started,0)

    def test_replay_after_expiry_cannot_restart(self):
        self.endpoint.handle(body()); self.fw.t=61
        with self.assertRaisesRegex(Rejected,"approval_already_used"): self.endpoint.handle(body())
        self.assertEqual(self.fw.starts,1)

    def test_endpoint_process_restart_preserves_used_approval(self):
        self.endpoint.handle(body()); self.fw.t=61
        other=Endpoint(self.endpoint.path,self.fw,probe=lambda:True,clock=lambda:NOW+timedelta(seconds=61),boot_id="synthetic-boot")
        with self.assertRaises(Rejected): other.handle(body())
        self.assertEqual(self.fw.starts,1)

    def test_baseline_failure_prevents_any_start(self):
        self.endpoint.probe=lambda:False
        with self.assertRaisesRegex(Rejected,"baseline_connectivity_missing"): self.endpoint.handle(body())
        self.assertEqual(self.fw.starts,0)

    def test_failed_activation_still_reserves_request(self):
        self.fw.fail=True
        with self.assertRaises(Rejected): self.endpoint.handle(body())
        self.fw.fail=False
        with self.assertRaisesRegex(Rejected,"approval_already_used"): self.endpoint.handle(body())
        self.assertEqual(self.fw.starts,0)

    def test_probe_bypass_triggers_limited_rollback(self):
        self.endpoint.probe=lambda:True
        with self.assertRaisesRegex(Rejected,"isolation_probe_failed"): self.endpoint.handle(body())
        self.assertFalse(self.fw.state())

    def test_unknown_status_does_not_activate(self):
        self.assertEqual(self.endpoint.handle(dict(version=1,operation="status",execution_id="a"*32))["phase"],"not_found")
        self.assertEqual(self.fw.starts,0)

    def test_out_of_order_decision_ids_do_not_misattribute_active_execution(self):
        self.endpoint.handle(body());self.fw.t=61
        self.endpoint.handle(dict(version=1,operation="status",execution_id="a"*32))
        item=body();item["decision_id"]=100;item["execution_id"]="b"*32
        self.endpoint.handle(item)
        current=self.endpoint.handle(dict(version=1,operation="status",execution_id="b"*32))
        prior=self.endpoint.handle(dict(version=1,operation="status",execution_id="a"*32))
        self.assertEqual(current["phase"],"active")
        self.assertEqual(prior["phase"],"recovered")


def decision():
    b=body()
    return dict(id=b["decision_id"],incident_id=b["incident_id"],status="approved",decision="approved",action_code="isolate_endpoint",agent_id="001",agent_name="soc-endpoint",agent_ip="192.168.56.20",rule_id="550",target_agent_id="001",target_ip="192.168.56.20",duration_seconds=60,consumed_at=None,created_at=NOW.replace(tzinfo=None),expires_at=(NOW+timedelta(minutes=5)).replace(tzinfo=None))


class Cursor:
    rowcount=1
    def __init__(self,row,fail_audit=False,lose_race=False): self.row=row; self.calls=[]; self.fail_audit=fail_audit; self.lose_race=lose_race
    def __enter__(self): return self
    def __exit__(self,*args): pass
    def execute(self,sql,params=()):
        self.calls.append((sql,params)); self.rowcount=0 if self.lose_race and sql.startswith("UPDATE incident_decisions") else 1
        if self.fail_audit and sql.startswith("INSERT INTO incident_timeline"): raise RuntimeError("synthetic audit failure")
    def fetchone(self):
        if self.calls[-1][0].startswith("SELECT UTC"): return {"now":NOW.replace(tzinfo=None)}
        return self.row


class Connection:
    def __init__(self,cursor): self.cur=cursor; self.commits=0; self.rollbacks=0
    def cursor(self): return self.cur
    def commit(self): self.commits+=1
    def rollback(self): self.rollbacks+=1
    def close(self): pass


class RepositoryTests(unittest.TestCase):
    def test_rejected_consumed_or_wrong_target_never_claimed(self):
        for changes in [dict(decision="rejected"),dict(consumed_at=NOW),dict(agent_id="002"),dict(duration_seconds=600)]:
            row=decision();row.update(changes)
            with self.assertRaises(Rejected): claim_body(row,"a"*32)

    def test_claim_commits_consumption_execution_and_audit_together(self):
        cur=Cursor(decision()); conn=Connection(cur)
        result=Repository("synthetic",lambda **kw:conn).claim(101,NOW.replace(tzinfo=None))
        self.assertEqual(conn.commits,1);self.assertEqual(conn.rollbacks,0)
        self.assertEqual(result["agent_id"],"001")
        update=[q for q,p in cur.calls if q.startswith("UPDATE")][0]
        self.assertIn("consumed_at IS NULL",update)
        self.assertIn("expires_at > UTC_TIMESTAMP(3)",update)
        self.assertTrue(any(q.startswith("INSERT INTO response_executions") for q,p in cur.calls))
        self.assertTrue(any(q.startswith("INSERT INTO incident_timeline") for q,p in cur.calls))

    def test_audit_failure_rolls_back_consumption(self):
        conn=Connection(Cursor(decision(),fail_audit=True))
        with self.assertRaises(RuntimeError): Repository("synthetic",lambda **kw:conn).claim(101,NOW.replace(tzinfo=None))
        self.assertEqual(conn.commits,0);self.assertEqual(conn.rollbacks,1)

    def test_concurrent_loser_does_not_insert_execution(self):
        cur=Cursor(decision(),lose_race=True); conn=Connection(cur)
        with self.assertRaises(Rejected): Repository("synthetic",lambda **kw:conn).claim(101,NOW.replace(tzinfo=None))
        self.assertFalse(any(q.startswith("INSERT") for q,p in cur.calls))
        self.assertEqual(conn.rollbacks,1)

    def test_pre_arm_approval_is_rejected(self):
        cur=Cursor(decision()); conn=Connection(cur)
        with self.assertRaises(Rejected): Repository("synthetic",lambda **kw:conn).claim(101,(NOW+timedelta(seconds=1)).replace(tzinfo=None))
        self.assertFalse(any(q.startswith("UPDATE") for q,p in cur.calls))


class FakeRepo:
    def __init__(self): self.records=[];self.claims=0
    def claim(self,number,after): self.claims+=1;return body()
    def record(self,item,phase,result):self.records.append((phase,result))


class WorkerTests(unittest.TestCase):
    def test_lost_start_response_is_not_retried(self):
        repo=FakeRepo()
        class Remote:
            calls=[]
            def call(self,b): self.calls.append(b);raise subprocess.TimeoutExpired("ssh",15)
        remote=Remote(); Worker(repo,remote).dispatch(101,NOW)
        self.assertEqual(len(remote.calls),1)
        self.assertEqual(repo.records[0][0],"uncertain")

    def test_reconciliation_sends_only_status(self):
        repo=FakeRepo()
        class Remote:
            calls=[]
            def call(self,b): self.calls.append(b);return dict(ok=True,phase="recovered")
        remote=Remote();Worker(repo,remote).reconcile(body())
        self.assertEqual(remote.calls[0]["operation"],"status")
        self.assertEqual(repo.records[0][0],"recovered")

    def test_rejected_endpoint_is_failure_not_success(self):
        repo=FakeRepo()
        class Remote:
            def call(self,b):return dict(ok=False,error="approval_already_used")
        Worker(repo,Remote()).dispatch(101,NOW)
        self.assertEqual(repo.records[0][0],"failed")

    def test_success_requires_blocked_probe(self):
        repo=FakeRepo()
        class Remote:
            def call(self,b):return dict(ok=True,phase="active",blocked_probe=False)
        Worker(repo,Remote()).dispatch(101,NOW)
        self.assertEqual(repo.records[0][0],"uncertain")

    def test_ssh_uses_fixed_destination_and_no_secret_arguments(self):
        calls=[]
        def runner(args,**kw):
            calls.append((args,kw));return subprocess.CompletedProcess(args,0,json.dumps(dict(ok=True,phase="ready")))
        Channel(KEY,runner).call(dict(version=1,operation="health"))
        args,kw=calls[0]
        self.assertEqual(args[-1],"soc-response@10.0.2.2")
        self.assertIn("StrictHostKeyChecking=yes",args)
        self.assertNotIn(KEY.decode()," ".join(args))
        self.assertNotIn("shell",kw)
        self.assertEqual(verified(json.loads(kw["input"]),KEY)["operation"],"health")

    def test_failed_database_claim_never_contacts_endpoint(self):
        class Repo:
            def claim(self,*a):raise Rejected("approval_not_claimed")
        class Remote:
            def call(self,b):raise AssertionError("must not run")
        with self.assertRaises(Rejected):Worker(Repo(),Remote()).dispatch(101,NOW)


class InstallerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec=importlib.util.spec_from_file_location("soc_setup",Path(__file__).resolve().parents[1]/"setup.py")
        cls.module=importlib.util.module_from_spec(spec);spec.loader.exec_module(cls.module)

    def test_wrong_host_key_fails_before_deployment(self):
        with self.assertRaises(RuntimeError):self.module.known_host("[10.0.2.2]:2223 ssh-ed25519 YWJj\n")

    def test_host_key_match_is_required(self):
        import hashlib,base64
        expected="SHA256:"+base64.b64encode(hashlib.sha256(b"synthetic-public-key").digest()).decode().rstrip("=")
        line="[10.0.2.2]:2223 ssh-ed25519 "+base64.b64encode(b"synthetic-public-key").decode()
        with patch.object(self.module,"HOST_FINGERPRINT",expected):self.assertEqual(self.module.known_host(line),line+"\n")

    def test_secret_is_reused_and_private(self):
        with tempfile.TemporaryDirectory() as directory,patch.object(self.module,"PRIVATE",Path(directory)):
            a=self.module.secret("hmac_key",64);b=self.module.secret("hmac_key",64)
            self.assertEqual(a,b);self.assertEqual((Path(directory)/"hmac_key").stat().st_mode & 0o777,0o600)


if __name__ == "__main__":unittest.main()
