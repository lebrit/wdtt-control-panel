from __future__ import annotations

import copy
import json
import os
import socket
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from wdtt_panel import telemetry as tm
from wdtt_panel import telemetry_agent as agent

NOW = 1_800_000_000


class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=Path.home() if os.name=='posix' else None)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.path = self.root / "sample.json"
        self.cfg = {
            "enabled": True, "snapshot_path": str(self.path), "host_metrics": True, "disk_label": "Panel volume", "max_age_seconds": 60,
            "egresses": [
                {"id": "primary", "name": "Основной выход", "kind": "hysteria2", "probe_scope": "egress"},
                {"id": "backup", "name": "Резерв", "kind": "wireguard", "probe_scope": "egress"},
                {"id": "local-check", "name": "WARP connector", "kind": "warp", "probe_scope": "connector"},
            ],
            "routes": [{"id": "standard", "name": "Основной маршрут", "egress_order": ["primary", "backup"]},
                       {"id": "optional", "name": "Локальный маршрут", "egress_order": ["local-check"]}],
        }
        if os.name == "posix": self.cfg["expected_uid"] = os.getuid()
        self.sample = {
            "schema_version": 1, "generated_at": NOW-1,
            "host": {"source": "local_agent", "scope": "host", "observed_at": NOW-2,
                     "cpu_percent": 0.0, "memory": {"total_bytes": 1000, "used_bytes": 0},
                     "disk": {"total_bytes": 2000, "used_bytes": 10}, "disk_label": "Panel volume"},
            "egresses": [
                {"id": "primary", "source": "supervised_probe", "probe_scope": "egress",
                 "observed_at": NOW-3, "health": "down", "reason_code": "timeout"},
                {"id": "backup", "source": "supervised_probe", "probe_scope": "egress",
                 "observed_at": NOW-4, "health": "up", "latency_ms": 12.345},
                {"id": "local-check", "source": "supervised_probe", "probe_scope": "connector",
                 "observed_at": NOW-5, "health": "up", "latency_ms": 0.0},
            ],
            "routes": [{"id": "standard", "source": "supervised_selector", "observed_at": NOW-6,
                        "selected_egress_id": "backup", "reason_code": "health_failover"}],
        }

    def write(self, data=None):
        self.path.write_text(json.dumps(self.sample if data is None else data), encoding="utf-8")
        if os.name == "posix": self.path.chmod(0o640)

    def view(self, data=None, cfg=None, now=NOW):
        self.write(data)
        return tm.read_telemetry(self.cfg if cfg is None else cfg, now=now)

    def test_disabled_no_file_access(self):
        with mock.patch.object(tm, "read_local_snapshot", side_effect=AssertionError("unexpected file access")):
            result = tm.read_telemetry({"enabled": False, "snapshot_path": "unused"}, now=NOW)
        self.assertEqual(result["snapshot_state"], "disabled")
        self.assertFalse(result["capabilities"]["host_metrics"]["supported"])
        self.assertFalse(result["system_actions"])

    def test_known_actual_zeros_and_fallback(self):
        with mock.patch.object(socket, "socket", side_effect=AssertionError("network not allowed")), \
             mock.patch.object(subprocess, "Popen", side_effect=AssertionError("exec not allowed")):
            result = self.view()
        self.assertEqual(result["snapshot_state"], "fresh")
        self.assertEqual(result["mode"], "read_only")
        self.assertEqual(result["host"]["state"], "known")
        self.assertEqual(result["host"]["cpu_percent"], 0.0)
        self.assertEqual(result["host"]["memory"], {"total_bytes": 1000, "used_bytes": 0})
        self.assertEqual(result["egresses"][0]["health"], "down")
        self.assertIsNone(result["egresses"][0]["latency_ms"])
        self.assertEqual(result["egresses"][1]["latency_ms"], 12.35)
        self.assertEqual(result["routes"][0]["selected_egress_id"], "backup")
        self.assertEqual(result["routes"][0]["fallback_state"], "fallback")
        self.assertEqual(result["routes"][0]["reason_code"], "health_failover")
        self.assertEqual(result["capabilities"]["route_selection"]["state"], "partial")
        self.assertEqual(result["egresses"][2]["probe_scope"], "connector")
        self.assertEqual(result["egresses"][2]["latency_ms"], 0.0)

    def test_connector_up_does_not_infer_route_health(self):
        item = self.view()["routes"][1]
        self.assertEqual(item["state"], "unknown")
        self.assertEqual(item["fallback_state"], "unknown")
        self.assertIsNone(item["selected_egress_id"])

    def test_no_selector_does_not_infer_backup_even_if_primary_down(self):
        data = copy.deepcopy(self.sample); data["routes"] = []
        result = self.view(data)
        self.assertEqual(result["routes"][0]["fallback_state"], "unknown")
        self.assertIsNone(result["routes"][0]["selected_egress_id"])

    def test_explicit_none_requires_no_healthy_egress_observation(self):
        data = copy.deepcopy(self.sample)
        data["routes"][0]["selected_egress_id"] = None
        data["routes"][0]["reason_code"] = "no_healthy_egress"
        self.assertEqual(self.view(data)["routes"][0]["fallback_state"], "no_egress")
        data["routes"][0]["reason_code"] = "unknown"
        self.assertEqual(self.view(data)["routes"][0]["fallback_state"], "unknown")

    def test_primary_selection_and_manual_fallback(self):
        data = copy.deepcopy(self.sample)
        data["routes"][0].update(selected_egress_id="primary", reason_code="normal")
        self.assertEqual(self.view(data)["routes"][0]["fallback_state"], "primary")
        data["routes"][0].update(selected_egress_id="backup", reason_code="manual")
        route = self.view(data)["routes"][0]
        self.assertEqual(route["fallback_state"], "fallback")
        self.assertEqual(route["reason_code"], "manual")

    def test_missing_and_partial_are_not_zero(self):
        result = self.view({"schema_version": 1, "generated_at": NOW})
        self.assertTrue(result["capabilities"]["host_metrics"]["supported"])
        self.assertEqual(result["capabilities"]["host_metrics"]["state"], "unknown")
        self.assertIsNone(result["host"]["cpu_percent"])
        data = copy.deepcopy(self.sample)
        data["host"]["memory"] = None
        data["egresses"][1].update(health="unknown", latency_ms=None, reason_code="not_checked")
        result = self.view(data)
        self.assertEqual(result["host"]["state"], "partial")
        self.assertIsNone(result["host"]["memory"])
        self.assertEqual(result["egresses"][1]["state"], "unknown")
        self.assertIsNone(result["egresses"][1]["latency_ms"])

    def test_top_level_stale_hides_values(self):
        result = self.view(now=NOW+100)
        self.assertEqual(result["snapshot_state"], "stale")
        self.assertEqual(result["host"]["state"], "stale")
        self.assertIsNone(result["host"]["cpu_percent"])
        self.assertIsNone(result["host"]["disk"])
        self.assertEqual(result["egresses"][1]["health"], "unknown")
        self.assertEqual(result["routes"][0]["fallback_state"], "unknown")
        self.assertEqual(result["routes"][0]["observed_at"], NOW-6)

    def test_per_record_stale_does_not_blank_fresh_other_metrics(self):
        data = copy.deepcopy(self.sample); data["egresses"][1]["observed_at"] = NOW-61
        result = self.view(data)
        self.assertEqual(result["snapshot_state"], "fresh")
        self.assertEqual(result["egresses"][1]["state"], "stale")
        self.assertIsNone(result["egresses"][1]["latency_ms"])
        self.assertEqual(result["host"]["state"], "known")
        self.assertEqual(result["routes"][0]["fallback_state"], "fallback")


    def test_future_and_mismatched_times_invalid(self):
        for changes in ({"generated_at":NOW+tm.FUTURE_SKEW+1}, {"schema_version":2}):
            data = copy.deepcopy(self.sample); data.update(changes)
            self.assertEqual(self.view(data)["snapshot_state"], "invalid")
        data = copy.deepcopy(self.sample); data["generated_at"]=NOW-30
        self.assertEqual(self.view(data)["snapshot_state"], "invalid")

    def test_unknown_ids_duplicate_records_and_wrong_scope_invalid(self):
        for field, value in (("id", "unconfigured"), ("probe_scope", "connector"), ("source", "user")):
            data = copy.deepcopy(self.sample); data["egresses"][0][field]=value
            self.assertEqual(self.view(data)["snapshot_state"], "invalid")
        data=copy.deepcopy(self.sample); data["egresses"].append(data["egresses"][0])
        self.assertEqual(self.view(data)["snapshot_state"], "invalid")
        data=copy.deepcopy(self.sample); data["routes"][0]["selected_egress_id"]="local-check"
        self.assertEqual(self.view(data)["snapshot_state"], "invalid")

    def test_secret_and_freeform_fields_rejected_not_echoed(self):
        for key in ("password", "token", "url", "dns_query", "error"):
            data=copy.deepcopy(self.sample); data["egresses"][0][key]="QA_CANARY_SECRET"
            result=self.view(data)
            self.assertEqual(result["snapshot_state"], "invalid")
            self.assertNotIn("QA_CANARY_SECRET", json.dumps(result))
        data=copy.deepcopy(self.sample); data["host"]["disk_label"]="https://local/path"
        self.assertEqual(self.view(data)["snapshot_state"], "invalid")

    def test_config_cannot_be_url_or_untyped(self):
        for update in ({"snapshot_path":"https://127.0.0.1/admin"}, {"url":"http://x"}, {"max_age_seconds":0},
                       {"egresses":[{"id":"a","name":"http://target","kind":"direct","probe_scope":"egress"}]},
                       {"routes":[{"id":"a","name":"Normal","egress_order":["unconfigured"]}]}):
            cfg={**self.cfg,**update}
            with mock.patch.object(tm, "read_local_snapshot", side_effect=AssertionError("invalid config read")):
                self.assertEqual(tm.read_telemetry(cfg, now=NOW)["snapshot_state"], "invalid")

    def test_wrong_numbers_and_non_finite_rejected(self):
        for value in (True, -1, 101, float("nan")):
            data=copy.deepcopy(self.sample); data["host"]["cpu_percent"]=value
            self.assertEqual(self.view(data)["snapshot_state"], "invalid")
        data=copy.deepcopy(self.sample); data["egresses"][0]["latency_ms"]=1
        self.assertEqual(self.view(data)["snapshot_state"], "invalid")

    def test_duplicate_keys_oversize_missing_invalid_json(self):
        self.assertEqual(tm.read_telemetry(self.cfg, now=NOW)["snapshot_state"], "unavailable")
        for raw in (b'{"schema_version":1,"schema_version":2,"generated_at":1800000000}',
                    b"x"*(tm.MAX_SNAPSHOT_BYTES+1), b"{bad json"):
            self.path.write_bytes(raw)
            self.assertEqual(tm.read_telemetry(self.cfg, now=NOW)["snapshot_state"], "invalid")

    def test_file_symlink_not_read(self):
        other=self.root/"other.json"; other.write_text(json.dumps(self.sample))
        try: self.path.symlink_to(other)
        except OSError: self.skipTest("symlink permission unavailable")
        self.assertEqual(tm.read_telemetry(self.cfg, now=NOW)["snapshot_state"], "unavailable")

    def test_local_only_neutral_labels_and_operator_disk_label(self):
        for update in ({"snapshot_path":r"\\server\share\secret.json"},
                       {"snapshot_path":r"\\?\C:\device.json"},
                       {"disk_label":"192.0.2.9"},
                       {"egresses":[{"id":"192.0.2.10","name":"Exit","kind":"direct","probe_scope":"egress"}]},
                       {"egresses":[{"id":"a","name":"Private 192.0.2.9","kind":"direct","probe_scope":"egress"}]}):
            self.assertEqual(tm.read_telemetry({**self.cfg,**update},now=NOW)["snapshot_state"],"invalid")
        data=copy.deepcopy(self.sample); data["host"]["disk_label"]="Untrusted descriptor"
        self.assertEqual(self.view(data)["snapshot_state"],"invalid")
        data["host"].pop("disk_label")
        self.assertEqual(self.view(data)["host"]["disk_label"],"Panel volume")

    def test_observation_deadlines_at_exact_boundary_and_max_age_five(self):
        cfg={**self.cfg,"max_age_seconds":5}
        data=copy.deepcopy(self.sample)
        view=self.view(data,cfg)
        self.assertEqual(view["evaluated_at"],NOW)
        self.assertEqual(view["valid_until"],NOW+4)
        self.assertEqual(view["host"]["valid_until"],NOW+3)
        self.assertEqual(view["egresses"][1]["valid_until"],NOW+1)
        self.assertEqual(view["egresses"][2]["state"],"stale")
        self.assertEqual(view["egresses"][2]["valid_until"],NOW)
        self.assertEqual(view["routes"][0]["state"],"stale")
        later=self.view(data,cfg,now=NOW+4)
        self.assertEqual(later["snapshot_state"],"stale")
        self.assertIsNone(later["host"]["cpu_percent"])

    def test_mixed_separator_unc_and_device_paths_rejected_before_io(self):
        for value in (r"\/example.invalid/share/snapshot.json",r"/\example.invalid/share/snapshot.json",
                      r"\/?/C:/example/snapshot.json",r"/\?/C:/example/snapshot.json"):
            with mock.patch.object(tm,"read_local_snapshot",side_effect=AssertionError("network-like input read")):
                self.assertEqual(tm.read_telemetry({**self.cfg,"snapshot_path":value},now=NOW)["snapshot_state"],"invalid")

    @unittest.skipUnless(os.name=="nt","Windows directory reparse")
    def test_windows_ancestor_directory_symlink_rejected(self):
        folder=self.root/"destination"; folder.mkdir()
        (folder/"snapshot.json").write_text(json.dumps(self.sample),encoding="utf-8")
        link=self.root/"link"
        try: link.symlink_to(folder,target_is_directory=True)
        except OSError: self.skipTest("directory symlink unavailable")
        self.assertEqual(tm.read_telemetry({**self.cfg,"snapshot_path":str(link/"snapshot.json")},now=NOW)["snapshot_state"],"unavailable")

    @unittest.skipUnless(os.name=="nt" and os.environ.get("WDTT_WINDOWS_JUNCTION_TEST")=="1",
                         "explicit Windows local junction fixture opt-in")
    def test_windows_actual_local_junction_rejected(self):
        folder=self.root/"junction-target"; folder.mkdir()
        (folder/"snapshot.json").write_text(json.dumps(self.sample),encoding="utf-8")
        link=self.root/"junction"
        result=subprocess.run(["cmd.exe","/d","/c","mklink","/J",str(link),str(folder)],
                              capture_output=True,timeout=10)
        if result.returncode!=0: self.skipTest("local junction creation unavailable")
        try:
            self.assertTrue(link.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)
            self.assertEqual(tm.read_telemetry({**self.cfg,"snapshot_path":str(link/"snapshot.json")},now=NOW)["snapshot_state"],"unavailable")
            self.assertTrue((folder/"snapshot.json").is_file())
        finally:
            # Remove only the local test junction itself; never recurse into it.
            link.rmdir()

    @unittest.skipUnless(os.name=="posix", "POSIX protected parent and UID")
    def test_uid_required_shared_parent_and_symlink_path_rejected(self):
        self.write()
        cfg={**self.cfg,"expected_uid":None}
        self.assertEqual(tm.read_telemetry(cfg,now=NOW)["snapshot_state"],"invalid")
        sub=self.root/"shared"; sub.mkdir(mode=0o700)
        target=sub/"state.json"; target.write_text(json.dumps(self.sample)); target.chmod(0o640)
        sub.chmod(0o770)
        cfg={**self.cfg,"snapshot_path":str(target)}
        self.assertEqual(tm.read_telemetry(cfg,now=NOW)["snapshot_state"],"unavailable")
        sub.chmod(0o700)
        self.assertEqual(tm.read_telemetry(cfg,now=NOW)["snapshot_state"],"fresh")
        link=self.root/"linked"; link.symlink_to(sub,target_is_directory=True)
        self.assertEqual(tm.read_telemetry({**cfg,"snapshot_path":str(link/"state.json")},now=NOW)["snapshot_state"],"unavailable")

    @unittest.skipUnless(os.name=="posix", "POSIX file owner checks")
    def test_writable_or_wrong_owner_not_read(self):
        self.write(); self.path.chmod(0o666)
        self.assertEqual(tm.read_telemetry(self.cfg,now=NOW)["snapshot_state"],"unavailable")
        self.path.chmod(0o640)
        cfg={**self.cfg,"expected_uid":os.getuid()+1}
        self.assertEqual(tm.read_telemetry(cfg,now=NOW)["snapshot_state"],"unavailable")

    @unittest.skipUnless(hasattr(os,"mkfifo"), "POSIX fifo test")
    def test_fifo_rejected_without_blocking(self):
        os.mkfifo(self.path)
        self.assertEqual(tm.read_telemetry(self.cfg,now=NOW)["snapshot_state"],"unavailable")


class AgentTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=Path.home() if os.name=='posix' else None)
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.output=self.root/"telemetry.json"
        self.status=self.root/"route-status.json"
        self.cfg={"enabled":True,"host_metrics":True,"snapshot_path":str(self.output),"max_age_seconds":60,
                  "egresses":[{"id":"eg","name":"Test egress","kind":"direct","probe_scope":"egress"}],
                  "routes":[{"id":"route","name":"Test route","egress_order":["eg"]}]}
        self.cfg["disk_label"]="Test volume"
        if os.name == "posix": self.cfg["expected_uid"]=os.getuid()
        self.typed=tm.TelemetryConfig.from_mapping(self.cfg)
        self.data={"schema_version":1,"generated_at":NOW-2,
                   "egresses":[{"id":"eg","source":"supervised_probe","probe_scope":"egress",
                               "observed_at":NOW-8,"health":"up","latency_ms":4.2}],
                   "routes":[{"id":"route","source":"supervised_selector","observed_at":NOW-5,
                              "selected_egress_id":"eg","reason_code":"normal"}]}
        self.host={"source":"local_agent","scope":"agent_environment","observed_at":NOW,
                   "cpu_percent":12.5,"memory":{"total_bytes":100,"used_bytes":90},"disk":None,"disk_label":None}

    def write_source(self,data=None):
        self.status.write_text(json.dumps(self.data if data is None else data),encoding="utf-8")
        if os.name=="posix": self.status.chmod(0o640)

    def test_cpu_uses_delta_excludes_guest_and_counts_idle_iowait(self):
        first=agent.parse_cpu("cpu  100 0 100 800 0 0 0 0 999 999\ncpu0 1 1 1 1")
        second=agent.parse_cpu("cpu  105 0 105 890 10 0 0 0 9999 9999")
        self.assertEqual(first,(1000,800))
        self.assertEqual(second,(1110,900))
        self.assertAlmostEqual(agent.cpu_percent(first,second),9.09)
        self.assertIsNone(agent.cpu_percent(first,first))
        self.assertIsNone(agent.cpu_percent(second,first))
        self.assertIsNone(agent.parse_cpu("cpu invalid"))

    def test_memory_memavailable_not_memfree(self):
        self.assertEqual(agent.parse_memory("MemTotal: 100 kB\nMemAvailable: 45 kB\nMemFree: 1 kB"),
                         {"total_bytes":102400,"used_bytes":56320})
        self.assertIsNone(agent.parse_memory("MemTotal: 100 kB\nMemFree: 1 kB"))
        self.assertIsNone(agent.parse_memory("MemTotal: 100 kB\nMemAvailable: 200 kB"))
        self.assertIsNone(agent.parse_memory("MemTotal: 100 MB\nMemAvailable: 20 kB"))

    def test_collect_host_mock_preserves_unknown_metrics(self):
        with mock.patch.object(agent,"_proc_text",side_effect=["cpu 100 0 100 800 0 0 0 0",
                "cpu 110 0 110 880 0 0 0 0","MemTotal: 1024 kB\nMemFree: 2 kB"]), \
             mock.patch.object(agent.time,"sleep"),mock.patch.object(agent.time,"time",return_value=NOW), \
             mock.patch.object(agent,"_disk",return_value=None):
            data=agent.collect_host(interval=0.1,_fixture=True)
        self.assertEqual(data["cpu_percent"],20.0)
        self.assertIsNone(data["memory"])
        self.assertIsNone(data["disk"])

    def test_collect_preserves_supervised_timestamp_no_network_no_exec(self):
        self.write_source()
        with mock.patch.object(agent,"collect_host",return_value=self.host), \
             mock.patch.object(agent.time,"time",return_value=NOW), \
             mock.patch.object(socket,"socket",side_effect=AssertionError("network not allowed")), \
             mock.patch.object(subprocess,"Popen",side_effect=AssertionError("exec not allowed")):
            bundle=agent.collect_snapshot(self.typed,route_status_path=self.status,route_status_uid=os.getuid() if os.name=="posix" else None,_fixture=True)
            agent.write_snapshot(self.typed,bundle,_fixture=True)
        view=tm.read_telemetry(self.cfg,now=NOW)
        self.assertEqual(view["snapshot_state"],"fresh")
        self.assertEqual(view["egresses"][0]["observed_at"],NOW-8)
        self.assertEqual(view["routes"][0]["observed_at"],NOW-5)
        self.assertEqual(view["routes"][0]["fallback_state"],"primary")
        self.assertEqual(view["host"]["cpu_percent"],12.5)


    def test_bad_or_stale_route_snapshot_not_replayed(self):
        for mutation in ({"generated_at":NOW-1000}, {"host":{"password":"QA_SECRET"}}, {"url":"http://x"}):
            self.write_source({**self.data,**mutation})
            with mock.patch.object(agent,"collect_host",return_value=self.host),mock.patch.object(agent.time,"time",return_value=NOW):
                bundle=agent.collect_snapshot(self.typed,route_status_path=self.status,route_status_uid=os.getuid() if os.name=="posix" else None,_fixture=True)
            self.assertEqual(bundle["egresses"],[])
            self.assertEqual(bundle["routes"],[])
            self.assertNotIn("QA_SECRET",json.dumps(bundle))

    def test_same_input_output_rejected(self):
        with self.assertRaises(tm.TelemetryError):
            agent.collect_snapshot(self.typed,route_status_path=self.output,_fixture=True)

    def test_atomic_preserves_old_on_invalid_and_rejects_disabled_host_data(self):
        with mock.patch.object(agent.time,"time",return_value=NOW):
            data={"schema_version":1,"generated_at":NOW,"host":self.host,"egresses":[],"routes":[]}
            agent.write_snapshot(self.typed,data,_fixture=True)
            original=self.output.read_bytes()
            with self.assertRaises(tm.TelemetryError):
                agent.write_snapshot(self.typed,{**data,"egresses":[{"id":"eg","token":"QA_SECRET"}]},_fixture=True)
            self.assertEqual(self.output.read_bytes(),original)
            disabled=tm.TelemetryConfig.from_mapping({**self.cfg,"host_metrics":False,"disk_label":None})
            with self.assertRaises(tm.TelemetryError):
                agent.write_snapshot(disabled,data,_fixture=True)
            self.assertEqual(self.output.read_bytes(),original)
        self.assertEqual(len(list(self.root.glob(".telemetry-*"))),0)

    def test_disk_uses_real_os_counter(self):
        disk=agent._disk(self.root)
        self.assertIsNotNone(disk)
        self.assertGreater(disk["total_bytes"],0)
        self.assertLessEqual(disk["used_bytes"],disk["total_bytes"])

    def test_run_once_fixture_no_supervisor_means_unknown_route(self):
        with mock.patch.object(agent,"collect_host",return_value=self.host),mock.patch.object(agent.time,"time",return_value=NOW):
            bundle=agent.run_once({"telemetry":self.cfg,"disk_path":str(self.root),"disk_label":"Test volume"},_fixture=True)
        self.assertTrue(self.output.is_file())
        self.assertEqual(bundle["egresses"],[])
        result=tm.read_telemetry(self.cfg,now=NOW)
        self.assertEqual(result["routes"][0]["fallback_state"],"unknown")
        self.assertEqual(result["egresses"][0]["health"],"unknown")

    @unittest.skipIf(os.name=="posix","non-POSIX producer explicitly unsupported")
    def test_windows_producer_entrypoints_fail_before_any_io(self):
        with mock.patch.object(agent,"_disk",side_effect=AssertionError("disk I/O")), \
             mock.patch.object(agent,"_read_local_bytes",side_effect=AssertionError("file I/O")), \
             mock.patch.object(Path,"resolve",side_effect=AssertionError("path resolution")):
            for fn,args in ((agent.run_once,({"telemetry":self.cfg},)),
                            (agent.collect_snapshot,(self.typed,)),(agent.write_snapshot,(self.typed,{})),
                            (agent.collect_host,())):
                with self.assertRaisesRegex(tm.TelemetryError,"unsupported_producer_platform"):
                    fn(*args)
        self.assertFalse(self.output.exists())

    def test_invalid_cli_config_rejected_without_write(self):
        for bad in ({"url":"http://x"}, {"cpu_sample_seconds":10.0}, {"scope":"fake"}):
            with self.assertRaises(tm.TelemetryError):
                agent.run_once({"telemetry":self.cfg,**bad},_fixture=True)
        self.assertFalse(self.output.exists())


if __name__=="__main__":
    unittest.main()
