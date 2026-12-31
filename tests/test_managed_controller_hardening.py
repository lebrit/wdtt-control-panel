import errno
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from wdtt_panel import managed_controller as c


def account(name,uid,gid):
    return SimpleNamespace(pw_name=name,pw_uid=uid,pw_gid=gid)


def group(name,gid,members=()):
    return SimpleNamespace(gr_name=name,gr_gid=gid,gr_mem=list(members))


class AccountAndSupervisorTests(unittest.TestCase):
    def test_exact_dedicated_nonprivileged_accounts(self):
        runner=account("qwdtt-managed-runner",999,999)
        panel=account("qwdtt-panel",998,998)
        rg=group("qwdtt-managed-runner",999)
        pg=group("qwdtt-panel",998)
        def verify(**kwargs):
            fields=dict(runner=runner,panel=panel,runner_group=rg,panel_group=pg,
                        runner_groups=[999],accounts=[runner,panel],groups=[rg,pg])
            fields.update(kwargs)
            return c.verify_accounts(**fields)
        verify()
        for bad in ({"runner":account(runner.pw_name,0,999)},
                    {"runner":account(runner.pw_name,999,0)},
                    {"runner_groups":[999,0]},
                    {"runner_groups":[999,777]},
                    {"runner_group":group(rg.gr_name,999,["other"])},
                    {"accounts":[runner,panel,account("shared",123,999)]},
                    {"accounts":[runner,panel,account("alias",999,123)]},
                    {"groups":[rg,pg,group("docker-alias",999)]},
                    {"panel_group":group(pg.gr_name,999)},
                    {"panel":account(panel.pw_name,998,0)}):
            with self.subTest(bad=bad),self.assertRaises(c.ControllerError):
                verify(**bad)

    def test_kernel_nnp_exact(self):
        for text,expected in (("Name: test\nNoNewPrivs:\t1\n",True),
                              ("NoNewPrivs: 0\n",False),
                              ("NoNewPrivs: 1\nNoNewPrivs: 1\n",False),
                              ("NoNewPrivs: true\n",False),("",False)):
            with patch.object(Path,"read_text",return_value=text):
                self.assertEqual(c.kernel_no_new_privileges(),expected)

    def test_supervisor_verification(self):
        properties={"Id":c.UNIT,"MainPID":str(os.getpid()),"ControlPID":"0",
                    "KillMode":"control-group","NoNewPrivileges":"yes"}
        def verify(props=properties,nnp=True,cgroup="0::/system.slice/"+c.UNIT,operation="serve"):
            with patch.object(c,"kernel_no_new_privileges",return_value=nnp), \
                 patch.object(Path,"read_text",return_value=cgroup), \
                 patch.object(c,"unit_properties",return_value=props) as query:
                try:
                    c.verify_supervisor(operation)
                finally:
                    if not nnp: query.assert_not_called()
        verify()
        for bad in ({"nnp":False},{"cgroup":"0::/user.slice/other.service"},
                    {"props":{**properties,"KillMode":"process"}},
                    {"props":{**properties,"NoNewPrivileges":"no"}},
                    {"props":{**properties,"MainPID":"0"}},
                    {"props":{**properties,"Id":"x-ui.service"}}):
            with self.subTest(bad=bad),self.assertRaises(c.ControllerError):
                verify(**bad)
        control={**properties,"MainPID":"0","ControlPID":str(os.getpid())}
        verify(control,operation="initialize")
        with self.assertRaises(c.ControllerError): verify(control,operation="serve")

    def test_runner_refuses_privileged_or_unsupervised_spawn(self):
        for uid,gid,nnp in ((0,999,True),(999,0,True),(999,999,False)):
            with patch.object(c,"kernel_no_new_privileges",return_value=nnp), \
                 patch.object(c.subprocess,"Popen") as popen:
                runner=c.XrayRunner(Path("not-an-executable"),12345,uid=uid,gid=gid)
                with self.assertRaises(c.ControllerError):
                    runner._spawn(Path("not-a-config"))
                popen.assert_not_called()
        with patch.object(c,"kernel_no_new_privileges",return_value=True), \
             patch.object(c.subprocess,"Popen") as popen:
            c.XrayRunner(Path("fixed"),12345,uid=999,gid=998)._spawn(Path("runtime.json"))
            kwargs=popen.call_args.kwargs
            self.assertEqual(kwargs["user"],999)
            self.assertEqual(kwargs["group"],998)
            self.assertEqual(kwargs["extra_groups"],[])
            self.assertNotIn("shell",kwargs)


@unittest.skipUnless(os.name=="posix", "POSIX metadata/pipe test")
class BinaryAndQueryTests(unittest.TestCase):
    def test_binary_suid_sgid_file_capability(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"test-binary";p.write_bytes(b"synthetic-not-executed")
            with patch.object(c,"trusted_path"):
                for mode in (0o4755,0o2755):
                    os.chmod(p,mode)
                    with self.assertRaises(c.ControllerError):
                        c.trusted_binary(p)
                os.chmod(p,0o755)
                for err in (errno.ENODATA,errno.ENOTSUP):
                    with patch.object(c.os,"getxattr",side_effect=OSError(err,"absent")):
                        c.trusted_binary(p)
                for err in (errno.EACCES,errno.EIO):
                    with patch.object(c.os,"getxattr",side_effect=OSError(err,"cannot verify")):
                        with self.assertRaises(c.ControllerError):
                            c.trusted_binary(p)
                for present in (b"",b"synthetic caps"):
                    with patch.object(c.os,"getxattr",return_value=present):
                        with self.assertRaises(c.ControllerError):
                            c.trusted_binary(p)

    def test_fixed_bounded_systemd_query(self):
        # Real temporary harmless subprocess and pipe, never actual systemctl.
        original=subprocess.Popen
        good=f"Id={c.UNIT}\nMainPID=1\nControlPID=0\nKillMode=control-group\nNoNewPrivileges=yes\n"
        expected=[str(c.SYSTEMCTL),"show","--no-pager","--property=Id",
                  "--property=MainPID","--property=ControlPID",
                  "--property=KillMode","--property=NoNewPrivileges",c.UNIT]
        def simulate(output):
            def spawn(argv,**kwargs):
                self.assertEqual(argv,expected)
                return original([sys.executable,"-B","-c","import sys;sys.stdout.write("+repr(output)+")"],**kwargs)
            with patch.object(c,"trusted_binary") as trust, patch.object(c.subprocess,"Popen",side_effect=spawn):
                try:
                    return c.unit_properties()
                finally:
                    trust.assert_called_once_with(c.SYSTEMCTL)
        self.assertEqual(simulate(good)["KillMode"],"control-group")
        with self.assertRaises(c.ControllerError): simulate("x"*4097)
        with self.assertRaises(c.ControllerError): simulate(good+"MainPID=2\n")


if __name__=="__main__":
    unittest.main()