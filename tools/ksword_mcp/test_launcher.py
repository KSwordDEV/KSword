"""自动启动策略回归；只使用进程/启动模拟对象，不启动 KSword、UAC 或驱动。"""
from __future__ import annotations

import asyncio
import ctypes
from ctypes import wintypes
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from launcher import ManagedBridgeClient, StartupOptions, WindowsRuntime
import protocol as bridge_protocol
from protocol import BridgeError
from server import create_server, parse_arguments


class FakeRuntime:
    """固定进程目录与权限结果，记录启动次数以核对无隐式重启。

    consent=True 模拟普通客户端经 UAC 启动：KSword 要等用户确认后才创建管道，
    ready_after 为第几次 ready() 查询起管道出现（None 表示一直不出现）。
    """
    def __init__(self, pids=(), ready=True, compatible=True, consent=False, ready_after=0):
        self.pids = list(pids)
        self.available = ready
        self.match = compatible
        self.consent = consent
        self.ready_after = ready_after
        self.ready_queries = 0
        self.launches = 0

    def discover(self, executable):
        return list(self.pids)

    def compatible(self, pid):
        return self.match

    def ready(self, pid):
        self.ready_queries += 1
        if not self.available:
            return False
        return self.ready_after is not None and self.ready_queries > self.ready_after

    def launch(self, options):
        self.launches += 1
        self.pids = [123]
        self.available = True
        self.ready_queries = 0
        return self.consent


class StartupTests(unittest.TestCase):
    """目标选择、显式策略和无业务重试边界，不接触 GUI 或系统配置。"""
    def setUp(self):
        self.path = Path("KSword/Release/Ksword5.1.exe").absolute()

    def options(self, policy="fail", elevated=False, timeout=30):
        return StartupOptions(self.path, policy, elevated, timeout)

    def client(self, runtime, policy="fail", factory=None):
        return ManagedBridgeClient(self.options(policy), runtime=runtime,
                                   client_factory=factory or Mock(return_value=Mock(call=Mock(return_value={}))))

    def test_fail_is_default_and_never_launches(self):
        runtime = FakeRuntime()
        with self.assertRaisesRegex(BridgeError, "ksword_not_running"):
            self.client(runtime).call("hello", {})
        self.assertEqual(runtime.launches, 0)

    def test_auto_does_not_launch_at_construction(self):
        runtime = FakeRuntime()
        self.client(runtime, "auto")
        self.assertEqual(runtime.launches, 0)

    def test_auto_launches_once_on_first_tool_call(self):
        runtime = FakeRuntime()
        factory = Mock(return_value=Mock(call=Mock(return_value={"status": "ok"})))
        client = self.client(runtime, "auto", factory)
        client.call("hello", {})
        client.call("pages", {})
        self.assertEqual(runtime.launches, 1)
        self.assertEqual(factory.call_args.args[0], 123)

    def test_reuses_matching_live_process(self):
        runtime = FakeRuntime([45])
        self.assertEqual(self.client(runtime, "auto").resolve(), 45)
        self.assertEqual(runtime.launches, 0)

    def test_existing_disabled_bridge_is_not_restarted(self):
        runtime = FakeRuntime([45], ready=False)
        with self.assertRaisesRegex(BridgeError, "mcp_not_enabled"):
            self.client(runtime, "auto").resolve()
        self.assertEqual(runtime.launches, 0)

    def test_privilege_mismatch_does_not_launch(self):
        runtime = FakeRuntime([45], compatible=False)
        with self.assertRaisesRegex(BridgeError, "privilege_mismatch"):
            self.client(runtime, "auto").resolve()
        self.assertEqual(runtime.launches, 0)

    def test_multiple_ready_instances_require_explicit_pid(self):
        with self.assertRaisesRegex(BridgeError, "multiple_instances"):
            self.client(FakeRuntime([45, 46])).resolve()

    def test_new_pid_is_discovered_on_each_call(self):
        runtime = FakeRuntime([45])
        client = self.client(runtime)
        self.assertEqual(client.resolve(), 45)
        runtime.pids = [46]
        self.assertEqual(client.resolve(), 46)

    def test_business_request_is_sent_once_on_failure(self):
        transport = Mock(call=Mock(side_effect=BridgeError("pipe_read_timeout", "failed")))
        with self.assertRaisesRegex(BridgeError, "pipe_read_timeout"):
            self.client(FakeRuntime([45]), "auto", Mock(return_value=transport)).call("action", {})
        self.assertEqual(transport.call.call_count, 1)

    def test_auto_timeout_is_bounded(self):
        runtime = FakeRuntime()
        runtime.launch = Mock(return_value=False)
        client = ManagedBridgeClient(self.options("auto", timeout=.01), runtime=runtime)
        with self.assertRaisesRegex(BridgeError, "startup_timeout"):
            client.resolve()
        self.assertEqual(runtime.launch.call_count, 1)

    def test_consent_wait_extends_startup_deadline(self):
        # 管道要等用户在 KSword 窗口确认后才出现；超过普通启动时限仍在确认时限内即可连接。
        runtime = FakeRuntime(consent=True, ready_after=3)
        client = ManagedBridgeClient(self.options("auto", timeout=.01), runtime=runtime,
                                     client_factory=Mock(return_value=Mock(call=Mock(return_value={}))))
        with patch.object(bridge_protocol, "UAC_CLIENT_CONSENT_TIMEOUT", 2.0):
            self.assertEqual(client.resolve(), 123)
        self.assertEqual(runtime.launches, 1)

    def test_no_consent_wait_without_uac_client_request(self):
        # 同完整性启动不经确认，不能借确认时限延长等待。
        runtime = FakeRuntime(consent=False, ready_after=3)
        client = ManagedBridgeClient(self.options("auto", timeout=.01), runtime=runtime)
        with patch.object(bridge_protocol, "UAC_CLIENT_CONSENT_TIMEOUT", 2.0):
            with self.assertRaisesRegex(BridgeError, "startup_timeout"):
                client.resolve()

    def test_unconfirmed_client_reports_specific_error_once(self):
        runtime = FakeRuntime(consent=True, ready_after=None)
        client = ManagedBridgeClient(self.options("auto", timeout=.01), runtime=runtime)
        with patch.object(bridge_protocol, "UAC_CLIENT_CONSENT_TIMEOUT", .05):
            with self.assertRaisesRegex(BridgeError, "uac_client_not_confirmed") as raised:
                client.resolve()
        self.assertIn("KSword window", str(raised.exception))
        self.assertEqual(runtime.launches, 1)

    def test_declined_client_gets_actionable_error_without_retry(self):
        # KSword 窗口拒绝或超时后只回固定错误码；启动器给出可操作说明，不重试也不重启实例。
        transport = Mock(call=Mock(side_effect=BridgeError("uac_client_not_approved", "rejected")))
        runtime = FakeRuntime([45])
        with self.assertRaisesRegex(BridgeError, "uac_client_not_approved") as raised:
            self.client(runtime, "auto", Mock(return_value=transport)).call("hello", {})
        self.assertIn("close KSword", str(raised.exception))
        self.assertEqual(transport.call.call_count, 1)
        self.assertEqual(runtime.launches, 0)

    def test_consent_timeout_matches_gui_constant(self):
        # 与 shared/usermode/KswordMcpProtocol.h 的 UacClientConsentTimeoutMs 保持一致。
        header = Path(__file__).resolve().parents[2] / "shared" / "usermode" / "KswordMcpProtocol.h"
        if not header.is_file():
            self.skipTest("standalone package checkout without the KSword source tree")
        text = header.read_text(encoding="utf-8")
        self.assertIn(f"UacClientConsentTimeoutMs = {int(bridge_protocol.UAC_CLIENT_CONSENT_TIMEOUT * 1000)};", text)

    def test_options_require_explicit_executable_and_valid_policy(self):
        for args in ((Path("server.py"),), (self.path, "bad"), (self.path, "fail", True),
                     (self.path, "auto", False, 0), (self.path, "auto", False, 121)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                StartupOptions(*args)

    def test_cli_keeps_explicit_pid_mode(self):
        with patch("sys.argv", ["server.py", "--pid", "123"]):
            args = parse_arguments()
            self.assertEqual(args.pid, 123)
            self.assertIsNone(args.ksword_exe)

    def test_cli_accepts_selected_auto_admin_policy(self):
        with patch("sys.argv", ["server.py", "--ksword-exe", str(self.path),
                                "--startup-policy", "auto", "--startup-elevated"]):
            args = parse_arguments()
            self.assertTrue(args.startup_elevated)
            self.assertEqual(args.startup_policy, "auto")

    def test_auto_tool_annotations_disclose_startup_side_effect(self):
        server = create_server(self.client(FakeRuntime(), "auto"))
        tools = asyncio.run(server.list_tools())
        self.assertFalse(next(t for t in tools if t.name == "ksword_hello").annotations.readOnlyHint)

    def test_fail_tool_annotations_remain_read_only(self):
        server = create_server(self.client(FakeRuntime([45])))
        tools = asyncio.run(server.list_tools())
        self.assertTrue(next(t for t in tools if t.name == "ksword_hello").annotations.readOnlyHint)

    @unittest.skipUnless(os.name == "nt", "Windows launch API regression")
    def test_normal_launch_requires_compatible_client_and_build(self):
        runtime = WindowsRuntime.__new__(WindowsRuntime)
        runtime.kernel = Mock()
        runtime.level = Mock(return_value=0x3000)
        with self.assertRaisesRegex(BridgeError, "normal_client_required"):
            runtime.launch(self.options("auto"))
        runtime.level.return_value = 0x2000
        with patch.object(Path, "is_file", return_value=True), \
             patch.object(Path, "stat", return_value=SimpleNamespace(st_size=20)), \
             patch.object(Path, "read_bytes", return_value=b"old build"), \
             patch("launcher.subprocess.Popen") as popen:
            with self.assertRaisesRegex(BridgeError, "unsupported_ksword_build"):
                runtime.launch(self.options("auto"))
            popen.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "Windows launch API regression")
    def test_normal_launch_uses_safe_argv_and_does_not_change_settings(self):
        runtime = WindowsRuntime.__new__(WindowsRuntime)
        runtime.kernel = Mock()
        runtime.level = Mock(return_value=0x2000)
        with patch.object(Path, "is_file", return_value=True), \
             patch.object(Path, "stat", return_value=SimpleNamespace(st_size=20)), \
             patch.object(Path, "read_bytes", return_value="--mcp-no-auto-elevation".encode("utf-16-le")), \
             patch("launcher.subprocess.Popen") as popen:
            self.assertFalse(runtime.launch(self.options("auto")))  # 同完整性启动无需窗口确认。
            self.assertEqual(popen.call_args.args[0], [str(self.path), "--mcp", "--mcp-no-auto-elevation"])
            self.assertNotIn("shell", popen.call_args.kwargs)

    @unittest.skipUnless(os.name == "nt", "Windows launch API regression")
    def test_admin_launch_rejects_low_integrity_client(self):
        runtime = WindowsRuntime.__new__(WindowsRuntime)
        runtime.kernel = Mock()
        runtime.level = Mock(return_value=0x1000)
        with self.assertRaisesRegex(BridgeError, "unsupported_client_integrity"):
            runtime.launch(self.options("auto", elevated=True))

    @unittest.skipUnless(os.name == "nt", "Windows launch API regression")
    def test_admin_launch_uses_windows_runas_without_broker(self):
        runtime = WindowsRuntime.__new__(WindowsRuntime)
        runtime.kernel = Mock()
        runtime.shell = Mock()
        runtime.level = Mock(return_value=0x3000)
        runtime.kernel.GetProcessId.return_value = 123
        runtime.creation = Mock(return_value=7)
        runtime.shell.ShellExecuteExW.side_effect = lambda pointer: setattr(pointer._obj, "hProcess", 77) or True
        with patch.object(Path, "is_file", return_value=True):
            self.assertFalse(runtime.launch(self.options("auto", elevated=True)))  # 管理员客户端不请求授权。
        info = runtime.shell.ShellExecuteExW.call_args.args[0]._obj
        self.assertEqual(info.lpVerb, "runas")
        self.assertEqual(info.lpFile, str(self.path))
        self.assertEqual(info.lpParameters, "--mcp")
        self.assertEqual(runtime.uac_target, (123, 7))
        runtime.kernel.CloseHandle.assert_called_once_with(77)

    @unittest.skipUnless(os.name == "nt", "Windows launch API regression")
    def test_normal_client_requests_uac_with_its_process_identity(self):
        runtime = WindowsRuntime.__new__(WindowsRuntime)
        runtime.kernel, runtime.shell = Mock(), Mock()
        runtime.level = Mock(return_value=0x2000)
        runtime.creation = Mock(side_effect=[5, 7])
        runtime.kernel.GetProcessId.return_value = 123
        runtime.shell.ShellExecuteExW.side_effect = lambda pointer: setattr(pointer._obj, "hProcess", 77) or True
        with patch.object(Path, "is_file", return_value=True), \
             patch.object(Path, "stat", return_value=SimpleNamespace(st_size=20)), \
             patch.object(Path, "read_bytes", return_value="--mcp-uac-client".encode("utf-16-le")):
            self.assertTrue(runtime.launch(self.options("auto", elevated=True)))  # 需用户在 KSword 窗口确认。
        info = runtime.shell.ShellExecuteExW.call_args.args[0]._obj
        self.assertEqual(info.lpVerb, "runas")
        self.assertEqual(info.lpParameters, f"--mcp --mcp-uac-client {os.getpid()}:5")
        self.assertEqual(info.fMask, 0x140)
        self.assertEqual(runtime.uac_target, (123, 7))

    @unittest.skipUnless(os.name == "nt", "Windows launch API regression")
    def test_uac_cancellation_is_specific_and_does_not_retry(self):
        runtime = WindowsRuntime.__new__(WindowsRuntime)
        runtime.kernel, runtime.shell = Mock(), Mock()
        runtime.level = Mock(return_value=0x3000)
        runtime.shell.ShellExecuteExW.return_value = False
        with patch.object(Path, "is_file", return_value=True), patch("ctypes.get_last_error", return_value=1223):
            with self.assertRaisesRegex(BridgeError, "uac_cancelled"):
                runtime.launch(self.options("auto", elevated=True))
        runtime.shell.ShellExecuteExW.assert_called_once()
        runtime.kernel.GetProcessId.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "Windows launch API regression")
    def test_old_build_is_rejected_before_uac_from_normal_client(self):
        runtime = WindowsRuntime.__new__(WindowsRuntime)
        runtime.kernel, runtime.shell = Mock(), Mock()
        runtime.level = Mock(return_value=0x2000)
        with patch.object(Path, "is_file", return_value=True), \
             patch.object(Path, "stat", return_value=SimpleNamespace(st_size=20)), \
             patch.object(Path, "read_bytes", return_value=b"old build"):
            with self.assertRaisesRegex(BridgeError, "unsupported_ksword_build"):
                runtime.launch(self.options("auto", elevated=True))
        runtime.shell.ShellExecuteExW.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "Windows launch API regression")
    def test_uac_peer_requires_exact_pid_creation_user_and_session(self):
        runtime = WindowsRuntime.__new__(WindowsRuntime)
        runtime.kernel, runtime.advapi = Mock(), Mock()
        runtime.kernel.GetCurrentProcess.return_value = 1
        runtime.kernel.OpenProcess.return_value = 2
        runtime.level = Mock(side_effect=lambda process: 0x2000 if process == 1 else 0x3000)
        runtime.creation = Mock(return_value=7)
        token = ctypes.create_string_buffer(ctypes.sizeof(ctypes.c_void_p))
        ctypes.cast(token, ctypes.POINTER(ctypes.c_void_p))[0] = ctypes.c_void_p(42)
        runtime.token = Mock(return_value=token)
        runtime.advapi.EqualSid.return_value = True
        def session(pid, output):
            output._obj.value = 1
            return True
        runtime.kernel.ProcessIdToSessionId.side_effect = session
        runtime.uac_target = None
        self.assertFalse(runtime.compatible(123))  # 不能放行任何同用户 High GUI。
        runtime.uac_target = (123, 7)
        self.assertTrue(runtime.compatible(123))
        self.assertFalse(runtime.compatible(124))
        runtime.creation.return_value = 8
        self.assertFalse(runtime.compatible(123))  # 相同 PID 的后继进程不能继承授权。
        runtime.creation.return_value = 7
        runtime.advapi.EqualSid.return_value = False
        self.assertFalse(runtime.compatible(123))
        runtime.advapi.EqualSid.return_value = True
        runtime.kernel.ProcessIdToSessionId.side_effect = None
        runtime.kernel.ProcessIdToSessionId.return_value = False
        self.assertFalse(runtime.compatible(123))

    def test_hello_description_discloses_possible_uac_startup(self):
        tools = asyncio.run(create_server(self.client(FakeRuntime(), "auto")).list_tools())
        description = next(tool for tool in tools if tool.name == "ksword_hello").description
        self.assertIn("auto policy may start KSword", description)
        self.assertIn("UAC", description)


if __name__ == "__main__":
    unittest.main()
