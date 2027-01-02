"""对正式 Release 做普通权限采样（Windows，需 psutil、pywin32、comtypes）。

先用正式构建脚本构建目标提交，再关闭已有 KSword 实例。保证两边使用同一套
外观、布局和桌面条件，给每轮传入新的 stdout 文件路径，例如：
    py -3.12 -u tools/performance/measure-process-refresh.py .codex-build-logs/baseline.stdout.log 45

JSON 写到标准输出。CPU 百分比以一个逻辑处理器为 100%，下拉时间止于
原生弹窗可见；稳态刷新时延读取现有输出的 main 和 worker 两项。
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from statistics import median

import psutil
import win32con
import win32gui
import win32process

# 固定使用仓库构建产物和已有的本地 UI 客户端。
ROOT = Path(__file__).resolve().parents[2]
RELEASE = ROOT / "Ksword5.1" / "x64" / "Release"
EXE = RELEASE / "Ksword5.1.exe"
sys.path.insert(0, str(ROOT / "tools" / "ksword_mcp"))
from ksword_mcp.winpipe import BridgeClient, PipeTimeouts

# 保存主程序正常退出会更新的布局，以及参与对比的外观设置。
CONFIGS = (RELEASE / "config" / "ksword_ads_layout.bin",
           RELEASE / "Style" / "appearance_settings.json")
REFRESH = re.compile(rb"elapsedMs\(main\)=(\d+), elapsedMs\(worker\)=(\d+).*?enumerated=(\d+)")


def windows(pid):
    """按进程 PID 查找可见顶层窗口，返回句柄和标题。"""
    found = []  # 只保存当前实例的窗口。

    def collect(handle, _):
        """向 found 追加匹配的窗口，继续枚举。"""
        if win32gui.IsWindowVisible(handle) and win32process.GetWindowThreadProcessId(handle)[1] == pid:
            found.append((handle, win32gui.GetWindowText(handle)))

    win32gui.EnumWindows(collect, None)
    return found


def wait_for(query, timeout=20):
    """等待查询返回非空值，超时抛出异常。"""
    deadline = time.monotonic() + timeout  # 为本次等待保留独立时限。
    while time.monotonic() < deadline:
        value = query()  # 查询到的窗口或可用状态。
        if value:
            return value
        time.sleep(0.03)
    raise TimeoutError("Timed out waiting for the measurement window")


def call(client, method, **params):
    """调用现有本地桥；返回成功数据，拒绝失败回执。"""
    response = client.call(method, params)  # 本次调用的完整回执。
    if response.get("status") not in ("ok", "accepted"):
        raise RuntimeError(response)
    return response.get("data", response)


def stats(values):
    """输出样本数、中位数及最近秩 P95。"""
    ordered = sorted(values)  # 按原单位排序，不丢弃异常值。
    if not ordered:
        return {"n": 0}
    return {"n": len(ordered), "median": median(ordered),
            "p95": ordered[(95 * len(ordered) + 99) // 100 - 1]}


def sample(process):
    """返回专用字节、工作集、历史峰值和累计用户/内核 CPU 秒数。"""
    memory = process.memory_info()  # 来自同一次进程内存查询。
    cpu = process.cpu_times()  # 只统计当前 KSword 进程。
    return (memory.private, memory.rss, memory.peak_pagefile, cpu.user + cpu.system)


def steady(process, output, seconds):
    """采集一段稳态；原始刷新耗时来自程序已有的控制台输出。"""
    start = time.monotonic()  # 本段采样起点。
    offset = output.stat().st_size  # 忽略本段之前已经写出的刷新记录。
    samples = []  # 每秒记录同一进程的内存和累计 CPU。
    for index in range(seconds + 1):
        time.sleep(max(0, start + index - time.monotonic()))
        samples.append(sample(process))

    elapsed = time.monotonic() - start  # 用实际墙钟计算 CPU 比例。
    with output.open("rb") as log:
        log.seek(offset)
        timings = [tuple(map(int, match)) for match in REFRESH.findall(log.read())]
    return {"seconds": elapsed, "private_bytes": stats(row[0] for row in samples),
            "working_set_bytes": stats(row[1] for row in samples),
            "cpu_one_core_percent": 100 * (samples[-1][3] - samples[0][3]) / elapsed,
            "main_ms": stats(row[0] for row in timings), "worker_ms": stats(row[1] for row in timings),
            "process_count": stats(row[2] for row in timings), "refresh_samples": timings}


def font_popup(dialog, process):
    """通过原生无障碍操作展开字体下拉，返回时延和展开前后内存。"""
    from comtypes.client import CreateObject, GetModule

    uia = GetModule("UIAutomationCore.dll")  # 读取 Windows UI Automation 的控件接口。
    automation = CreateObject(uia.CUIAutomation, interface=uia.IUIAutomation)
    settings = automation.ElementFromHandle(dialog)  # 只查找本次设置窗口的子控件。
    condition = automation.CreatePropertyCondition(uia.UIA_ControlTypePropertyId, uia.UIA_ComboBoxControlTypeId)
    combos = settings.FindAll(uia.TreeScope_Subtree, condition)
    seen = []  # 无法定位时记录控件的公开无障碍描述。
    for index in range(combos.Length):
        combo = combos.GetElement(index)  # 以标签或字体用途的悬停释义定位控件。
        value = combo.GetCurrentPropertyValue(uia.UIA_ValueValuePropertyId)
        label = combo.CurrentLabeledBy  # Qt 可能单独公开关联标签。
        description = f"{combo.CurrentName} {combo.CurrentHelpText} {value} {label.CurrentName if label else ''}".lower()
        seen.append(description)
        if not any(needle in description for needle in ("设置字体", "已安装的字体", "installed font", "font family", "系统默认", "system default")):
            continue
        pattern = combo.GetCurrentPattern(uia.UIA_ExpandCollapsePatternId).QueryInterface(
            uia.IUIAutomationExpandCollapsePattern)
        existing = {handle for handle, _ in windows(process.pid)}  # 只识别展开后新出现的原生窗口。
        before = sample(process)  # 排除枚举无障碍对象的固定开销。
        start = time.monotonic()
        pattern.Expand()
        popup = wait_for(lambda: next((handle for handle, _ in windows(process.pid)
                                      if handle not in existing), None), timeout=5)
        elapsed = (time.monotonic() - start) * 1000
        time.sleep(1)
        after = sample(process)
        result = {"expanded_ms": elapsed, "before": before, "after": after}
        try:
            # 在性能采样结束后读取行名和几何，避免无障碍枚举干扰首次展开时间。
            result["geometry"] = popup_geometry(automation, uia, popup)
        finally:
            pattern.Collapse()
        return result
    return {"unmeasured": "font combobox was not found through Windows UI Automation", "controls": seen}


def popup_geometry(automation, uia, popup):
    """读取字体弹窗尺寸及原生无障碍树提供的行高。"""
    root = automation.ElementFromHandle(popup)  # Qt 下拉是独立的本机窗口。
    condition = automation.CreatePropertyCondition(uia.UIA_ControlTypePropertyId, uia.UIA_ListItemControlTypeId)
    items = root.FindAll(uia.TreeScope_Subtree, condition)
    rows = []  # 保存可见行的名称与边界，用于和基线对照。
    for index in range(items.Length):
        item = items.GetElement(index)
        if not item.CurrentIsOffscreen:
            rect = item.CurrentBoundingRectangle
            rows.append({"text": item.CurrentName, "height": rect.bottom - rect.top})
    left, top, right, bottom = win32gui.GetWindowRect(popup)
    # 无障碍树可能只公开视图中的一段；这里的行数不是模型里的字体总数。
    return {"width": right - left, "height": bottom - top, "rows": items.Length, "visible_rows": rows}


def run(output, seconds):
    """一次启动依次测欢迎页、进程页和设置；退出并恢复原配置。"""
    if any(p.info["name"].lower() == EXE.name.lower()
           for p in psutil.process_iter(["name"]) if p.info["name"]):
        raise RuntimeError("Close existing KSword instances before measuring")
    originals = {path: path.read_bytes() if path.exists() else None for path in CONFIGS}
    result = {"sha256": hashlib.sha256(EXE.read_bytes()).hexdigest(), "logical_cpus": os.cpu_count(),
              "settings_sha256": {path.name: hashlib.sha256(data).hexdigest() if data is not None else None
                                  for path, data in originals.items()}}
    launch = time.monotonic()  # 冷进程的启动计时起点。
    with output.open("xb") as stream:
        child = subprocess.Popen([str(EXE), "--mcp", "--mcp-no-auto-elevation"], cwd=RELEASE,
                                 stdout=stream, stderr=subprocess.STDOUT)
    process = psutil.Process(child.pid)  # 仅使用本次直接启动的进程。
    try:
        # 桥在主窗口构造期间开始监听，须等事件循环开始处理请求。
        wait_for(lambda: b"1200ms" in output.read_bytes(), timeout=30)
        client = BridgeClient(child.pid, timeouts=PipeTimeouts(connect=10, write=10, read=25))
        pages = call(client, "pages")["pages"]  # 原生页面目录提供稳定导航身份。
        result["automation_ready_ms"] = (time.monotonic() - launch) * 1000
        welcome = next(p["id"] for p in pages if "welcome" in p["id"].lower())
        process_page = next(p["id"] for p in pages if "process" in p["id"].lower())
        call(client, "open_page", page_id=welcome, confirmed=True)
        time.sleep(15)
        result["welcome"] = steady(process, output, seconds)

        start = time.monotonic()  # 包含原生导航与惰性页面构造。
        opened_process = call(client, "open_page", page_id=process_page, confirmed=True)  # 本次导航返回的实际页根。
        result["process_page_open_ms"] = (time.monotonic() - start) * 1000
        time.sleep(10)
        process_root = opened_process["root_id"]  # 用真实页根核对导航是否已显示。
        before_process = call(client, "snapshot", root_id=process_root, max_nodes=1, depth=0)["nodes"]
        result["process"] = steady(process, output, seconds)
        after_process = call(client, "snapshot", root_id=process_root, max_nodes=1, depth=0)["nodes"]
        result["process"]["page_visible"] = {
            "before": bool(before_process and before_process[0].get("visible")),
            "after": bool(after_process and after_process[0].get("visible")),
        }
        if not all(result["process"]["page_visible"].values()) or not result["process"]["main_ms"]["n"]:
            # 保留原始数据及后续字体测量，明确标记这段不能用于稳态进程对比。
            result["process"]["unmeasured"] = "process page was hidden or no completed refresh was captured"

        # 设置动作通过既有公开对象执行；只打开窗口，退出时不应用草稿。
        call(client, "open_page", page_id=welcome, confirmed=True)
        time.sleep(3)
        nodes = call(client, "snapshot", max_nodes=1200, depth=8)["nodes"]
        options = next(n for n in nodes if n["object_name"] == "ksOptionsMenuButton")
        previous_windows = {handle for handle, _ in windows(child.pid)}
        call(client, "action", object_id=options["id"], action="show_menu", confirmed=True)
        wait_for(lambda: any(handle not in previous_windows for handle, _ in windows(child.pid)), timeout=5)
        nodes = call(client, "snapshot", max_nodes=250, depth=6)["nodes"]
        settings = next(n for n in nodes if n["object_name"] == "ksMenuSettingsAction")
        before = sample(process)
        opened = time.monotonic()
        call(client, "action", object_id=settings["id"], action="press", confirmed=True)
        dialog = wait_for(lambda: next((handle for handle, title in windows(child.pid)
                                       if title in ("设置", "Settings")), None))
        result["settings_visible_ms"] = (time.monotonic() - opened) * 1000
        time.sleep(2)
        result["settings_before"] = before
        result["settings_after"] = sample(process)
        try:
            result["font_popup"] = font_popup(dialog, process)
        except Exception as error:
            result["font_popup"] = {"unmeasured": str(error)}
        win32gui.PostMessage(dialog, win32con.WM_CLOSE, 0, 0)
        wait_for(lambda: not win32gui.IsWindowVisible(dialog))
    finally:
        # 只关闭本次启动的进程；正常退出先走窗口原有清理。
        if child.poll() is None:
            visible = windows(child.pid)
            for handle, title in visible:
                if title:
                    win32gui.PostMessage(handle, win32con.WM_CLOSE, 0, 0)
            try:
                child.wait(timeout=18)
            except subprocess.TimeoutExpired:
                child.terminate()
                child.wait(timeout=8)
        for path, original in originals.items():
            current = path.read_bytes() if path.exists() else None
            if current is not None and original is None:
                path.unlink()
            elif original is not None and current != original:
                path.write_bytes(original)
        print(json.dumps(result, ensure_ascii=False, indent=2), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("log", type=Path, help="new path for the captured application stdout")
    parser.add_argument("seconds", type=int, help="duration of each steady-state sample")
    args = parser.parse_args()
    if args.seconds < 1:
        parser.error("seconds must be positive")
    run(args.log.resolve(), args.seconds)
