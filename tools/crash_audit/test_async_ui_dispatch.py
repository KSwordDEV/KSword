#!/usr/bin/env python3
"""Exercise the production UI dispatcher and check its FileDock/ETW integration.

The Qt shim models queued cancellation and receiver destruction. No file action,
ETW session, driver request, or real GUI is run by this regression.
"""

from pathlib import Path
import re
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[2]
SOURCE_ROOT = ROOT / "Ksword5.1/Ksword5.1"


def function_body(source: str, name: str) -> str:
    # function_body：截取 "void 类::函数(" 定义到同缩进的下一个成员函数定义之前。
    # 顶格定义（FileDock.cpp 等）行为不变；命名空间内缩进的定义（IrpBuilderPage.Submit.cpp）
    # 按定义行自身的缩进寻找下一个同级定义，避免把文件剩余部分都算进函数体。
    start = source.index("void " + name + "(")
    line_start = source.rfind("\n", 0, start) + 1
    indent = source[line_start:start]
    found = re.search(r"\n" + re.escape(indent) + r"(?:void|bool|QString|ks::file::\w+) \w+::", source[start + 5:])
    end = start + 5 + found.start() if found else len(source)
    return source[start:end]


# BRACE_TOKEN：配对花括号时跳过字符串、字符字面量与注释中的括号。
BRACE_TOKEN = re.compile(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|//[^\n]*|/\*.*?\*/|[{}]', re.S)


def braced_block(source: str, position: int) -> str:
    # braced_block：返回 position 之后第一个 "{" 到其配对 "}" 的完整文本（含两端括号）。
    opening = source.index("{", position)
    depth = 0
    for token in BRACE_TOKEN.finditer(source, opening):
        if token.group() == "{":
            depth += 1
        elif token.group() == "}":
            depth -= 1
            if depth == 0:
                return source[opening:token.end()]
    raise AssertionError(f"unterminated production block at offset {position}")


def strip_comments(text: str) -> str:
    # strip_comments：去掉行注释与块注释，只对剩余代码做结构断言。
    return re.sub(r"//[^\n]*|/\*.*?\*/", "", text, flags=re.S)


# PAREN_TOKEN：配对圆括号时跳过字符串与字符字面量中的括号（调用方已去掉注释）。
PAREN_TOKEN = re.compile(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|[()]')


def remove_dispatcher_posts(code: str) -> str:
    # remove_dispatcher_posts：删去 "dispatcher->post(...)" 的整段实参。
    # 投递进去的回调由投递门在所属 UI 线程执行，可以访问控件；只检查投递之外的收尾代码。
    marker = "dispatcher->post("
    while marker in code:
        start = code.index(marker)
        depth = 0
        for token in PAREN_TOKEN.finditer(code, start + len(marker) - 1):
            if token.group() == "(":
                depth += 1
            elif token.group() == ")":
                depth -= 1
                if depth == 0:
                    code = code[:start] + "dispatcher_posted" + code[token.end():]
                    break
        else:
            raise AssertionError("unterminated dispatcher->post call")
    return code


def integration_checks() -> int:
    checks = 0
    file_source = (SOURCE_ROOT / "FileDock/FileDock.cpp").read_text(encoding="utf-8-sig")
    # IRP 构造页已从 FileDock 拆出：提交入口由 FileDock::submitConstructedIrp
    # 移到 ks::file::IrpBuilderPage::submitRequest（IrpBuilderPage.Submit.cpp），投递门归页面所有。
    irp_source = (SOURCE_ROOT / "FileDock/IrpBuilderPage.Submit.cpp").read_text(encoding="utf-8-sig")
    irp_page_source = (SOURCE_ROOT / "FileDock/IrpBuilderPage.cpp").read_text(encoding="utf-8-sig")
    runtime = (SOURCE_ROOT / "MonitorDock/ProcessTraceMonitorWidget.Runtime.cpp").read_text(encoding="utf-8-sig")
    actions = (SOURCE_ROOT / "MonitorDock/ProcessTraceMonitorWidget.Actions.cpp").read_text(encoding="utf-8-sig")
    # 恢复的后台线程已从 recoverSelectedDeletedFilesAsync 移到 recoverDeletedFileEntriesAsync
    # （前者只收集所选条目后转调）；误删扫描改用 AsyncOperation，在下方单独按其契约检查。
    for source, name in [
        (file_source, "FileDock::requestAsyncManualReload"),
        (file_source, "FileDock::recoverDeletedFileEntriesAsync"),
        (file_source, "FileDock::takeOwnershipSelectedItems"),
        (irp_source, "IrpBuilderPage::submitRequest"),
        (actions, "ProcessTraceMonitorWidget::refreshAvailableProcessListAsync"),
    ]:
        body = function_body(source, name)
        worker = body[body.index("std::thread("):]
        prefix = worker[:worker.index("dispatcher->post(")]
        assert "dispatcher" in worker.split("]", 1)[0], name
        assert not re.search(r"(?:safeThis|guardThis)\s*(?:->|\.isNull\(|\.data\()", prefix), name
        assert "QMetaObject::invokeMethod" not in worker and "qApp" not in worker, name
        checks += 3
        if name.startswith(("FileDock::", "IrpBuilderPage::")):
            assert re.search(r'\[progressPid\]\(\)\s*\{\s*kPro.set\(progressPid, "界面已关闭", 0, 100.0f\);', worker), name
            checks += 1
            assert 'if (!invokeOk)' not in worker, name
            checks += 1

    for name in ("transferSelectedItemsToOppositePanel", "deleteSelectedItemsWithMode"):
        body = function_body(file_source, "FileDock::" + name)
        assert "applicationGuard" not in body and "QMetaObject::invokeMethod" not in body, name
        assert "dispatcher->post(" in body, name
        assert re.search(r'\[progressPid\]\(\)\s*\{\s*kPro.set\(progressPid, "界面已关闭", 0, 100.0f\);', body), name
        checks += 3

    # 追踪进程快照刷新已改为线程池上的纯值任务：不回投界面，worker 只持租约/共享状态/版本号，
    # 不得捕获控件自身，也不得绕过投递门直接排队到界面线程。
    tracked = function_body(runtime, "ProcessTraceMonitorWidget::refreshTrackedProcessSnapshotAsync")
    tracked_runnable = re.search(r"QRunnable::create\(\[([^\]]*)\]\(\)", tracked)
    assert tracked_runnable, "ProcessTraceMonitorWidget::refreshTrackedProcessSnapshotAsync worker"
    assert not re.search(r"\b(?:this|safeThis|guardThis)\b", tracked_runnable.group(1)), \
        "tracked snapshot worker captures the widget"
    tracked_worker = braced_block(tracked, tracked_runnable.end())
    assert "QMetaObject::invokeMethod" not in tracked_worker and "qApp" not in tracked_worker, "tracked snapshot worker"
    checks += 3

    # IrpBuilderPage 自有投递门：析构的第一条语句必须关闭它（允许先判空），迟到结果只结束进度任务。
    irp_destructor_signature = "IrpBuilderPage::~IrpBuilderPage()"
    irp_destructor = strip_comments(braced_block(
        irp_page_source, irp_page_source.index(irp_destructor_signature) + len(irp_destructor_signature)))
    assert re.match(r"\{\s*(?:if \(m_dispatcher(?: != nullptr)?\)\s*\{?\s*)?m_dispatcher->close\(\);",
                    irp_destructor), "IrpBuilderPage"
    checks += 1

    # 误删扫描走 AsyncOperation：worker 不捕获任何对象，结果只由控制器在所属 UI 线程应用；
    # cleanup 依 AsyncOperation.h 契约可能在线程池或 Qt 丢弃队列线程执行，只可持值资源，
    # 必须在丢弃时结束进度任务，且不得解引用页面、控件或 QPointer（需要收起控件时经投递门转回 UI 线程）。
    scan = function_body(file_source, "FileDock::scanDeletedFilesForRecoveryAsync")
    worker_match = re.search(r"m_recoveryScanOperation->submit<Request, Result>\(request,\s*"
                             r"\[\]\(const Request& value, const ks::ui::AsyncOperationToken& token\)", scan)
    assert worker_match, "FileDock::scanDeletedFilesForRecoveryAsync worker captures state"
    scan_worker = braced_block(scan, worker_match.end())
    assert "QMetaObject::invokeMethod" not in scan_worker and "qApp" not in scan_worker, "scan worker"
    cleanup_match = re.search(r"\[([^\]]*)\]\((?:const )?ks::ui::AsyncOperationOutcome outcome\)", scan)
    assert cleanup_match, "FileDock::scanDeletedFilesForRecoveryAsync has no cleanup"
    assert not re.search(r"\bthis\b", cleanup_match.group(1)), "scan cleanup captures the page"
    scan_cleanup = strip_comments(braced_block(scan, cleanup_match.end()))
    assert re.search(r'kPro.set\(progressPid, "界面已关闭", 0, 100.0f\);', scan_cleanup), "scan cleanup progress"
    assert not re.search(r"\bthis\b|\b(?!dispatcher\b)\w+\s*(?:->|\.isNull\(|\.data\()",
                         remove_dispatcher_posts(scan_cleanup)), \
        "scan cleanup touches a QObject off the owner thread"
    checks += 6

    for path, class_name in [("FileDock/FileDock.cpp", "FileDock"),
        ("MonitorDock/ProcessTraceMonitorWidget.cpp", "ProcessTraceMonitorWidget")]:
        source = (SOURCE_ROOT / path).read_text(encoding="utf-8-sig")
        destructor = source[source.index(class_name + "::~" + class_name + "()") :]
        assert re.search(r"\{\s*m_uiDispatcher->close\(\);", destructor), class_name
        checks += 1
    assert "stopMonitoringInternal(true);" in (SOURCE_ROOT / "MonitorDock/ProcessTraceMonitorWidget.cpp").read_text(encoding="utf-8-sig")
    assert "m_captureThread->join();" in function_body(runtime, "ProcessTraceMonitorWidget::stopMonitoringInternal")
    checks += 2
    for path in ("Ksword5.1.vcxproj", "Ksword5.1.vcxproj.filters"):
        assert 'ClInclude Include="UI\\AsyncUiDispatcher.h"' in (SOURCE_ROOT / path).read_text(encoding="utf-8-sig")
        checks += 1
    return checks


def main() -> None:
    static_checks = integration_checks()
    compiler = shutil.which("g++")
    if compiler is None:
        raise SystemExit("g++ unavailable")
    dispatcher = (SOURCE_ROOT / "UI/AsyncUiDispatcher.h").read_text(encoding="utf-8-sig")
    dispatcher = re.sub(r'^#(?:pragma once|include <QtCore/[^>]+>)\n', '', dispatcher, flags=re.MULTILINE)
    harness = r'''
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <future>
#include <iostream>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <vector>
#include <functional>
const auto uiThread = std::this_thread::get_id();
std::atomic_int checks{0};
void check(bool value, const char* reason) {
    if (!value) throw std::runtime_error(reason);
    ++checks;
}
struct Gate {
    std::mutex mutex;
    std::condition_variable condition;
    bool entered = false;
    bool released = false;
    void block() {
        std::unique_lock<std::mutex> lock(mutex);
        entered = true;
        condition.notify_all();
        check(condition.wait_for(lock, std::chrono::seconds(5), [this] { return released; }), "post gate timed out");
    }
    void awaitEntered() {
        std::unique_lock<std::mutex> lock(mutex);
        check(condition.wait_for(lock, std::chrono::seconds(5), [this] { return entered; }), "entry gate timed out");
    }
    void release() {
        std::lock_guard<std::mutex> lock(mutex);
        released = true;
        condition.notify_all();
    }
};
struct QObject {
    std::shared_ptr<int> life = std::make_shared<int>(1);
    virtual ~QObject() = default;
};
namespace Qt { constexpr int QueuedConnection = 1; }
struct QueuedTask { std::weak_ptr<int> receiver; std::function<void()> task; };
std::mutex queueMutex;
std::vector<QueuedTask> queue;
bool applicationAlive = true;
bool invokeSucceeds = true;
Gate* postGate = nullptr;
struct QMetaObject {
    static bool invokeMethod(QObject* receiver, std::function<void()> task, int) {
        check(applicationAlive, "worker borrowed application after shutdown");
        if (!invokeSucceeds) return false;
        if (postGate != nullptr) postGate->block();
        std::lock_guard<std::mutex> lock(queueMutex);
        queue.push_back({receiver->life, std::move(task)});
        return true;
    }
};
void drain() {
    check(std::this_thread::get_id() == uiThread, "UI queue drained off thread");
    std::vector<QueuedTask> pending;
    { std::lock_guard<std::mutex> lock(queueMutex); pending.swap(queue); }
    for (const auto& task : pending) if (!task.receiver.expired()) task.task();
}

__DISPATCHER__

std::promise<void>* destructorEntered = nullptr;
struct Widget : QObject {
    std::shared_ptr<ks::ui::AsyncUiDispatcher> dispatcher = std::make_shared<ks::ui::AsyncUiDispatcher>(this);
    ~Widget() override {
        if (destructorEntered != nullptr) destructorEntered->set_value();
        dispatcher->close();
    }
};

int main() {
    int delivered = 0;
    auto widget = std::make_unique<Widget>();
    auto dispatcher = widget->dispatcher;
    std::vector<int> rows{3, 5, 7};
    std::thread worker([&] {
        check(dispatcher->post([&, rows] {
            check(std::this_thread::get_id() == uiThread, "snapshot applied off UI thread");
            check(rows.size() == 3 && rows[2] == 7, "snapshot payload changed");
            ++delivered;
        }), "live snapshot was rejected");
    });
    worker.join();
    check(delivered == 0, "snapshot delivered synchronously");
    drain();
    check(delivered == 1, "live snapshot was lost");

    check(dispatcher->post([&] { ++delivered; }), "queued completion rejected");
    widget.reset();
    drain();
    check(delivered == 1, "queued task ran after widget destruction");
    applicationAlive = false;
    std::thread lateWorker([&] {
        check(!dispatcher->post([&] { ++delivered; }), "late completion accepted after application shutdown");
    });
    lateWorker.join();
    check(delivered == 1, "late task modified UI state");

    // Finite progress completes both when posting is rejected and when Qt
    // discards a completion already queued before the receiver was destroyed.
    applicationAlive = true;
    int progressCompleted = 0;
    auto progressWidget = std::make_unique<Widget>();
    auto progressDispatcher = progressWidget->dispatcher;
    check(progressDispatcher->post([&] { ++progressCompleted; }, [&] { ++progressCompleted; }),
        "live progress completion rejected");
    drain();
    check(progressCompleted == 1, "successful callback also ran cancellation cleanup");
    check(progressDispatcher->post([] {}, [&] { ++progressCompleted; }), "queued progress completion rejected");
    progressWidget.reset();
    drain();
    check(progressCompleted == 2, "destroyed receiver stranded an accepted progress task");
    check(!progressDispatcher->post([] {}, [&] { ++progressCompleted; }), "closed progress dispatcher accepted task");
    check(progressCompleted == 3, "rejected post stranded a finite progress task");

    auto closedWidget = std::make_unique<Widget>();
    auto closedDispatcher = closedWidget->dispatcher;
    int canceledOnce = 0;
    check(closedDispatcher->post([&] { ++delivered; }, [&] { ++canceledOnce; closedDispatcher->close(); }),
        "pre-close task was not accepted");
    closedDispatcher->close();
    drain();
    check(delivered == 1, "close allowed queued business callback while receiver was still alive");
    check(canceledOnce == 1, "closed queue cancellation did not happen once");
    closedWidget.reset();
    check(canceledOnce == 1, "receiver destruction duplicated canceled cleanup");
    check(!closedDispatcher->post([] {}, [&] { ++canceledOnce; closedDispatcher->close(); }),
        "post after close was accepted");
    check(canceledOnce == 2, "rejected post did not cancel once outside dispatcher lock");

    auto failedWidget = std::make_unique<Widget>();
    auto failedDispatcher = failedWidget->dispatcher;
    invokeSucceeds = false;
    check(!failedDispatcher->post([] {}, [&] { ++canceledOnce; failedDispatcher->close(); }),
        "Qt invoke failure reported success");
    check(canceledOnce == 3, "Qt invoke failure did not cancel once outside dispatcher lock");
    invokeSucceeds = true;

    // A post already holding the receiver lock finishes before close returns.
    applicationAlive = true;
    auto racingWidget = std::make_unique<Widget>();
    auto racingDispatcher = racingWidget->dispatcher;
    Gate gate;
    postGate = &gate;
    std::thread posting([&] {
        check(racingDispatcher->post([&] { ++delivered; }), "in-flight post rejected");
    });
    gate.awaitEntered();
    std::promise<void> began;
    destructorEntered = &began;
    auto enteredFuture = began.get_future();
    auto destroying = std::async(std::launch::async, [&] { racingWidget.reset(); });
    enteredFuture.wait();
    check(destroying.wait_for(std::chrono::milliseconds(25)) == std::future_status::timeout,
        "close returned while a worker still borrowed the receiver");
    gate.release();
    posting.join();
    destroying.get();
    destructorEntered = nullptr;
    postGate = nullptr;
    drain();
    check(delivered == 1, "racing queued task outlived receiver");
    check(!racingDispatcher->post([] {}), "closed dispatcher reopened");
    std::cout << "ASYNC_UI_LIFETIME_CHECKS=" << checks.load() << "\n";
}
'''.replace("__DISPATCHER__", dispatcher)
    work = ROOT / ".codex-tmp/crash-audit/async-ui-lifetime"
    work.mkdir(parents=True, exist_ok=True)
    cpp = work / "async_ui_lifetime.cpp"
    executable = work / "async_ui_lifetime.exe"
    cpp.write_text(harness, encoding="utf-8")
    subprocess.run([compiler, "-std=c++17", "-Wall", "-Wextra", "-Werror", "-pthread", "-static",
        str(cpp), "-o", str(executable)], check=True, timeout=60)
    result = subprocess.run([str(executable)], check=True, timeout=15, capture_output=True, text=True)
    print(result.stdout.strip())
    print(f"ASYNC_UI_INTEGRATION_CHECKS={static_checks}")


if __name__ == "__main__":
    main()
