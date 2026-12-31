#!/usr/bin/env python3
"""Compile the actual Windows Qt pages; optional offline mode performs no account/device I/O."""
from __future__ import annotations
import argparse
import os
from pathlib import Path
import shutil
import subprocess


def main() -> None:
    # 输出位置由调用者指定；复用模式拒绝悄悄创建新的构建目录。
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--qt-dir', type=Path, required=True)
    parser.add_argument('--output-dir', type=Path, required=True)
    parser.add_argument('--compiler', default='g++')
    parser.add_argument('--incremental', action='store_true')
    parser.add_argument('--force-source', action='append', default=[])
    parser.add_argument('--reuse-output', action='store_true')
    parser.add_argument('--offline-only', action='store_true')
    arguments = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    output = arguments.output_dir.resolve()
    if arguments.reuse_output:
        if not output.is_dir():
            raise RuntimeError('The requested existing output directory is unavailable')
    else:
        output.mkdir(parents=True, exist_ok=True)
    qt = arguments.qt_dir.resolve()
    source = root / 'Ksword5.1/Ksword5.1'
    include_root = qt / ('include/qt6' if (qt / 'include/qt6').is_dir() else 'include')
    moc = qt / ('share/qt6/bin/moc.exe' if (qt / 'share/qt6/bin/moc.exe').is_file() else 'bin/moc.exe')
    plugin_root = qt / ('share/qt6/plugins' if (qt / 'share/qt6/plugins').is_dir() else 'plugins')
    moc_environment = dict(os.environ)
    moc_environment['PATH'] = str(qt / 'bin') + os.pathsep + moc_environment.get('PATH', '')

    # 拆出的后台与报告必须实际参与链接，编辑器也使用生产实现和真实 moc。
    files = [root / 'tools/privilege_workbench_tests.cpp']
    files += [source / 'PrivilegeDock' / name for name in
        ('PrivilegeAccountPages.cpp', 'PrivilegeRightsPage.cpp', 'PrivilegeRightsQuery.cpp',
         'PrivilegeTokenPages.cpp', 'PrivilegeAccessPage.cpp',
         'PrivilegeAccessBackend.cpp', 'PrivilegeAccessReport.cpp',
         'PrivilegeSnapshotPage.cpp', 'PrivilegeSnapshotModel.cpp')]
    files += [source / name for name in ('Internationalization/LanguageManager.cpp',
        'UI/ThemeStatusRole.cpp', 'UI/ThemeControlGlyphs.cpp', 'UI/CodeEditorWidget.cpp',
        'UI/CodeTextEdit.cpp', 'UI/CodeEditorFileSession.cpp',
        'UI/StructuredFieldView.cpp', 'UI/FieldDocument.cpp', 'UI/TypedSyntaxDocument.cpp', 'ksword/process/process_run_as.cpp',
        'MiscDock/DiskEditor/StorageControllerResearchDialog.cpp',
        'ArkDriverClient/ArkStorageControllerClient.cpp',
        # 编辑器与字段视图共用的页内进度行（按需创建）及其阶段计数格式化。
        'UI/InlineProgressStrip.cpp', 'UI/ProgressStripSlot.cpp', 'UI/CollectionSummaryLine.cpp',
        # 账户、用户组、权限分配与令牌页的进度行轮次（迟到结果不隐藏新一轮进度）。
        'UI/InlineProgressRun.cpp',
        # 身份启动页与存储控制器研究窗共用的字段行表单、表单按类型接线的三种取值控件，
        # 以及位标志编辑器用的流式布局。
        'UI/ParameterForm.cpp', 'UI/EnumValueCombo.cpp', 'UI/FlagMaskEditor.cpp',
        'UI/NumericValueEdit.cpp', 'UI/FlowLayout.cpp',
        # 令牌对比、快照、权限分配与访问诊断页的参数分区（分区样式、分区说明）与参数工作区；
        # 分区说明与次级文字在 Sections，结果空态在 Results，三者同属参数工作区。
        'UI/ParameterWorkspace.cpp', 'UI/ParameterWorkspace.Sections.cpp',
        'UI/ParameterWorkspace.Results.cpp')]
    # 多个页面各自登记共用源码时可能重复；按首次出现保留一份，避免同一对象重复编译和链接。
    files = list(dict.fromkeys(files))
    # 页内进度行声明 Q_OBJECT，元对象同样从真实头文件生成。
    progress_moc = output / 'privilege-review-moc_InlineProgressStrip.cpp'
    subprocess.run([str(moc), str(source / 'UI/InlineProgressStrip.h'),
        '-o', str(progress_moc)], check=True, timeout=60, env=moc_environment)
    files.append(progress_moc)
    # 字段行表单用 qobject_cast 识别的三种取值控件声明 Q_OBJECT，元对象从真实头文件生成。
    for value_header in ('EnumValueCombo', 'FlagMaskEditor', 'NumericValueEdit'):
        value_moc = output / ('privilege-review-moc_' + value_header + '.cpp')
        subprocess.run([str(moc), str(source / 'UI' / (value_header + '.h')),
            '-o', str(value_moc)], check=True, timeout=60, env=moc_environment)
        files.append(value_moc)
    generated = output / 'privilege-review-moc_CodeEditorWidget.cpp'
    subprocess.run([str(moc), str(source / 'UI/CodeEditorWidget.h'),
        '-o', str(generated)], check=True, timeout=60, env=moc_environment)
    files.append(generated)
    native_moc = output / 'privilege-review-moc_StructuredFieldView.cpp'
    subprocess.run([str(moc), str(source / 'UI/StructuredFieldView.h'),
        '-o', str(native_moc)], check=True, timeout=60, env=moc_environment)
    files.append(native_moc)


    compiler = shutil.which(arguments.compiler) or arguments.compiler
    msvc = Path(compiler).stem.lower() == 'cl'
    includes = [include_root / part for part in ('', 'QtCore', 'QtGui', 'QtWidgets', 'QtSvg')]
    if msvc:
        # 仅接受明确的 HostX64/x64 编译器和三项宿主架构设置。
        host_path = str(Path(compiler).resolve()).replace('\\', '/').lower()
        if '/hostx64/x64/' not in host_path or any(
            os.environ.get(key, '').upper() != value for key, value in
            (('PreferredToolArchitecture', 'X64'), ('PROCESSOR_ARCHITECTURE', 'AMD64'))):
            raise RuntimeError('MSVC requires HostX64/x64 and explicit x64 architecture settings')
        flags = ['/nologo', '/std:c++latest', '/Zc:__cplusplus', '/permissive-', '/utf-8',
            '/EHsc', '/MD', '/W4', '/WX', '/O1', '/external:W0', '/DNOMINMAX',
            '/DUNICODE', '/D_UNICODE', '/DQT_CORE_LIB', '/DQT_GUI_LIB', '/DQT_WIDGETS_LIB']
        flags += ['/external:I' + str(include) for include in includes]
    else:
        flags = ['-std=c++23', '-Wall', '-Wextra', '-Werror', '-Wno-unknown-pragmas',
            '-DNOMINMAX', '-DUNICODE', '-D_UNICODE', '-O1']
        for include in includes:
            flags += ['-isystem', str(include)]
    build_environment = dict(os.environ)
    if msvc:
        # 给编译/链接子进程显式设置三项；64 位 Python 启动时可能移除 ARCHITEW6432。
        build_environment.update(PreferredToolArchitecture='x64',
            PROCESSOR_ARCHITECTURE='AMD64', PROCESSOR_ARCHITEW6432='AMD64')
    # 增量模式也观察本包头文件，避免只改类型或断言时复用过期对象。
    headers = list((source / 'PrivilegeDock').glob('PrivilegeAccess*.h'))
    headers += list((source / 'MiscDock/DiskEditor').glob('StorageControllerResearchDialog*.h'))
    headers += [root / 'tools/privilege_access_page_tests.h',
        root / 'tools/privilege_token_pages_tests.h', source / 'UI/CodeEditorWidget.h',
        source / 'UI/CodeTextEdit.h', source / 'UI/CodeEditorFileSession.h', source / 'UI/StructuredFieldView.h', source / 'UI/TypedSyntaxDocument.h']
    latest_header = max(header.stat().st_mtime for header in headers)
    objects = []
    for file in files:
        obj = output / ('privilege-review-' + file.stem + ('.obj' if msvc else '.o'))
        if (not arguments.incremental or file.name in arguments.force_source
                or not obj.exists() or obj.stat().st_mtime < max(file.stat().st_mtime, latest_header)):
            compile_flags = list(flags)
            if msvc and file.name in ('CodeEditorWidget.cpp', 'CodeTextEdit.cpp', 'CodeEditorFileSession.cpp', 'StructuredFieldView.cpp', 'TypedSyntaxDocument.cpp',
                                      'LanguageManager.cpp', 'ThemeControlGlyphs.cpp', 'PrivilegeSnapshotPage.cpp',
                                      'ParameterForm.cpp', 'EnumValueCombo.cpp', 'FlagMaskEditor.cpp',
                                      'NumericValueEdit.cpp', 'FlowLayout.cpp', 'ParameterWorkspace.cpp',
                                      'ParameterWorkspace.Sections.cpp', 'ParameterWorkspace.Results.cpp'):
                # 既有公共组件沿用生产 /W3；本次拆分与页面保持 /W4 /WX。
                compile_flags = [flag for flag in compile_flags if flag not in ('/W4', '/WX')]
                compile_flags += ['/W3']
            command = ([compiler, *compile_flags, '/c', str(file), '/Fo' + str(obj)] if msvc
                else [compiler, *compile_flags, '-c', str(file), '-o', str(obj)])
            subprocess.run(command, check=True, timeout=120, env=build_environment)
        objects.append(str(obj))
    executable = output / 'privilege_review_workbench_tests.exe'
    if msvc:
        subprocess.run(['link', '/NOLOGO', *objects, '/OUT:' + str(executable),
            '/LIBPATH:' + str(qt / 'lib'), 'Qt6Widgets.lib', 'Qt6Gui.lib', 'Qt6Core.lib',
            'Qt6Svg.lib', 'advapi32.lib', 'netapi32.lib', 'secur32.lib', 'shell32.lib',
            'userenv.lib', 'authz.lib', 'SetupAPI.lib', 'user32.lib', 'gdi32.lib'],
            check=True, timeout=120, env=build_environment)
    else:
        subprocess.run([compiler, *objects, '-L' + str(qt / 'lib'), '-o', str(executable),
            '-lQt6Widgets', '-lQt6Gui', '-lQt6Core', '-lQt6Svg', '-ladvapi32', '-lnetapi32',
            '-lsecur32', '-lshell32', '-luserenv', '-lauthz', '-lsetupapi'], check=True, timeout=120)

    # 复用模式从仓库既有语言包查找，不新建资源或截图目录。
    screenshots = output
    if not arguments.reuse_output:
        language_dir = output / 'languages'
        language_dir.mkdir(exist_ok=True)
        for language in ('en-US', 'zh-CN'):
            shutil.copy2(source / 'languages' / (language + '.json'), language_dir)
        screenshots = output / 'screenshots'
        screenshots.mkdir(exist_ok=True)
    environment = dict(os.environ, QT_QPA_PLATFORM='offscreen', QT_PLUGIN_PATH=str(plugin_root))
    environment['PATH'] = str(qt / 'bin') + os.pathsep + environment['PATH']
    command = [str(executable), str(screenshots)]
    if arguments.offline_only:
        command.append('--offline-only')
    subprocess.run(command, check=True, timeout=120, env=environment, cwd=root)


if __name__ == '__main__':
    main()
