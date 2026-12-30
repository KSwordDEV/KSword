#pragma once

// ============================================================
// FileMetadataPages.h
// 作用：文件详情“元数据编辑”中四个参数子页的构建入口，每个子页一个实现文件：
// - FileMetadataNamePage.cpp：名称与文件系统（重命名、短名、NTFS 属性、对象 ID、硬链接）；
// - FileMetadataShellPage.cpp：Shell 属性（标题、作者、标签、评分等文档属性）；
// - FileMetadataSecurityPage.cpp：安全描述符（SDDL、写入范围、有效权限检查）；
// - FileMetadataPePage.cpp：重解析点 / PE 资源 / 嵌入式签名。
// 子页只暂存补丁，真正写入由详情窗口底部“保存全部修改”统一执行。
//
// 调用方式：
//   QWidget* page = ks::fileui::BuildFileMetadataNamePage(context, tabWidget);
//   tabWidget->insertTab(index, page, title);
// ============================================================

#include "FileMetadataPageContext.h"

class QWidget;

namespace ks::fileui
{
    // BuildFileMetadataNamePage：构建“名称与文件系统”子页。
    // 输入：context 详情窗口能力；parent 所属 Tab。输出：子页根控件。
    QWidget* BuildFileMetadataNamePage(const FileMetadataPageContext& context, QWidget* parent);

    // BuildFileMetadataShellPage：构建“Shell 属性”子页。
    // 输入：context 详情窗口能力；parent 所属 Tab。输出：子页根控件。
    QWidget* BuildFileMetadataShellPage(const FileMetadataPageContext& context, QWidget* parent);

    // BuildFileMetadataSecurityPage：构建“安全描述符”子页。
    // 输入：context 详情窗口能力；parent 所属 Tab。输出：子页根控件。
    QWidget* BuildFileMetadataSecurityPage(const FileMetadataPageContext& context, QWidget* parent);

    // BuildFileMetadataPeAndReparsePage：构建“重解析点 / PE / 签名”子页。
    // 输入：context 详情窗口能力；parent 所属 Tab。输出：子页根控件。
    QWidget* BuildFileMetadataPeAndReparsePage(const FileMetadataPageContext& context, QWidget* parent);
}
