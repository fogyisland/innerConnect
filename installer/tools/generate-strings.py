# -*- coding: utf-8 -*-
"""生成安装向导的两份语言包（installer/Strings.*.wxl）。

用法（在仓库根目录执行）：

    python installer\\tools\\generate-strings.py

**每段正文都必须手写换行**——MSI 的 Text 控件不会自动折行，
一行放不下就直接被裁掉（不是折行，是切掉）。

所以这里用 wrap() 按控件宽度自动排版：
  - 宽度用「单位」表示：半角字符 1 单位，全角字符 2 单位；
  - 每个字符串配一个宽度上限（对应控件的 DLU 宽度）；
  - 排完的换行直接写进 .wxl，翻译只管改文字，不用管排版。

实测的行宽（96 DPI，1 DLU ≈ 1 像素）：
    16 号字  半角 10.8 px   全角 25 px
    12 号字  半角  8.1 px   全角 19 px
    11 号字  半角  7.4 px   全角 17.4 px
    10 号字  半角  6.7 px   全角 15.8 px

对话框 769 x 577，正文控件 721 DLU 宽。
"""
import io
import re
import unicodedata

W_BODY = 97      # 721 DLU / 7.4   11 号正文
W_NOTE = 107     # 721 DLU / 6.7   10 号说明
W_SUB = 89       # 721 DLU / 8.1   12 号副标题
W_TITLE = 66     # 721 DLU / 10.8  16 号标题
W_RADIO = 56     # 418 DLU / 7.4   11 号单选项
W_PATH = 41      # 275 DLU / 6.7   10 号路径
W_LICENSE = 107  # 721 DLU / 6.7   10 号许可证


def units(text):
    """半角 1 单位，全角 2 单位。"""
    total = 0
    for ch in text:
        total += 2 if unicodedata.east_asian_width(ch) in ('W', 'F') else 1
    return total


def wrap(text, max_units):
    """按宽度折行。中文逐字断，西文按空格断。"""
    lines = []
    for para in text.split('\n'):
        if not para:
            lines.append('')
            continue
        cur = ''
        cur_units = 0
        tokens = re.findall(r'[A-Za-z0-9_./\\:%$@\-]+|\s+|.', para)
        for token in tokens:
            if token == '\n':
                continue
            tu = units(token)
            if cur_units + tu > max_units and cur.strip():
                lines.append(cur.rstrip())
                cur = ''
                cur_units = 0
                if token.isspace():
                    continue
            cur += token
            cur_units += tu
        if cur:
            lines.append(cur.rstrip())
    return '\n'.join(lines)


# ============================================================================
# 许可协议正文（10 号字，控件 721 DLU，最多 13 行）
# ============================================================================

LICENSE_EN = (
    "InnerConnect - Inner Network Asset and Security Tool\n"
    "License Agreement\n"
    "\n"
    "1. Grant of use. Free for use inside your own organization, to discover and manage assets on networks you own or may assess.\n"
    "2. Authorization. Scan, audit and connect only to systems for which you hold the owner's written permission; you accept all liability for any unauthorized use.\n"
    "3. No warranty. Provided \"as is\", without warranty of any kind; all risk as to quality and performance rests with you.\n"
    "4. Liability. The author and copyright holders are not liable for any claim or damage arising from the use of this software.\n"
    "5. Data and privacy. Inventory, logs and reports stay on this machine. Nothing is uploaded, except the vulnerability feed you download.\n"
    "6. Confidentiality. Reports may contain sensitive data; protecting and distributing them is your responsibility.\n"
    "7. Termination. This license ends automatically if you break its terms; you must then stop using the software and remove all copies of it.\n"
    "\n"
    "Clicking Next confirms that you have read and accepted these terms."
)

LICENSE_ZH = (
    "InnerConnect —— 内网资产与安全工具\n"
    "许可协议\n"
    "\n"
    "一、授权使用。免费供您在自有组织内使用，用于发现与管理您拥有或已获书面授权的网络资产。\n"
    "二、授权范围。仅扫描、审计并连接已获所有者书面许可的系统；未经许可使用的责任由操作者自行承担。\n"
    "三、免责声明。按「现状」提供，不含任何明示或默示的担保；品质与性能风险由您自行承担。\n"
    "四、责任限制。因使用本软件产生的任何索赔与损害，作者与版权所有者均不承担责任。\n"
    "五、数据与隐私。资产清单、审计日志与报告均留在本机；除您主动下载的漏洞库数据外，不上传任何内容。\n"
    "六、保密。报告可能包含被评估系统的敏感信息，保管与分发由您负责。\n"
    "七、终止。违反条款即自动终止，须停止使用并删除全部副本。\n"
    "\n"
    "点击「下一步」即表示您已阅读、理解并接受上述条款。"
)

# ============================================================================
# 英文文案
# ============================================================================

EN_SPEC = {
    "DialogTitle": ("InnerConnect Setup", W_NOTE),
    "DlgFont": ("Segoe UI", W_NOTE),

    "WelcomeTitle": ("InnerConnect", W_TITLE),
    "WelcomeSubtitle": ("Setup wizard - version [ProductVersion]", W_SUB),
    "WelcomeBody": ("InnerConnect discovers the assets on your internal network, connects to them, and audits their security posture.", W_BODY),
    "WelcomeFeatures": ("·  Scan a subnet and build an inventory of hosts, systems and ports\n·  Open RDP and SSH sessions without leaving the tool\n·  Check exposed services, weak certificates, missing patches\n·  Produce a formal PDF assessment you can hand to an auditor", W_BODY),
    "WelcomeNote": ("The wizard takes about a minute. Your inventory, audit logs and reports stay on this machine.", W_NOTE),

    "LicenseTitle": ("License Agreement", W_TITLE),
    "LicenseText": (LICENSE_EN, W_LICENSE),
    "LicenseAccept": ("I have read and accept the terms of the license agreement", W_BODY),
    "LicenseHint": ("Tick the box to continue, or Cancel to abort the installation.", W_NOTE),

    "OptionsTitle": ("Setup Options", W_TITLE),
    "OptionsSubtitle": ("Choose who can use InnerConnect on this computer.", W_SUB),
    "ScopeEveryone": ("For everyone on this computer (admin rights needed)", W_RADIO),
    "ScopeJustMe": ("For the current user only (no admin rights needed)", W_RADIO),
    # 这两个只是前缀，路径由 .wxs 里的 [ProgramFiles64Folder] / [LocalAppDataFolder]
    # 在运行时拼出来（跟着作用域走，永远是真的路径）。
    "ScopePathEveryone": ("Everyone:", W_PATH),
    "ScopePathJustMe": ("Just me:", W_PATH),
    "ScopeNote": ("Either way it is the same program. InnerConnect keeps its settings, its asset database, its audit logs and its reports in its own program folder, so copying that folder is a complete backup.\nA machine-wide install cannot write to Program Files, so its data goes to %LOCALAPPDATA%\\InnerConnect instead: the program is shared, the data is yours.", W_NOTE),
    "DesktopShortcut": ("Create a desktop shortcut", W_BODY),

    "ReadyTitle": ("Ready to install", W_TITLE),
    "ReadyBody": ("The program files are copied into the folder below, and the shortcuts are created for your account. Nothing else on this computer is modified.", W_BODY),
    "ReadyPathLabel": ("Install folder:", W_BODY),
    "ReadyNote": ("Click Install to begin. The installation takes a minute or two; the program is not started automatically.", W_NOTE),

    "ExitTitle": ("Installation complete", W_TITLE),
    "ExitDescription": ("InnerConnect is ready to use. Start it from the Start menu or from the shortcut on your desktop.\nYour asset database, settings and reports have been created - see \"Getting Started\" in the help for the first steps.", W_BODY),
    "UserExitTitle": ("Setup was interrupted", W_TITLE),
    "UserExitDescription": ("Your system has not been modified. Run this installer again to install InnerConnect later.", W_BODY),
    "FatalTitle": ("Setup ended prematurely", W_TITLE),
    "FatalDescription": ("The InnerConnect setup wizard ended prematurely because of an error. Your system has not been modified. Run this installer again to install InnerConnect later.", W_BODY),
    "CancelText": ("Cancel the InnerConnect installation?", W_BODY),

    "MaintenanceTitle": ("InnerConnect is already installed", W_TITLE),
    "MaintenanceBody": ("InnerConnect is already installed on this computer. Choose what to do with the existing installation.", W_BODY),
    "RepairOption": ("Repair the existing installation - keeps your data", W_RADIO),
    "UninstallOption": ("Uninstall InnerConnect - removes the program", W_RADIO),
    "MaintenanceNote": ("Repair reinstalls the program files and recreates the shortcuts; your settings and data are left untouched. Uninstall removes the program, the shortcuts and the install marker, but keeps your data files in place.", W_NOTE),

    "ProductDescription": ("InnerConnect - internal network asset discovery and security audit tool.", W_NOTE),
    "BtnNext": ("&Next", W_BODY),
    "BtnCancel": ("Cancel", W_BODY),
    "BtnInstall": ("&Install", W_BODY),
    "BtnFinish": ("&Finish", W_BODY),
    "BtnYes": ("&Cancel install", W_BODY),
    "BtnNo": ("&Go back", W_BODY),
}

# ============================================================================
# 中文文案
# ============================================================================

ZH_SPEC = {
    "DialogTitle": ("InnerConnect 安装向导", W_NOTE),
    "DlgFont": ("Microsoft YaHei UI", W_NOTE),

    "WelcomeTitle": ("InnerConnect", W_TITLE),
    "WelcomeSubtitle": ("安装向导 - 版本 [ProductVersion]", W_SUB),
    "WelcomeBody": ("InnerConnect 用于发现内网资产、远程连接，并检查它们的安全状况。", W_BODY),
    "WelcomeFeatures": ("·  扫描网段，建立主机、系统与开放端口的清单\n·  直接在工具内打开 RDP 与 SSH 会话\n·  检查暴露的服务、弱证书与缺失补丁\n·  生成可交付审计方的正式 PDF 评估报告", W_BODY),
    "WelcomeNote": ("整个过程约需一分钟。资产清单、审计日志与报告全部留在本机。", W_NOTE),

    "LicenseTitle": ("许可协议", W_TITLE),
    "LicenseText": (LICENSE_ZH, W_LICENSE),
    "LicenseAccept": ("我已阅读并接受本许可协议的条款", W_BODY),
    "LicenseHint": ("勾选后即可继续；点「取消」放弃安装。", W_NOTE),

    "OptionsTitle": ("安装选项", W_TITLE),
    "OptionsSubtitle": ("请选择这台电脑上的谁可以使用 InnerConnect。", W_SUB),
    "ScopeEveryone": ("为这台电脑上的所有用户安装（需要管理员权限）", W_RADIO),
    "ScopeJustMe": ("仅安装给当前用户（不需要管理员权限）", W_RADIO),
    "ScopePathEveryone": ("所有用户：", W_PATH),
    "ScopePathJustMe": ("当前用户：", W_PATH),
    "ScopeNote": ("两种方式装的是同一套程序。InnerConnect 把设置、资产库、审计日志与报告都放在自己的程序目录下，整个目录拷走就是完整备份。\n全机器安装时程序目录不可写，数据会改放 %LOCALAPPDATA%\\InnerConnect，按用户各存一份：程序共用，数据各人一份。", W_NOTE),
    "DesktopShortcut": ("创建桌面快捷方式", W_BODY),

    "ReadyTitle": ("可以开始安装", W_TITLE),
    "ReadyBody": ("程序文件会被复制到下面的目录，并为当前账户创建快捷方式。除此之外不会改动本机的任何东西。", W_BODY),
    "ReadyPathLabel": ("安装目录：", W_BODY),
    "ReadyNote": ("点「安装」开始。安装大约需要一两分钟，程序不会自动启动。", W_NOTE),

    "ExitTitle": ("安装完成", W_TITLE),
    "ExitDescription": ("InnerConnect 已经可以使用了：从开始菜单或桌面快捷方式启动即可。\n资产库、设置与报告已建立，首次使用请看帮助里的「快速上手」。", W_BODY),
    "UserExitTitle": ("安装向导已中断", W_TITLE),
    "UserExitDescription": ("你的系统没有被改动。想稍后再装，请重新运行本安装程序。", W_BODY),
    "FatalTitle": ("安装向导意外终止", W_TITLE),
    "FatalDescription": ("InnerConnect 安装向导因错误提前结束。你的系统没有被改动，想稍后再装请重新运行本安装程序。", W_BODY),
    "CancelText": ("确定要取消 InnerConnect 的安装吗？", W_BODY),

    "MaintenanceTitle": ("InnerConnect 已经安装过了", W_TITLE),
    "MaintenanceBody": ("这台电脑上已经安装过 InnerConnect。请选择对现有安装要做什么。", W_BODY),
    "RepairOption": ("修复现有安装 —— 保留数据", W_RADIO),
    "UninstallOption": ("卸载 InnerConnect —— 移除程序", W_RADIO),
    "MaintenanceNote": ("修复会重装程序文件并重建快捷方式，设置与数据保持不变；卸载会移除程序、快捷方式与安装标记，但数据文件保留在原处。", W_NOTE),

    "ProductDescription": ("InnerConnect —— 内网资产发现、远程连接与安全体检工具。", W_NOTE),
    "BtnNext": ("&下一步", W_BODY),
    "BtnCancel": ("取消", W_BODY),
    "BtnInstall": ("&安装", W_BODY),
    "BtnFinish": ("&完成", W_BODY),
    "BtnYes": ("&取消安装", W_BODY),
    "BtnNo": ("&返回", W_BODY),
}


def esc(v):
    out = []
    for ch in v:
        if ch == "&":
            out.append("&amp;")
        elif ch == "<":
            out.append("&lt;")
        elif ch == ">":
            out.append("&gt;")
        elif ch == '"':
            out.append("&quot;")
        elif ch == "\r":
            out.append("&#x0D;")
        elif ch == "\n":
            out.append("&#x0A;")
        else:
            out.append(ch)
    return "".join(out)


def write(path, spec, title):
    table = {k: wrap(t, w) for k, (t, w) in spec.items()}
    wxs = io.open('installer/InnerConnect.Installer.wxs', encoding='utf-8').read()
    keys = sorted(set(re.findall(r'\[!(\w+)\]', wxs)))
    missing = [k for k in keys if k not in table]
    if missing:
        raise SystemExit("missing strings: %s" % missing)
    extra = [k for k in table if k not in keys]
    if extra:
        print("note: %s has %d unused strings: %s" % (path, len(extra), ", ".join(extra)))
    culture = "en-US" if "en-US" in path else "zh-CN"
    lines = ["""<?xml version="1.0" encoding="utf-8"?>
<!--
  %s

  Every string the wizard shows lives here; the authoring refers to them
  with [!StringId].  Localizable="yes" is required: without it the entry
  never reaches the language file and [!StringId] resolves to an empty
  string.

  NOTE: the Windows Installer text control does NOT word-wrap.  A line that
  is too long simply runs past the dialog and gets cut off, so every
  paragraph here is hard-wrapped (see the generator script).
-->
<WixLocalization xmlns="http://wixtoolset.org/schemas/v4/wxl" Culture="%s">
""" % (title, culture)]
    for k in keys:
        lines.append('  <String Id="%s" Value="%s" Localizable="yes" />\n' % (k, esc(table[k])))
    lines.append("\n</WixLocalization>\n")
    io.open(path, 'w', encoding='utf-8', newline='').write(''.join(lines))
    print("wrote", path, len(keys), "strings")


write('installer/Strings.en-US.wxl', EN_SPEC,
      'English UI strings for the InnerConnect installer.')
write('installer/Strings.zh-CN.wxl', ZH_SPEC,
      '  简体中文的安装界面文案。\n\n  安装向导上的每一句提示都放在这里；英文版见 Strings.en-US.wxl。')
