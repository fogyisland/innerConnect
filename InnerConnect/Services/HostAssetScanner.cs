using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Management;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using InnerConnect.Models;

namespace InnerConnect.Services;

/// <summary>
/// 详细资产扫描：登录目标机器读硬件、系统、软件。
///
/// ## 为什么走 PowerShell 而不是直接调 WMI
///
/// 直接用 WMI 走的是 DCOM/RPC，很多机器的防火墙默认挡着，
/// 表现是「RPC 服务器不可用」——连接在读到任何数据之前就断了。
///
/// PowerShell 的 <c>Get-CimInstance -ComputerName</c> 会自己挑协议：
/// 能用 DCOM 就用，不行就试 WinRM。两条路都不通时，它的报错也比裸 WMI 清楚。
///
/// 脚本本体见 <see cref="AssetScanScript"/>。
///
/// ## 设计要点
///
/// - **每一段独立兜底**：读不到就写进 <see cref="HostAssetProfile.Warnings"/>，
///   「读不到」与「没有」必须严格区分，否则用户会以为这台机器没装软件。
/// - **只读**：全程只有查询，不改目标机器的任何配置。
/// - **软件不走 Win32_Product**：那个类会触发 MSI 重新配置（改目标机器的状态），
///   而且慢得离谱。改读注册表的卸载项。
/// </summary>
public sealed class HostAssetScanner
{
    /// <summary>整个扫描的硬上限：超时就杀掉进程，不让界面一直转。</summary>
    private static readonly TimeSpan ScanTimeout = TimeSpan.FromMinutes(3);

    /// <summary>已安装程序最多列多少条（再多也列不完，且界面会被撑爆）。</summary>
    private const int MaxSoftwareItems = 300;

    /// <summary>补丁最多列多少条。</summary>
    private const int MaxHotfixItems = 60;

    private readonly string _userName;
    private readonly string _password;
    private readonly string _domain;

    public HostAssetScanner(string userName, string password, string domain)
    {
        _userName = userName ?? string.Empty;
        _password = password ?? string.Empty;
        _domain = domain ?? string.Empty;
    }

    /// <summary>
    /// 扫描一台主机。返回结果里的 <see cref="HostAssetProfile.Warnings"/> 说明哪些没读到。
    /// </summary>
    public Task<HostAssetProfile> ScanAsync(
        string host,
        IProgress<string>? progress,
        CancellationToken cancellationToken)
    {
        return Task.Run(() => Scan(host, progress, cancellationToken), cancellationToken);
    }

    private HostAssetProfile Scan(string host, IProgress<string>? progress, CancellationToken cancellationToken)
    {
        HostAssetProfile profile = new()
        {
            ScannedAt = DateTime.Now,
            Scanner = string.IsNullOrWhiteSpace(_domain) ? _userName : $"{_domain}\\{_userName}"
        };

        progress?.Report(Core.LocalizationService.Get("L.AssetScan.Phase.PowerShell"));

        PowerShellScanResult result = RunPowerShellScan(host, cancellationToken);

        profile.Hardware.AddRange(result.Hardware);
        profile.System.AddRange(result.System);
        profile.Software.AddRange(result.Software.Take(MaxSoftwareItems));
        profile.Warnings.AddRange(result.Warnings);

        // DCOM 路径下 PowerShell 读不到目标机的注册表，软件清单由这里补。
        if (result.Mode == "dcom" && profile.Software.Count == 0)
        {
            progress?.Report(Core.LocalizationService.Get("L.AssetScan.Phase.Software"));
            TryReadSoftwareOverRegistry(host, profile);
        }

        return profile;
    }

    // ===== PowerShell 调用 =====

    /// <summary>跑一次 PowerShell 扫描并解析结果。</summary>
    private PowerShellScanResult RunPowerShellScan(string host, CancellationToken cancellationToken)
    {
        string scriptPath = Path.Combine(
            Path.GetTempPath(),
            $"innerconnect-asset-scan-{Guid.NewGuid():N}.ps1");

        string outputPath = scriptPath + ".json";
        DateTime startedAt = DateTime.UtcNow;

        try
        {
            // **必须带 BOM**：Windows PowerShell 5.1 按 ANSI 读无 BOM 的文件，
            // 脚本里的中文会变乱码，解析直接失败。
            File.WriteAllText(scriptPath, AssetScanScript.Text, new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));

            ProcessStartInfo startInfo = new()
            {
                FileName = "powershell.exe",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };

            startInfo.ArgumentList.Add("-NoProfile");
            startInfo.ArgumentList.Add("-NonInteractive");
            startInfo.ArgumentList.Add("-ExecutionPolicy");
            startInfo.ArgumentList.Add("Bypass");
            startInfo.ArgumentList.Add("-File");
            startInfo.ArgumentList.Add(scriptPath);

            // 凭据走环境变量：**不能放命令行**——
            // 命令行是本机任何进程都能读到的（进程列表会显示完整命令行）。
            startInfo.Environment["IC_SCAN_TARGET"] = host;
            startInfo.Environment["IC_SCAN_USER"] = _userName;
            startInfo.Environment["IC_SCAN_PASSWORD"] = _password;
            startInfo.Environment["IC_SCAN_OUTPUT"] = outputPath;

            using Process process = new() { StartInfo = startInfo };

            process.Start();
            cancellationToken.ThrowIfCancellationRequested();

            Task<string> errorTask = process.StandardError.ReadToEndAsync();
            Task<string> outputTask = process.StandardOutput.ReadToEndAsync();

            // 等待期间必须响应取消令牌：原先只有整体超时等待，
            // 用户关闭窗口/断开时扫描会一直跑到 3 分钟上限。
            while (!process.WaitForExit(100))
            {
                if (cancellationToken.IsCancellationRequested)
                {
                    TryKill(process);
                    throw new OperationCanceledException(cancellationToken);
                }

                if (DateTime.UtcNow - startedAt > ScanTimeout)
                {
                    TryKill(process);
                    throw new TimeoutException(Core.LocalizationService.Format(
                        "L.AssetScan.Timeout", (int)ScanTimeout.TotalSeconds));
                }
            }

            string standardError = errorTask.GetAwaiter().GetResult();
            string standardOutput = outputTask.GetAwaiter().GetResult();

            if (!File.Exists(outputPath))
            {
                throw new InvalidOperationException(DescribeFailure(standardOutput, standardError));
            }

            string json = File.ReadAllText(outputPath, Encoding.UTF8);
            return ParseResult(json);
        }
        finally
        {
            TryDelete(scriptPath);
            TryDelete(outputPath);
        }
    }

    /// <summary>解析脚本输出的 JSON。</summary>
    private static PowerShellScanResult ParseResult(string json)
    {
        using JsonDocument document = JsonDocument.Parse(json);
        JsonElement root = document.RootElement;

        PowerShellScanResult result = new()
        {
            Mode = root.TryGetProperty("mode", out JsonElement mode) ? mode.GetString() ?? string.Empty : string.Empty
        };

        if (root.TryGetProperty("ok", out JsonElement ok) && ok.ValueKind == JsonValueKind.False)
        {
            List<string> errors = new();
            if (root.TryGetProperty("errors", out JsonElement errorList)
                && errorList.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement item in errorList.EnumerateArray())
                {
                    string? text = item.GetString();
                    if (!string.IsNullOrWhiteSpace(text))
                    {
                        errors.Add(text);
                    }
                }
            }

            throw new InvalidOperationException(
                Core.LocalizationService.Get("L.AssetScan.Unreachable")
                + System.Environment.NewLine
                + string.Join(System.Environment.NewLine, errors));
        }

        result.Hardware.AddRange(ReadItems(root, "hardware"));
        result.System.AddRange(ReadItems(root, "system"));
        result.Software.AddRange(ReadItems(root, "software"));

        if (root.TryGetProperty("warnings", out JsonElement warnings)
            && warnings.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement item in warnings.EnumerateArray())
            {
                string? text = item.GetString();
                if (!string.IsNullOrWhiteSpace(text))
                {
                    result.Warnings.Add(text);
                }
            }
        }

        return result;
    }

    private static List<HostAssetItem> ReadItems(JsonElement root, string propertyName)
    {
        List<HostAssetItem> items = new();

        if (!root.TryGetProperty(propertyName, out JsonElement array)
            || array.ValueKind != JsonValueKind.Array)
        {
            return items;
        }

        foreach (JsonElement element in array.EnumerateArray())
        {
            string key = element.TryGetProperty("key", out JsonElement keyElement)
                ? keyElement.GetString() ?? string.Empty
                : string.Empty;
            string value = element.TryGetProperty("value", out JsonElement valueElement)
                ? valueElement.GetString() ?? string.Empty
                : string.Empty;
            string? detail = element.TryGetProperty("detail", out JsonElement detailElement)
                && detailElement.ValueKind == JsonValueKind.String
                    ? detailElement.GetString()
                    : null;

            if (value.Length == 0)
            {
                continue;
            }

            items.Add(new HostAssetItem { Key = key, Value = value, Detail = detail });
        }

        return items;
    }

    /// <summary>脚本没能给出结果时，把 PowerShell 的输出整理成人话。</summary>
    private static string DescribeFailure(string standardOutput, string standardError)
    {
        List<string> parts = new();

        string error = standardError.Trim();
        if (error.Length > 0)
        {
            parts.Add(error);
        }

        string output = standardOutput.Trim();
        if (output.Length > 0 && !parts.Contains(output))
        {
            parts.Add(output);
        }

        if (parts.Count == 0)
        {
            return Core.LocalizationService.Get("L.AssetScan.NoResult");
        }

        return string.Join(System.Environment.NewLine, parts);
    }

    private static void TryKill(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
        catch (Exception exception) when (exception is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            // 进程已经退出或杀不掉就算了。
        }
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (IOException)
        {
            // 临时文件删不掉不影响结果。
        }
        catch (UnauthorizedAccessException)
        {
            // 同上。
        }
    }

    // ===== 软件清单（DCOM 路径下的补充） =====

    /// <summary>
    /// 用远程注册表读已安装程序（只在 DCOM 路径下用）。
    ///
    /// 注册表的卸载项是软件清单的权威来源。
    /// 不走 Win32_Product——那个类会触发 MSI 重新配置（改目标机器的状态），而且慢得离谱。
    ///
    /// StdRegProv.EnumKey 一次就把**全部**子键名返回（sNames 数组），
    /// 之后每个子键再读一次 DisplayName/DisplayVersion。
    /// </summary>
    private void TryReadSoftwareOverRegistry(string host, HostAssetProfile profile)
    {
        try
        {
            ReadSoftware(host, BuildConnectionOptions(), profile);
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            profile.Warnings.Add(Core.LocalizationService.Format(
                "L.AssetScan.Warning.Section",
                Core.LocalizationService.Get("L.AssetScan.Section.Software"),
                Describe(exception)));
        }
    }

    private ConnectionOptions BuildConnectionOptions()
    {
        ConnectionOptions options = new()
        {
            Impersonation = ImpersonationLevel.Impersonate,
            EnablePrivileges = true,
            Timeout = TimeSpan.FromSeconds(20)
        };

        if (!string.IsNullOrWhiteSpace(_userName))
        {
            options.Username = string.IsNullOrWhiteSpace(_domain)
                ? _userName
                : $"{_domain}\\{_userName}";
            options.Password = _password;
        }

        return options;
    }

    private static void ReadSoftware(string host, ConnectionOptions options, HostAssetProfile profile)
    {
        // 走 scope 是为了带上凭据：ManagementClass 只有
        // 「scope + 相对路径」这一种能带 ConnectionOptions 的写法。
        ManagementScope registryScope = new($@"\\{host}\root\default", options);
        registryScope.Connect();

        using ManagementClass provider = new(registryScope, new ManagementPath("StdRegProv"), null!);

        string[] uninstallKeys =
        {
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
        };

        const uint HiveLocalMachine = 0x80000002;

        Dictionary<string, HostAssetItem> programs = new(StringComparer.OrdinalIgnoreCase);

        foreach (string uninstallKey in uninstallKeys)
        {
            foreach (string subKey in EnumSubKeys(provider, HiveLocalMachine, uninstallKey))
            {
                string displayName = GetRegistryString(provider, HiveLocalMachine, subKey, "DisplayName");
                if (displayName.Length == 0)
                {
                    continue;
                }

                string version = GetRegistryString(provider, HiveLocalMachine, subKey, "DisplayVersion");
                string publisher = GetRegistryString(provider, HiveLocalMachine, subKey, "Publisher");

                List<string> details = new();
                if (version.Length > 0)
                {
                    details.Add(version);
                }

                if (publisher.Length > 0)
                {
                    details.Add(publisher);
                }

                // 同一个程序在 32/64 位两处都会出现，按名字去重（保留信息更全的那条）。
                if (programs.TryGetValue(displayName, out HostAssetItem? existing))
                {
                    if (string.IsNullOrEmpty(existing.Detail) && details.Count > 0)
                    {
                        existing.Detail = string.Join(" / ", details);
                    }

                    continue;
                }

                programs[displayName] = new HostAssetItem
                {
                    Key = "software",
                    Value = displayName,
                    Detail = details.Count > 0 ? string.Join(" / ", details) : null
                };
            }
        }

        foreach (HostAssetItem item in programs.Values
                     .OrderBy(item => item.Value, StringComparer.OrdinalIgnoreCase)
                     .Take(MaxSoftwareItems))
        {
            profile.Software.Add(item);
        }
    }

    /// <summary>
    /// 枚举注册表子键（StdRegProv.EnumKey）。
    ///
    /// WMI 的 StdRegProv 与文档描述略有出入：它一次返回**全部**子键名
    /// （输出参数 <c>sNames</c> 是字符串数组），不是「第一个」。
    /// </summary>
    private static IReadOnlyList<string> EnumSubKeys(ManagementClass provider, uint hive, string subKey)
    {
        using ManagementBaseObject inParams = provider.GetMethodParameters("EnumKey");
        inParams["hDefKey"] = hive;
        inParams["sSubKeyName"] = subKey;

        using ManagementBaseObject outParams = provider.InvokeMethod("EnumKey", inParams, null);

        if (!IsSuccess(outParams))
        {
            return Array.Empty<string>();
        }

        string[] names = outParams["sNames"] as string[] ?? Array.Empty<string>();

        // 返回的是**子键名**，读值时要拼回完整路径。
        List<string> paths = new(names.Length);
        foreach (string name in names)
        {
            paths.Add($"{subKey}\\{name}");
        }

        return paths;
    }

    private static string GetRegistryString(ManagementClass provider, uint hive, string subKey, string valueName)
    {
        try
        {
            using ManagementBaseObject inParams = provider.GetMethodParameters("GetStringValue");
            inParams["hDefKey"] = hive;
            inParams["sSubKeyName"] = subKey;
            inParams["sValueName"] = valueName;

            using ManagementBaseObject outParams = provider.InvokeMethod("GetStringValue", inParams, null);

            if (!IsSuccess(outParams))
            {
                // 2 = 文件不存在：很多卸载项本来就没有 DisplayVersion，属正常。
                return string.Empty;
            }

            return outParams["sValue"] as string ?? string.Empty;
        }
        catch (ManagementException)
        {
            // 值读不到是常态（权限、值不存在）。
            return string.Empty;
        }
    }

    /// <summary>
    /// 判断 WMI 方法是否成功。
    ///
    /// 不能直接写成 <c>is uint</c> 判断：ReturnValue 在不同版本里可能是
    /// uint 也可能是 int，类型对不上就会被当成「失败」——
    /// 结果是软件清单一条都读不到，而且**不报任何错**。
    /// </summary>
    private static bool IsSuccess(ManagementBaseObject outParams)
    {
        object? status = outParams["ReturnValue"];
        if (status is null)
        {
            return false;
        }

        try
        {
            return Convert.ToUInt32(status, CultureInfo.InvariantCulture) == 0;
        }
        catch (Exception exception) when (exception is FormatException or InvalidCastException or OverflowException)
        {
            return false;
        }
    }



    private static string Describe(Exception exception)
    {
        string message = exception.Message;
        int separator = message.IndexOf(" (", StringComparison.Ordinal);
        return separator > 0 ? message[..separator] : message;
    }

    /// <summary>PowerShell 扫描的结果。</summary>
    private sealed class PowerShellScanResult
    {
        /// <summary>走通的路：<c>winrm</c> 或 <c>dcom</c>。</summary>
        public string Mode { get; init; } = string.Empty;

        public List<HostAssetItem> Hardware { get; } = new();

        public List<HostAssetItem> System { get; } = new();

        public List<HostAssetItem> Software { get; } = new();

        public List<string> Warnings { get; } = new();
    }
}
