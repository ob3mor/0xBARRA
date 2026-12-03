using System.Buffers.Binary;
using System.Text;
using System.Text.RegularExpressions;

namespace Barra.Core;

/// <summary>
/// Text patterns for scripts and shortcuts, taken from the PowerShell, CMD, WMI and PsExec hunting
/// hypotheses. Each pattern is evidence that adds to a score. None is a verdict on its own, because
/// administrators use every one of these tools legitimately.
/// </summary>
internal static class ScriptSignals
{
    // The input is attacker-controlled, so every pattern uses the linear-time engine.
    private const RegexOptions Options = RegexOptions.NonBacktracking | RegexOptions.CultureInvariant;
    private const string Shell = @"(powershell|pwsh)[^|&;]{0,200}";

    private static readonly Regex Joins = new(@"[""']\s*\+\s*[""']", Options);
    private static readonly Regex Downloader = new(
        @"downloadstring|downloadfile|downloaddata|invoke-webrequest|invoke-restmethod|\biwr |\birm |net\.webclient"
        + @"|start-bitstransfer|xmlhttp|winhttprequest|urldownloadtofile|\b(curl|wget)(\.exe)? [^|&;]{0,80}https?:", Options);
    private static readonly Regex Executor = new(
        @"\biex\b|invoke-expression|start-process|invoke-item|\.run ?\(|shellexecute|wscript\.shell|\beval ?\("
        + @"|\bexecute ?\(|assembly\]::load|\bstart [^|&;]{0,60}\.(exe|bat|cmd|vbs|js)\b", Options);

    private static readonly (Regex Pattern, Finding Finding)[] Rules =
    [
        (new(Shell + @" -e[a-z]{0,13} [""']?[a-z0-9+/]{24,}", Options),
            new("encoded-command", 35, "PowerShell started with an encoded command")),
        (new(Shell + @" -w(in|indowstyle)? ?(hidden|hid|h|1)\b", Options),
            new("stealth-launch", 25, "PowerShell started with a hidden window")),
        (new(Shell + @" -(ep|ex|exec|executionpolicy) (bypass|unrestricted)|set-executionpolicy (bypass|unrestricted)", Options),
            new("policy-bypass", 15, "PowerShell execution policy is bypassed")),
        (new(@"mshta(\.exe)? [""']?(https?:|javascript:|vbscript:)|regsvr32[^|&;]{0,80}(/i:[""']?https?:|scrobj)"
            + @"|rundll32[^|&;]{0,80}(javascript:|url\.dll)|certutil[^|&;]{0,80}-(urlcache|decode|decodehex)"
            + @"|bitsadmin[^|&;]{0,80}/transfer|msiexec[^|&;]{0,80}/i ?[""']?https?:|cmstp[^|&;]{0,80}/s\b", Options),
            new("lolbin-proxy", 40, "Built-in Windows tool used to fetch or proxy execution")),
        (new(@"amsi[\s'""+]*utils|amsi[\s'""+]*init[\s'""+]*failed|amsiscanbuffer", Options),
            new("amsi-tamper", 60, "Tampers with the Antimalware Scan Interface")),
        (new(@"vssadmin[^|&;]{0,40}delete shadows|shadowcopy[^|&;]{0,30}delete|recoveryenabled no|wbadmin[^|&;]{0,40}delete catalog", Options),
            new("recovery-tamper", 60, "Deletes shadow copies or disables recovery")),
        (new(@"set-mppreference[^|&;]{0,160}-disable|add-mppreference[^|&;]{0,80}-exclusion|\bsc(\.exe)? (stop|delete|config) windefend", Options),
            new("defender-tamper", 50, "Weakens Microsoft Defender")),
        (new(@"psexec(64)?(\.exe)? [^|&;]{0,40}\\\\|invoke-wmimethod[^|&;]{0,80}win32_process|wmic[^|&;]{0,80}process call create|wmic /node:", Options),
            new("remote-exec", 25, "Starts a process through WMI or PsExec")),
        (new(@"schtasks[^|&;]{0,80}/create|register-scheduledtask|\breg(\.exe)? add[^|&;]{0,120}\\currentversion\\run", Options),
            new("persistence", 20, "Registers a scheduled task or Run key"))
    ];

    // A .js file only runs on a double-click through Windows Script Host, and a host script needs one of these
    // objects to run a program or write a file. Without them it is browser or Node code, where XMLHttpRequest
    // and a .run( method are everyday. A bare ActiveXObject is not enough: jQuery creates Microsoft.XMLHTTP.
    private static readonly Regex ScriptHost = new(
        @"wscript\.(shell|createobject|arguments|scriptfullname|sleep|quit)|shell\.application|adodb\.stream|scripting\.filesystemobject", Options);

    private static readonly Regex Interpreter = new(
        @"\b(powershell|pwsh|cmd|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|msiexec|conhost|forfiles)\.exe\b", Options);
    private static readonly Regex UrlTarget = new(@"\burl ?= ?(file:|\\\\|search-ms:|ms-msdt:|javascript:)", Options);

    public static List<Finding> Scan(ReadOnlySpan<byte> head, FileKind kind, string extension)
    {
        var findings = new List<Finding>();
        if (extension is ".vbe" or ".jse" && head.StartsWith("#@~^"u8))
            findings.Add(new("encoded-script", 30, "Script Encoder output hides the source"));

        var text = Normalize(head, binary: extension == ".lnk");
        // In a shortcut each string is preceded by its length as a 16-bit number, and in the raw reading above
        // that number is just another character. A length of 38, 59 or 124 is '&', ';' or '|', exactly where
        // the shell rules stop, between the program name and its switches. So the argument string is also
        // read the way Windows reads it, by structure, and judged as the command line it will become.
        if (extension == ".lnk" && Clean(ShortcutArguments(head)) is { Length: > 0 } arguments)
            text += (text.Contains("powershell", StringComparison.Ordinal) || text.Contains("pwsh", StringComparison.Ordinal)
                ? " powershell " : " ") + arguments;
        if (kind == FileKind.Shortcut)
        {
            if (extension == ".lnk" && Interpreter.Match(text) is { Success: true } target)
                findings.Add(new("shortcut-interpreter", 30, $"Shortcut starts {target.Value}"));
            if (extension == ".url" && UrlTarget.IsMatch(text))
                findings.Add(new("shortcut-remote-target", 40, "Internet shortcut opens a file or protocol handler"));
        }

        foreach (var (pattern, finding) in Rules)
            if (pattern.IsMatch(text))
                findings.Add(finding);

        if (extension is ".js" or ".jse" && !ScriptHost.IsMatch(text))
            return findings;
        var executes = Executor.IsMatch(text);
        if (Downloader.IsMatch(text))
            findings.Add(executes
                ? new("download-execute", 45, "Downloads content and runs it")
                : new("network-fetch", 15, "Downloads content"));
        if (executes && text.Contains("frombase64string", StringComparison.Ordinal))
            findings.Add(new("reflective-load", 30, "Decodes embedded content and runs it"));
        return findings;
    }

    /// <summary>
    /// Lower-cases, removes caret and backtick escapes, rejoins "a"+"b" string splits and collapses whitespace,
    /// so trivial obfuscation does not hide a pattern. A shortcut is binary: its text is read both as single
    /// bytes and as UTF-16.
    /// </summary>
    internal static string Normalize(ReadOnlySpan<byte> head, bool binary)
    {
        string raw;
        // Dropping NUL bytes turns UTF-16 text into readable ASCII whether it starts on an even or an odd offset.
        // A shortcut's argument string follows variable-length blocks, so its alignment is not predictable.
        if (binary)
            raw = Encoding.Latin1.GetString(head).Replace("\0", "") + " " + Encoding.Unicode.GetString(head[..(head.Length & ~1)]);
        else if (head.StartsWith(new byte[] { 0xFF, 0xFE }))
            raw = Encoding.Unicode.GetString(head[2..]);
        else if (head.StartsWith(new byte[] { 0xFE, 0xFF }))
            raw = Encoding.BigEndianUnicode.GetString(head[2..]);
        else if (LooksUtf16(head))
            raw = Encoding.Unicode.GetString(head[..(head.Length & ~1)]);
        else
            raw = Encoding.UTF8.GetString(head);
        return Clean(raw);
    }

    /// <summary>
    /// The COMMAND_LINE_ARGUMENTS string of a shell link, located through the header flags as MS-SHLLINK
    /// lays it out. Empty when the file is not a link, has no arguments, or is cut short or malformed.
    /// </summary>
    internal static string ShortcutArguments(ReadOnlySpan<byte> head)
    {
        const uint HasIdList = 0x01, HasLinkInfo = 0x02, HasArguments = 0x20, IsUnicode = 0x80;
        if (head.Length < 78 || BinaryPrimitives.ReadUInt32LittleEndian(head) != 0x4C)
            return "";
        var flags = BinaryPrimitives.ReadUInt32LittleEndian(head[20..]);
        if ((flags & HasArguments) == 0)
            return "";
        long offset = 76;
        if ((flags & HasIdList) != 0)
            offset += 2 + BinaryPrimitives.ReadUInt16LittleEndian(head[76..]);
        if ((flags & HasLinkInfo) != 0)
        {
            if (offset + 4 > head.Length)
                return "";
            offset += BinaryPrimitives.ReadUInt32LittleEndian(head[(int)offset..]);
        }
        int width = (flags & IsUnicode) != 0 ? 2 : 1;
        foreach (var field in new uint[] { 0x04, 0x08, 0x10, HasArguments }) // name, relative path, working directory
        {
            if ((flags & field) == 0)
                continue;
            if (offset + 2 > head.Length)
                return "";
            long size = BinaryPrimitives.ReadUInt16LittleEndian(head[(int)offset..]) * width;
            offset += 2;
            if (field == HasArguments)
            {
                var bytes = head[(int)offset..(int)Math.Min(head.Length, offset + size)];
                return width == 2 ? Encoding.Unicode.GetString(bytes[..(bytes.Length & ~1)]) : Encoding.Latin1.GetString(bytes);
            }
            offset += size;
        }
        return "";
    }

    private static string Clean(string raw)
    {
        var text = new StringBuilder(raw.Length);
        bool space = false;
        foreach (var c in raw)
        {
            if (c is '^' or '`' or '\uFEFF')
                continue;
            if (char.IsWhiteSpace(c) || char.IsControl(c) || c == '\uFFFD')
            {
                space = true;
                continue;
            }
            if (space && text.Length > 0)
                text.Append(' ');
            space = false;
            text.Append(char.ToLowerInvariant(c));
        }
        return Joins.Replace(text.ToString(), "");
    }

    private static bool LooksUtf16(ReadOnlySpan<byte> head)
    {
        var sample = head[..Math.Min(head.Length, 512)];
        int zeros = 0;
        for (int i = 1; i < sample.Length; i += 2)
            if (sample[i] == 0)
                zeros++;
        return sample.Length >= 16 && zeros * 4 > sample.Length;
    }
}
