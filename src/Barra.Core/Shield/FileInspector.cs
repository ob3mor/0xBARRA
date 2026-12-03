using System.Buffers.Binary;
using System.Collections.Frozen;
using System.Text;

namespace Barra.Core;

/// <summary>
/// Page is a web page. It is not a program and nothing in it is read: it is judged by its name alone,
/// because invoice.pdf.html is a lure whatever it contains.
/// </summary>
public enum FileKind { None, Executable, Script, Shortcut, Installer, Container, Page }

/// <summary>Embedded Authenticode result. Untrusted means signed, but not by a chain this computer trusts.</summary>
public enum SignatureState { NotChecked, Unsigned, Untrusted, Trusted, Invalid }

public sealed record Finding(string Code, int Weight, string Detail);

public sealed record Verdict(string Level, int Score, FileKind Kind, Finding[] Findings)
{
    public const int SuspiciousScore = 40;
    public const int BlockScore = 70;

    public static Verdict From(FileKind kind, IReadOnlyCollection<Finding> findings)
    {
        var score = Math.Min(100, findings.Sum(f => f.Weight));
        var level = score >= BlockScore ? "block" : score >= SuspiciousScore ? "suspicious" : "clean";
        return new Verdict(level, score, kind, [.. findings]);
    }
}

/// <summary>What the caller could learn about a file without running it.</summary>
public sealed record FileFacts(string Name, ReadOnlyMemory<byte> Head, string? Sha256 = null, int? ZoneId = null,
    bool Startup = false);

/// <summary>
/// Static, read-only triage of one file. Nothing is executed, emulated or uploaded: the verdict comes from the
/// name, the leading bytes, the Mark of the Web, the embedded signature and an administrator-signed hash list.
/// </summary>
public static class FileInspector
{
    public const int HeadBytes = 256 * 1024;

    private static readonly FrozenDictionary<string, FileKind> Kinds = new Dictionary<string, FileKind>
    {
        [".exe"] = FileKind.Executable, [".dll"] = FileKind.Executable, [".scr"] = FileKind.Executable,
        [".com"] = FileKind.Executable, [".pif"] = FileKind.Executable, [".cpl"] = FileKind.Executable,
        [".sys"] = FileKind.Executable, [".ocx"] = FileKind.Executable, [".xll"] = FileKind.Executable,
        [".wll"] = FileKind.Executable, [".jar"] = FileKind.Executable, [".chm"] = FileKind.Executable,
        [".bat"] = FileKind.Script, [".cmd"] = FileKind.Script, [".ps1"] = FileKind.Script,
        [".psm1"] = FileKind.Script, [".vbs"] = FileKind.Script, [".vbe"] = FileKind.Script,
        [".js"] = FileKind.Script, [".jse"] = FileKind.Script, [".wsf"] = FileKind.Script,
        [".wsh"] = FileKind.Script, [".hta"] = FileKind.Script, [".sct"] = FileKind.Script,
        [".wsc"] = FileKind.Script, [".reg"] = FileKind.Script,
        // Text files that Windows acts on when they are opened: a management console file and a settings
        // shortcut both carry a command line.
        [".msc"] = FileKind.Script, [".settingcontent-ms"] = FileKind.Script,
        [".lnk"] = FileKind.Shortcut, [".url"] = FileKind.Shortcut,
        // Shell files that point somewhere else: a ClickOnce reference, an Explorer command file, a library
        // and a saved search. Opening one makes Windows go to the target it names.
        [".appref-ms"] = FileKind.Shortcut, [".scf"] = FileKind.Shortcut, [".library-ms"] = FileKind.Shortcut,
        [".search-ms"] = FileKind.Shortcut, [".searchconnector-ms"] = FileKind.Shortcut,
        [".msi"] = FileKind.Installer, [".msp"] = FileKind.Installer, [".mst"] = FileKind.Installer,
        [".msix"] = FileKind.Installer, [".appx"] = FileKind.Installer, [".msixbundle"] = FileKind.Installer,
        [".appxbundle"] = FileKind.Installer, [".appinstaller"] = FileKind.Installer,
        // A ClickOnce deployment and a troubleshooting pack both install and run code on a double-click.
        [".application"] = FileKind.Installer, [".diagcab"] = FileKind.Installer,
        [".iso"] = FileKind.Container, [".img"] = FileKind.Container, [".vhd"] = FileKind.Container,
        [".vhdx"] = FileKind.Container,
        [".html"] = FileKind.Page, [".htm"] = FileKind.Page
    }.ToFrozenDictionary(StringComparer.Ordinal);

    // Extensions a lure pretends to be. A positive list keeps legitimate oddly named binaries (.pyd, .node,
    // .mui, installer .tmp files) out of the masquerade rule.
    private static readonly FrozenSet<string> Decoys = new[]
    {
        ".pdf", ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".rtf", ".txt", ".csv",
        ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".mp3", ".mp4", ".avi", ".mkv", ".zip", ".rar", ".7z"
    }.ToFrozenSet(StringComparer.Ordinal);

    // Types that start on a double-click. A lure name only matters for these: Windows.Data.Pdf.dll and
    // FormatHandlers.Docx.dll are ordinary library names, not disguises.
    private static readonly FrozenSet<string> Launchable = new[]
    {
        ".exe", ".scr", ".com", ".pif", ".cpl", ".jar", ".chm", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse",
        ".wsf", ".wsh", ".hta", ".lnk", ".url", ".msi", ".msix", ".appx", ".appinstaller", ".iso", ".img", ".vhd", ".vhdx",
        ".msc", ".settingcontent-ms", ".appref-ms", ".scf", ".library-ms", ".search-ms", ".searchconnector-ms",
        ".application", ".diagcab", ".html", ".htm"
    }.ToFrozenSet(StringComparer.Ordinal);

    // The findings that say the name itself is the lie.
    private static readonly FrozenSet<string> NameLies = new[] { "double-extension", "padded-extension", "bidi-override" }
        .ToFrozenSet(StringComparer.Ordinal);

    private static readonly string[] Packers =
        ["UPX0", "UPX1", ".aspack", ".adata", ".themida", ".vmp0", ".vmp1", ".MPRESS1", ".petite", ".nsp0", ".enigma1"];

    public static string Extension(string name)
    {
        var trimmed = name.AsSpan().TrimEnd(" .");
        return Path.GetExtension(trimmed).ToString().ToLowerInvariant();
    }

    public static FileKind KindOf(string name) => Kinds.GetValueOrDefault(Extension(name));

    /// <summary>
    /// Cheap name-only filter: is this file worth opening at all? A web page is, only when its name is a lure:
    /// folders are full of ordinary pages, and nothing in a page is read.
    /// </summary>
    public static bool Interesting(string name)
    {
        var extension = Extension(name);
        var kind = Kinds.GetValueOrDefault(extension);
        if (kind != FileKind.Page)
            return kind != FileKind.None || Decoys.Contains(extension);
        var findings = new List<Finding>();
        NameFindings(name, extension, kind, findings);
        return findings.Count > 0;
    }

    public static bool IsPortableExecutable(ReadOnlySpan<byte> head) => PeOffset(head) >= 0;

    /// <summary>True for the two bytes every Windows program begins with. Not yet proof of a program.</summary>
    public static bool StartsLikeProgram(ReadOnlySpan<byte> head) => head.Length >= 2 && head[0] == (byte)'M' && head[1] == (byte)'Z';

    /// <summary>True when a finding says the file's name hides what it is: the name is then the thing to defuse.</summary>
    public static bool NameDeceives(Verdict verdict) => verdict.Findings.Any(finding => NameLies.Contains(finding.Code));

    public static Verdict Inspect(FileFacts facts, IReadOnlySet<string> blocked, IReadOnlySet<string> allowed,
        Func<SignatureState>? signature = null)
    {
        var head = facts.Head.Span;
        var extension = Extension(facts.Name);
        var kind = Kinds.GetValueOrDefault(extension);
        var executableImage = IsPortableExecutable(head);
        if (kind == FileKind.None && executableImage)
            kind = FileKind.Executable;

        if (facts.Sha256 is not null && blocked.Contains(facts.Sha256))
            return Verdict.From(kind, [new("feed-hash", 100, "SHA-256 is listed in the signed local feed")]);
        if (facts.Sha256 is not null && allowed.Contains(facts.Sha256))
            return Verdict.From(kind, [new("allowlisted", 0, "An administrator restored this exact file")]);
        if (kind == FileKind.None)
            return Verdict.From(kind, []);

        var findings = new List<Finding>();
        if (kind == FileKind.Page)
        {
            NameFindings(facts.Name, extension, kind, findings);
            return Verdict.From(kind, findings);
        }
        if (executableImage && Decoys.Contains(extension))
            findings.Add(new("masquerade", 70, $"Windows program stored with a {extension} name"));
        NameFindings(facts.Name, extension, kind, findings);
        if (kind is FileKind.Script or FileKind.Shortcut)
            findings.AddRange(ScriptSignals.Scan(head, kind, extension));

        var packer = executableImage ? PackerSection(head) : null;
        var content = findings.Count > 0;
        var internet = facts.ZoneId >= 3;

        // The signature check is the expensive step, so it runs only where its answer can change the score.
        var signable = executableImage || kind is FileKind.Executable or FileKind.Installer or FileKind.Script;
        var state = signable && signature is not null && (internet || packer is not null || content)
            ? signature() : SignatureState.NotChecked;
        var trusted = state == SignatureState.Trusted;
        if (state == SignatureState.Invalid)
            findings.Add(new("invalid-signature", 70, "Embedded signature does not match the file contents"));

        if (internet && !trusted)
            findings.Add(kind switch
            {
                FileKind.Shortcut => new("internet-shortcut", 40, "Shortcut downloaded from the internet"),
                FileKind.Container => new("internet-container", 30, "Disk image downloaded from the internet"),
                _ => new("internet-unsigned", 40, "Downloaded from the internet without a trusted signature")
            });
        if (packer is not null && !trusted)
            findings.Add(new("packed", 20, $"Packer section {packer}"));
        if (facts.Startup && (kind is FileKind.Executable or FileKind.Script || (kind == FileKind.Shortcut && content)))
            findings.Add(new("startup-persistence", 30, "Placed in a Startup folder"));
        return Verdict.From(kind, findings);
    }

    private static void NameFindings(string name, string extension, FileKind kind, List<Finding> findings)
    {
        // Only the embedding, override and isolate controls can reorder a name. The plain left-to-right and
        // right-to-left marks are ordinary in Arabic and Hebrew file names and are not evidence.
        if (name.Any(c => c is >= '\u202A' and <= '\u202E' or >= '\u2066' and <= '\u2069'))
            findings.Add(new("bidi-override", 70, "Name uses text-direction characters to hide its extension"));

        var stem = name.AsSpan().TrimEnd(" .");
        stem = stem[..^extension.Length];
        if (stem.Length - stem.TrimEnd().Length >= 3 || stem.Contains("        ", StringComparison.Ordinal))
            findings.Add(new("padded-extension", 60, "Name pads spaces in front of its real extension"));

        var inner = Extension(stem.TrimEnd().ToString());
        if (Decoys.Contains(inner) && Launchable.Contains(extension))
            findings.Add(new("double-extension", kind == FileKind.Shortcut ? 30 : 60,
                $"Name ends in {inner}{extension}"));
    }

    private static int PeOffset(ReadOnlySpan<byte> head)
    {
        if (head.Length < 0x40 || head[0] != (byte)'M' || head[1] != (byte)'Z')
            return -1;
        var offset = BinaryPrimitives.ReadInt32LittleEndian(head[0x3C..]);
        return offset >= 0x40 && offset <= head.Length - 24 && head.Slice(offset, 4).SequenceEqual("PE\0\0"u8)
            ? offset : -1;
    }

    private static string? PackerSection(ReadOnlySpan<byte> head)
    {
        var pe = PeOffset(head);
        if (pe < 0)
            return null;
        int count = BinaryPrimitives.ReadUInt16LittleEndian(head[(pe + 6)..]);
        int table = pe + 24 + BinaryPrimitives.ReadUInt16LittleEndian(head[(pe + 20)..]);
        for (int i = 0; i < Math.Min(count, 96); i++)
        {
            int entry = table + i * 40;
            if (entry + 40 > head.Length)
                break;
            var name = Encoding.ASCII.GetString(head.Slice(entry, 8)).TrimEnd('\0');
            if (Packers.Contains(name, StringComparer.Ordinal))
                return name;
        }
        return null;
    }
}

public enum ShieldAction { None, Record, Quarantine }

public static class ShieldPolicy
{
    /// <summary>
    /// Balanced quarantines only block-level verdicts. Strict also quarantines suspicious ones. Audit and
    /// Basic record what would have happened and leave the file where it is.
    /// </summary>
    public static ShieldAction Decide(Verdict verdict, string mode, string profile)
    {
        if (mode == "off" || verdict.Level == "clean")
            return ShieldAction.None;
        return mode == "enforce" && (profile == "strict" || (profile == "balanced" && verdict.Level == "block"))
            ? ShieldAction.Quarantine : ShieldAction.Record;
    }
}
