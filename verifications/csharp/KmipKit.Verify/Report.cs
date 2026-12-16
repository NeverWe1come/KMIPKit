#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using KmipKit;

namespace KmipKit.Verify;

/// <summary>
/// Writes the results file: the claims next to what was measured, table by
/// table, and the detail of every check that did not pass.
///
/// The document has the structure and the words of the one
/// verifications/rust/src/report.rs writes (and verifications/c/report.c), so
/// that they can be compared line by line. Only the lines that say which
/// program wrote it differ.
/// </summary>
public static class Report
{
    /// <summary>What the server said about itself, for the header.</summary>
    public sealed record Server(string Name, string Version, string Vendor, string Versions);

    /// <summary>A run, as the report tells it.</summary>
    public sealed record Run(
        IReadOnlyList<Record> Records,
        IReadOnlyList<Config> Configs,
        Server Server,
        IReadOnlyList<string> LeftBehind,
        Claims? Claims,
        string? Vendor,
        Profile? Profile,
        string Command);

    private const string SymYes = "\u2705";
    private const string SymFlexible = "\U0001F527";
    private const string SymNo = "\u274C";
    private const string SymPartial = "\u26A0\uFE0F";
    private const string SymNothing = "\u00B7";
    private const string SymUnlisted = "\u2014";
    private const string SymDash = "\u2013";
    private const string SymDiffers = "\u2260";

    private enum Mark
    {
        Yes,
        Flexible,
        No,
        Partial,
        NotApplicable,
        Nothing,
    }

    private static string SymbolOf(Mark mark) => mark switch
    {
        Mark.Yes => SymYes,
        Mark.Flexible => SymFlexible,
        Mark.No => SymNo,
        Mark.Partial => SymPartial,
        Mark.NotApplicable => "N/A",
        Mark.Nothing => SymNothing,
        _ => string.Empty,
    };

    private static string ClaimSymbol(Claims.Claim c) => c switch
    {
        Claims.Claim.Yes => SymYes,
        Claims.Claim.No => SymNo,
        Claims.Claim.NotApplicable => "N/A",
        Claims.Claim.Unlisted => SymUnlisted,
        Claims.Claim.NotCovered => string.Empty,
        _ => string.Empty,
    };

    private static bool Disagrees(Claims.Claim c, Mark m)
    {
        if (m == Mark.Nothing)
        {
            return false;
        }
        return c switch
        {
            Claims.Claim.Yes => m != Mark.Yes,
            Claims.Claim.No => m != Mark.No,
            Claims.Claim.NotApplicable => m != Mark.NotApplicable,
            Claims.Claim.Unlisted => m is not (Mark.No or Mark.NotApplicable),
            Claims.Claim.NotCovered => false,
            _ => false,
        };
    }

    private static bool IsHex(char c) =>
        (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');

    private static bool IsUuid(string s, int at)
    {
        if (at + 36 > s.Length)
        {
            return false;
        }
        for (int n = 0; n < 36; n++)
        {
            char c = s[at + n];
            bool hyphen = n is 8 or 13 or 18 or 23;
            if (hyphen ? c != '-' : !IsHex(c))
            {
                return false;
            }
        }
        return true;
    }

    private static bool IsAsciiDigit(char c) => c >= '0' && c <= '9';

    private static bool IsAsciiAlnum(char c) =>
        IsAsciiDigit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');

    internal static string Stable(string source)
    {
        const string name = "kmipkit-interop-";
        var output = new StringBuilder();
        int i = 0;
        while (i < source.Length)
        {
            if (IsUuid(source, i))
            {
                output.Append("<id>");
                i += 36;
                if (i + 3 <= source.Length && source.AsSpan(i, 3).SequenceEqual("_pk"))
                {
                    i += 3;
                }
            }
            else if (i + name.Length < source.Length
                && source.AsSpan(i, name.Length).SequenceEqual(name)
                && IsAsciiDigit(source[i + name.Length]))
            {
                output.Append("<name>");
                i += name.Length;
                while (i < source.Length && (IsAsciiAlnum(source[i]) || source[i] == '-'))
                {
                    i++;
                }
            }
            else
            {
                output.Append(source[i]);
                i++;
            }
        }
        return output.ToString();
    }

    internal static string Cell(string source)
    {
        string steady = Stable(source);
        var output = new StringBuilder(steady.Length);
        for (int i = 0; i < steady.Length; i++)
        {
            char c = steady[i];
            if (c is '\r' or '\n')
            {
                output.Append(' ');
            }
            else
            {
                if ("|\\`*<>&".IndexOf(c) >= 0)
                {
                    output.Append('\\');
                }
                output.Append(c);
            }
        }
        return output.ToString();
    }

    internal static string MarkdownCell(string source) =>
        source.Replace("|", "\\|", StringComparison.Ordinal)
            .Replace("\r", " ", StringComparison.Ordinal)
            .Replace("\n", " ", StringComparison.Ordinal);

    internal static string CodeSpan(string source)
    {
        string text = MarkdownCell(source);
        int longest = 0;
        int run = 0;
        for (int i = 0; i < text.Length; i++)
        {
            run = text[i] == '`' ? run + 1 : 0;
            if (run > longest)
            {
                longest = run;
            }
        }
        string fence = new('`', longest + 1);
        bool pad = text.Length > 0
            && ("` ".IndexOf(text[0]) >= 0 || "` ".IndexOf(text[^1]) >= 0);
        string space = pad ? " " : string.Empty;
        return fence + space + text + space + fence;
    }

    private static List<KmipVersion> VersionsOf(IReadOnlyList<Config> configs)
    {
        var found = new List<KmipVersion>();
        foreach (Config c in configs)
        {
            if (!found.Contains(c.Version))
            {
                found.Add(c.Version);
            }
        }
        return found;
    }

    private static List<(string Variant, List<Record> Records)> Collect(IReadOnlyList<Record> all, Area area, string row)
    {
        var found = new List<(string Variant, List<Record> Records)>();
        var index = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (Record r in all)
        {
            if (r.Area == area && r.Row == row)
            {
                if (!index.TryGetValue(r.Variant, out int pos))
                {
                    pos = found.Count;
                    index[r.Variant] = pos;
                    found.Add((r.Variant, new List<Record>()));
                }
                found[pos].Records.Add(r);
            }
        }
        return found;
    }

    private readonly record struct Tally(int Run, int Applicable, int Passed, int Standard);

    private static Tally Count(List<(string Variant, List<Record> Records)> found, KmipVersion version, Transport? transport)
    {
        int run = 0;
        int applicable = 0;
        int passed = 0;
        int standard = 0;
        foreach (var (_, variant) in found)
        {
            foreach (Record r in variant)
            {
                if (r.Config.Version != version || (transport is not null && r.Config.Transport != transport.Value))
                {
                    continue;
                }
                run++;
                if (r.Outcome.Kind == Outcome.OutcomeKind.NotInVersion)
                {
                    continue;
                }
                applicable++;
                if (r.Outcome.IsPass)
                {
                    passed++;
                }
                if (r.Outcome.IsStandardPass)
                {
                    standard++;
                }
            }
        }
        return new Tally(run, applicable, passed, standard);
    }

    private static Mark MarkOf(Tally tally)
    {
        if (tally.Run == 0)
        {
            return Mark.Nothing;
        }
        if (tally.Applicable == 0)
        {
            return Mark.NotApplicable;
        }
        if (tally.Standard == tally.Applicable)
        {
            return Mark.Yes;
        }
        if (tally.Passed == tally.Applicable)
        {
            return Mark.Flexible;
        }
        return tally.Passed == 0 ? Mark.No : Mark.Partial;
    }

    private static string PassedOf(List<(string Variant, List<Record> Records)> found, KmipVersion version)
    {
        Tally tally = Count(found, version, null);
        if (tally.Applicable == 0)
        {
            return SymDash;
        }
        int flexible = tally.Passed - tally.Standard;
        if (flexible == 0)
        {
            return $"{tally.Passed}/{tally.Applicable}";
        }
        return $"{tally.Passed}/{tally.Applicable} ({flexible} {SymFlexible})";
    }

    private static string Configurations(List<Config> some, IReadOnlyList<Config> all)
    {
        if (some.Count == all.Count)
        {
            return "every configuration";
        }
        var parts = new List<string>();
        foreach (KmipVersion version in VersionsOf(all))
        {
            int total = all.Count(c => c.Version == version);
            var transports = new List<string>();
            foreach (Config c in some)
            {
                if (c.Version == version)
                {
                    transports.Add(c.Transport.Label());
                }
            }
            if (transports.Count == 0)
            {
                continue;
            }
            if (transports.Count == total)
            {
                parts.Add($"KMIP {version.Label()}, every transport");
            }
            else
            {
                parts.Add($"KMIP {version.Label()} over {string.Join(" and ", transports)}");
            }
        }
        return string.Join("; ", parts);
    }

    private static void Detail(StringBuilder w, Run r, Area area, string row, bool everything)
    {
        var found = Collect(r.Records, area, row);
        if (found.Count == 0)
        {
            if (everything)
            {
                w.Append("- **").Append(row).Append("**: nothing tried.\n");
            }
            return;
        }
        w.Append("- **").Append(row).Append("**\n");
        foreach (var (variantKey, variant) in found)
        {
            bool allPass = variant.All(x => x.Outcome.IsStandardPass);
            if (allPass && !everything)
            {
                continue;
            }
            string sent = Cell(variant[0].Sent);
            if (allPass)
            {
                w.Append("    - *").Append(variantKey).Append("*: pass. Sent: ").Append(sent).Append(".\n");
            }
            else
            {
                w.Append("    - *").Append(variantKey).Append("*. Sent: ").Append(sent).Append(".\n");
                var groups = new List<(string OutcomeText, List<Config> Configs)>();
                var groupIndex = new Dictionary<string, int>(StringComparer.Ordinal);
                foreach (Record x in variant)
                {
                    string key = Stable(x.Outcome.Text);
                    if (!groupIndex.TryGetValue(key, out int pos))
                    {
                        pos = groups.Count;
                        groupIndex[key] = pos;
                        groups.Add((key, new List<Config>()));
                    }
                    // Two checks of a row may have the same variant.
                    if (!groups[pos].Configs.Contains(x.Config))
                    {
                        groups[pos].Configs.Add(x.Config);
                    }
                }
                foreach (var (outcomeText, groupConfigs) in groups)
                {
                    w.Append("        - ").Append(Configurations(groupConfigs, r.Configs)).Append(": ")
                        .Append(Cell(outcomeText)).Append('\n');
                }
            }
            if (everything)
            {
                var notes = new List<string>();
                foreach (Record x in variant)
                {
                    foreach (string note in x.Notes)
                    {
                        string steady = Stable(note);
                        if (!notes.Contains(steady))
                        {
                            notes.Add(steady);
                        }
                    }
                }
                foreach (string note in notes)
                {
                    w.Append("        - noted: ").Append(Cell(note)).Append('\n');
                }
            }
        }
    }

    private static bool RowFails(IReadOnlyList<Record> all, Area area, string row)
    {
        foreach (Record r in all)
        {
            if (r.Area == area && r.Row == row && !r.Outcome.IsStandardPass)
            {
                return true;
            }
        }
        return false;
    }

    private static void SummaryLine(StringBuilder w, IReadOnlyList<Record> all, Config? only)
    {
        string[] kinds = [
            "",
            "pass",
            "pass, flexible only",
            "server refuses",
            "library error",
            "wrong result",
            "not in this version",
            "transport error",
        ];
        for (int k = 0; k < kinds.Length; k++)
        {
            int count = 0;
            foreach (Record r in all)
            {
                if (only is not null && !r.Config.Equals(only))
                {
                    continue;
                }
                if (kinds[k].Length == 0 || Outcome.KindLabel(r.Outcome.Kind) == kinds[k])
                {
                    count++;
                }
            }
            w.Append(k > 0 ? " | " : string.Empty).Append(count);
        }
        w.Append(" |\n");
    }

    private static string FlexibleWay(Run r)
    {
        if (r.Profile is not null)
        {
            var settings = new List<string>();
            foreach (ProfileEntry entry in r.Profile.Entries())
            {
                string val = entry.ValueName ?? entry.Value?.ToString().ToLowerInvariant() ?? string.Empty;
                settings.Add($"`{entry.Setting}: {val}`");
            }
            return $"the settings of the profile of {r.Profile} ("
                + (settings.Count == 0 ? "none" : string.Join(", ", settings)) + ")";
        }
        string vendor = r.Vendor is null ? string.Empty
            : $", and the tags and values {r.Vendor} adds to KMIP declared and written by name";
        return "`EnumerationNames::Hexadecimal` (enumeration values "
            + "written as numbers in JSON and XML, the other form the KMIP Profiles define), "
            + "`MaskNames::Number` (masks written as their numbers instead of the names of their bits, "
            + "the other form the Profiles define), `UnreadableAttributes::Keep` (a response is read without the attributes that are not as "
            + "KMIP defines them, which are kept apart)" + vendor;
    }

    private static void Columns(StringBuilder w, string name, List<KmipVersion> versions)
    {
        foreach (KmipVersion v in versions)
        {
            w.Append(' ').Append(name).Append(' ').Append(v.Label()).Append(" |");
        }
    }

    private readonly record struct Mismatch(int Table, string Row);

    /// <summary>
    /// Builds the whole results document.
    /// </summary>
    /// <exception cref="InvalidOperationException">If a check names a row no table has: a mistake in the suite.</exception>
    public static string Render(Run r)
    {
        var w = new StringBuilder();
        IReadOnlyList<Record> all = r.Records;
        Server server = r.Server;
        Claims? claims = r.Claims;
        List<KmipVersion> versions = VersionsOf(r.Configs);
        var transports = new List<Transport>();
        foreach (Transport t in TransportExtensions.All)
        {
            if (r.Configs.Any(c => c.Transport == t))
            {
                transports.Add(t);
            }
        }

        string title;
        if (server.Name.Length == 0)
        {
            title = "KMIP server";
        }
        else if (server.Version.Length == 0)
        {
            title = server.Name;
        }
        else
        {
            title = $"{server.Name} {server.Version}";
        }
        w.Append("# ").Append(Cell(title)).Append(": KMIP interoperability results\n\n");
        string now = DateTimeOffset.UtcNow.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);
        w.Append("> **Generated file.** Written by `").Append(Options.Program)
            .Append("` (`verifications/csharp`), with KMIPKit ").Append(Kmip.LibraryVersion).Append(", on ")
            .Append(now).Append(" UTC. Do not edit it: run the verification again.\n\n");
        w.Append("| | |\n|---|---|\n");
        w.Append("| Server (from *Query*) | ").Append(Cell(server.Name)).Append(' ').Append(Cell(server.Version))
            .Append(", vendor identification ").Append(CodeSpan(server.Vendor))
            .Append(" |\n| KMIP versions the server offers (*Discover Versions*) | ").Append(Cell(server.Versions))
            .Append(" |\n| Configurations run | ");
        for (int i = 0; i < r.Configs.Count; i++)
        {
            w.Append(i > 0 ? "; " : string.Empty).Append(r.Configs[i].Label());
        }
        w.Append(" |\n| Transports | ");
        for (int i = 0; i < transports.Count; i++)
        {
            w.Append(i > 0 ? "; " : string.Empty).Append(transports[i].Label()).Append(" (")
                .Append(transports[i].Address()).Append(')');
        }
        w.Append(" |\n");
        if (claims is not null)
        {
            w.Append("| Claims compared against | ").Append(MarkdownCell(claims.Product)).Append(": ")
                .Append(MarkdownCell(claims.Source)).Append(" |\n");
        }
        else
        {
            w.Append("| Claims compared against | None: the tables show only what was measured |\n");
        }
        w.Append("\nTo run it again (plus the options that say how to authenticate: `--ca`, `--cert`, ")
            .Append("`--key`...):\n\n```bash\n").Append(Options.Program).Append(' ').Append(r.Command)
            .Append("\n```\n\n");

        // --- Summary
        w.Append("## Summary\n\n");
        w.Append("A *check* is one thing tried in one configuration (KMIP version, transport and encoding). "
            + "Its outcome is one of: **pass** (the server did it and the result was verified, with "
            + "KMIPKit as it is by default: strictly what KMIP says); **pass, flexible only** (it did not "
            + "pass that way, and passed with KMIPKit's options to adapt to a server turned on); "
            + "**server refuses** (a *Result Status* other than *Success*); **library error** (KMIPKit "
            + "could not write the request or read the response); **wrong result** (everything was "
            + "exchanged, and the result is not what it must be); **not in this version** (KMIPKit says "
            + "the request does not exist in that KMIP version, so nothing was sent); **transport error**.\n\n");
        w.Append("Every check is tried **the standard way** first. If it does not pass, it is tried again, "
            + "from the start, **the flexible way**: ").Append(FlexibleWay(r)).Append(". Passing either way counts as "
            + "compatible, and the outcome says which; a check fails only if both ways fail, and then "
            + "the outcome shown is that of the flexible way, the furthest the check got, with the "
            + "standard way's failure as a note (\"the standard way: ...\") when it was another.\n\n");
        w.Append("| Configuration | Checks | Pass | Pass, flexible only | Server refuses | Library "
            + "error | Wrong result | Not in this version | Transport error |\n"
            + "|---|---:|---:|---:|---:|---:|---:|---:|---:|\n");
        foreach (Config c in r.Configs)
        {
            w.Append("| ").Append(c.Label()).Append(" | ");
            SummaryLine(w, all, c);
        }
        w.Append("| **Total** | ");
        SummaryLine(w, all, null);
        w.Append("\nA check that is the evidence for two tables (for example, *Query Server Information* "
            + "for the operation *Query* and for the base object *Server Information*) is counted in both.\n\n");
        if (r.LeftBehind.Count > 0)
        {
            w.Append("**Objects the verification could not destroy:** ").Append(string.Join(", ", r.LeftBehind))
                .Append("\n\n");
        }

        w.Append("### How to read the tables\n\n");
        if (claims is not null)
        {
            w.Append("- **Claimed**: what the server's documentation says. " + SymYes + " supported, " + SymNo
                + " not implemented, N/A not defined in that KMIP version, " + SymUnlisted
                + " not mentioned. An empty cell: the documentation "
                + "that was transcribed does not cover that KMIP version or that table, and nothing is "
                + "compared.\n");
        }
        w.Append("- **Measured**: " + SymYes + " every check of the row passed the standard way; " + SymFlexible
            + " every check passed, some of them only the flexible way; " + SymNo + " none passed either way; "
            + SymPartial + " some passed and some did not; N/A KMIPKit does not send it in that version because "
            + "the standard does not define it there; " + SymNothing
            + " nothing was tried. When the transports disagree the cell lists them.\n"
            + "- **Passed**: checks passed / checks run for that version, over every transport; in "
            + "brackets, how many of them only the flexible way.\n");
        if (claims is not null)
        {
            w.Append("- **" + SymDiffers + "**: what was measured is not what is claimed (or works without being "
                + "documented). Every " + SymDiffers + ", " + SymFlexible + " and " + SymPartial
                + " is explained in the detail list at the end.\n");
        }
        else
        {
            w.Append("- **" + SymDiffers + "**: the transports disagree. Every " + SymDiffers + ", " + SymFlexible
                + ", " + SymNo + " and " + SymPartial + " is explained in the detail list at the end.\n");
        }
        w.Append('\n');

        // --- Tables
        int number = 0;
        var mismatches = new List<Mismatch>();
        for (int t = 0; t < Catalogue.Tables.Count; t++)
        {
            Catalogue.Table tb = Catalogue.Tables[t];
            number++;
            w.Append("## ").Append(number).Append(". ").Append(tb.Title).Append("\n\n");
            string? source = claims?.SourceOf(tb.Area);
            if (source is not null)
            {
                w.Append("Claims from: ").Append(source).Append(".\n\n");
            }
            w.Append("| ").Append(tb.Heading).Append(" |");
            if (claims is not null)
            {
                Columns(w, "Claimed", versions);
            }
            Columns(w, "Measured", versions);
            Columns(w, "Passed", versions);
            w.Append(" |\n|---|");
            int count = versions.Count * (claims is not null ? 3 : 2) + 1;
            for (int i = 0; i < count; i++)
            {
                w.Append(":---:|");
            }
            w.Append('\n');
            bool anyRemark = false;
            foreach (string row in tb.Entries)
            {
                var found = Collect(all, tb.Area, row);
                bool differs = false;
                w.Append("| ").Append(row).Append(" |");
                if (claims is not null)
                {
                    foreach (KmipVersion v in versions)
                    {
                        w.Append(' ').Append(ClaimSymbol(claims.ClaimOf(tb.Area, row, v))).Append(" |");
                    }
                }
                foreach (KmipVersion v in versions)
                {
                    Mark overall = MarkOf(Count(found, v, null));
                    if (claims is not null && Disagrees(claims.ClaimOf(tb.Area, row, v), overall))
                    {
                        differs = true;
                    }
                    var each = new StringBuilder();
                    bool differ = false;
                    Mark first = Mark.Nothing;
                    for (int i = 0; i < transports.Count; i++)
                    {
                        Mark m = MarkOf(Count(found, v, transports[i]));
                        if (i == 0)
                        {
                            first = m;
                        }
                        differ = differ || m != first;
                        each.Append(i > 0 ? ", " : string.Empty).Append(transports[i].Label()).Append(' ')
                            .Append(SymbolOf(m));
                    }
                    if (differ)
                    {
                        differs = differs || claims is null;
                        w.Append(' ').Append(SymbolOf(overall)).Append(" (").Append(each).Append(") |");
                    }
                    else
                    {
                        w.Append(' ').Append(SymbolOf(overall)).Append(" |");
                    }
                }
                foreach (KmipVersion v in versions)
                {
                    w.Append(' ').Append(PassedOf(found, v)).Append(" |");
                }
                w.Append(' ').Append(differs ? SymDiffers : string.Empty).Append(" |\n");
                if (differs)
                {
                    mismatches.Add(new Mismatch(t, row));
                }
                if (claims is not null && claims.Remark(tb.Area, row).Length > 0)
                {
                    anyRemark = true;
                }
            }
            if (anyRemark && claims is not null)
            {
                w.Append('\n');
                foreach (string row in tb.Entries)
                {
                    string remark = claims.Remark(tb.Area, row);
                    if (remark.Length > 0)
                    {
                        w.Append("- **").Append(row).Append("**: ").Append(remark).Append('\n');
                    }
                }
            }
            w.Append('\n');
        }

        // --- Detail
        number++;
        if (claims is not null)
        {
            w.Append("## ").Append(number).Append(". Rows where measured and claimed differ\n\n");
        }
        else
        {
            w.Append("## ").Append(number).Append(". Rows where the transports disagree\n\n");
        }
        if (mismatches.Count == 0)
        {
            w.Append("None.\n\n");
        }
        for (int t = 0; t < Catalogue.Tables.Count; t++)
        {
            bool titled = false;
            foreach (Mismatch m in mismatches)
            {
                if (m.Table != t)
                {
                    continue;
                }
                Catalogue.Table tb = Catalogue.Tables[t];
                if (!titled)
                {
                    w.Append("### ").Append(tb.Title).Append("\n\n");
                    titled = true;
                }
                Detail(w, r, tb.Area, m.Row, !RowFails(all, tb.Area, m.Row));
            }
        }

        number++;
        w.Append("## ").Append(number).Append(". Other checks that did not pass the standard way\n\n");
        if (claims is not null)
        {
            w.Append("Rows where the outcome is what the documentation says (not implemented, or not "
                + "mentioned and refused) or the documentation does not cover, for the record of what was "
                + "sent and what came back.\n\n");
        }
        else
        {
            w.Append("What was sent and what came back.\n\n");
        }
        for (int t = 0; t < Catalogue.Tables.Count; t++)
        {
            Catalogue.Table tb = Catalogue.Tables[t];
            bool titled = false;
            foreach (string row in tb.Entries)
            {
                int table = t;
                bool mismatched = mismatches.Any(m => m.Table == table && m.Row == row);
                if (mismatched || !RowFails(all, tb.Area, row))
                {
                    continue;
                }
                if (!titled)
                {
                    w.Append("### ").Append(tb.Title).Append("\n\n");
                    titled = true;
                }
                Detail(w, r, tb.Area, row, false);
            }
        }

        number++;
        w.Append("## ").Append(number).Append(". Every check\n\n"
            + "One line per check: what was sent and, when the check noted something, what the "
            + "server answered. \"pass\" without more means every configuration passed the "
            + "standard way.\n\n");
        foreach (Catalogue.Table tb in Catalogue.Tables)
        {
            w.Append("### ").Append(tb.Title).Append("\n\n");
            foreach (string row in tb.Entries)
            {
                Detail(w, r, tb.Area, row, true);
            }
        }

        var orphans = new List<string>();
        foreach (Record x in all)
        {
            bool known = Catalogue.Tables.Any(t => t.Area == x.Area && t.HasRow(x.Row));
            if (!known)
            {
                orphans.Add(x.Row);
            }
        }
        if (orphans.Count > 0)
        {
            throw new InvalidOperationException("a check for a row no table has: " + string.Join(", ", orphans));
        }
        return w.ToString();
    }
}
