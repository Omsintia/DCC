namespace DnsCryptControl.Core.Rules;

/// <summary>
/// READ-ONLY cross-validation of the <c>@schedule</c> references in a blocked_names /
/// allowed_names file against the set of schedule names actually defined in the config's
/// <c>[schedules]</c> TOML table. Phase 5d ships NO structured <c>[schedules]</c> editor (out of
/// scope, design P5d-U1); the table rides the existing raw TOML path. This helper exists purely so
/// the Filtering tab can report undefined schedules. Under 2.1.20 an undefined schedule on an
/// ordinary rule skips that rule. An undefined schedule on a regex rejects the entire name list.
/// The proxy looks up the supplied name in its case-sensitive map of weekly schedules.
/// Fail-closed and pure: never throws except <see cref="System.ArgumentNullException"/> for a null
/// argument (IC-3); no I/O, no mutation.
/// </summary>
public static class ScheduleReferences
{
    /// <summary>
    /// Returns, in file order, one <see cref="RuleLintFinding"/> per understood rule whose schedule is
    /// NOT present in <paramref name="definedSchedules"/>. Rules with no schedule are ignored;
    /// non-rule lines (blank / comment / unparsed) carry no reference and are ignored. Line numbers
    /// are 1-based (IC-10), derived from each line's position in <see cref="NameRuleFile.Lines"/>
    /// (A1 emits exactly one <see cref="RuleFileLine"/> per source line, so the index + 1 is the
    /// source line number).
    /// </summary>
    /// <param name="file">A parsed name-rule file (A1). Not <see langword="null"/>.</param>
    /// <param name="definedSchedules">
    /// Names defined in <c>[schedules]</c>. Use an ordinal set to match the engine.
    /// </param>
    /// <returns>Undefined-reference findings in file order (empty when every reference resolves).</returns>
    public static IReadOnlyList<RuleLintFinding> FindUndefined(
        NameRuleFile file,
        ISet<string> definedSchedules)
    {
        ArgumentNullException.ThrowIfNull(file);
        ArgumentNullException.ThrowIfNull(definedSchedules);

        var findings = new List<RuleLintFinding>();

        var lines = file.Lines;
        for (var i = 0; i < lines.Count; i++)
        {
            // Only understood name rules carry a schedule reference; blank / comment / unparsed
            // lines are skipped (an UnparsedLine may textually contain '@' but it was rejected by
            // A1's ParseTimeBasedRule, so there is no valid reference to validate).
            if (lines[i] is not NameRuleLine { Rule.Schedule: { } schedule } line)
            {
                continue;
            }

            if (definedSchedules.Contains(schedule))
            {
                continue;
            }

            var lineNumber = i + 1; // 1-based
            var regex = line.Rule.Kind == NamePatternKind.Regex;
            findings.Add(new RuleLintFinding(
                regex ? RuleLintSeverity.Error : RuleLintSeverity.Warning, lineNumber,
                regex
                    ? $"Undefined schedule '@{schedule}'. The proxy would reject the entire regex-containing list."
                    : $"Undefined schedule '@{schedule}'. The proxy skips this rule."));
        }

        return findings;
    }
}
