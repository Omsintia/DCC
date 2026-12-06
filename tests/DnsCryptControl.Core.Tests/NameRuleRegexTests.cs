using DnsCryptControl.Core.Rules;
using Xunit;

namespace DnsCryptControl.Core.Tests;

public class NameRuleRegexTests
{
    [Fact]
    public void Parse_keeps_the_complete_expression_separate_from_the_schedule_and_comment()
    {
        const string text = "\t regex:  `^AD[0-9]+\\.(a # b@c)$`\t@Work \t# first # last\r\n";
        var file = NameRuleFile.Parse(text);

        Assert.Empty(file.Findings);
        var rule = Assert.IsType<NameRuleLine>(file.Lines[0]).Rule;
        Assert.Equal("Regex", rule.Kind.ToString());
        Assert.Equal("regex:  `^AD[0-9]+\\.(a # b@c)$`", rule.Pattern);
        Assert.Equal("Work", rule.Schedule);
        Assert.Equal("# first # last", rule.TrailingComment);
        Assert.Equal(text, file.Serialize());
    }

    [Theory]
    [InlineData(" ReGeX: `^ok$`")]
    [InlineData("\u2003regex: `ok`")]
    [InlineData("regex:\u00a0`ok`")]
    [InlineData("regex: ordinary")]
    [InlineData("regex: ``")]
    [InlineData("regex: `unfinished")]
    [InlineData("regex: `internationalisé`")]
    [InlineData("regex: `a\tb`")]
    [InlineData("regex: `a\u007fb`")]
    [InlineData("regex: `a\\`b`")]
    [InlineData("regex: `ok`#comment")]
    [InlineData("regex: `ok`@schedule")]
    [InlineData("regex: `ok` @")]
    [InlineData("regex: `ok` @work#comment")]
    [InlineData("regex: `ok` @work@play")]
    [InlineData("regex: `ok` @work\u00a0break")]
    [InlineData("regex: `ok` @work @play")]
    [InlineData("regex: `ok` extra")]
    [InlineData("regex: `ok`\r\r")]
    public void Malformed_directives_are_errors_and_retain_the_rejected_text(string directive)
    {
        var file = NameRuleFile.Parse("before.example\n" + directive + "\nafter.example");
        var error = Assert.Single(file.Findings);
        Assert.Equal(RuleLintSeverity.Error, error.Severity);
        Assert.Equal(2, error.LineNumber);
        Assert.IsType<UnparsedLine>(file.Lines[1]);
        Assert.Equal(directive, file.Serialize().Split('\n')[1]);
    }

    [Fact]
    public void Expression_limit_is_1024_UTF8_bytes_per_rule()
    {
        string Directive(string expression) => "regex: `" + expression + "`";
        Assert.Empty(NameRuleFile.Parse(Directive(new string('x', 1024))).Findings);
        Assert.Contains("1024", Assert.Single(NameRuleFile.Parse(Directive(new string('x', 1025))).Findings).Message);
        Assert.Contains("1026", Assert.Single(NameRuleFile.Parse(Directive(new string('é', 513))).Findings).Message);
    }

    [Fact]
    public void Each_list_accepts_1000_regex_rules_separately_from_ordinary_rules_and_comments()
    {
        var text = "# regex: `comment`\n" + string.Concat(Enumerable.Repeat("example.org\nregex: `x`\n", 1000));
        Assert.Empty(NameRuleFile.Parse(text).Findings);

        var finding = Assert.Single(NameRuleFile.Parse(text + "regex: `one_more`").Findings);
        Assert.Equal(RuleLintSeverity.Error, finding.Severity);
        Assert.Equal(2002, finding.LineNumber);
    }

    [Theory]
    [InlineData(null, false)]
    [InlineData("\uFEFF \tregex: `ok`", true)]
    [InlineData("example\n\u2003REGEX:", true)]
    [InlineData("# ignored\nrex: `example`\n# regex: `no`", false)]
    [InlineData("ordinary.test # regex: `no`\n   # REGEX: `no`", false)]
    [InlineData("regex : `no`\nexample\rregex: `not a new line`", false)]
    [InlineData("\uFEFF\uFEFFregex: `no`", false)]
    public void Detects_candidates_with_upstream_LF_and_single_BOM_rules(string? text, bool expected)
    {
        Assert.Equal(expected, NameRuleFile.ContainsRegexDirective(text));
    }

    [Theory]
    [InlineData("\uFEFF\uFEFFregex: `ordinary`")]
    [InlineData(" \t\uFEFFregex: `ordinary`")]
    public void Serializing_a_literal_BOM_cannot_turn_an_ordinary_rule_into_a_regex(string text)
    {
        Assert.False(NameRuleFile.ContainsRegexDirective(text));
        var serialized = NameRuleFile.Parse(text).Serialize();
        Assert.False(NameRuleFile.ContainsRegexDirective(serialized));
        Assert.Equal(serialized, NameRuleFile.Parse(serialized).Serialize());
    }
}
