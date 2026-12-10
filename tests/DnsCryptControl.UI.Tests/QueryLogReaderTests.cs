using System.IO;
using System.IO.Compression;
using System.Text;
using DnsCryptControl.Core.QueryLog;
using DnsCryptControl.UI.Services;

namespace DnsCryptControl.UI.Tests;

/// <summary>Real-file regression tests for app-owned capture and cleanup.</summary>
public class QueryLogReaderTests
{
    private const string RotationName = "query-2026-11-28T13-02-04.432.log";

    /// <summary>A well-formed 8-column TSV line the Core parser accepts (mirrors the VM spike format).</summary>
    private const string PassLine =
        "[2026-07-03 10:24:59]\t127.0.0.1\texample.com\tA\tPASS\t42ms\tcloudflare\t-";

    /// <summary>A REJECT line — locally answered, so server/relay are '-'.</summary>
    private const string RejectLine =
        "[2026-07-03 10:25:00]\t127.0.0.1\tads.doubleclick.net\tA\tREJECT\t0ms\t-\t-";

    private static string NewTempPath()
    {
        var dir = Path.Combine(Path.GetTempPath(), "querylog-" + Path.GetRandomFileName());
        Directory.CreateDirectory(dir);
        return Path.Combine(dir, "query.log");
    }

    private static void CleanupDir(string filePath)
    {
        var dir = Path.GetDirectoryName(filePath)!;
        if (Directory.Exists(dir))
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    // ---- Drain: read-and-shred --------------------------------------------------------

    [Fact]
    public void Drain_completes_a_row_split_across_appends()
    {
        var path = NewTempPath();
        try
        {
            File.WriteAllText(path, PassLine + "\n" + RejectLine[..40]);
            var reader = new QueryLogReader(path);

            Assert.Equal("example.com", Assert.Single(reader.Drain().Lines).Name);
            Assert.Empty(reader.Drain().Lines);
            File.AppendAllText(path, RejectLine[40..] + "\n");

            var next = reader.Drain();
            Assert.False(next.HadReadError);
            Assert.Equal("ads.doubleclick.net", Assert.Single(next.Lines).Name);
            Assert.Empty(reader.Drain().Lines);
        }
        finally { CleanupDir(path); }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Drain_recovers_the_unread_tail_across_rotation_before_reading_the_new_file(bool compressed)
    {
        var path = NewTempPath();
        try
        {
            File.WriteAllText(path, PassLine + "\n");
            var reader = new QueryLogReader(path);
            Assert.Single(reader.Drain().Lines);
            File.AppendAllText(path, string.Concat(Enumerable.Repeat(PassLine + "\n", 504)));
            var rotated = Path.Combine(Path.GetDirectoryName(path)!, RotationName);
            File.Move(path, rotated);
            if (compressed)
                CompressRotation(rotated);
            else
                File.WriteAllBytes(rotated + ".gz", [0x1f, 0x8b]); // Compression has just started.
            File.WriteAllText(path, string.Concat(Enumerable.Repeat(RejectLine + "\n", 80)));

            var next = reader.Drain();
            Assert.False(next.HadReadError);
            Assert.Equal(584, next.Lines.Count);
            Assert.All(next.Lines.Take(504), line => Assert.Equal("example.com", line.Name));
            Assert.All(next.Lines.Skip(504), line => Assert.Equal("ads.doubleclick.net", line.Name));
            if (!compressed) CompressRotation(rotated);
            Assert.Empty(reader.Drain().Lines);
            Assert.True(reader.Purge());
            Assert.Empty(Directory.EnumerateFiles(Path.GetDirectoryName(path)!));
        }
        finally { CleanupDir(path); }
    }

    private static void CompressRotation(string path)
    {
        using (var input = File.OpenRead(path))
        using (var output = File.Create(path + ".gz"))
        using (var encoder = new GZipStream(output, CompressionMode.Compress))
            input.CopyTo(encoder);
        File.Delete(path);
    }

    [Fact]
    public void Drain_recovers_after_polling_during_the_gap_between_active_files()
    {
        var path = NewTempPath();
        try
        {
            File.WriteAllText(path, PassLine + "\n");
            var reader = new QueryLogReader(path);
            Assert.Single(reader.Drain().Lines);
            File.AppendAllText(path, PassLine + "\n");
            var staged = path + ".renaming";
            File.Move(path, staged);

            Assert.Equal(DrainedQueries.Empty, reader.Drain());

            File.Move(staged, Path.Combine(Path.GetDirectoryName(path)!, RotationName));
            File.WriteAllText(path, RejectLine + "\n");
            var resumed = reader.Drain();
            Assert.False(resumed.HadReadError);
            Assert.Equal(new[] { "example.com", "ads.doubleclick.net" }, resumed.Lines.Select(line => line.Name));
        }
        finally { CleanupDir(path); }
    }

    [Fact]
    public void Drain_flags_an_uncorrelated_gzip_without_recounting_previously_read_rows()
    {
        var path = NewTempPath();
        try
        {
            File.WriteAllText(path, PassLine + "\n");
            var reader = new QueryLogReader(path);
            Assert.Single(reader.Drain().Lines);
            var rotated = Path.Combine(Path.GetDirectoryName(path)!, RotationName);
            File.Move(path, rotated);
            // Model a gzip whose copy came from before the cleared-prefix marker was visible.
            File.WriteAllText(rotated, PassLine + "\n" + PassLine + "\n");
            CompressRotation(rotated);
            File.WriteAllText(path, RejectLine + "\n");

            var next = reader.Drain();
            Assert.True(next.HadReadError);
            Assert.Equal("ads.doubleclick.net", Assert.Single(next.Lines).Name);
            Assert.Empty(reader.Drain().Lines);
        }
        finally { CleanupDir(path); }
    }

    [Fact]
    public void Drain_reports_when_a_known_file_disappears_without_a_rotation()
    {
        var path = NewTempPath();
        try
        {
            File.WriteAllText(path, PassLine + "\n");
            var reader = new QueryLogReader(path);
            Assert.Single(reader.Drain().Lines);
            File.Move(path, path + ".unrelated");
            File.WriteAllText(path, RejectLine + "\n");

            var next = reader.Drain();
            Assert.True(next.HadReadError);
            Assert.Equal("ads.doubleclick.net", Assert.Single(next.Lines).Name);
        }
        finally { CleanupDir(path); }
    }

    [Fact]
    public void Drain_reads_the_lines_and_clears_consumed_contents()
    {
        var path = NewTempPath();
        try
        {
            File.WriteAllText(path, PassLine + "\n" + RejectLine + "\n");

            var drained = new QueryLogReader(path).Drain();

            // Read: both lines parsed, in file order, with the mapped actions.
            Assert.False(drained.HadReadError);
            Assert.Equal(2, drained.Lines.Count);
            Assert.Equal(QueryAction.Pass, drained.Lines[0].Action);
            Assert.Equal("example.com", drained.Lines[0].Name);
            Assert.Equal(QueryAction.Reject, drained.Lines[1].Action);

            // Retire the text while leaving the active writer's file offsets intact.
            Assert.DoesNotContain(PassLine, File.ReadAllText(path));
        }
        finally { CleanupDir(path); }
    }

    [Fact]
    public void Drain_does_not_report_consumed_lines_again()
    {
        var path = NewTempPath();
        try
        {
            File.WriteAllText(path, PassLine + "\n");
            var reader = new QueryLogReader(path);

            var first = reader.Drain();
            Assert.Single(first.Lines);

            // The second drain sees the same file with no new bytes.
            var second = reader.Drain();
            Assert.False(second.HadReadError);
            Assert.Empty(second.Lines);
            Assert.DoesNotContain(PassLine, File.ReadAllText(path));
        }
        finally { CleanupDir(path); }
    }

    [Fact]
    public void Drain_missing_file_is_an_empty_drain_not_an_error()
    {
        var path = NewTempPath();
        try
        {
            File.Delete(path); // ensure it does not exist (logging off / proxy not writing yet)

            var drained = new QueryLogReader(path).Drain();

            Assert.False(drained.HadReadError); // absence is not a read error
            Assert.Empty(drained.Lines);
            Assert.False(File.Exists(path));    // the reader did not create it
        }
        finally { CleanupDir(path); }
    }

    [Fact]
    public void Drain_empty_file_is_an_empty_drain()
    {
        var path = NewTempPath();
        try
        {
            File.WriteAllText(path, string.Empty);

            var drained = new QueryLogReader(path).Drain();

            Assert.False(drained.HadReadError);
            Assert.Empty(drained.Lines);
            Assert.DoesNotContain(PassLine, File.ReadAllText(path));
        }
        finally { CleanupDir(path); }
    }

    [Fact]
    public void Drain_malformed_line_is_skipped_and_the_good_lines_survive()
    {
        // Fail-closed parsing (5d discipline): a short/malformed line is skipped, never fatal.
        var path = NewTempPath();
        try
        {
            File.WriteAllText(path, "not\ta\tvalid\tline\n" + PassLine + "\n");

            var drained = new QueryLogReader(path).Drain();

            Assert.False(drained.HadReadError);
            Assert.Single(drained.Lines);                 // the malformed line was skipped
            Assert.Equal(QueryAction.Pass, drained.Lines[0].Action);
        }
        finally { CleanupDir(path); }
    }

    [Fact]
    public void Drain_succeeds_while_the_proxy_holds_a_shared_write_handle()
    {
        // The shipped proxy holds an open APPEND handle with ReadWrite|Delete sharing (VM-proven). The
        // reader MUST open with the matching share flags — the default FileShare.Read would hit a
        // sharing violation. Hold such a handle open across the drain and assert the read still works.
        var path = NewTempPath();
        try
        {
            File.WriteAllText(path, PassLine + "\n");

            using (var proxyHandle = new FileStream(
                path, FileMode.Open, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete))
            {
                var drained = new QueryLogReader(path).Drain();

                Assert.False(drained.HadReadError);
                Assert.Single(drained.Lines);
            }
            Assert.DoesNotContain(PassLine, File.ReadAllText(path));
        }
        finally { CleanupDir(path); }
    }

    [Fact]
    public void Drain_exclusively_locked_file_fails_closed_to_a_read_error_without_throwing()
    {
        // A non-shared exclusive lock (FileShare.None) simulates the transient sharing conflict seen in
        // the spike. The reader retries once, then drains a read-error result — never a throw — and does
        // NOT truncate (so the bytes are retried next tick).
        var path = NewTempPath();
        try
        {
            File.WriteAllText(path, PassLine + "\n");

            using (var exclusive = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.None))
            {
                var drained = new QueryLogReader(path).Drain(); // must not throw

                Assert.True(drained.HadReadError);
                Assert.Empty(drained.Lines);
            }

            // The lock is released; the content was preserved (NOT shredded) and a later drain reads it.
            Assert.True(new FileInfo(path).Length > 0);
            var recovered = new QueryLogReader(path).Drain();
            Assert.False(recovered.HadReadError);
            Assert.Single(recovered.Lines);
        }
        finally { CleanupDir(path); }
    }

    [Fact]
    public void Drain_reports_only_newly_appended_rows()
    {
        // End-to-end shred cadence: drain, proxy appends more, drain again reads ONLY the new lines
        // (the first batch was shredded), confirming no double-reporting and no lost lines.
        var path = NewTempPath();
        try
        {
            File.WriteAllText(path, PassLine + "\n");
            var reader = new QueryLogReader(path);

            Assert.Single(reader.Drain().Lines);

            // Simulate the proxy appending a new line after the shred (open APPEND, matching share).
            using (var append = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete))
            using (var writer = new StreamWriter(append, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false)))
            {
                writer.Write(RejectLine + "\n");
            }

            var second = reader.Drain();
            Assert.Single(second.Lines);
            Assert.Equal(QueryAction.Reject, second.Lines[0].Action); // only the NEW line
        }
        finally { CleanupDir(path); }
    }

    [Fact]
    public void Drain_reports_and_skips_an_oversized_row_then_reads_the_next_query()
    {
        // An unbroken row past the internal drain cap must be skipped while preserving later rows.

        var path = NewTempPath();
        try
        {
            // Write just over 8 MiB of filler so stream.Length exceeds the cap.
            using (var fs = new FileStream(path, FileMode.Create, FileAccess.Write))
            {
                var chunk = new byte[1024 * 1024];
                for (var i = 0; i < 9; i++)
                {
                    fs.Write(chunk, 0, chunk.Length); // 9 MiB > 8 MiB cap
                }
            }

            var reader = new QueryLogReader(path);
            var drained = reader.Drain();

            Assert.True(drained.HadReadError);            // honest: a burst was dropped, not a silent gap
            Assert.Empty(drained.Lines);
            File.AppendAllText(path, "\n" + PassLine + "\n");
            Assert.Equal("example.com", Assert.Single(reader.Drain().Lines).Name);
        }
        finally { CleanupDir(path); }
    }

    // ---- Purge (IC-QM5, the disable/stop path) ----------------------------------------

    [Fact]
    public void Purge_deletes_the_on_disk_file()
    {
        var path = NewTempPath();
        try
        {
            File.WriteAllText(path, PassLine + "\n");
            Assert.True(File.Exists(path));

            Assert.True(new QueryLogReader(path).Purge());

            Assert.False(File.Exists(path)); // shredded from disk entirely
        }
        finally { CleanupDir(path); }
    }

    [Fact]
    public void Purge_missing_file_is_a_no_op()
    {
        var path = NewTempPath();
        try
        {
            File.Delete(path);

            Assert.True(new QueryLogReader(path).Purge());

            Assert.False(File.Exists(path));
        }
        finally { CleanupDir(path); }
    }

    [Fact]
    public void Purge_removes_rotated_query_logs_and_preserves_unrelated_files()
    {
        var path = NewTempPath();
        try
        {
            var dir = Path.GetDirectoryName(path)!;
            var plain = Path.Combine(dir, "query-2026-11-28T13-02-04.432.log");
            var compressed = Path.Combine(dir, "query-2026-02-05T00-01-02.001.log.gz");
            var unrelated = Path.Combine(dir, "query-notes.log");
            var malformed = Path.Combine(dir, "query-2026-99-99T99-99-99.999.log");
            var operational = Path.Combine(dir, "dnscrypt-proxy-2026-11-28T13-02-04.432.log");
            foreach (var file in new[] { path, plain, compressed, unrelated, malformed, operational })
                File.WriteAllText(file, PassLine);

            Assert.True(new QueryLogReader(path).Purge());

            Assert.False(File.Exists(path));
            Assert.False(File.Exists(plain));
            Assert.False(File.Exists(compressed));
            Assert.Equal(PassLine, File.ReadAllText(unrelated));
            Assert.Equal(PassLine, File.ReadAllText(malformed));
            Assert.Equal(PassLine, File.ReadAllText(operational));
        }
        finally { CleanupDir(path); }
    }

    [Fact]
    public void Purge_can_discard_the_current_log_without_touching_possible_external_rotations()
    {
        var path = NewTempPath();
        try
        {
            var possibleExternal = Path.Combine(Path.GetDirectoryName(path)!, "query-2026-11-28T13-02-04.432.log");
            File.WriteAllText(path, PassLine);
            File.WriteAllText(possibleExternal, PassLine);

            Assert.True(new QueryLogReader(path).Purge(includeRotations: false));
            Assert.False(File.Exists(path));
            Assert.Equal(PassLine, File.ReadAllText(possibleExternal));
        }
        finally { CleanupDir(path); }
    }

    [Fact]
    public void Purge_clears_log_content_when_a_writer_prevents_deletion()
    {
        var path = NewTempPath();
        try
        {
            File.WriteAllText(path, PassLine);
            using (var writer = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.ReadWrite))
            {
                Assert.False(new QueryLogReader(path).Purge());
                Assert.Equal(0, writer.Length);
            }
            Assert.True(new QueryLogReader(path).Purge());
            Assert.False(File.Exists(path));
        }
        finally { CleanupDir(path); }
    }

    [Fact]
    public void Purge_reports_an_exclusively_locked_file_but_continues_cleaning_other_logs()
    {
        var path = NewTempPath();
        try
        {
            var backup = Path.Combine(Path.GetDirectoryName(path)!, "query-2026-11-28T13-02-04.432.log");
            File.WriteAllText(path, PassLine);
            File.WriteAllText(backup, RejectLine);
            var reader = new QueryLogReader(path);
            using (File.Open(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                Assert.False(reader.Purge());
                Assert.False(File.Exists(backup));
            }
            Assert.True(reader.Purge());
            Assert.False(File.Exists(path));
        }
        finally { CleanupDir(path); }
    }

    [Fact]
    public void Reader_rejects_hard_linked_capture_without_modifying_either_name()
    {
        var path = NewTempPath();
        try
        {
            var unrelated = Path.Combine(Path.GetDirectoryName(path)!, "unrelated.txt");
            File.WriteAllText(unrelated, PassLine);
            Assert.True(CreateHardLinkW(path, unrelated, IntPtr.Zero));
            var reader = new QueryLogReader(path);

            Assert.True(reader.Drain().HadReadError);
            Assert.False(reader.Purge());
            Assert.Equal(PassLine, File.ReadAllText(unrelated));
            Assert.Equal(PassLine, File.ReadAllText(path));
        }
        finally { CleanupDir(path); }
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll", ExactSpelling = true, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    [System.Runtime.InteropServices.DefaultDllImportSearchPaths(System.Runtime.InteropServices.DllImportSearchPath.System32)]
    [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
    private static extern bool CreateHardLinkW(string name, string existing, IntPtr reserved);
}
