using System.IO;
using DnsCryptControl.UI.Services;

namespace DnsCryptControl.UI.Tests;

/// <summary>
/// The UI names a single resolver only when the saved configuration and local lists identify it.
/// </summary>
public class ActiveResolverReaderTests
{
    private const string Quad9 = "quad9-doh-ip4-port443-filter-pri";
    private const string Amsterdam = "dnscry.pt-amsterdam-ipv4";
    private const string ResolverList = """
        ## quad9-doh-ip4-port443-filter-pri

        Quad9 DoH.

        sdns://AgMAAAAAAAAABzkuOS45LjkgsBkgdEu7dsmrBT4B4Ht-BQ5HPSD3n3vqQ1-v5DydJC8SZG5zOS5xdWFkOS5uZXQ6NDQzCi9kbnMtcXVlcnk
        sdns://AgMAAAAAAAAADTE0OS4xMTIuMTEyLjkgsBkgdEu7dsmrBT4B4Ht-BQ5HPSD3n3vqQ1-v5DydJC8SZG5zOS5xdWFkOS5uZXQ6NDQzCi9kbnMtcXVlcnk

        ## dnscry.pt-amsterdam-ipv4

        DNSCry.pt Amsterdam.

        sdns://AQcAAAAAAAAADjE5OC4xNDAuMTQxLjQ2IFqbafOxgXuKwOgYxQ6XUqHWkMUt_5LI2nDkdVFU5hm7GTIuZG5zY3J5cHQtY2VydC5kbnNjcnkucHQ
        """;

    [Theory]
    [InlineData("server_names = ['" + Quad9 + "', '" + Amsterdam + "']\ndoh_servers = false", Amsterdam)]
    [InlineData("server_names = ['" + Quad9 + "', '" + Amsterdam + "']\ndoh_servers = true", null)]
    [InlineData("server_names = ['" + Quad9 + "']", Quad9)]
    [InlineData("server_names = ['" + Quad9 + "', '" + Amsterdam + "']\ndisabled_server_names = ['" + Quad9 + "']", Amsterdam)]
    [InlineData("server_names = ['" + Quad9 + "']\ndoh_servers = false", null)]
    [InlineData("server_names = ['" + Amsterdam + "', 'missing']", null)]
    [InlineData("server_names = ['" + Amsterdam + "']\ndnscrypt_servers = 'invalid'", null)]
    [InlineData("server_names = ['" + Amsterdam + "']\n[static.'" + Amsterdam + "']\nstamp = 'sdns://placeholder'", null)]
    [InlineData("server_names = ['" + Amsterdam + "']\n[sources.duplicate]\ncache_file = 'public-resolvers.md'", null)]
    [InlineData("server_names = []", null)]
    public void Names_a_single_eligible_resolver(string settings, string? expected)
    {
        var directory = Directory.CreateTempSubdirectory("dcc-resolver-");
        var path = Path.Combine(directory.FullName, "dnscrypt-proxy.toml");
        var listPath = Path.Combine(directory.FullName, "public-resolvers.md");
        try
        {
            File.WriteAllText(listPath, ResolverList);
            File.WriteAllText(path, settings + "\n[sources.public-resolvers]\ncache_file = 'public-resolvers.md'\n");
            var reader = new ActiveResolverReader(path);

            Assert.Equal(expected, reader.ReadPrimaryEntry()?.Name);
        }
        finally
        {
            File.Delete(path);
            File.Delete(listPath);
            directory.Delete();
        }
    }

    [Fact]
    public void Missing_file_returns_null()
    {
        var path = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".toml");
        Assert.False(File.Exists(path));

        var reader = new ActiveResolverReader(path);

        Assert.Null(reader.ReadPrimaryEntry());
    }

    [Fact]
    public void Empty_server_names_array_returns_null()
    {
        var path = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".toml");
        try
        {
            File.WriteAllText(path, "server_names = []\n");

            var reader = new ActiveResolverReader(path);

            Assert.Null(reader.ReadPrimaryEntry());
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Malformed_toml_returns_null()
    {
        var path = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".toml");
        try
        {
            File.WriteAllText(path, "server_names = [[[not valid");

            var reader = new ActiveResolverReader(path);

            Assert.Null(reader.ReadPrimaryEntry());
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Missing_server_names_key_returns_null()
    {
        var path = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".toml");
        try
        {
            File.WriteAllText(path, "listen_addresses = ['127.0.0.1:53']\n");

            var reader = new ActiveResolverReader(path);

            Assert.Null(reader.ReadPrimaryEntry());
        }
        finally
        {
            File.Delete(path);
        }
    }
}
