using System.IO;
using System.Net;
using System.Net.Sockets;
using PingTool.Models;
using PingTool.Services;
using Xunit;

namespace PingTool.Tests;

public sealed class PortParserAndStorageTests
{
    [Fact]
    public void ParsePorts_HandlesChinesePunctuationRangesAndDeduplication()
    {
        var ports = TcpPortProbeService.ParsePorts("22, 80，102；443, 80, 500-502, 0, 99999, abc");

        Assert.Equal([22, 80, 102, 443, 500, 501, 502], ports);
        Assert.Equal("S7comm", TcpPortProbeService.GetServiceName(102));
        Assert.Equal("Modbus", TcpPortProbeService.GetServiceName(502));
    }

    [Fact]
    public async Task TcpPortProbeService_DetectsOpenLocalListeningPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int openPort = ((IPEndPoint)listener.LocalEndpoint).Port;

        var probeService = new TcpPortProbeService();
        var results = await probeService.ProbeAllAsync(IPAddress.Loopback, [openPort], timeoutMs: 1000);

        Assert.Single(results);
        Assert.True(results[0].IsOpen);
        Assert.Equal(openPort, results[0].Port);
    }

    [Fact]
    public void JsonStorageService_PersistsFavoritesAndSettingsRoundTrip()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"PingToolTest_{Guid.NewGuid():N}");
        try
        {
            var storage = new JsonStorageService(tempDir);
            var defaults = storage.LoadFavorites();
            Assert.NotEmpty(defaults);

            var customList = new List<FavoriteItem>
            {
                new() { Name = "车间主 PLC", Host = "192.168.0.1", PreferredMode = ProtocolMode.IPv4 },
                new() { Name = "双栈网关", Host = "dns.alidns.com", PreferredMode = ProtocolMode.Both }
            };
            storage.SaveFavorites(customList);

            var reloaded = storage.LoadFavorites();
            Assert.Equal(2, reloaded.Count);
            Assert.Equal("车间主 PLC", reloaded[0].Name);
            Assert.Equal(ProtocolMode.IPv4, reloaded[0].PreferredMode);
            Assert.Equal(ProtocolMode.Both, reloaded[1].PreferredMode);

            var settings = new AppSettings
            {
                IntervalMs = 500,
                TimeoutMs = 1500,
                PortListText = "80, 102, 443"
            };
            storage.SaveSettings(settings);
            var reloadedSettings = storage.LoadSettings();
            Assert.Equal(500, reloadedSettings.IntervalMs);
            Assert.Equal("80, 102, 443", reloadedSettings.PortListText);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }
}
