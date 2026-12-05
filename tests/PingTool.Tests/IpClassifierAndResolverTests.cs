using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using PingTool.Models;
using PingTool.Services;
using Xunit;

namespace PingTool.Tests;

public sealed class IpClassifierAndResolverTests
{
    [Theory]
    [InlineData("127.0.0.1", false)]
    [InlineData("::1", false)]
    [InlineData("10.0.5.12", false)]
    [InlineData("172.20.1.9", false)]
    [InlineData("192.168.1.100", false)]
    [InlineData("169.254.10.20", false)]
    [InlineData("100.64.10.1", false)]
    [InlineData("fe80::1", false)]
    [InlineData("fd12:3456::1", false)]
    [InlineData("2001:db8::1", false)]
    [InlineData("223.5.5.5", true)]
    [InlineData("8.8.8.8", true)]
    [InlineData("2400:3200::1", true)]
    [InlineData("2001:4860:4860::8888", true)]
    public void IsPublicRoutable_IdentifiesPrivateAndPublicCorrectly(string ipString, bool expectedPublic)
    {
        var ip = IPAddress.Parse(ipString);
        Assert.Equal(expectedPublic, IpClassifier.IsPublicRoutable(ip));
    }

    [Theory]
    [InlineData("https://dns.alidns.com/dns-query", "dns.alidns.com")]
    [InlineData("  192.168.1.10:8080  ", "192.168.1.10")]
    [InlineData("[2400:3200::1]:443", "2400:3200::1")]
    [InlineData("2400:3200::1", "2400:3200::1")]
    [InlineData("::1", "::1")]
    public void NormalizeHostInput_ExtractsCleanHostOrIp(string raw, string expected)
    {
        Assert.Equal(expected, TargetResolverService.NormalizeHostInput(raw));
    }

    [Fact]
    public async Task DualStackPingService_LocalhostBothFamilies_ProducesSamplesForV4AndV6()
    {
        var resolver = new TargetResolverService();
        var target = await resolver.ResolveAsync("localhost");

        Assert.NotNull(target.PreferredIpv4);
        if (Socket.OSSupportsIPv6)
        {
            Assert.NotNull(target.PreferredIpv6);
        }

        var samples = new ConcurrentBag<PingSample>();
        var pingService = new DualStackPingService();
        var options = new PingSessionOptions(
            ProtocolMode.Both,
            IntervalMs: 100,
            TimeoutMs: 1000,
            BufferSize: 32,
            Count: 2);

        await pingService.RunSessionAsync(target, options, s => samples.Add(s), CancellationToken.None);

        Assert.Contains(samples, s => s.Family == AddressFamily.InterNetwork && s.IsSuccess);
        if (Socket.OSSupportsIPv6)
        {
            Assert.Contains(samples, s => s.Family == AddressFamily.InterNetworkV6 && s.IsSuccess);
        }
    }
}
