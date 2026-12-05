using System.Net;
using System.Net.Sockets;
using PingTool.Models;
using PingTool.Services.Packets;

namespace PingTool.Services.Discovery;

public sealed class PassiveMulticastListener
{
    private static readonly IPAddress MdnsMulticast = IPAddress.Parse("224.0.0.251");
    private static readonly IPAddress LlmnrMulticast = IPAddress.Parse("224.0.0.252");
    private static readonly IPAddress SsdpMulticast = IPAddress.Parse("239.255.255.250");

    public async Task RunAsync(
        IPAddress localIp,
        Action<HostPacketObservation> onObservation,
        CancellationToken cancellationToken)
    {
        var tasks = new List<Task>
        {
            ListenMulticastLoopAsync(localIp, MdnsMulticast, 5353, (buf, srcIp) =>
            {
                foreach (var obs in MdnsPacketParser.ParseDnsPacket(buf, srcIp, PacketSourceProtocol.Mdns))
                {
                    onObservation(obs);
                }
            }, cancellationToken),

            ListenMulticastLoopAsync(localIp, SsdpMulticast, 1900, (buf, srcIp) =>
            {
                if (SsdpPacketParser.TryParseSsdpMessage(buf, srcIp, out var obs, out var location) && obs is not null)
                {
                    onObservation(obs);
                    if (!string.IsNullOrWhiteSpace(location))
                    {
                        _ = EnrichUpnpLocationAsync(location, srcIp, onObservation, cancellationToken);
                    }
                }
            }, cancellationToken),

            ListenMulticastLoopAsync(localIp, LlmnrMulticast, 5355, (buf, srcIp) =>
            {
                foreach (var obs in MdnsPacketParser.ParseDnsPacket(buf, srcIp, PacketSourceProtocol.Llmnr))
                {
                    onObservation(obs);
                }
            }, cancellationToken),

            ListenMulticastLoopAsync(localIp, SsdpMulticast, 3702, (buf, srcIp) =>
            {
                if (WsDiscoveryParser.TryParseMessage(buf, srcIp, out var obs) && obs is not null)
                {
                    onObservation(obs);
                }
            }, cancellationToken)
        };

        await Task.WhenAll(tasks).ConfigureAwait(false);
    }

    public async Task SendActiveDiscoveryTriggersAsync(
        IPAddress localIp,
        Action<HostPacketObservation> onObservation,
        CancellationToken cancellationToken)
    {
        var tasks = new List<Task>
        {
            SendAndCollectAsync(localIp, new IPEndPoint(SsdpMulticast, 1900), SsdpPacketParser.BuildMSearchPacket(), (buf, srcIp) =>
            {
                if (SsdpPacketParser.TryParseSsdpMessage(buf, srcIp, out var obs, out var location) && obs is not null)
                {
                    onObservation(obs);
                    if (!string.IsNullOrWhiteSpace(location))
                    {
                        _ = EnrichUpnpLocationAsync(location, srcIp, onObservation, cancellationToken);
                    }
                }
            }, 1400, cancellationToken),

            SendAndCollectAsync(localIp, new IPEndPoint(SsdpMulticast, 3702), WsDiscoveryParser.BuildProbePacket(), (buf, srcIp) =>
            {
                if (WsDiscoveryParser.TryParseMessage(buf, srcIp, out var obs) && obs is not null)
                {
                    onObservation(obs);
                }
            }, 1400, cancellationToken),

            SendMdnsMultiServiceTriggersAsync(localIp, onObservation, cancellationToken)
        };

        await Task.WhenAll(tasks).ConfigureAwait(false);
    }

    private static async Task SendMdnsMultiServiceTriggersAsync(
        IPAddress localIp,
        Action<HostPacketObservation> onObservation,
        CancellationToken cancellationToken)
    {
        string[] queries =
        [
            "_services._dns-sd._udp.local",
            "_workstation._tcp.local",
            "_http._tcp.local",
            "_smb._tcp.local",
            "_airplay._tcp.local",
            "_googlecast._tcp.local"
        ];

        try
        {
            using var client = new UdpClient(new IPEndPoint(localIp, 0));
            client.Client.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastTimeToLive, 2);
            var target = new IPEndPoint(MdnsMulticast, 5353);

            foreach (var q in queries)
            {
                byte[] pkt = MdnsPacketParser.BuildPtrQuery(q);
                await client.SendAsync(pkt, pkt.Length, target).ConfigureAwait(false);
            }

            using var windowCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            windowCts.CancelAfter(1500);

            while (!windowCts.IsCancellationRequested)
            {
                var res = await client.ReceiveAsync(windowCts.Token).ConfigureAwait(false);
                if (res.Buffer.Length > 0)
                {
                    foreach (var obs in MdnsPacketParser.ParseDnsPacket(res.Buffer, res.RemoteEndPoint.Address.ToString(), PacketSourceProtocol.Mdns))
                    {
                        onObservation(obs);
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Collection window elapsed
        }
        catch
        {
            // Ignore transient socket failures
        }
    }

    private static async Task EnrichUpnpLocationAsync(
        string location,
        string sourceIp,
        Action<HostPacketObservation> onObservation,
        CancellationToken cancellationToken)
    {
        var xmlObs = await ActiveBannerProbeService.TryFetchUpnpDeviceInfoAsync(location, sourceIp, cancellationToken).ConfigureAwait(false);
        if (xmlObs is not null)
        {
            onObservation(xmlObs);
        }
    }

    private static async Task ListenMulticastLoopAsync(
        IPAddress localIp,
        IPAddress multicastGroup,
        int port,
        Action<byte[], string> onPacket,
        CancellationToken cancellationToken)
    {
        UdpClient? client = null;
        try
        {
            client = new UdpClient(AddressFamily.InterNetwork);
            client.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            client.ExclusiveAddressUse = false;
            client.Client.Bind(new IPEndPoint(IPAddress.Any, port));
            client.JoinMulticastGroup(multicastGroup, localIp);

            while (!cancellationToken.IsCancellationRequested)
            {
                var result = await client.ReceiveAsync(cancellationToken).ConfigureAwait(false);
                if (result.Buffer.Length > 0)
                {
                    onPacket(result.Buffer, result.RemoteEndPoint.Address.ToString());
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Expected on stop
        }
        catch
        {
            // Port binding or multicast join failed on this interface; degrade gracefully
        }
        finally
        {
            try
            {
                client?.DropMulticastGroup(multicastGroup);
            }
            catch
            {
                // Ignore drop errors
            }
            client?.Dispose();
        }
    }

    private static async Task SendAndCollectAsync(
        IPAddress localIp,
        IPEndPoint target,
        byte[] payload,
        Action<byte[], string> onPacket,
        int collectWindowMs,
        CancellationToken cancellationToken)
    {
        try
        {
            using var client = new UdpClient(new IPEndPoint(localIp, 0));
            client.Client.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastTimeToLive, 2);
            await client.SendAsync(payload, payload.Length, target).ConfigureAwait(false);

            using var windowCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            windowCts.CancelAfter(collectWindowMs);

            while (!windowCts.IsCancellationRequested)
            {
                var res = await client.ReceiveAsync(windowCts.Token).ConfigureAwait(false);
                if (res.Buffer.Length > 0)
                {
                    onPacket(res.Buffer, res.RemoteEndPoint.Address.ToString());
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Collection window elapsed or cancelled
        }
        catch
        {
            // Ignore transient socket failures
        }
    }
}
