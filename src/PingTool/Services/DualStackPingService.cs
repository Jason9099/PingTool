using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using PingTool.Models;

namespace PingTool.Services;

public sealed record PingSessionOptions(
    ProtocolMode Mode,
    int IntervalMs,
    int TimeoutMs,
    int BufferSize,
    int Count);

public sealed class DualStackPingService
{
    public async Task RunSessionAsync(
        ResolvedTarget target,
        PingSessionOptions options,
        Action<PingSample> onSample,
        CancellationToken cancellationToken)
    {
        var tasks = new List<Task>(2);

        bool runV4 = options.Mode is ProtocolMode.IPv4 or ProtocolMode.Both;
        bool runV6 = options.Mode is ProtocolMode.IPv6 or ProtocolMode.Both;

        if (runV4 && target.PreferredIpv4 is not null)
        {
            tasks.Add(PingLoopAsync(target.PreferredIpv4, options, onSample, cancellationToken));
        }

        if (runV6 && target.PreferredIpv6 is not null)
        {
            tasks.Add(PingLoopAsync(target.PreferredIpv6, options, onSample, cancellationToken));
        }

        if (tasks.Count > 0)
        {
            await Task.WhenAll(tasks).ConfigureAwait(false);
        }
    }

    private static async Task PingLoopAsync(
        IPAddress targetIp,
        PingSessionOptions options,
        Action<PingSample> onSample,
        CancellationToken cancellationToken)
    {
        int bufferSize = Math.Clamp(options.BufferSize, 0, 65500);
        int timeoutMs = Math.Clamp(options.TimeoutMs, 200, 30000);
        int intervalMs = Math.Clamp(options.IntervalMs, 100, 60000);

        byte[] payload = new byte[bufferSize];
        for (int i = 0; i < payload.Length; i++)
        {
            payload[i] = (byte)('a' + (i % 23));
        }

        var pingOptions = new PingOptions(128, false);
        using var ping = new Ping();

        int seq = 0;
        while (!cancellationToken.IsCancellationRequested)
        {
            seq++;
            var now = DateTime.Now;
            PingSample sample;

            try
            {
                using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                var reply = await ping.SendPingAsync(
                    targetIp,
                    TimeSpan.FromMilliseconds(timeoutMs),
                    payload,
                    pingOptions,
                    timeoutCts.Token).ConfigureAwait(false);

                bool ok = reply.Status == IPStatus.Success;
                int? ttl = ok ? reply.Options?.Ttl : null;
                long? rtt = ok ? reply.RoundtripTime : null;

                sample = new PingSample(
                    targetIp.AddressFamily,
                    seq,
                    now,
                    targetIp.ToString(),
                    bufferSize,
                    ok,
                    rtt,
                    ttl,
                    TranslateStatus(reply.Status));
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                break;
            }
            catch (PingException pex)
            {
                var detail = pex.InnerException?.Message ?? pex.Message;
                sample = new PingSample(
                    targetIp.AddressFamily,
                    seq,
                    now,
                    targetIp.ToString(),
                    bufferSize,
                    false,
                    null,
                    null,
                    $"发送异常: {detail}");
            }
            catch (Exception ex)
            {
                sample = new PingSample(
                    targetIp.AddressFamily,
                    seq,
                    now,
                    targetIp.ToString(),
                    bufferSize,
                    false,
                    null,
                    null,
                    $"错误: {ex.Message}");
            }

            onSample(sample);

            if (options.Count > 0 && seq >= options.Count)
            {
                break;
            }

            try
            {
                await Task.Delay(intervalMs, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    public static string TranslateStatus(IPStatus status) => status switch
    {
        IPStatus.Success => "成功",
        IPStatus.TimedOut => "请求超时",
        IPStatus.DestinationHostUnreachable => "目标主机不可达",
        IPStatus.DestinationNetworkUnreachable => "目标网络不可达",
        IPStatus.DestinationPortUnreachable => "目标端口不可达",
        IPStatus.DestinationProhibited => "通信被管理策略禁止",
        IPStatus.TtlExpired => "传输中 TTL 过期",
        IPStatus.TimeExceeded => "分片重组超时",
        IPStatus.PacketTooBig => "数据包过大需分片",
        IPStatus.BadRoute => "路由不可用",
        IPStatus.HardwareError => "网络硬件错误",
        IPStatus.NoResources => "网络资源不足",
        _ => $"失败 ({status})"
    };
}
