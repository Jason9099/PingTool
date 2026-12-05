using System.Buffers.Binary;
using System.Net;
using System.Text;
using PingTool.Models;

namespace PingTool.Services.Packets;

public static class MdnsPacketParser
{
    public static byte[] BuildPtrQuery(string serviceName)
    {
        var buffer = new List<byte>(64)
        {
            // Transaction ID = 0, Flags = 0 (Standard Query)
            0x00, 0x00, 0x00, 0x00,
            // QDCOUNT = 1, ANCOUNT = 0, NSCOUNT = 0, ARCOUNT = 0
            0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
        };

        foreach (var label in serviceName.Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            byte[] labelBytes = Encoding.ASCII.GetBytes(label);
            buffer.Add((byte)Math.Min(labelBytes.Length, 63));
            buffer.AddRange(labelBytes.Take(63));
        }

        buffer.Add(0x00); // Root terminator
        buffer.Add(0x00);
        buffer.Add(0x0C); // Type PTR (12)
        buffer.Add(0x00);
        buffer.Add(0x01); // Class IN (1)
        return [.. buffer];
    }

    public static IReadOnlyList<HostPacketObservation> ParseDnsPacket(
        ReadOnlySpan<byte> packet,
        string sourceIp,
        PacketSourceProtocol protocol = PacketSourceProtocol.Mdns)
    {
        if (packet.Length < 12)
        {
            return [];
        }

        ushort flags = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(2, 2));
        bool isResponse = (flags & 0x8000) != 0;
        if (!isResponse)
        {
            return [];
        }

        ushort qdCount = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(4, 2));
        ushort anCount = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(6, 2));
        ushort nsCount = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(8, 2));
        ushort arCount = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(10, 2));

        int offset = 12;

        // Skip questions
        for (int i = 0; i < qdCount; i++)
        {
            if (!TryReadDnsName(packet, ref offset, out _))
            {
                return [];
            }

            if (offset + 4 > packet.Length)
            {
                return [];
            }

            offset += 4;
        }

        int totalRecords = Math.Min(anCount + nsCount + arCount, 64);
        string? discoveredHostName = null;
        string? discoveredIpv4 = null;
        var services = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var txtHints = new List<string>();

        for (int i = 0; i < totalRecords && offset < packet.Length; i++)
        {
            if (!TryReadDnsName(packet, ref offset, out string rrName))
            {
                break;
            }

            if (offset + 10 > packet.Length)
            {
                break;
            }

            ushort rrType = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset, 2));
            ushort rdLen = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 8, 2));
            offset += 10;

            if (offset + rdLen > packet.Length)
            {
                break;
            }

            int rdataOffset = offset;
            switch (rrType)
            {
                case 1 when rdLen == 4: // A record
                    discoveredIpv4 ??= new IPAddress(packet.Slice(rdataOffset, 4)).ToString();
                    if (!string.IsNullOrWhiteSpace(rrName) && !rrName.StartsWith('_'))
                    {
                        discoveredHostName ??= CleanMdnsHostName(rrName);
                    }
                    break;

                case 12: // PTR
                {
                    int ptrPos = rdataOffset;
                    if (TryReadDnsName(packet, ref ptrPos, out string targetName) && !string.IsNullOrWhiteSpace(targetName))
                    {
                        if (rrName.EndsWith(".in-addr.arpa", StringComparison.OrdinalIgnoreCase))
                        {
                            discoveredHostName ??= CleanMdnsHostName(targetName);
                        }
                        else
                        {
                            string svc = SimplifyServiceName(targetName);
                            if (!string.IsNullOrEmpty(svc))
                            {
                                services.Add(svc);
                            }
                        }
                    }
                    break;
                }

                case 33 when rdLen > 6: // SRV
                {
                    ushort port = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(rdataOffset + 4, 2));
                    int srvTargetPos = rdataOffset + 6;
                    if (TryReadDnsName(packet, ref srvTargetPos, out string srvTarget) && !string.IsNullOrWhiteSpace(srvTarget))
                    {
                        discoveredHostName ??= CleanMdnsHostName(srvTarget);
                    }

                    string svc = SimplifyServiceName(rrName);
                    if (!string.IsNullOrEmpty(svc))
                    {
                        services.Add(port > 0 ? $"{svc}:{port}" : svc);
                    }
                    break;
                }

                case 16: // TXT
                {
                    int txtPos = rdataOffset;
                    int txtEnd = rdataOffset + rdLen;
                    while (txtPos < txtEnd)
                    {
                        int strLen = packet[txtPos++];
                        if (strLen == 0 || txtPos + strLen > txtEnd)
                        {
                            break;
                        }

                        string kv = Encoding.UTF8.GetString(packet.Slice(txtPos, strLen));
                        txtPos += strLen;

                        if (kv.StartsWith("model=", StringComparison.OrdinalIgnoreCase) ||
                            kv.StartsWith("md=", StringComparison.OrdinalIgnoreCase) ||
                            kv.StartsWith("os=", StringComparison.OrdinalIgnoreCase) ||
                            kv.StartsWith("ty=", StringComparison.OrdinalIgnoreCase))
                        {
                            txtHints.Add(kv);
                        }
                    }
                    break;
                }
            }

            offset += rdLen;
        }

        if (discoveredHostName is null && services.Count == 0 && txtHints.Count == 0)
        {
            return [];
        }

        string effectiveIp = discoveredIpv4 ?? sourceIp;
        string? serviceTag = services.Count > 0 ? string.Join(", ", services.Take(3)) : null;
        string? deviceInfo = txtHints.Count > 0 ? string.Join("; ", txtHints.Take(3)) : null;

        string? osHint = null;
        if (services.Any(s => s.Contains("airplay", StringComparison.OrdinalIgnoreCase) ||
                              s.Contains("companion-link", StringComparison.OrdinalIgnoreCase) ||
                              s.Contains("raop", StringComparison.OrdinalIgnoreCase)))
        {
            osHint = "Apple (macOS / iOS)";
        }

        string summary = $"{protocol.ToBadgeText()}: 主机={discoveredHostName ?? "-"}" +
                         (serviceTag is not null ? $", 服务={serviceTag}" : string.Empty) +
                         (deviceInfo is not null ? $", {deviceInfo}" : string.Empty);

        return
        [
            new HostPacketObservation(
                DateTime.Now,
                protocol,
                effectiveIp,
                null,
                discoveredHostName,
                null,
                osHint,
                deviceInfo,
                serviceTag,
                null,
                null,
                summary)
        ];
    }

    internal static bool TryReadDnsName(ReadOnlySpan<byte> packet, ref int offset, out string name)
    {
        var sb = new StringBuilder();
        int current = offset;
        bool jumped = false;
        int jumps = 0;

        while (current < packet.Length)
        {
            byte len = packet[current];
            if (len == 0)
            {
                if (!jumped)
                {
                    offset = current + 1;
                }
                name = sb.ToString();
                return true;
            }

            if ((len & 0xC0) == 0xC0)
            {
                if (current + 1 >= packet.Length || ++jumps > 16)
                {
                    name = string.Empty;
                    return false;
                }

                int ptr = ((len & 0x3F) << 8) | packet[current + 1];
                if (ptr >= packet.Length)
                {
                    name = string.Empty;
                    return false;
                }

                if (!jumped)
                {
                    offset = current + 2;
                    jumped = true;
                }

                current = ptr;
                continue;
            }

            current++;
            if (current + len > packet.Length)
            {
                name = string.Empty;
                return false;
            }

            if (sb.Length > 0)
            {
                sb.Append('.');
            }

            sb.Append(Encoding.UTF8.GetString(packet.Slice(current, len)));
            current += len;
        }

        name = string.Empty;
        return false;
    }

    private static string CleanMdnsHostName(string raw)
    {
        string trimmed = raw.Trim().TrimEnd('.');
        if (trimmed.EndsWith(".local", StringComparison.OrdinalIgnoreCase))
        {
            return trimmed[..^6];
        }

        return trimmed;
    }

    private static string SimplifyServiceName(string raw)
    {
        string s = raw.Trim().TrimEnd('.');
        if (s.EndsWith(".local", StringComparison.OrdinalIgnoreCase))
        {
            s = s[..^6];
        }

        if (s.EndsWith("._tcp", StringComparison.OrdinalIgnoreCase) ||
            s.EndsWith("._udp", StringComparison.OrdinalIgnoreCase))
        {
            s = s[..^5];
        }

        return s.TrimStart('_');
    }
}
