using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;

namespace DnsClientX;

/// <summary>An encrypted DNS resolver that the local network advertises through DHCP (DNR, RFC 9463).</summary>
/// <remarks>
/// DHCP is not authenticated, so anyone on the network can advertise a resolver. The certificate only proves that the
/// server has the advertised name, not that the name can be trusted. Discovery never changes an existing client.
/// </remarks>
public sealed class DnsNetworkResolver {
    private const int DhcpV4Option = 162;

    private DnsNetworkResolver(int priority, string name, IPAddress[] addresses, DnsServiceBinding[] bindings) {
        Priority = priority;
        Name = name;
        Addresses = Array.AsReadOnly(addresses);
        Bindings = Array.AsReadOnly(bindings);
    }

    /// <summary>Gets the priority. Lower values are preferred.</summary>
    public int Priority { get; }

    /// <summary>Gets the name that the certificate of the resolver must have.</summary>
    public string Name { get; }

    /// <summary>Gets the addresses of the resolver. Empty when the network gives only a name.</summary>
    public IReadOnlyList<IPAddress> Addresses { get; }

    /// <summary>Gets the encrypted transports, preferred ones first. Empty when the network gives only a name.</summary>
    public IReadOnlyList<DnsServiceBinding> Bindings { get; }

    /// <summary>
    /// Gets whether <see cref="CreateConfiguration"/> works without arguments: this system can use one of the transports,
    /// and one of the addresses is not link-local.
    /// </summary>
    public bool IsSupported => Bindings.Any(binding => UnsupportedReason(binding) == null) && Addresses.Any(address => !address.IsIPv6LinkLocal);

    /// <summary>Asks the DHCP client of Windows for the encrypted resolvers that IPv4 networks advertise.</summary>
    /// <param name="cancellationToken">Ends the wait. Windows can take up to two minutes when the DHCP server is silent.</param>
    /// <returns>Resolvers of all connected DHCP interfaces by priority, or none.</returns>
    /// <remarks>Windows asks the DHCP server when it does not have the answer yet. On other systems, read the option from
    /// the DHCP client and use <see cref="ParseDhcpV4"/> or <see cref="ParseDhcpV6"/>.</remarks>
    /// <exception cref="PlatformNotSupportedException">The system is not Windows.</exception>
    public static async Task<DnsNetworkResolver[]> DiscoverAsync(CancellationToken cancellationToken = default) {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) {
            throw new PlatformNotSupportedException("Reading DHCP options is supported only on Windows.");
        }
        cancellationToken.ThrowIfCancellationRequested();
        Task<byte[]>[] requests = DhcpInterfaces()
            // Each call blocks, so it gets a thread of its own.
            .Select(id => Task.Factory.StartNew(() => RequestDhcpV4Option(id, DhcpV4Option), CancellationToken.None,
                TaskCreationOptions.LongRunning, TaskScheduler.Default)).ToArray();
        Task<byte[][]> all = Task.WhenAll(requests);
        using (var waiting = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken)) {
            await Task.WhenAny(all, Task.Delay(Timeout.Infinite, waiting.Token)).ConfigureAwait(false);
            waiting.Cancel();
        }
        cancellationToken.ThrowIfCancellationRequested();
        return (await all.ConfigureAwait(false)).SelectMany(ParseDhcpV4).OrderBy(resolver => resolver.Priority).ToArray();
    }

    /// <summary>Reads the data of DHCPv4 option 162, which can hold several resolvers.</summary>
    /// <param name="option">The data after the option code and length. Join the parts of a split option first.</param>
    /// <returns>Valid resolvers by priority. Invalid ones are left out, as the standard asks.</returns>
    public static DnsNetworkResolver[] ParseDhcpV4(byte[] option) {
        if (option == null) {
            throw new ArgumentNullException(nameof(option));
        }
        var resolvers = new List<DnsNetworkResolver>();
        int offset = 0;
        while (offset + 2 <= option.Length) {
            int length = (option[offset] << 8) | option[offset + 1];
            offset += 2;
            if (length > option.Length - offset) {
                break;
            }
            Add(resolvers, new DnsWireReader(option, offset, offset + length), lengthSize: 1, addressSize: 4);
            offset += length;
        }
        return resolvers.OrderBy(resolver => resolver.Priority).ToArray();
    }

    /// <summary>Reads the data of one DHCPv6 option 144, which holds one resolver.</summary>
    /// <param name="option">The data after the option code and length.</param>
    /// <returns>The resolver, or <c>null</c> when it is invalid.</returns>
    public static DnsNetworkResolver? ParseDhcpV6(byte[] option) {
        if (option == null) {
            throw new ArgumentNullException(nameof(option));
        }
        var resolvers = new List<DnsNetworkResolver>();
        Add(resolvers, new DnsWireReader(option), lengthSize: 2, addressSize: 16);
        return resolvers.FirstOrDefault();
    }

    /// <summary>Creates a configuration that connects to an advertised address and requires a certificate for <see cref="Name"/>.</summary>
    /// <param name="binding">One of <see cref="Bindings"/>. By default the first one that works on this framework.</param>
    /// <param name="address">One of <see cref="Addresses"/>. By default the first one. An IPv6 link-local address needs the
    /// scope of the network interface, so pass it here with its <see cref="IPAddress.ScopeId"/>.</param>
    /// <exception cref="InvalidOperationException">The network gives only a name, or no transport that can be used.</exception>
    /// <exception cref="NotSupportedException">The chosen transport can't connect to a given address.</exception>
    public Configuration CreateConfiguration(DnsServiceBinding? binding = null, IPAddress? address = null) {
        if (binding != null && !Bindings.Contains(binding)) {
            throw new ArgumentException("The transport does not belong to this resolver.", nameof(binding));
        }
        if (address != null && !Addresses.Any(item => item.GetAddressBytes().SequenceEqual(address.GetAddressBytes()))) {
            throw new ArgumentException("The address does not belong to this resolver.", nameof(address));
        }
        binding ??= Bindings.FirstOrDefault(item => UnsupportedReason(item) == null)
            ?? throw new InvalidOperationException($"The network advertises no transport for {Name} that can be used here.");
        if (UnsupportedReason(binding) is string reason) {
            throw new NotSupportedException(reason);
        }
        address ??= Addresses.FirstOrDefault(item => !item.IsIPv6LinkLocal)
            ?? throw new InvalidOperationException("The network advertises only link-local addresses. Pass one with the scope of its interface.");

        Configuration configuration;
        if (binding.DohPath != null) {
            string template = $"https://{Name.TrimEnd('.')}:{binding.Port}{binding.DohPath.Template}";
            configuration = new Configuration(new Uri(DnsDohUriTemplate.Parse(template).ExpandPost()), binding.RequestFormat) {
                DohUriTemplate = template,
                HttpVersion = binding.Alpn == "h2" ? new Version(2, 0) : new Version(1, 1),
                ConnectionAddress = address
            };
        } else {
            configuration = new Configuration(address.ToString(), binding.RequestFormat);
        }
        configuration.Port = binding.Port;
        configuration.TlsServerName = Name.TrimEnd('.');
        configuration.UseTcpFallback = false;
        configuration.SelectHostNameStrategy();
        return configuration;
    }

    private static string? UnsupportedReason(DnsServiceBinding binding) {
        if (binding.Alpn == "h3") {
            return "DNS over HTTP/3 can't connect to the address that the network advertises.";
        }
        if (binding.Alpn == "doq" && !DnsTransportCapabilities.SupportsDnsOverQuic) {
            return "This system does not support DNS over QUIC.";
        }
#if !NET
        if (binding.DohPath != null) {
            return "DNS over HTTPS to the address that the network advertises needs .NET 10 or later.";
        }
#endif
        return null;
    }

    private static void Add(List<DnsNetworkResolver> resolvers, DnsWireReader reader, int lengthSize, int addressSize) {
        try {
            int ReadLength() => lengthSize == 1 ? reader.ReadByte() : reader.ReadUInt16();
            byte[] priority = reader.ReadBytes(2);
            byte[] name = reader.ReadBytes(ReadLength());
            // The name uses the same form as the target of an SVCB record, and the rest is its parameters.
            SvcbRecord record = DnsSvcbCodec.Read(new DnsWireReader(priority.Concat(name).ToArray()));
            // The name becomes part of a URL, so characters such as '/' would change the host.
            if (record.Parameters.Count > 0 || Uri.CheckHostName(record.Target.TrimEnd('.')) != UriHostNameType.Dns) {
                return;
            }
            if (reader.IsAtEnd) {
                resolvers.Add(new DnsNetworkResolver(record.Priority, record.Target, Array.Empty<IPAddress>(), Array.Empty<DnsServiceBinding>()));
                return;
            }

            int addressLength = ReadLength();
            if (addressLength % addressSize != 0) {
                return;
            }
            var addresses = new List<IPAddress>();
            for (int read = 0; read < addressLength; read += addressSize) {
                var address = new IPAddress(reader.ReadBytes(addressSize));
                if (IsUsable(address)) {
                    addresses.Add(address);
                }
            }
            byte[] parameters = reader.ReadBytes(reader.End - reader.Position);
            // Priority 0 would make an SVCB record an alias. Here it only sets the order.
            record = DnsSvcbCodec.Read(new DnsWireReader(new byte[] { 0, 1 }.Concat(name).Concat(parameters).ToArray()));
            // The addresses above replace address hints, so hints are not allowed.
            if (addresses.Count == 0 || record.Parameters.ContainsKey(4) || record.Parameters.ContainsKey(6)
                || DnsServiceBindingSelection.HasInvalidDohPath(record)) {
                return;
            }
            resolvers.Add(new DnsNetworkResolver((priority[0] << 8) | priority[1], record.Target, addresses.ToArray(),
                DnsServiceBindingSelection.SelectDnsResolvers(record.Target, new[] { record })));
        } catch (Exception exception) when (exception is DnsClientException or ArgumentException or EndOfStreamException) {
            // The standard asks to ignore an invalid resolver and keep the others.
        }
    }

    private static bool IsUsable(IPAddress address) {
        if (address.IsIPv4MappedToIPv6) {
            address = address.MapToIPv4();
        }
        if (IPAddress.IsLoopback(address) || address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any)) {
            return false;
        }
        return address.AddressFamily == AddressFamily.InterNetworkV6 ? !address.IsIPv6Multicast : address.GetAddressBytes()[0] < 224;
    }

#if NET
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
#endif
    private static string[] DhcpInterfaces() => NetworkInterface.GetAllNetworkInterfaces()
        .Where(item => item.OperationalStatus == OperationalStatus.Up && item.NetworkInterfaceType != NetworkInterfaceType.Loopback
            && item.Supports(NetworkInterfaceComponent.IPv4) && item.GetIPProperties().DhcpServerAddresses.Count > 0)
        .Select(item => item.Id).ToArray();

    /// <summary>Gets one DHCPv4 option of an interface, or no data when the server does not send it.</summary>
    internal static byte[] RequestDhcpV4Option(string interfaceId, int option) {
        const int synchronous = 2;
        const int moreData = 234;
        int parameterSize = Marshal.SizeOf<DhcpParameter>();
        IntPtr parameter = Marshal.AllocHGlobal(parameterSize);
        try {
            int size = 1024;
            for (int attempt = 0; attempt < 4; attempt++) {
                Marshal.StructureToPtr(new DhcpParameter { Option = option }, parameter, false);
                IntPtr buffer = Marshal.AllocHGlobal(size);
                try {
                    int status = DhcpRequestParams(synchronous, IntPtr.Zero, interfaceId, IntPtr.Zero, default,
                        new DhcpParameterArray { Count = 1, Parameters = parameter }, buffer, ref size, null);
                    if (status == moreData) {
                        size = Math.Max(size, 1024) * 2;
                        continue;
                    }
                    var result = Marshal.PtrToStructure<DhcpParameter>(parameter);
                    if (status != 0 || result.Data == IntPtr.Zero || result.Size <= 0) {
                        return Array.Empty<byte>();
                    }
                    var data = new byte[result.Size];
                    Marshal.Copy(result.Data, data, 0, data.Length);
                    return data;
                } finally {
                    Marshal.FreeHGlobal(buffer);
                }
            }
            return Array.Empty<byte>();
        } finally {
            Marshal.FreeHGlobal(parameter);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DhcpParameter {
        internal int Flags;
        internal int Option;
        internal int IsVendor;
        internal IntPtr Data;
        internal int Size;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DhcpParameterArray {
        internal int Count;
        internal IntPtr Parameters;
    }

    [DllImport("dhcpcsvc.dll", CharSet = CharSet.Unicode)]
    private static extern int DhcpRequestParams(int flags, IntPtr reserved, string adapterName, IntPtr classId,
        DhcpParameterArray send, DhcpParameterArray receive, IntPtr buffer, ref int size, string? requestId);
}
