using System;
using System.Net;

namespace DnsClientX;

/// <summary>
/// Signs DNS updates with a Kerberos login (GSS-TSIG, RFC 3645), as the secure dynamic updates of Active Directory need.
/// </summary>
/// <remarks>
/// Only Kerberos with mutual authentication is used, never NTLM. Each update or batch logs in separately. On Linux and
/// macOS this needs the system Kerberos libraries. The .NET Standard build supports it only on Windows.
/// </remarks>
public sealed class GssTsigOptions {
    /// <summary>
    /// Gets the full host name of the DNS server, such as <c>dc01.example.com</c>. Kerberos finds the server by it, as
    /// <c>DNS/dc01.example.com</c>. When empty, the host name of the endpoint is used, which then can't be an IP address.
    /// </summary>
    public string? ServerName { get; init; }

    /// <summary>Gets the account to log in with. When empty, the account that runs the process is used.</summary>
    public NetworkCredential? Credential { get; init; }

    /// <summary>Replaces the system Kerberos login in tests.</summary>
    internal Func<string, NetworkCredential?, IGssSecurityContext>? ContextFactory { get; init; }

    internal string GetServerName(string? endpointHost) {
        string name = (string.IsNullOrWhiteSpace(ServerName) ? endpointHost ?? string.Empty : ServerName!).Trim().TrimEnd('.');
        if (name.Length == 0 || IPAddress.TryParse(name, out _)) {
            throw new InvalidOperationException(
                $"Kerberos needs the host name of the DNS server, not an address. Set {nameof(GssTsigOptions)}.{nameof(ServerName)}, for example to dc01.example.com.");
        }
        return name;
    }

    internal IGssSecurityContext CreateContext(string serverName) =>
        ContextFactory != null ? ContextFactory(serverName, Credential) : GssSecurityContext.Create("DNS/" + serverName, Credential);
}
