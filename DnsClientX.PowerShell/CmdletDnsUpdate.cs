using System;
using System.Management.Automation;
using System.Threading.Tasks;

namespace DnsClientX.PowerShell;

/// <summary>
/// <para type="synopsis">Sends DNS UPDATE messages to a server.</para>
/// <para type="description">Adds or removes records in a zone using RFC 2136 over TCP.</para>
/// <para type="description">Use WhatIf to preview an update without contacting the server, or Confirm to approve each change.</para>
/// </summary>
/// <example>
///   <para>Add an A record</para>
///   <code>Invoke-DnsUpdate -Zone example.com -Server 127.0.0.1 -Name www.example.com -Type A -Data 1.2.3.4 -Ttl 300</code>
/// </example>
/// <example>
///   <para>Delete an existing record</para>
///   <code>Invoke-DnsUpdate -Zone example.com -Server 127.0.0.1 -Name www.example.com -Type A -Delete</code>
/// </example>
/// <example>
///   <para>Delete one value while preserving the rest of the RRset</para>
///   <code>Invoke-DnsUpdate -Zone example.com -Server 127.0.0.1 -Name www.example.com -Type A -Data 192.0.2.10 -DeleteValue</code>
/// </example>
/// <example>
///   <para>Update a zone of Active Directory that only allows secure updates</para>
///   <code>Invoke-DnsUpdate -Zone example.com -Server dc01.example.com -Name www.example.com -Type A -Data 192.0.2.10 -Kerberos</code>
/// </example>
[Cmdlet(VerbsLifecycle.Invoke, "DnsUpdate", DefaultParameterSetName = "Record", SupportsShouldProcess = true, ConfirmImpact = ConfirmImpact.Medium)]
public sealed class CmdletDnsUpdate : AsyncPSCmdlet {
    /// <summary>Zone to update.</summary>
    [Parameter(Mandatory = true, Position = 0, ParameterSetName = "Record")]
    public string Zone { get; set; } = string.Empty;

    /// <summary>DNS server to send the update to.</summary>
    [Parameter(Mandatory = true, Position = 1)]
    [Alias("ServerName")]
    public string Server { get; set; } = string.Empty;

    /// <summary>Port number to use. Defaults to 53.</summary>
    [Parameter(Mandatory = false)]
    public int Port { get; set; } = 53;

    /// <summary>Record name.</summary>
    [Parameter(Mandatory = true, Position = 2, ParameterSetName = "Record")]
    public string Name { get; set; } = string.Empty;

    /// <summary>Type of record to update. NXNAME is a denial bitmap signal and cannot be updated.</summary>
    [Parameter(Mandatory = true, Position = 3, ParameterSetName = "Record")]
    public DnsRecordType Type { get; set; }

    /// <summary>Record data used when adding a record.</summary>
    [Parameter(Position = 4, ParameterSetName = "Record")]
    public string Data { get; set; } = string.Empty;

    /// <summary>TTL for the new record. Zero is valid under RFC 2136; the default is 300 seconds.</summary>
    [Parameter(ParameterSetName = "Record")]
    [ValidateRange(0, int.MaxValue)]
    public int Ttl { get; set; } = 300;

    /// <summary>If specified, the record is removed instead of added.</summary>
    [Parameter(ParameterSetName = "Record")]
    public SwitchParameter Delete;

    /// <summary>If specified, only the exact value supplied through <see cref="Data"/> is removed.</summary>
    [Parameter(ParameterSetName = "Record")]
    public SwitchParameter DeleteValue;

    /// <summary>Optional typed TSIG key used to authenticate the update and its response.</summary>
    [Parameter]
    public TsigKey? TsigKey { get; set; }

    /// <summary>Signs the update with a Kerberos login (GSS-TSIG), as secure updates of Active Directory need. Server must be the host name of the DNS server, unless KerberosServerName is used.</summary>
    [Parameter]
    public SwitchParameter Kerberos { get; set; }

    /// <summary>Host name of the DNS server for Kerberos, when Server is an address or another name for it.</summary>
    [Parameter]
    public string? KerberosServerName { get; set; }

    /// <summary>Account for Kerberos. By default the current account is used.</summary>
    [Parameter]
    [Credential]
    public PSCredential? Credential { get; set; }

    /// <summary>Atomic update batch with optional server-side prerequisites.</summary>
    [Parameter(Mandatory = true, ParameterSetName = "Batch", ValueFromPipeline = true)]
    [ValidateNotNull]
    public DnsUpdateBatch? Batch { get; set; }

    /// <inheritdoc />
    protected override async Task ProcessRecordAsync() {
        if (Delete.IsPresent && DeleteValue.IsPresent) {
            throw new PSArgumentException("-Delete and -DeleteValue cannot be used together.");
        }
        if (TsigKey != null && Kerberos.IsPresent) {
            throw new PSArgumentException("-TsigKey and -Kerberos cannot be used together.");
        }
        if (!Kerberos.IsPresent && (Credential != null || !string.IsNullOrEmpty(KerberosServerName))) {
            throw new PSArgumentException("-Credential and -KerberosServerName require -Kerberos.");
        }
        if (DeleteValue.IsPresent && string.IsNullOrWhiteSpace(Data)) {
            throw new PSArgumentException("-DeleteValue requires -Data with the exact record value to remove.");
        }

        string zone = Batch?.Zone ?? Zone;
        string action = Batch != null ? $"Apply {Batch.Operations.Count} DNS UPDATE operations atomically"
            : Delete.IsPresent ? "Delete DNS record set"
            : DeleteValue.IsPresent ? $"Delete DNS record value {Data}"
            : $"Add DNS record {Data} with TTL {Ttl}";
        string targetDescription = Batch != null ? $"{zone} on {Server}:{Port}"
            : $"{Name} {Type} in zone {zone} on {Server}:{Port}";
        if (!ShouldProcess(targetDescription, action)) {
            return;
        }

        var target = new ResolverExecutionTarget {
            DisplayName = $"tcp@{Server}:{Port}",
            ExplicitEndpoint = new DnsResolverEndpoint {
                Transport = Transport.Tcp,
                Host = Server,
                Port = Port
            }
        };

        var options = new ResolverExecutionClientOptions {
            TsigKey = TsigKey,
            GssTsig = Kerberos.IsPresent
                ? new GssTsigOptions { ServerName = KerberosServerName, Credential = Credential?.GetNetworkCredential() }
                : null
        };

        DnsResponse result = Batch != null
            ? await ResolverUpdateWorkflow.UpdateBatchAsync(target, Batch, options, CancelToken).ConfigureAwait(false)
            : Delete.IsPresent
            ? await ResolverUpdateWorkflow.DeleteAsync(target, Zone, Name, Type, options, CancelToken).ConfigureAwait(false)
            : DeleteValue.IsPresent
                ? await ResolverUpdateWorkflow.DeleteValueAsync(target, Zone, Name, Type, Data, options, CancelToken).ConfigureAwait(false)
                : await ResolverUpdateWorkflow.UpdateAsync(target, Zone, Name, Type, Data, Ttl, options, CancelToken).ConfigureAwait(false);
        WriteObject(result);
    }
}

