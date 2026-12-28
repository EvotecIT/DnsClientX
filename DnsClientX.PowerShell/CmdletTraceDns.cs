using System.Linq;
using System.Management.Automation;
using System.Net;
using System.Threading.Tasks;

namespace DnsClientX.PowerShell;

/// <summary>
/// <para type="synopsis">Follows a name from the root DNS servers to its answer and shows every query.</para>
/// <para type="description">Asks the root servers first and follows each referral, as a recursive resolver does without its cache.
/// Every query is returned with the server, its reply and the time it took, so a broken delegation or a silent name server is
/// easy to find. A lookup that fails still returns its queries. DNS over UDP port 53 to the internet must be allowed.</para>
/// </summary>
/// <example>
/// <para>Show the way from the root to a name.</para>
/// <code>Trace-Dns -Name www.example.com</code>
/// </example>
/// <example>
/// <para>List the servers that gave no usable reply.</para>
/// <code>Trace-Dns -Name example.com -Type MX | Where-Object Outcome -in NoReply, Rejected | Select-Object Zone, Server, Status, Error</code>
/// </example>
/// <example>
/// <para>Get the final response together with the queries.</para>
/// <code>$trace = Trace-Dns -Name example.com -ValidateDnsSec -FullResponse
/// $trace.Response.DnsSecValidationStatus
/// $trace.Steps</code>
/// </example>
[Cmdlet(VerbsDiagnostic.Trace, "Dns")]
[OutputType(typeof(DnsRootTraceStep), typeof(DnsRootTrace))]
public sealed class CmdletTraceDns : AsyncPSCmdlet {
    /// <summary><para type="description">Names to trace.</para></summary>
    [Parameter(Mandatory = true, Position = 0, ValueFromPipeline = true, ValueFromPipelineByPropertyName = true)]
    [ValidateNotNullOrEmpty]
    public string[] Name { get; set; } = [];

    /// <summary><para type="description">Record type to trace.</para></summary>
    [Parameter(Position = 1)]
    public DnsRecordType Type { get; set; } = DnsRecordType.A;

    /// <summary><para type="description">Servers to start from instead of the root servers, for example in an isolated network.</para></summary>
    [Parameter]
    [ValidateNotNullOrEmpty]
    public IPAddress[]? Server { get; set; }

    /// <summary><para type="description">Port of every server.</para></summary>
    [Parameter]
    [ValidateRange(1, 65535)]
    public int Port { get; set; } = 53;

    /// <summary><para type="description">Timeout for each server, in milliseconds.</para></summary>
    [Parameter]
    [ValidateRange(1, int.MaxValue)]
    public int TimeOut { get; set; } = Configuration.DefaultTimeout;

    /// <summary><para type="description">Also validate the answer with DNSSEC and return the queries for that.</para></summary>
    [Parameter]
    public SwitchParameter ValidateDnsSec { get; set; }

    /// <summary><para type="description">Ask every server for the full name. By default a server sees only the part it needs.</para></summary>
    [Parameter]
    public SwitchParameter SendFullName { get; set; }

    /// <summary><para type="description">Return one object with the final response and all queries for each name.</para></summary>
    [Parameter]
    public SwitchParameter FullResponse { get; set; }

    /// <inheritdoc/>
    protected override async Task ProcessRecordAsync() {
        using var client = new ClientX(DnsEndpoint.RootServer, timeOutMilliseconds: TimeOut);
        client.EndpointConfiguration.EnableQNameMinimization = !SendFullName.IsPresent;
        foreach (string name in Name) {
            DnsRootTrace trace = await client.TraceFromRootAsync(name, Type, Server?.Select(address => address.ToString()),
                port: Port, validateDnsSec: ValidateDnsSec.IsPresent, cancellationToken: CancelToken).ConfigureAwait(false);
            if (FullResponse.IsPresent) {
                WriteObject(trace);
            } else {
                WriteObject(trace.Steps, true);
            }
        }
    }
}
