using System;
using System.Collections.Generic;

namespace DnsClientX;

/// <summary>Why a server was asked while a name was traced from the root.</summary>
public enum DnsRootTracePurpose {
    /// <summary>The traced name, or a name that it is an alias of.</summary>
    Query,
    /// <summary>The address of a name server that a referral named without one.</summary>
    NameServerAddress,
    /// <summary>Keys and other records that DNSSEC validation needs.</summary>
    DnsSec
}

/// <summary>What the reply of one server led to.</summary>
public enum DnsRootTraceOutcome {
    /// <summary>No usable reply arrived. <see cref="DnsRootTraceStep.Error"/> has the reason.</summary>
    NoReply,
    /// <summary>The reply can't be used, for example because the server refused or is not responsible for the zone.</summary>
    Rejected,
    /// <summary>The server is responsible for the name and returned the records.</summary>
    Answer,
    /// <summary>The name exists without records of this type.</summary>
    NoRecords,
    /// <summary>The name does not exist.</summary>
    NameDoesNotExist,
    /// <summary>The name is an alias, whose target is looked up next, from the closest zone already found.</summary>
    Alias,
    /// <summary>Other servers are responsible for a zone closer to the name.</summary>
    Referral,
    /// <summary>With query name minimization, the shortened name is not a zone of its own. The same servers get one more label.</summary>
    SameZone
}

/// <summary>One query of a trace, with the reply as the server sent it.</summary>
public sealed class DnsRootTraceStep {
    internal DnsRootTraceStep(DnsRootTracePurpose purpose, int depth, string zone, string server, string target, string name, DnsRecordType type) {
        Purpose = purpose;
        Depth = depth;
        Zone = zone;
        Server = server;
        Target = target;
        Name = name;
        Type = type;
    }

    /// <summary>Gets why the server was asked.</summary>
    public DnsRootTracePurpose Purpose { get; }

    /// <summary>Gets how deeply this lookup is nested. Zero is the traced name, one the address of a server for it.</summary>
    public int Depth { get; }

    /// <summary>Gets the zone that the server was asked for. The root is a dot.</summary>
    public string Zone { get; }

    /// <summary>Gets the address of the server.</summary>
    public string Server { get; }

    /// <summary>Gets the full name that is being resolved.</summary>
    public string Target { get; }

    /// <summary>Gets the name in the query, which is shorter than <see cref="Target"/> with query name minimization.</summary>
    public string Name { get; }

    /// <summary>Gets the record type in the query.</summary>
    public DnsRecordType Type { get; }

    /// <summary>Gets what the reply led to.</summary>
    public DnsRootTraceOutcome Outcome { get; internal set; } = DnsRootTraceOutcome.NoReply;

    /// <summary>Gets the time until the reply arrived or the query failed, including a retry over TCP.</summary>
    public TimeSpan Duration { get; internal set; }

    /// <summary>Gets the response code, or <c>null</c> without a reply.</summary>
    public DnsResponseCode? Status { get; internal set; }

    /// <summary>Gets whether the server is responsible for the name.</summary>
    public bool IsAuthoritative { get; internal set; }

    /// <summary>Gets the answer records.</summary>
    public IReadOnlyList<DnsAnswer> Answers { get; internal set; } = Array.Empty<DnsAnswer>();

    /// <summary>Gets the authority records, such as the name servers of a referral.</summary>
    public IReadOnlyList<DnsAnswer> Authorities { get; internal set; } = Array.Empty<DnsAnswer>();

    /// <summary>Gets the additional records, such as the addresses of those name servers.</summary>
    public IReadOnlyList<DnsAnswer> Additional { get; internal set; } = Array.Empty<DnsAnswer>();

    /// <summary>Gets the name that an alias leads to.</summary>
    public string? AliasTarget { get; internal set; }

    /// <summary>Gets the zone of a referral.</summary>
    public string? ReferralZone { get; internal set; }

    /// <summary>Gets the names of the servers in a referral.</summary>
    public IReadOnlyList<string> NameServers { get; internal set; } = Array.Empty<string>();

    /// <summary>Gets the addresses found for the servers in a referral, which are asked next.</summary>
    public IReadOnlyList<string> NextServers { get; internal set; } = Array.Empty<string>();

    /// <summary>Gets why there is no usable reply.</summary>
    public string? Error { get; internal set; }

    /// <inheritdoc/>
    public override string ToString() =>
        FormattableString.Invariant($"{Zone} {Server} {Name} {Type}: {Outcome} ({Duration.TotalMilliseconds:0} ms)");
}

/// <summary>A lookup from the root servers to the answer, with every query on the way.</summary>
public sealed class DnsRootTrace {
    internal DnsRootTrace(string name, DnsRecordType type, DnsResponse response, IReadOnlyList<DnsRootTraceStep> steps, TimeSpan duration) {
        Name = name;
        Type = type;
        Response = response;
        Steps = steps;
        Duration = duration;
    }

    /// <summary>Gets the traced name.</summary>
    public string Name { get; }

    /// <summary>Gets the traced record type.</summary>
    public DnsRecordType Type { get; }

    /// <summary>Gets the result, the same as <see cref="ClientX.ResolveFromRoot(string, DnsRecordType, IEnumerable{string}, int, int, System.Threading.CancellationToken)"/> returns.</summary>
    public DnsResponse Response { get; }

    /// <summary>Gets the queries in the order they were sent.</summary>
    public IReadOnlyList<DnsRootTraceStep> Steps { get; }

    /// <summary>Gets the time of the whole trace.</summary>
    public TimeSpan Duration { get; }
}
