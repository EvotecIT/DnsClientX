---
external help file: DnsClientX-help.xml
Module Name: DnsClientX
online version: https://github.com/EvotecIT/DnsClientX/blob/master/README.md
schema: 2.0.0
---
# Trace-Dns
## SYNOPSIS
Follows a name from the root DNS servers to its answer and shows every query.

Asks the root servers first and follows each referral, as a recursive resolver does without its cache.
Every query is returned with the server, its reply and the time it took, so a broken delegation or a silent name server is
easy to find. A lookup that fails still returns its queries. DNS over UDP port 53 to the internet must be allowed.

## SYNTAX
### __AllParameterSets
```powershell
Trace-Dns [-Name] <string[]> [[-Type] <DnsRecordType>] [-Server <ipaddress[]>] [-Port <int>] [-TimeOut <int>] [-ValidateDnsSec] [-SendFullName] [-FullResponse] [<CommonParameters>]
```

## DESCRIPTION
Follows a name from the root DNS servers to its answer and shows every query.

Asks the root servers first and follows each referral, as a recursive resolver does without its cache.
Every query is returned with the server, its reply and the time it took, so a broken delegation or a silent name server is
easy to find. A lookup that fails still returns its queries. DNS over UDP port 53 to the internet must be allowed.

## EXAMPLES

### EXAMPLE 1
```powershell
Trace-Dns -Name www.example.com
```

Show the way from the root to a name.

### EXAMPLE 2
```powershell
Trace-Dns -Name example.com -Type MX | Where-Object Outcome -in NoReply, Rejected | Select-Object Zone, Server, Status, Error
```

List the servers that gave no usable reply.

### EXAMPLE 3
```powershell
$trace = Trace-Dns -Name example.com -ValidateDnsSec -FullResponse
$trace.Response.DnsSecValidationStatus
$trace.Steps
```

Get the final response together with the queries.

## PARAMETERS

### -FullResponse
Return one object with the final response and all queries for each name.

```yaml
Type: SwitchParameter
Parameter Sets: __AllParameterSets
Aliases: None
Possible values:

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Name
Names to trace.

```yaml
Type: String[]
Parameter Sets: __AllParameterSets
Aliases: None
Possible values:

Required: True
Position: 0
Default value: None
Accept pipeline input: True (ByValue, ByPropertyName)
Accept wildcard characters: False
```

### -Port
Port of every server.

```yaml
Type: Int32
Parameter Sets: __AllParameterSets
Aliases: None
Possible values:

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -SendFullName
Ask every server for the full name. By default a server sees only the part it needs.

```yaml
Type: SwitchParameter
Parameter Sets: __AllParameterSets
Aliases: None
Possible values:

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Server
Servers to start from instead of the root servers, for example in an isolated network.

```yaml
Type: IPAddress[]
Parameter Sets: __AllParameterSets
Aliases: None
Possible values:

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -TimeOut
Timeout for each server, in milliseconds.

```yaml
Type: Int32
Parameter Sets: __AllParameterSets
Aliases: None
Possible values:

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Type
Record type to trace.

```yaml
Type: DnsRecordType
Parameter Sets: __AllParameterSets
Aliases: None
Possible values: Reserved, A, NS, MD, MF, CNAME, SOA, MB, MG, MR, NULL, WKS, PTR, HINFO, MINFO, MX, TXT, RP, AFSDB, X25, ISDN, RT, NSAP, NSAP_PTR, SIG, PX, AAAA, LOC, NXT, SRV, ATMA, NAPTR, KX, CERT, A6, DNAME, SINK, OPT, APL, DS, SSHFP, IPSECKEY, RRSIG, NSEC, DNSKEY, DHCID, NSEC3, NSEC3PARAM, TLSA, SMIMEA, HIP, NINFO, RKEY, TALINK, CDS, CDNSKEY, OPENPGPKEY, CSYNC, ZONEMD, SVCB, HTTPS, SPF, LP, NXNAME, TKEY, TSIG, IXFR, AXFR, MAILB, MAILA, ANY, URI, CAA, AVC, DOA, AMTRELAY, RESINFO, TA, DLV

Required: False
Position: 1
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -ValidateDnsSec
Also validate the answer with DNSSEC and return the queries for that.

```yaml
Type: SwitchParameter
Parameter Sets: __AllParameterSets
Aliases: None
Possible values:

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### CommonParameters
This cmdlet supports the common parameters: -Debug, -ErrorAction, -ErrorVariable, -InformationAction, -InformationVariable, -OutVariable, -OutBuffer, -PipelineVariable, -Verbose, -WarningAction, and -WarningVariable. For more information, see [about_CommonParameters](http://go.microsoft.com/fwlink/?LinkID=113216).

## INPUTS

- `System.String[]`

## OUTPUTS

- `DnsClientX.DnsRootTraceStep`
- `DnsClientX.DnsRootTrace`

## RELATED LINKS

- None
