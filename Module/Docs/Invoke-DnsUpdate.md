---
external help file: DnsClientX-help.xml
Module Name: DnsClientX
online version: https://github.com/EvotecIT/DnsClientX/blob/master/README.md
schema: 2.0.0
---
# Invoke-DnsUpdate
## SYNOPSIS
Sends DNS UPDATE messages to a server.

Adds or removes records in a zone using RFC 2136 over TCP.

Use WhatIf to preview an update without contacting the server, or Confirm to approve each change.

## SYNTAX
### Record (Default)
```powershell
Invoke-DnsUpdate [-Zone] <string> [-Server] <string> [-Name] <string> [-Type] <DnsRecordType> [[-Data] <string>] [-Port <int>] [-Ttl <int>] [-TsigKey <TsigKey>] [-Kerberos] [-KerberosServerName <string>] [-Credential <pscredential>] [-Delete] [-DeleteValue] [-WhatIf] [-Confirm] [<CommonParameters>]
```

### Batch
```powershell
Invoke-DnsUpdate [-Server] <string> -Batch <DnsUpdateBatch> [-Port <int>] [-TsigKey <TsigKey>] [-Kerberos] [-KerberosServerName <string>] [-Credential <pscredential>] [-WhatIf] [-Confirm] [<CommonParameters>]
```

## DESCRIPTION
Sends DNS UPDATE messages to a server.

Adds or removes records in a zone using RFC 2136 over TCP.

Use WhatIf to preview an update without contacting the server, or Confirm to approve each change.

## EXAMPLES

### EXAMPLE 1
```powershell
Invoke-DnsUpdate -Zone example.com -Server 127.0.0.1 -Name www.example.com -Type A -Data 1.2.3.4 -Ttl 300
```

Add an A record

### EXAMPLE 2
```powershell
Invoke-DnsUpdate -Zone example.com -Server 127.0.0.1 -Name www.example.com -Type A -Delete
```

Delete an existing record

### EXAMPLE 3
```powershell
Invoke-DnsUpdate -Zone example.com -Server 127.0.0.1 -Name www.example.com -Type A -Data 192.0.2.10 -DeleteValue
```

Delete one value while preserving the rest of the RRset

### EXAMPLE 4
```powershell
Invoke-DnsUpdate -Zone example.com -Server dc01.example.com -Name www.example.com -Type A -Data 192.0.2.10 -Kerberos
```

Update a zone of Active Directory that only allows secure updates

## PARAMETERS

### -Batch
Atomic update batch with optional server-side prerequisites.

```yaml
Type: DnsUpdateBatch
Parameter Sets: Batch
Aliases: None
Possible values:

Required: True
Position: named
Default value: None
Accept pipeline input: True (ByValue)
Accept wildcard characters: False
```

### -Credential
Account for Kerberos. By default the current account is used.

```yaml
Type: PSCredential
Parameter Sets: Record, Batch
Aliases: None
Possible values:

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Data
Record data used when adding a record.

```yaml
Type: String
Parameter Sets: Record
Aliases: None
Possible values:

Required: False
Position: 4
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Delete
If specified, the record is removed instead of added.

```yaml
Type: SwitchParameter
Parameter Sets: Record
Aliases: None
Possible values:

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -DeleteValue
If specified, only the exact value supplied through Data is removed.

```yaml
Type: SwitchParameter
Parameter Sets: Record
Aliases: None
Possible values:

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Kerberos
Signs the update with a Kerberos login (GSS-TSIG), as secure updates of Active Directory need. Server must be the host name of the DNS server, unless KerberosServerName is used.

```yaml
Type: SwitchParameter
Parameter Sets: Record, Batch
Aliases: None
Possible values:

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -KerberosServerName
Host name of the DNS server for Kerberos, when Server is an address or another name for it.

```yaml
Type: String
Parameter Sets: Record, Batch
Aliases: None
Possible values:

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Name
Record name.

```yaml
Type: String
Parameter Sets: Record
Aliases: None
Possible values:

Required: True
Position: 2
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Port
Port number to use. Defaults to 53.

```yaml
Type: Int32
Parameter Sets: Record, Batch
Aliases: None
Possible values:

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Server
DNS server to send the update to.

```yaml
Type: String
Parameter Sets: Record, Batch
Aliases: ServerName
Possible values:

Required: True
Position: 1
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -TsigKey
Optional typed TSIG key used to authenticate the update and its response.

```yaml
Type: TsigKey
Parameter Sets: Record, Batch
Aliases: None
Possible values:

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Ttl
TTL for the new record. Zero is valid under RFC 2136; the default is 300 seconds.

```yaml
Type: Int32
Parameter Sets: Record
Aliases: None
Possible values:

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Type
Type of record to update. NXNAME is a denial bitmap signal and cannot be updated.

```yaml
Type: DnsRecordType
Parameter Sets: Record
Aliases: None
Possible values: Reserved, A, NS, MD, MF, CNAME, SOA, MB, MG, MR, NULL, WKS, PTR, HINFO, MINFO, MX, TXT, RP, AFSDB, X25, ISDN, RT, NSAP, NSAP_PTR, SIG, PX, AAAA, LOC, NXT, SRV, ATMA, NAPTR, KX, CERT, A6, DNAME, SINK, OPT, APL, DS, SSHFP, IPSECKEY, RRSIG, NSEC, DNSKEY, DHCID, NSEC3, NSEC3PARAM, TLSA, SMIMEA, HIP, NINFO, RKEY, TALINK, CDS, CDNSKEY, OPENPGPKEY, CSYNC, ZONEMD, SVCB, HTTPS, SPF, LP, NXNAME, TKEY, TSIG, IXFR, AXFR, MAILB, MAILA, ANY, URI, CAA, AVC, DOA, AMTRELAY, RESINFO, TA, DLV

Required: True
Position: 3
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Zone
Zone to update.

```yaml
Type: String
Parameter Sets: Record
Aliases: None
Possible values:

Required: True
Position: 0
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### CommonParameters
This cmdlet supports the common parameters: -Debug, -ErrorAction, -ErrorVariable, -InformationAction, -InformationVariable, -OutVariable, -OutBuffer, -PipelineVariable, -Verbose, -WarningAction, and -WarningVariable. For more information, see [about_CommonParameters](http://go.microsoft.com/fwlink/?LinkID=113216).

## INPUTS

- `DnsClientX.DnsUpdateBatch`

## OUTPUTS

- `None`

## RELATED LINKS

- None
