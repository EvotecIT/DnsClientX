Import-Module "$PSScriptRoot/../DnsClientX.psd1" -Force

BeforeAll {
    if (-not ('DnsWorkflowServer' -as [type])) {
        Add-Type -Path "$PSScriptRoot/Fixtures/DnsWorkflowServer.cs"
    }
}

Describe 'Resolve-Dns cmdlet' {
    It 'Throws when AllServers is used without Server' {
        { Resolve-Dns -Name 'example.com' -AllServers -ErrorAction Stop } | Should -Throw -ExceptionType System.InvalidOperationException
    }

    It 'Removes duplicate servers before processing' {
        $peer = [DnsWorkflowServer]::new()
        try {
            $result = @(Resolve-Dns -Name 'example.com' -Server @('127.0.0.1', '127.0.0.1') -Port $peer.Port -AllServers -FullResponse -RetryCount 1 -ErrorAction Stop)
            $result.Count | Should -Be 1
            $result[0].GetType().FullName | Should -Be 'DnsClientX.DnsResponse'
            $result[0].Status | Should -Be ([DnsClientX.DnsResponseCode]::NoError)
            $result[0].Answers[0].Data | Should -Be '192.0.2.10'
            $peer.Queries.Count | Should -Be 1
            $peer.Queries[0] | Should -Be 'example.com'
        } finally { $peer.Dispose() }
    }

    It 'Warns when DNSSEC validation fails and still returns the records' {
        $anchor = [DnsClientX.DnsSecZoneTrustAnchor]::new('example.com',
            [DnsClientX.DnsSecTrustAnchor]::new(1, [DnsClientX.DnsKeyAlgorithm]::RSASHA256, 2, ('0' * 64)))
        $peer = [DnsWorkflowServer]::new()
        try {
            $options = @{ Name = 'example.com'; Server = '127.0.0.1'; Port = $peer.Port; RetryCount = 1; FullResponse = $true; WarningAction = 'SilentlyContinue' }
            $result = Resolve-Dns @options -ValidateDnsSec -DnsSecTrustAnchors $anchor -WarningVariable failed
            $result.DnsSecValidationStatus | Should -Be ([DnsClientX.DnsSecValidationStatus]::Bogus)
            $result.Answers[0].Data | Should -Be '192.0.2.10'
            @($failed).Count | Should -Be 1
            "$failed" | Should -Match 'DNSSEC bogus'

            $null = Resolve-Dns @options -WarningVariable ordinary
            @($ordinary).Count | Should -Be 0
        } finally { $peer.Dispose() }
    }
}
