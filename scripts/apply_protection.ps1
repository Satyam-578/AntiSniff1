
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet(
        "enable_firewall_profiles",
        "set_default_inbound_block",
        "enable_firewall_logging",
        "enable_firewall_service",
        "block_outbound_ftp",
        "block_outbound_telnet"
    )]
    [string]$Action
)

$ErrorActionPreference = "Stop"

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)

    return $principal.IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator
    )
}

function Add-OutboundBlockRule {
    param(
        [Parameter(Mandatory = $true)]
        [string]$RuleName,

        [Parameter(Mandatory = $true)]
        [int]$RemotePort,

        [Parameter(Mandatory = $true)]
        [string]$Description
    )

    $existingRule = Get-NetFirewallRule `
        -DisplayName $RuleName `
        -ErrorAction SilentlyContinue

    if ($existingRule) {
        # Do not silently trust an existing rule with the same name.
        $portFilter = $existingRule | Get-NetFirewallPortFilter

        $validRule = (
            $existingRule.Direction -contains "Outbound" -and
            $existingRule.Action -contains "Block" -and
            $portFilter.Protocol -contains "TCP" -and
            $portFilter.RemotePort -contains "$RemotePort"
        )

        if (-not $validRule) {
            throw "An existing firewall rule named '$RuleName' has unexpected settings. Manual review is required."
        }

        $existingRule | Enable-NetFirewallRule
        Write-Output "Existing protection rule enabled: $RuleName"
        return
    }

    New-NetFirewallRule `
        -DisplayName $RuleName `
        -Description $Description `
        -Direction Outbound `
        -Action Block `
        -Protocol TCP `
        -RemotePort $RemotePort `
        -Profile Any `
        -Enabled True `
        -ErrorAction Stop | Out-Null

    Write-Output "Created outbound blocking rule: $RuleName"
}

try {
    if (-not (Test-Administrator)) {
        throw "Administrator privileges are required."
    }

    switch ($Action) {

        "enable_firewall_profiles" {
            Set-NetFirewallProfile `
                -Profile Domain,Private,Public `
                -Enabled True

            Write-Output "All firewall profiles enabled."
        }

        "set_default_inbound_block" {
            Set-NetFirewallProfile `
                -Profile Domain,Private,Public `
                -DefaultInboundAction Block

            Write-Output "Default inbound action set to Block."
        }

        "enable_firewall_logging" {
            Set-NetFirewallProfile `
                -Profile Domain,Private,Public `
                -LogAllowed True `
                -LogBlocked True

            Write-Output "Allowed traffic logging enabled."
            Write-Output "Blocked traffic logging enabled."
        }

        "enable_firewall_service" {
            Set-Service -Name MpsSvc -StartupType Automatic
            Start-Service -Name MpsSvc

            Write-Output "Windows Firewall service started."
        }

        "block_outbound_ftp" {
            Add-OutboundBlockRule `
                -RuleName "AntiSniff - Block Outbound FTP" `
                -RemotePort 21 `
                -Description "Blocks outbound unencrypted FTP connections for AntiSniff protection."

            Write-Output "Outbound FTP blocking configured."
        }

        "block_outbound_telnet" {
            Add-OutboundBlockRule `
                -RuleName "AntiSniff - Block Outbound Telnet" `
                -RemotePort 23 `
                -Description "Blocks outbound unencrypted Telnet connections for AntiSniff protection."

            Write-Output "Outbound Telnet blocking configured."
        }
    }

    Write-Output "SUCCESS: $Action"
    exit 0
}
catch {
    [Console]::Error.WriteLine("FAILED: $($_.Exception.Message)")
    exit 1
}
