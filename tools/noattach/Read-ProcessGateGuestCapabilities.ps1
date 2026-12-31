param([Parameter(Mandatory=$true)][string]$OutputPath)
$ErrorActionPreference = 'Stop'
# Query the actual guest CPU and OS without opening a driver or creating a target.
$processors = @(Get-CimInstance Win32_Processor | Select-Object Manufacturer,Name,VMMonitorModeExtensions,VirtualizationFirmwareEnabled,SecondLevelAddressTranslationExtensions)
$operatingSystem = Get-CimInstance Win32_OperatingSystem | Select-Object Caption,BuildNumber,OSArchitecture
$computer = Get-CimInstance Win32_ComputerSystem | Select-Object Manufacturer,Model,HypervisorPresent
# This HVM no-attach implementation requires Intel VMX and its MBEC controls.
$intel = $processors.Count -gt 0 -and @($processors | Where-Object Manufacturer -ne 'GenuineIntel').Count -eq 0
$record = [ordered]@{
    recordedAt = [DateTime]::UtcNow.ToString('o')
    processors = $processors
    operatingSystem = $operatingSystem
    computer = $computer
    intelVmxCandidate = $intel
    mbecAvailable = $null
    mbecProbe = 'not-probed: requires VMX driver capability query'
    disposition = $(if (!$intel) { 'NOT_EXERCISED_INTEL_VMX_UNAVAILABLE' } else { 'INTEL_CANDIDATE_REQUIRES_DRIVER_CAPABILITY_QUERY' })
    driverOpened = $false
    targetStarted = $false
    bootPolicyChanged = $false
    networkPolicyChanged = $false
}
# Export evidence before rollback; a capability refusal is not a behavioral pass.
$record | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
