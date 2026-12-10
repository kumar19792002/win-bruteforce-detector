# Export Windows logon events (4624 success, 4625 failure) to a clean CSV
# that the detector can read.
#
# Run in an elevated PowerShell window on the Windows machine:
#   powershell -ExecutionPolicy Bypass -File .\export_logons.ps1 -Hours 24 -OutFile logons.csv

param(
    [int]$Hours = 24,
    [string]$OutFile = "logons.csv"
)

$start = (Get-Date).AddHours(-$Hours)

Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624, 4625; StartTime = $start } -ErrorAction SilentlyContinue |
    ForEach-Object {
        $xml  = [xml]$_.ToXml()
        $data = @{}
        foreach ($d in $xml.Event.EventData.Data) { $data[$d.Name] = $d.'#text' }
        [PSCustomObject]@{
            TimeCreated     = $_.TimeCreated.ToString("yyyy-MM-ddTHH:mm:ss")
            EventId         = $_.Id
            TargetUserName  = $data['TargetUserName']
            IpAddress       = $data['IpAddress']
            LogonType       = $data['LogonType']
            WorkstationName = $data['WorkstationName']
            SubStatus       = $data['SubStatus']
        }
    } |
    Where-Object { $_.TargetUserName -notmatch '\$$' -and $_.TargetUserName -ne 'SYSTEM' } |
    Export-Csv -Path $OutFile -NoTypeInformation -Encoding UTF8

Write-Host "Saved $OutFile"
