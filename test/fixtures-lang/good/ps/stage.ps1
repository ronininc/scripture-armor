Get-ChildItem -Path . -Filter *.log | Remove-Item -WhatIf
Write-Output 'done'
