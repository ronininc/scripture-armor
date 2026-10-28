using System.Diagnostics;
class R { void Go(string a) {
  Process.Start("powershell.exe", "-enc " + a);
  var o = new BinaryFormatter().Deserialize(stream);
}}
