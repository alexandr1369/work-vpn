// Work VPN OpenConnect 9.21 callback. This file reports parameters to the service.
// It performs no network operation and never runs a shell command.
var environment = WScript.CreateObject("WScript.Shell").Environment("Process");
var reason = environment("reason");
var path = environment("WORKVPN_TUNNEL_PLAN");
if (reason === "pre-init") WScript.Quit(0);
if (!path) WScript.Quit(1);

var files = WScript.CreateObject("Scripting.FileSystemObject");
if (reason === "attempt-reconnect" || reason === "reconnect" || reason === "disconnect") {
    files.CreateTextFile(path + ".lost", true, true).Close();
    WScript.Quit(0);
}
if (reason !== "connect" || files.FileExists(path)) WScript.Quit(1);

var pendingPath = path + ".part";
var pending = files.CreateTextFile(pendingPath, false, true);
pending.WriteLine(environment("TUNIDX"));
pending.WriteLine(environment("INTERNAL_IP4_ADDRESS"));
pending.WriteLine(environment("INTERNAL_IP4_DNS"));
pending.WriteLine(environment("INTERNAL_IP4_MTU"));
pending.Close();
files.MoveFile(pendingPath, path);
WScript.Quit(0);
