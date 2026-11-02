// Windows-only, fixed-deployment SCM broker. No installer, elevation, password,
// firewall rule, network listener or same-user approval fallback lives here.
// Native Windows security/integration verification is a release prerequisite.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using Microsoft.Win32.SafeHandles;
using TimeoutException = System.TimeoutException;

namespace ScriptureArmor.WindowsApprover
{
    internal static class Contract
    {
        internal const string ServiceName = "ScriptureArmorApprover";
        internal const string AccountName = @"NT SERVICE\ScriptureArmorApprover";
        internal const int FrameLimit = 4096;
        internal const int EnvelopeLimit = 8192;
        internal const int OperationMs = 5000;
        internal const int ClientMs = 20000;
        internal const int StartupMs = 45000;
        internal const uint ClientRights = 0x00120183; // data/attributes, READ_CONTROL, SYNCHRONIZE; never bit 4
        internal static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);
        internal static string CodeDirectory { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), ServiceName); } }
        internal static string StateDirectory { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), ServiceName, "State"); } }
        internal static string BrokerPath { get { return Path.Combine(CodeDirectory, ServiceName + ".exe"); } }
        internal static string PipePath(string owner, bool bootstrap) { return @"\\.\pipe\ScriptureArmorApprover" + (bootstrap ? "-enroll" : "") + "-v1-" + owner; }
        internal static string Quote(string value)
        {
            // Every caller supplies a fixed absolute file/directory path, not
            // arbitrary shell input. Reject quotes and trailing separators so
            // command-line parsing cannot alter an argument boundary.
            if (value.IndexOf('"') >= 0 || value.EndsWith("\\", StringComparison.Ordinal)) throw new InvalidDataException("Unsupported fixed path.");
            return "\"" + value + "\"";
        }
        internal static JavaScriptSerializer Json() { return new JavaScriptSerializer { MaxJsonLength = EnvelopeLimit, RecursionLimit = 32 }; }
        internal static Dictionary<string, object> Object(string json)
        {
            var obj = Json().DeserializeObject(json) as Dictionary<string, object>;
            if (obj == null) throw new InvalidDataException("Expected JSON object.");
            return obj;
        }
        internal static string String(Dictionary<string, object> obj, string key)
        {
            object value;
            return obj.TryGetValue(key, out value) ? value as string : null;
        }
        internal static string Serialize(object obj) { return Json().Serialize(obj); }
        internal static bool IsHex(string value, int length) { return value != null && value.Length == length && value.All(c => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')); }
        internal static string NormalizeSid(string value)
        {
            if (System.String.IsNullOrWhiteSpace(value) || value.Length > 184) throw new InvalidDataException("Invalid owner SID.");
            return new SecurityIdentifier(value).Value;
        }
    }

    // BEGIN PURE STARTUP DIAGNOSTICS: no paths, messages, data or OS calls.
    internal enum StartupStage
    {
        StartContract = 1, Configuration = 2, ServiceIdentity = 3,
        StateAcl = 4, ProcessDacl = 5, OwnerPipe = 6, AdminPipe = 7,
        WorkerLaunch = 8, WorkerHandshake = 9, ListenerLaunch = 10
    }

    internal static class StartupFailure
    {
        // Bit 29 marks an application-defined Win32 error. Stage occupies
        // bits 24..27, category bits 20..23, native Win32 error bits 0..15.
        // Bits 16..19, 28, 30 and 31 remain zero. Never truncate an arbitrary
        // HRESULT into a plausible native error or export exception text.
        internal static int Encode(StartupStage stage, Exception exception)
        {
            for (int i = 0; i < 8 && exception != null && exception.InnerException != null &&
                (exception is TypeInitializationException || exception is System.Reflection.TargetInvocationException); i++)
                exception = exception.InnerException;

            int category;
            if (exception is UnauthorizedAccessException) category = 1;
            else if (exception is InvalidDataException) category = 4;
            else if (exception is IOException) category = 2;
            else if (exception is Win32Exception) category = 3;
            else if (exception is TimeoutException) category = 5;
            else if (exception is OperationCanceledException) category = 6;
            else if (exception is ArgumentException) category = 7;
            else if (exception is InvalidOperationException) category = 8;
            else if (exception is IdentityNotMappedException) category = 9;
            else if (exception is System.Security.SecurityException) category = 10;
            else category = 11;

            int native = 0;
            var win32 = exception as Win32Exception;
            if (win32 != null) native = win32.NativeErrorCode;
            else if (exception != null && (unchecked((uint)exception.HResult) & 0xffff0000U) == 0x80070000U)
                native = exception.HResult & 0xffff;
            if (native < 0 || native > 0xffff) native = 0;
            int number = (int)stage;
            if (number < 1 || number > 10) number = 0;
            return 0x20000000 | (number << 24) | (category << 20) | native;
        }
    }
    // END PURE STARTUP DIAGNOSTICS.

    internal sealed class Configuration
    {
        internal string OwnerSid;
        internal string ServiceSid;
        internal static Configuration Load()
        {
            Security.ValidateDeployment();
            string file = Path.Combine(Contract.CodeDirectory, "config.json");
            if (new FileInfo(file).Length > Contract.EnvelopeLimit) throw new InvalidDataException("Configuration too large.");
            var obj = Contract.Object(File.ReadAllText(file, Contract.Utf8));
            if (obj.Count != 3 || !obj.ContainsKey("schema") || Convert.ToInt32(obj["schema"]) != 1 ||
                !obj.ContainsKey("vaultOwnerSid") || !obj.ContainsKey("stateDirectory")) throw new InvalidDataException("Invalid deployment configuration.");
            var result = new Configuration {
                OwnerSid = Contract.NormalizeSid(Contract.String(obj, "vaultOwnerSid")),
                ServiceSid = ((SecurityIdentifier)new NTAccount(Contract.AccountName).Translate(typeof(SecurityIdentifier))).Value
            };
            if (result.OwnerSid == result.ServiceSid || result.OwnerSid == "S-1-5-18" || result.OwnerSid == "S-1-5-32-544") throw new InvalidDataException("A distinct ordinary vault owner is required.");
            if (!String.Equals(Path.GetFullPath(Contract.String(obj, "stateDirectory")), Contract.StateDirectory, StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("State path does not match the fixed deployment.");
            return result;
        }
    }

    internal static class Security
    {
        internal static readonly HashSet<string> Administrators = TrustedAdministrators();
        private static HashSet<string> TrustedAdministrators()
        {
            var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "S-1-5-18", "S-1-5-32-544" };
            try { result.Add(((SecurityIdentifier)new NTAccount(@"NT SERVICE\TrustedInstaller").Translate(typeof(SecurityIdentifier))).Value); } catch (IdentityNotMappedException) { }
            return result;
        }
        internal static bool IsElevatedAdmin()
        {
            using (var id = WindowsIdentity.GetCurrent()) return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }
        internal static string CurrentSid() { using (var id = WindowsIdentity.GetCurrent()) return id.User.Value; }
        private static RawSecurityDescriptor Descriptor(string path)
        {
            FileAttributes attrs = File.GetAttributes(path);
            if ((attrs & FileAttributes.ReparsePoint) != 0) throw new UnauthorizedAccessException("Reparse points are not accepted.");
            FileSystemSecurity acl = (attrs & FileAttributes.Directory) != 0
                ? (FileSystemSecurity)Directory.GetAccessControl(path, AccessControlSections.Owner | AccessControlSections.Access)
                : File.GetAccessControl(path, AccessControlSections.Owner | AccessControlSections.Access);
            return new RawSecurityDescriptor(acl.GetSecurityDescriptorBinaryForm(), 0);
        }
        private static IEnumerable<CommonAce> Rules(RawSecurityDescriptor sd)
        {
            if (sd.DiscretionaryAcl == null) throw new UnauthorizedAccessException("A non-null DACL is required.");
            foreach (GenericAce raw in sd.DiscretionaryAcl)
            {
                var ace = raw as CommonAce;
                if (ace == null || ace.IsCallback || (ace.AceQualifier != AceQualifier.AccessAllowed && ace.AceQualifier != AceQualifier.AccessDenied)) throw new UnauthorizedAccessException("Unsupported access rule.");
                yield return ace;
            }
        }
        internal static void ProtectedPath(string path, bool ancestor)
        {
            var sd = Descriptor(path);
            if (sd.Owner == null || !Administrators.Contains(sd.Owner.Value)) throw new UnauthorizedAccessException("Protected path requires administrator/System ownership.");
            // Ancestors may permit adding unrelated children, but not replacing
            // this child or changing its owner/DACL. Deployment contents may not
            // grant untrusted writes, even inheritance-only writes for children.
            int unsafeMask = ancestor ? 0x500D0040 : 0x500D0156;
            foreach (var ace in Rules(sd))
            {
                if (ancestor && (ace.AceFlags & AceFlags.InheritOnly) != 0) continue;
                if (ace.AceQualifier == AceQualifier.AccessAllowed && !Administrators.Contains(ace.SecurityIdentifier.Value) && (ace.AccessMask & unsafeMask) != 0) throw new UnauthorizedAccessException("Untrusted principal can alter a protected path.");
            }
        }
        internal static void Ancestors(string path)
        {
            var current = Directory.GetParent(path);
            while (current != null) { ProtectedPath(current.FullName, true); current = current.Parent; }
        }
        internal static void ValidateDeployment()
        {
            if (Environment.OSVersion.Platform != PlatformID.Win32NT) throw new PlatformNotSupportedException();
            string actual = Path.GetFullPath(typeof(Program).Assembly.Location);
            if (!String.Equals(actual, Contract.BrokerPath, StringComparison.OrdinalIgnoreCase)) throw new UnauthorizedAccessException("Broker must run from the fixed protected deployment.");
            ProtectedPath(Contract.CodeDirectory, false);
            Ancestors(Contract.CodeDirectory);
            var files = Directory.EnumerateFileSystemEntries(Contract.CodeDirectory, "*", SearchOption.TopDirectoryOnly).ToArray();
            if (files.Length > 64) throw new InvalidDataException("Unexpected deployment contents.");
            foreach (string file in files)
            {
                if ((File.GetAttributes(file) & FileAttributes.Directory) != 0) throw new UnauthorizedAccessException("Nested runtime directories are not supported.");
                ProtectedPath(file, false);
            }
            foreach (string required in new[] { "ScriptureArmorApprover.exe", "node.exe", "approverd.mjs", "windows-approver-worker.mjs", "config.json" })
            {
                string p = Path.Combine(Contract.CodeDirectory, required);
                if (!File.Exists(p)) throw new FileNotFoundException("A required protected runtime file is missing.");
                ProtectedPath(p, false);
            }
        }
        internal static void ValidateState(Configuration config)
        {
            // State ancestors are administrator-provisioned, never user-owned.
            Ancestors(Contract.StateDirectory);
            var root = Descriptor(Contract.StateDirectory);
            if (root.Owner == null || root.Owner.Value != config.ServiceSid || (root.ControlFlags & ControlFlags.DiscretionaryAclProtected) == 0) throw new UnauthorizedAccessException("State requires protected service-owned ACLs.");
            CheckStateRules(root, config);
            var entries = Directory.EnumerateFileSystemEntries(Contract.StateDirectory).ToArray();
            if (entries.Length > 128) throw new InvalidDataException("Unexpected state directory contents.");
            foreach (var entry in entries)
            {
                if ((File.GetAttributes(entry) & FileAttributes.Directory) != 0) throw new UnauthorizedAccessException("Nested state directories are unsupported.");
                var sd = Descriptor(entry);
                if (sd.Owner == null || (sd.Owner.Value != config.ServiceSid && !Administrators.Contains(sd.Owner.Value))) throw new UnauthorizedAccessException("State has an untrusted owner.");
                CheckStateRules(sd, config);
            }
        }
        private static void CheckStateRules(RawSecurityDescriptor sd, Configuration config)
        {
            bool serviceAccess = false;
            foreach (var ace in Rules(sd))
            {
                if (ace.AceQualifier == AceQualifier.AccessDenied && ace.SecurityIdentifier.Value == config.ServiceSid) throw new UnauthorizedAccessException("Service state contains an ambiguous deny rule.");
                if (ace.AceQualifier != AceQualifier.AccessAllowed) continue;
                if (ace.SecurityIdentifier.Value != config.ServiceSid && !Administrators.Contains(ace.SecurityIdentifier.Value)) throw new UnauthorizedAccessException("State grants an unrelated principal access.");
                if (ace.SecurityIdentifier.Value == config.ServiceSid && (ace.AccessMask & 0x1F01FF) == 0x1F01FF) serviceAccess = true;
            }
            if (!serviceAccess) throw new UnauthorizedAccessException("Service requires full control of its private state.");
        }
        internal static void ServiceDacl(byte[] bytes)
        {
            var sd = new RawSecurityDescriptor(bytes, 0);
            if (sd.Owner == null || !Administrators.Contains(sd.Owner.Value)) throw new UnauthorizedAccessException("Service object has an untrusted owner.");
            foreach (var ace in Rules(sd))
                if (ace.AceQualifier == AceQualifier.AccessAllowed && !Administrators.Contains(ace.SecurityIdentifier.Value) && (ace.AccessMask & 0x700D01F2) != 0) throw new UnauthorizedAccessException("Service configuration/control is writable by an untrusted principal.");
        }
        internal static void PipeDacl(IntPtr handle, Configuration config, bool bootstrap)
        {
            var sd = new RawSecurityDescriptor(Native.GetDacl(handle, 1), 0);
            if (sd.Owner == null || (sd.Owner.Value != config.ServiceSid && !Administrators.Contains(sd.Owner.Value))) throw new UnauthorizedAccessException("Pipe object has an untrusted owner.");
            int ownerRights = 0;
            foreach (var ace in Rules(sd))
            {
                if (ace.AceQualifier == AceQualifier.AccessDenied) throw new UnauthorizedAccessException("Pipe deny rules are not part of the reviewed descriptor.");
                string sid = ace.SecurityIdentifier.Value;
                if (!bootstrap && sid == config.OwnerSid)
                {
                    if ((ace.AccessMask & ~unchecked((int)Contract.ClientRights)) != 0) throw new UnauthorizedAccessException("Owner pipe grant exceeds individual client rights.");
                    ownerRights |= ace.AccessMask;
                }
                else if (sid != config.ServiceSid && !Administrators.Contains(sid)) throw new UnauthorizedAccessException("Pipe grants an unrelated principal access.");
            }
            if (!bootstrap && (ownerRights & (int)Contract.ClientRights) != (int)Contract.ClientRights) throw new UnauthorizedAccessException("Explicit owner client rights are missing.");
        }
        internal static void GrantOwnerProcessWait(Configuration config)
        {
            // Retaining this minimal live-process handle prevents PID reuse in
            // client authentication. It permits no memory/thread/query access.
            string sddl = "D:P(A;;0x001fffff;;;SY)(A;;0x001fffff;;;BA)(A;;0x001fffff;;;" + config.ServiceSid + ")(A;;0x00100000;;;" + config.OwnerSid + ")";
            Native.SetOwnProcessDacl(sddl);
        }
    }

    internal sealed class Worker : IDisposable
    {
        private readonly Process process;
        private readonly IntPtr job;
        private readonly SemaphoreSlim gate = new SemaphoreSlim(1, 1);
        private int disposed;
        internal Worker()
        {
            string node = Path.Combine(Contract.CodeDirectory, "node.exe");
            string worker = Path.Combine(Contract.CodeDirectory, "windows-approver-worker.mjs");
            var start = new ProcessStartInfo(node, Contract.Quote(worker) + " --state-dir " + Contract.Quote(Contract.StateDirectory)) {
                UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Contract.CodeDirectory,
                RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
                StandardOutputEncoding = Contract.Utf8, StandardErrorEncoding = Contract.Utf8
            };
            start.EnvironmentVariables.Clear();
            string windows = Native.WindowsDirectory();
            start.EnvironmentVariables["SystemRoot"] = windows;
            start.EnvironmentVariables["WINDIR"] = windows;
            start.EnvironmentVariables["PATH"] = Path.Combine(windows, "System32");
            start.EnvironmentVariables["TEMP"] = Contract.StateDirectory;
            start.EnvironmentVariables["TMP"] = Contract.StateDirectory;
            start.EnvironmentVariables["NODE_NO_WARNINGS"] = "1";
            job = Native.CreateKillOnCloseJob();
            try
            {
                process = new Process { StartInfo = start };
                if (!process.Start()) throw new IOException("Worker did not start.");
                if (!Native.AssignProcessToJobObject(job, process.Handle)) throw new Win32Exception(Marshal.GetLastWin32Error());
                // Drain, never persist or print worker diagnostics: enrollment
                // material and typed codes must not enter event/application logs.
                process.ErrorDataReceived += (sender, args) => { };
                process.BeginErrorReadLine();
            }
            catch { if (process != null) { try { process.Kill(); } catch { } process.Dispose(); } Native.CloseHandle(job); throw; }
        }
        internal async Task<Dictionary<string, object>> Request(Dictionary<string, object> request, int timeoutMs, CancellationToken cancellation)
        {
            if (!await gate.WaitAsync(Contract.OperationMs, cancellation).ConfigureAwait(false)) throw new TimeoutException("Worker queue is busy.");
            try
            {
                if (Volatile.Read(ref disposed) != 0 || process.HasExited) throw new IOException("Worker is unavailable.");
                var timer = Stopwatch.StartNew();
                Func<int> remaining = () => { int left = timeoutMs - (int)timer.ElapsedMilliseconds; if (left <= 0) throw new TimeoutException("Worker exchange timed out."); return left; };
                string id = Guid.NewGuid().ToString("N");
                string envelope = Contract.Serialize(new Dictionary<string, object> { { "id", id }, { "request", request } });
                byte[] bytes = Contract.Utf8.GetBytes(envelope + "\n");
                if (bytes.Length > Contract.EnvelopeLimit) throw new InvalidDataException("Worker request too large.");
                await Framing.WithTimeout(process.StandardInput.BaseStream.WriteAsync(bytes, 0, bytes.Length, cancellation), remaining(), cancellation).ConfigureAwait(false);
                await Framing.WithTimeout(process.StandardInput.BaseStream.FlushAsync(cancellation), remaining(), cancellation).ConfigureAwait(false);
                string line = await Framing.ReadLine(process.StandardOutput.BaseStream, Contract.EnvelopeLimit, remaining(), cancellation).ConfigureAwait(false);
                var result = Contract.Object(line);
                object responseObject;
                if (result.Count != 2 || Contract.String(result, "id") != id || !result.TryGetValue("response", out responseObject)) throw new InvalidDataException("Worker response correlation failed.");
                var response = responseObject as Dictionary<string, object>;
                ValidateResponse(Contract.String(request, "cmd"), response);
                return response;
            }
            catch { Dispose(); throw; } // uncertain verify is NEVER replayed or resumed
            finally { gate.Release(); }
        }
        private static void ValidateResponse(string cmd, Dictionary<string, object> result)
        {
            object value;
            if (result == null || !result.TryGetValue("ok", out value) || !(value is bool)) throw new InvalidDataException("Invalid worker reply.");
            if (!(bool)value)
            {
                string error = Contract.String(result, "error");
                if (String.IsNullOrEmpty(error) || error.Length > 512) throw new InvalidDataException("Invalid worker refusal.");
                return;
            }
            if (cmd == "verify")
            {
                if (!result.TryGetValue("counter", out value) || (!(value is int) && !(value is long)) || Convert.ToInt64(value) <= 0) throw new InvalidDataException("Invalid approval acknowledgement.");
            }
            else if (cmd == "witness")
            {
                if (!Contract.IsHex(Contract.String(result, "h"), 64)) throw new InvalidDataException("Invalid witness acknowledgement.");
            }
            else if (cmd == "ping")
            {
                if (Contract.String(result, "approver") != "scripture-armor-approver/1" || !result.TryGetValue("enrolled", out value) || !(value is bool)) throw new InvalidDataException("Invalid worker handshake.");
            }
            else if (cmd == "enroll")
            {
                string secret = Contract.String(result, "secret");
                string uri = Contract.String(result, "otpauth");
                if (secret == null || secret.Length != 32 || !secret.All(c => c >= 'A' && c <= 'Z' || c >= '2' && c <= '7') || uri == null || !uri.StartsWith("otpauth://totp/", StringComparison.Ordinal) || uri.Length > 2048) throw new InvalidDataException("Invalid enrollment acknowledgement.");
            }
            else throw new InvalidDataException("Unsupported worker command.");
            if (Contract.Utf8.GetByteCount(Contract.Serialize(result)) + 1 > Contract.FrameLimit) throw new InvalidDataException("Worker reply exceeds pipe frame limit.");
        }
        public void Dispose()
        {
            if (Interlocked.Exchange(ref disposed, 1) != 0) return;
            Native.CloseHandle(job); // KILL_ON_JOB_CLOSE also reaps unexpected descendants
            try { if (!process.HasExited) process.Kill(); } catch { }
            try { process.WaitForExit(2000); } catch { }
            process.Dispose();
        }
    }

    internal sealed class UndrainedIoException : IOException
    {
        internal UndrainedIoException() : base("Timed-out kernel I/O did not drain; the retained instance cannot be reused.") { }
    }

    internal static class Framing
    {
        internal static async Task WithTimeout(Task task, int ms, CancellationToken cancellation, PipeStream pipe = null)
        {
            if (await Task.WhenAny(task, Task.Delay(ms, cancellation)).ConfigureAwait(false) != task)
            {
                if (pipe != null)
                {
                    // CancelIoEx requests cancellation; it does NOT establish
                    // completion. Await the original managed I/O task before
                    // Disconnect/reuse, or fail the whole broker closed.
                    if (!Native.CancelPending(pipe) || await Task.WhenAny(task, Task.Delay(1000)).ConfigureAwait(false) != task) throw new UndrainedIoException();
                    try { await task.ConfigureAwait(false); } catch { }
                }
                cancellation.ThrowIfCancellationRequested();
                throw new TimeoutException("Bounded operation timed out.");
            }
            await task.ConfigureAwait(false);
        }
        internal static async Task<string> ReadLine(Stream stream, int limit, int timeoutMs, CancellationToken cancellation)
        {
            var timer = Stopwatch.StartNew();
            using (var bytes = new MemoryStream())
            {
                byte[] part = new byte[512];
                while (true)
                {
                    int left = timeoutMs - (int)timer.ElapsedMilliseconds;
                    if (left <= 0) throw new TimeoutException("Frame timed out.");
                    Task<int> read = stream.ReadAsync(part, 0, part.Length, cancellation);
                    await WithTimeout(read, left, cancellation, stream as PipeStream).ConfigureAwait(false);
                    int count = read.Result;
                    if (count == 0) throw new EndOfStreamException("Connection ended before a complete frame.");
                    if (bytes.Length + count > limit) throw new InvalidDataException("Frame exceeds byte limit.");
                    int newline = Array.IndexOf(part, (byte)10, 0, count);
                    if (newline >= 0)
                    {
                        if (newline != count - 1) throw new InvalidDataException("Only one frame is allowed per exchange.");
                        bytes.Write(part, 0, newline);
                        return Contract.Utf8.GetString(bytes.ToArray());
                    }
                    bytes.Write(part, 0, count);
                }
            }
        }
        internal static async Task WriteLine(Stream stream, string line, int timeoutMs, CancellationToken cancellation)
        {
            byte[] bytes = Contract.Utf8.GetBytes(line + "\n");
            if (bytes.Length > Contract.FrameLimit) throw new InvalidDataException("Pipe response exceeds byte limit.");
            await WithTimeout(stream.WriteAsync(bytes, 0, bytes.Length, cancellation), timeoutMs, cancellation, stream as PipeStream).ConfigureAwait(false);
        }
    }

    internal sealed class BrokerService : ServiceBase
    {
        private readonly CancellationTokenSource stopping = new CancellationTokenSource();
        private Configuration config;
        private Worker worker;
        private NamedPipeServerStream ownerPipe;
        private NamedPipeServerStream adminPipe;
        private Task ownerLoop;
        private Task adminLoop;
        private int failed;
        internal BrokerService() { ServiceName = Contract.ServiceName; CanStop = true; CanShutdown = true; AutoLog = false; }
        protected override void OnStart(string[] args)
        {
            StartupStage stage = StartupStage.StartContract;
            try
            {
                if (args.Length != 0) throw new InvalidOperationException("Service arguments are unsupported.");
                RequestAdditionalTime(60000);
                stage = StartupStage.Configuration;
                config = Configuration.Load();
                stage = StartupStage.ServiceIdentity;
                if (Security.CurrentSid() != config.ServiceSid) throw new UnauthorizedAccessException("Dedicated virtual service identity required.");
                stage = StartupStage.StateAcl;
                Security.ValidateState(config);
                stage = StartupStage.ProcessDacl;
                Security.GrantOwnerProcessWait(config);
                // Create and retain both names before making worker operations available.
                stage = StartupStage.OwnerPipe;
                ownerPipe = Native.ServerPipe(Contract.PipePath(config.OwnerSid, false), config, false);
                stage = StartupStage.AdminPipe;
                adminPipe = Native.ServerPipe(Contract.PipePath(config.OwnerSid, true), config, true);
                stage = StartupStage.WorkerLaunch;
                worker = new Worker();
                stage = StartupStage.WorkerHandshake;
                var ping = worker.Request(new Dictionary<string, object> { { "cmd", "ping" } }, Contract.StartupMs, stopping.Token).GetAwaiter().GetResult();
                if (!Convert.ToBoolean(ping["ok"])) throw new IOException("Worker startup was refused.");
                stage = StartupStage.ListenerLaunch;
                ownerLoop = Task.Run(() => Serve(ownerPipe, false));
                adminLoop = Task.Run(() => Serve(adminPipe, true));
                ExitCode = 0;
            }
            catch (Exception error)
            {
                // ServiceBase preserves a nonzero ExitCode when OnStart fails.
                // The SCM receives only constant categories and numeric codes;
                // never an exception message, request, path or private state.
                ExitCode = StartupFailure.Encode(stage, error);
                try { Cleanup(); } catch { }
                throw new InvalidOperationException("Approver service startup failed closed.");
            }
        }
        private async Task Serve(NamedPipeServerStream pipe, bool bootstrap)
        {
            while (!stopping.IsCancellationRequested)
            {
                try
                {
                    await pipe.WaitForConnectionAsync(stopping.Token).ConfigureAwait(false);
                    string line;
                    try { line = await Framing.ReadLine(pipe, Contract.FrameLimit, Contract.OperationMs, stopping.Token).ConfigureAwait(false); }
                    catch (InvalidDataException)
                    {
                        // InvalidDataException is not an IOException. Reject only
                        // this client's oversized/extra frame before dispatch.
                        // ReadLine has completed its I/O; finally disconnects the
                        // client without releasing the retained server instance.
                        continue;
                    }
                    Dictionary<string, object> request;
                    try
                    {
                        request = Contract.Object(line);
                        if (Contract.Utf8.GetByteCount(Contract.Serialize(request)) + 1 > Contract.FrameLimit) throw new InvalidDataException("Normalized request exceeds frame bound.");
                        string cmd = Contract.String(request, "cmd");
                        if (bootstrap ? cmd != "enroll" : cmd != "ping" && cmd != "verify" && cmd != "witness") throw new InvalidDataException("Command unavailable on this channel.");
                        if (bootstrap && (request.Keys.Any(k => k != "cmd" && k != "label") || (request.ContainsKey("label") && Contract.String(request, "label") == null))) throw new InvalidDataException("Invalid enrollment request.");
                    }
                    catch (Exception e) when (e is ArgumentException || e is InvalidDataException || e is InvalidOperationException)
                    {
                        await Framing.WriteLine(pipe, "{\"ok\":false,\"error\":\"bad-request\"}", Contract.OperationMs, stopping.Token).ConfigureAwait(false);
                        await AwaitClientClose(pipe).ConfigureAwait(false);
                        continue;
                    }
                    Dictionary<string, object> response;
                    try { response = await worker.Request(request, Contract.OperationMs, stopping.Token).ConfigureAwait(false); }
                    catch { Fatal(); return; }
                    await Framing.WriteLine(pipe, Contract.Serialize(response), Contract.OperationMs, stopping.Token).ConfigureAwait(false);
                    await AwaitClientClose(pipe).ConfigureAwait(false);
                }
                catch (OperationCanceledException) { if (!stopping.IsCancellationRequested) Fatal(); return; }
                catch (ObjectDisposedException) { if (!stopping.IsCancellationRequested) Fatal(); return; }
                catch (UndrainedIoException) { if (!stopping.IsCancellationRequested) Fatal(); return; }
                catch (Exception e) when (e is IOException || e is TimeoutException || e is ArgumentException)
                {
                    // The client may disconnect or send an incomplete/oversize
                    // request. No request is retried. Framing has awaited all
                    // completed/canceled I/O before permitting instance reuse.
                }
                catch { Fatal(); return; }
                finally
                {
                    if (!stopping.IsCancellationRequested)
                    {
                        try { if (pipe.IsConnected) pipe.Disconnect(); }
                        catch { Fatal(); }
                    }
                }
            }
        }
        private async Task AwaitClientClose(NamedPipeServerStream pipe)
        {
            // Do not disconnect immediately after WriteAsync: that can discard
            // unread bytes. A correct client reads its reply then closes. Extra
            // input is ignored (never dispatched) and the retained instance reused.
            byte[] ignored = new byte[1];
            try { await Framing.WithTimeout(pipe.ReadAsync(ignored, 0, 1, stopping.Token), 2000, stopping.Token, pipe).ConfigureAwait(false); }
            catch (TimeoutException) { } // already canceled and completion awaited
        }
        private void Fatal()
        {
            if (Interlocked.Exchange(ref failed, 1) != 0 || stopping.IsCancellationRequested) return;
            ExitCode = 1;
            Cleanup();
            // SCM must see failure, not a Running broker without a trustworthy
            // worker. Kernel job cleanup kills the worker even on abrupt exit.
            Environment.Exit(1);
        }
        private void Cleanup()
        {
            stopping.Cancel();
            try { if (ownerPipe != null) ownerPipe.Dispose(); } catch { }
            try { if (adminPipe != null) adminPipe.Dispose(); } catch { }
            try { if (worker != null) worker.Dispose(); } catch { }
        }
        protected override void OnStop() { RequestAdditionalTime(15000); Cleanup(); try { Task.WaitAll(new[] { ownerLoop, adminLoop }.Where(t => t != null).ToArray(), 5000); } catch { } }
        protected override void OnShutdown() { Cleanup(); base.OnShutdown(); }
        protected override void Dispose(bool disposing) { if (disposing) Cleanup(); base.Dispose(disposing); }
    }

    internal static class Program
    {
        private static int Main(string[] args)
        {
            if (args.Length == 1 && args[0] == "--help")
            {
                Console.WriteLine("SCM service: no arguments. Owner client: client [--owner-sid <SID>] (one JSON request on stdin). Administrator bootstrap: enroll --owner-sid <SID> (enroll request on stdin; first secret is shown once). Fixed protected deployment only; no installation or elevation is performed.");
                return 0;
            }
            try
            {
                if (Environment.OSVersion.Platform != PlatformID.Win32NT) throw new PlatformNotSupportedException();
                if (args.Length == 0) { ServiceBase.Run(new BrokerService()); return 0; }
                if (args.Length == 1 && args[0] == "client") return Client(Security.CurrentSid(), false).GetAwaiter().GetResult();
                if (args.Length != 3 || (args[0] != "client" && args[0] != "enroll") || args[1] != "--owner-sid") throw new InvalidDataException("Unsupported command line.");
                return Client(args[2], args[0] == "enroll").GetAwaiter().GetResult();
            }
            catch
            {
                // Never print exception/stack/request contents: bootstrap replies
                // contain a secret, and ordinary requests can contain human codes.
                Console.Error.WriteLine("{\"ok\":false,\"error\":\"windows-approver-unavailable-or-boundary-invalid\"}");
                return 1;
            }
        }
        private static async Task<int> Client(string ownerArgument, bool bootstrap)
        {
            var config = Configuration.Load();
            string owner = Contract.NormalizeSid(ownerArgument);
            if (owner != config.OwnerSid) throw new UnauthorizedAccessException("Configured owner mismatch.");
            if (bootstrap)
            {
                if (!Security.IsElevatedAdmin()) throw new UnauthorizedAccessException("Explicit administrator bootstrap is required.");
            }
            else if (Security.CurrentSid() != owner) throw new UnauthorizedAccessException("Caller is not the configured vault owner.");
            string requestLine = await Framing.ReadLine(Console.OpenStandardInput(), Contract.FrameLimit, Contract.ClientMs, CancellationToken.None).ConfigureAwait(false);
            var request = Contract.Object(requestLine);
            string cmd = Contract.String(request, "cmd");
            if (bootstrap ? cmd != "enroll" : cmd != "verify" && cmd != "ping" && cmd != "witness") throw new InvalidDataException("Command not available on this channel.");
            var service = Native.Service();
            service.Validate(config);
            IntPtr process = Native.OpenProcess(0x100000, false, service.ProcessId);
            if (process == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
            try
            {
                if (Native.WaitForSingleObject(process, 0) != 258) throw new IOException("Service is not live.");
                using (var pipe = Native.ClientPipe(Contract.PipePath(owner, bootstrap)))
                {
                    AuthenticatePipe(pipe, process, service.ProcessId, config, bootstrap);
                    // No TOTP or enrollment request reaches an unverified server.
                    await Framing.WriteLine(pipe, Contract.Serialize(request), Contract.ClientMs, CancellationToken.None).ConfigureAwait(false);
                    string reply = await Framing.ReadLine(pipe, Contract.FrameLimit, Contract.ClientMs, CancellationToken.None).ConfigureAwait(false);
                    AuthenticatePipe(pipe, process, service.ProcessId, config, bootstrap);
                    var response = Contract.Object(reply);
                    object ok;
                    if (!response.TryGetValue("ok", out ok) || !(ok is bool)) throw new InvalidDataException("Malformed approver reply.");
                    Console.OutputEncoding = Contract.Utf8;
                    Console.WriteLine(Contract.Serialize(response));
                    return (bool)ok ? 0 : 1;
                }
            }
            finally { Native.CloseHandle(process); }
        }
        private static void AuthenticatePipe(PipeStream pipe, IntPtr process, uint pid, Configuration config, bool bootstrap)
        {
            uint pipePid;
            if (!Native.GetNamedPipeServerProcessId(pipe.SafePipeHandle.DangerousGetHandle(), out pipePid)) throw new Win32Exception(Marshal.GetLastWin32Error());
            var current = Native.Service(); current.Validate(config);
            if (pipePid != pid || current.ProcessId != pid || Native.WaitForSingleObject(process, 0) != 258) throw new UnauthorizedAccessException("SCM/pipe process identity changed.");
            Security.PipeDacl(pipe.SafePipeHandle.DangerousGetHandle(), config, bootstrap);
        }
    }

    internal static class Native
    {
        private static readonly IntPtr Invalid = new IntPtr(-1);
        [StructLayout(LayoutKind.Sequential)] internal struct ServiceStatus { internal uint Type, State, Controls, Exit, SpecificExit, Checkpoint, WaitHint, ProcessId, Flags; }
        [StructLayout(LayoutKind.Sequential)] private struct ServiceConfiguration { internal uint Type, Start, Error; internal IntPtr Binary, Group; internal uint Tag; internal IntPtr Dependencies, Account, Display; }
        [StructLayout(LayoutKind.Sequential)] private struct SecurityAttributes { internal int Length; internal IntPtr Descriptor; [MarshalAs(UnmanagedType.Bool)] internal bool Inherit; }
        [StructLayout(LayoutKind.Sequential)] private struct BasicLimits { internal long ProcessTime, JobTime; internal uint Flags; internal UIntPtr MinWorkingSet, MaxWorkingSet; internal uint ActiveProcesses; internal UIntPtr Affinity; internal uint Priority, Scheduling; }
        [StructLayout(LayoutKind.Sequential)] private struct IoCounters { internal ulong ReadOps, WriteOps, OtherOps, ReadBytes, WriteBytes, OtherBytes; }
        [StructLayout(LayoutKind.Sequential)] private struct ExtendedLimits { internal BasicLimits Basic; internal IoCounters Io; internal UIntPtr ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory; }
        internal sealed class ServiceFacts
        {
            internal uint Type, State, ProcessId;
            internal string Binary, Account;
            internal byte[] Dacl;
            internal void Validate(Configuration config)
            {
                if (Type != 0x10 || State != 4 || ProcessId == 0 || !String.Equals(Account, Contract.AccountName, StringComparison.OrdinalIgnoreCase) || !String.Equals(Binary, Contract.Quote(Contract.BrokerPath), StringComparison.OrdinalIgnoreCase)) throw new UnauthorizedAccessException("Fixed dedicated Running SCM service required.");
                Security.ServiceDacl(Dacl);
                if (config.ServiceSid == config.OwnerSid) throw new UnauthorizedAccessException("Distinct account boundary required.");
            }
        }
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr OpenSCManager(string machine, string database, uint access);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr OpenService(IntPtr manager, string name, uint access);
        [DllImport("advapi32.dll", SetLastError = true)] private static extern bool QueryServiceStatusEx(IntPtr service, int level, out ServiceStatus status, uint size, out uint needed);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool QueryServiceConfig(IntPtr service, IntPtr config, uint size, out uint needed);
        [DllImport("advapi32.dll", SetLastError = true)] private static extern bool QueryServiceObjectSecurity(IntPtr service, uint info, byte[] descriptor, uint size, out uint needed);
        [DllImport("advapi32.dll")] private static extern bool CloseServiceHandle(IntPtr service);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(string text, uint revision, out IntPtr descriptor, out uint size);
        [DllImport("advapi32.dll")] private static extern uint GetSecurityInfo(IntPtr handle, int kind, uint info, out IntPtr owner, out IntPtr group, out IntPtr dacl, out IntPtr sacl, out IntPtr descriptor);
        [DllImport("advapi32.dll")] private static extern uint GetSecurityDescriptorLength(IntPtr descriptor);
        [DllImport("advapi32.dll", SetLastError = true)] private static extern bool GetSecurityDescriptorDacl(IntPtr descriptor, out bool present, out IntPtr dacl, out bool defaulted);
        [DllImport("advapi32.dll")] private static extern uint SetSecurityInfo(IntPtr handle, int kind, uint info, IntPtr owner, IntPtr group, IntPtr dacl, IntPtr sacl);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr CreateNamedPipe(string name, uint openMode, uint pipeMode, uint instances, uint outSize, uint inSize, uint timeout, ref SecurityAttributes attributes);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr CreateFile(string name, uint access, uint share, IntPtr attributes, uint creation, uint flags, IntPtr template);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool WaitNamedPipe(string name, uint timeout);
        [DllImport("kernel32.dll", SetLastError = true)] internal static extern bool GetNamedPipeServerProcessId(IntPtr pipe, out uint pid);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool CancelIoEx(IntPtr file, IntPtr overlapped);
        [DllImport("kernel32.dll", SetLastError = true)] internal static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
        [DllImport("kernel32.dll")] private static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll", SetLastError = true)] internal static extern uint WaitForSingleObject(IntPtr handle, uint timeout);
        [DllImport("kernel32.dll", SetLastError = true)] internal static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32.dll")] private static extern IntPtr LocalFree(IntPtr memory);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern uint GetWindowsDirectory(StringBuilder buffer, uint size);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr CreateJobObject(IntPtr attributes, string name);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool SetInformationJobObject(IntPtr job, int information, ref ExtendedLimits limits, uint length);
        [DllImport("kernel32.dll", SetLastError = true)] internal static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);

        internal static string WindowsDirectory() { var buffer = new StringBuilder(32768); uint length = GetWindowsDirectory(buffer, (uint)buffer.Capacity); if (length == 0 || length >= buffer.Capacity) throw new Win32Exception(Marshal.GetLastWin32Error()); return buffer.ToString(); }
        internal static ServiceFacts Service()
        {
            IntPtr manager = OpenSCManager(null, null, 1); if (manager == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
            try
            {
                IntPtr service = OpenService(manager, Contract.ServiceName, 0x20005); // QUERY_CONFIG|QUERY_STATUS|READ_CONTROL only
                if (service == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
                try
                {
                    ServiceStatus status; uint needed;
                    if (!QueryServiceStatusEx(service, 0, out status, (uint)Marshal.SizeOf(typeof(ServiceStatus)), out needed)) throw new Win32Exception(Marshal.GetLastWin32Error());
                    QueryServiceConfig(service, IntPtr.Zero, 0, out needed);
                    if (needed == 0 || needed > 65536) throw new InvalidDataException("Invalid SCM configuration size.");
                    IntPtr buffer = Marshal.AllocHGlobal((int)needed);
                    var facts = new ServiceFacts { Type = status.Type, State = status.State, ProcessId = status.ProcessId };
                    try
                    {
                        if (!QueryServiceConfig(service, buffer, needed, out needed)) throw new Win32Exception(Marshal.GetLastWin32Error());
                        var config = (ServiceConfiguration)Marshal.PtrToStructure(buffer, typeof(ServiceConfiguration));
                        facts.Binary = Marshal.PtrToStringUni(config.Binary); facts.Account = Marshal.PtrToStringUni(config.Account);
                    }
                    finally { Marshal.FreeHGlobal(buffer); }
                    QueryServiceObjectSecurity(service, 5, null, 0, out needed);
                    if (needed == 0 || needed > 65536) throw new InvalidDataException("Invalid SCM DACL size.");
                    facts.Dacl = new byte[needed];
                    if (!QueryServiceObjectSecurity(service, 5, facts.Dacl, needed, out needed)) throw new Win32Exception(Marshal.GetLastWin32Error());
                    return facts;
                }
                finally { CloseServiceHandle(service); }
            }
            finally { CloseServiceHandle(manager); }
        }
        internal static byte[] GetDacl(IntPtr handle, int kind)
        {
            IntPtr owner, group, dacl, sacl, descriptor;
            uint error = GetSecurityInfo(handle, kind, 5, out owner, out group, out dacl, out sacl, out descriptor);
            if (error != 0) throw new Win32Exception((int)error);
            try { uint size = GetSecurityDescriptorLength(descriptor); if (size == 0 || size > 65536) throw new InvalidDataException("Invalid object DACL size."); byte[] bytes = new byte[size]; Marshal.Copy(descriptor, bytes, 0, (int)size); return bytes; }
            finally { LocalFree(descriptor); }
        }
        internal static void SetOwnProcessDacl(string sddl)
        {
            IntPtr descriptor; uint size;
            if (!ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, 1, out descriptor, out size)) throw new Win32Exception(Marshal.GetLastWin32Error());
            try
            {
                bool present, defaulted; IntPtr dacl;
                if (!GetSecurityDescriptorDacl(descriptor, out present, out dacl, out defaulted) || !present || dacl == IntPtr.Zero) throw new InvalidDataException("Invalid process DACL.");
                uint error = SetSecurityInfo(GetCurrentProcess(), 6, 0x80000004, IntPtr.Zero, IntPtr.Zero, dacl, IntPtr.Zero);
                if (error != 0) throw new Win32Exception((int)error);
            }
            finally { LocalFree(descriptor); }
        }
        internal static NamedPipeServerStream ServerPipe(string name, Configuration config, bool bootstrap)
        {
            string sddl = "O:" + config.ServiceSid + "G:" + config.ServiceSid + "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + config.ServiceSid + ")";
            if (!bootstrap) sddl += "(A;;0x00120183;;;" + config.OwnerSid + ")";
            IntPtr descriptor; uint size;
            if (!ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, 1, out descriptor, out size)) throw new Win32Exception(Marshal.GetLastWin32Error());
            try
            {
                var attributes = new SecurityAttributes { Length = Marshal.SizeOf(typeof(SecurityAttributes)), Descriptor = descriptor, Inherit = false };
                IntPtr handle = CreateNamedPipe(name, 0x40080003, 0x8, 1, 8192, 8192, Contract.OperationMs, ref attributes);
                if (handle == Invalid) throw new Win32Exception(Marshal.GetLastWin32Error());
                var safe = new SafePipeHandle(handle, true);
                try { var pipe = new NamedPipeServerStream(PipeDirection.InOut, true, false, safe); Security.PipeDacl(handle, config, bootstrap); return pipe; }
                catch { safe.Dispose(); throw; }
            }
            finally { LocalFree(descriptor); }
        }
        internal static NamedPipeClientStream ClientPipe(string name)
        {
            if (!WaitNamedPipe(name, Contract.OperationMs)) throw new Win32Exception(Marshal.GetLastWin32Error());
            // FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION.
            IntPtr handle = CreateFile(name, Contract.ClientRights, 0, IntPtr.Zero, 3, 0x40110000, IntPtr.Zero);
            if (handle == Invalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            var safe = new SafePipeHandle(handle, true);
            try { return new NamedPipeClientStream(PipeDirection.InOut, true, true, safe); }
            catch { safe.Dispose(); throw; }
        }
        internal static bool CancelPending(PipeStream pipe)
        {
            try
            {
                bool result = CancelIoEx(pipe.SafePipeHandle.DangerousGetHandle(), IntPtr.Zero);
                int error = result ? 0 : Marshal.GetLastWin32Error();
                // ERROR_NOT_FOUND can race an ordinary completion. The caller
                // must still await the original I/O task before reusing a handle.
                return result || error == 1168;
            }
            catch { return false; }
        }
        internal static IntPtr CreateKillOnCloseJob()
        {
            IntPtr job = CreateJobObject(IntPtr.Zero, null); if (job == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
            var limits = new ExtendedLimits(); limits.Basic.Flags = 0x2000;
            if (!SetInformationJobObject(job, 9, ref limits, (uint)Marshal.SizeOf(typeof(ExtendedLimits)))) { int error = Marshal.GetLastWin32Error(); CloseHandle(job); throw new Win32Exception(error); }
            return job;
        }
    }
}
