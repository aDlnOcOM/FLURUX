using System.Buffers.Binary;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Win32.SafeHandles;

namespace Flurux.Desktop;

internal sealed record WireVersion(int Major, int Minor);
internal sealed record Snapshot(WireVersion Protocol, string Kind, Guid? RequestId, string? Event,
    long Sequence, long StateRevision, Guid? OperationId, string Status, int Step, int? ExitCode, string? ReasonId);

internal static class Wire
{
    public const int Limit = 256 * 1024;
    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true,
        MaxDepth = 16,
    };

    public static byte[] Request(string method, object parameters, Guid id)
    {
        var data = JsonSerializer.SerializeToUtf8Bytes(new
        {
            protocol = new WireVersion(1, 0), kind = "request", request_id = id, method, @params = parameters
        }, Json);
        if (data.Length > Limit) throw new InvalidDataException();
        var frame = new byte[4 + data.Length];
        BinaryPrimitives.WriteInt32LittleEndian(frame, data.Length);
        data.CopyTo(frame, 4);
        return frame;
    }

    public static async Task<Snapshot> ReadAsync(Stream stream, CancellationToken token)
    {
        var header = new byte[4];
        await stream.ReadExactlyAsync(header, token).ConfigureAwait(false);
        int length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length is <= 0 or > Limit) throw new InvalidDataException();
        var payload = new byte[length];
        await stream.ReadExactlyAsync(payload, token).ConfigureAwait(false);
        var value = JsonSerializer.Deserialize<Snapshot>(payload, Json) ?? throw new InvalidDataException();
        if (value.Protocol != new WireVersion(1, 0) || value.Sequence != value.StateRevision ||
            value.StateRevision < 0 || value.Step is < 0 or > 4 ||
            value.Status is not ("idle" or "running" or "succeeded" or "failed" or "cancelled" or "timeout") ||
            (value.Status == "idle") != (value.OperationId == null) ||
            (value.Kind switch
            {
                "event" => value.Event != "State.Changed" || value.RequestId != null || value.ReasonId != null,
                "response" => value.RequestId == null || value.Event != null || value.ReasonId != null,
                "error" => value.RequestId == null || value.Event != null || value.ReasonId == null,
                _ => true
            })) throw new InvalidDataException();
        return value;
    }
}

// An instance belongs to one UI synchronization context. There is one reader and one in-flight command.
internal sealed class CoreClient : IDisposable
{
    private readonly string nonce = Guid.NewGuid().ToString("N");
    private readonly NamedPipeServerStream pipe;
    private readonly SafeFileHandle job;
    private Process? core;
    private CancellationTokenSource? lifetime;
    private Task? reader;
    private TaskCompletionSource<Snapshot>? pending;
    private Guid pendingId;
    private bool disposed;
    public event Action<Snapshot>? Changed;
    public event Action? Disconnected;
    public int ProcessId => core?.Id ?? 0;
    public int? ExitCode => core is { HasExited: true } ? core.ExitCode : null;
    public bool Online => lifetime is { IsCancellationRequested: false } && pipe.IsConnected;

    public CoreClient()
    {
        job = OwnerJob.Create();
        pipe = new NamedPipeServerStream("FLURUX.M1." + nonce, PipeDirection.InOut, 1,
            PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly | PipeOptions.FirstPipeInstance);
    }

    public async Task<Snapshot> ConnectAsync(string binary)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (lifetime != null)
        {
            await lifetime.CancelAsync();
            if (reader != null) await reader;
            lifetime.Dispose();
            lifetime = null;
            if (pipe.IsConnected) pipe.Disconnect();
            else { try { pipe.Disconnect(); } catch (InvalidOperationException) { } }
        }
        if (core == null || core.HasExited)
        {
            core?.Dispose();
            var start = new ProcessStartInfo(Path.GetFullPath(binary))
            {
                UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Path.GetDirectoryName(Path.GetFullPath(binary))!
            };
            start.ArgumentList.Add(nonce);
            start.ArgumentList.Add(Environment.ProcessId.ToString(System.Globalization.CultureInfo.InvariantCulture));
            core = Process.Start(start) ?? throw new IOException();
            if (!OwnerJob.AssignProcessToJobObject(job, core.SafeHandle))
            {
                int code = Marshal.GetLastWin32Error();
                if (!core.HasExited) core.Kill();
                throw new System.ComponentModel.Win32Exception(code);
            }
        }
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(6));
        while (true)
        {
            await pipe.WaitForConnectionAsync(timeout.Token);
            if (OwnerJob.GetNamedPipeClientProcessId(pipe.SafePipeHandle, out uint pid) &&
                pid == core.Id && !core.HasExited) break;
            pipe.Disconnect();
            if (core.HasExited) throw new IOException();
        }
        lifetime = new();
        reader = ListenAsync(lifetime.Token);
        return await CommandAsync("System.Hello");
    }

    private async Task ListenAsync(CancellationToken token)
    {
        try
        {
            while (!token.IsCancellationRequested)
            {
                var message = await Wire.ReadAsync(pipe, token);
                if (token.IsCancellationRequested) break;
                if (message.Kind != "event")
                {
                    if (pending == null || message.RequestId != pendingId) throw new InvalidDataException();
                    pending.TrySetResult(message);
                }
                Changed?.Invoke(message);
            }
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException or JsonException
            or InvalidDataException or ObjectDisposedException or InvalidOperationException)
        {
            pending?.TrySetException(ex);
        }
        finally
        {
            if (!token.IsCancellationRequested && !disposed)
            {
                lifetime?.Cancel();
                Disconnected?.Invoke();
            }
        }
    }

    public async Task<Snapshot> CommandAsync(string method, object? parameters = null, Guid? id = null)
    {
        if (!Online || pending != null) throw new InvalidOperationException();
        pendingId = id ?? Guid.NewGuid();
        byte[] bytes = Wire.Request(method, parameters ?? new { }, pendingId);
        pending = new(TaskCreationOptions.RunContinuationsAsynchronously);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(lifetime!.Token);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        // Complete the same task for replies and cancellation. EOF after Core.Shutdown
        // must not cancel a second awaiter before the acknowledged reply is consumed.
        var reply = pending;
        using var cancelled = timeout.Token.Register(() => reply.TrySetCanceled(timeout.Token));
        try
        {
            await pipe.WriteAsync(bytes, timeout.Token);
            return await reply.Task;
        }
        catch
        {
            lifetime.Cancel();
            throw;
        }
        finally { pending = null; }
    }

    public async Task ShutdownAsync()
    {
        if (Online && pending == null) await CommandAsync("Core.Shutdown");
        if (core is { HasExited: false }) await core.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(2));
    }

    public void Dispose()
    {
        if (disposed) return;
        disposed = true;
        lifetime?.Cancel();
        pipe.Dispose();
        job.Dispose();
        core?.Dispose();
        lifetime?.Dispose();
    }
}

internal static class OwnerJob
{
    [StructLayout(LayoutKind.Sequential)]
    private struct Limits
    {
        public long ProcessTime, JobTime;
        public uint Flags;
        public nuint MinWorkingSet, MaxWorkingSet;
        public uint Processes;
        public nuint Affinity;
        public uint Priority, Scheduling;
        public ulong ReadOps, WriteOps, OtherOps, ReadBytes, WriteBytes, OtherBytes;
        public nuint ProcessMemory, JobMemory, PeakProcess, PeakJob;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeFileHandle CreateJobObjectW(nint attributes, nint name);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetInformationJobObject(SafeFileHandle job, int info, ref Limits limits, int size);
    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern bool AssignProcessToJobObject(SafeFileHandle job, SafeProcessHandle process);
    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint process);

    internal static SafeFileHandle Create()
    {
        var handle = CreateJobObjectW(0, 0);
        var limits = new Limits { Flags = 0x2000 }; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if (!handle.IsInvalid && SetInformationJobObject(handle, 9, ref limits, Marshal.SizeOf<Limits>()))
            return handle;
        int code = Marshal.GetLastWin32Error();
        handle.Dispose();
        throw new System.ComponentModel.Win32Exception(code);
    }
}
