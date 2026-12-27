using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace Flurux.Desktop;

internal sealed record ConnectionSetting(string Name, string Current, string Planned)
{
    public bool Changed => Current != Planned;
}

internal sealed record DesktopLayout(string Density, string Menu, string[] Pins);

internal sealed record RouteState(
    string Status, string Hint, string Action, bool Enabled, bool Active, bool Simple,
    string CurrentRoute, string Route, string Services, string Profile, string Region, string Bridge,
    bool Voice, bool Quic, bool Watch, bool Remember, string Motion, bool Tor, string TorScope, bool MultiPath, bool AutoPaths, string Paths, bool Rotate,
    bool Youtube, bool Discord, string Exit, string Recovery, string Reserve, bool Inspecting, string Notice,
    bool FailureAvailable, string[][] Saved, int Revision, EditorPage? Editor, string Fault, Dictionary<string,string[]>? Choices = null,
    Dictionary<string,string>? Preferences = null, ConnectionSetting[]? Comparison = null,
    bool CanPlan = false, string LivePaths = "", DesktopLayout? Layout = null);

// The user process owns the editor and its route lifetime. No privileged command channel.
internal sealed class WorkspaceClient(string folder) : IDisposable
{
    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        RespectRequiredConstructorParameters = true, MaxDepth = 80
    };
    private Process? worker;
    private SafeFileHandle? job;
    private bool closing;
    // Only a clean shutdown may wait for settings. Never drain pending route actions on EOF.
    private int acknowledged, lastAction;
    private TaskCompletionSource? closingSettings;
    public event Action<RouteState>? Changed;
    public event Action<EditorPrompt>? Asked;
    public event Action<string>? Lost;
    public int Sent { get; private set; }
    public Func<string>? DisplayStats { get; set; }
    public bool Connected => worker is { HasExited: false } && !closing;

    public void Start()
    {
        if (Connected || closing) return;
        try
        {
            var runtime = Path.Combine(folder, "runtime");
            var entry = Path.Combine(folder, "run.pyw");
            if (!File.Exists(entry)) throw new FileNotFoundException();
            var options = new ProcessStartInfo(Path.Combine(runtime, "python.exe"))
            {
                WorkingDirectory = folder, UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardInput = true, RedirectStandardOutput = true,
                StandardInputEncoding = new UTF8Encoding(false), StandardOutputEncoding = Encoding.UTF8
            };
            options.Environment["TCL_LIBRARY"] = Path.Combine(runtime, "tcl", "tcl8.6");
            options.Environment["TK_LIBRARY"] = Path.Combine(runtime, "tcl", "tk8.6");
            options.Environment.Remove("TCLLIBPATH");
            var tier = System.Windows.Media.RenderCapability.Tier >> 16;
            var remote = System.Windows.SystemParameters.IsRemoteSession ? 1 : 0;
            var motion = System.Windows.SystemParameters.ClientAreaAnimation ? 1 : 0;
            options.Environment["FLURUX_WPF_INFO"] = $"{tier},{remote},{motion}";
            foreach (var arg in new[] { "-I", "-B", entry, "--workspace" }) options.ArgumentList.Add(arg);
            worker?.Dispose();
            job?.Dispose();
            job = OwnerJob.Create();
            worker = Process.Start(options) ?? throw new InvalidOperationException();
            if (!OwnerJob.AssignProcessToJobObject(job, worker.SafeHandle))
            {
                worker.Kill();
                throw new Win32Exception();
            }
            Sent = acknowledged = lastAction = 0;
            _ = ReceiveAsync(worker);
        }
        catch (Exception e) when (e is IOException or InvalidOperationException or Win32Exception or UnauthorizedAccessException)
        {
            Lost?.Invoke("Не удалось запустить модуль подключения. Выберите «Восстановить» в установщике FLURUX.");
        }
    }

    private async Task ReceiveAsync(Process child)
    {
        try
        {
            while (await child.StandardOutput.ReadLineAsync() is { } line)
            {
                if (line.Length > 4 * 1024 * 1024) throw new InvalidDataException();
                if (line.StartsWith("{\"prompt\"", StringComparison.Ordinal))
                {
                    var item = JsonSerializer.Deserialize<PromptEnvelope>(line, Json) ?? throw new InvalidDataException();
                    if (!closing && child == worker) Asked?.Invoke(item.Prompt);
                    continue;
                }
                var state = JsonSerializer.Deserialize<RouteState>(line, Json) ?? throw new InvalidDataException();
                if (child == worker)
                {
                    acknowledged = state.Revision;
                    if (acknowledged >= Sent) closingSettings?.TrySetResult();
                }
                if (!closing && child == worker) Changed?.Invoke(state);
            }
        }
        catch (Exception e) when (e is IOException or InvalidOperationException or JsonException or InvalidDataException)
        {
            child.StandardInput.Close();
        }
        finally
        {
            if (!closing && child == worker)
            {
                await child.WaitForExitAsync();
                if (!closing && child == worker)
                    Lost?.Invoke(child.ExitCode == 5
                        ? "Запустите FLURUX через ярлык «Пуск» с обычными правами."
                        : "Модуль подключения остановлен. Закройте отдельную копию FLURUX и повторите запуск.");
            }
        }
    }

    public void Send(string op, string value = "", bool saveButton = false)
    {
        if (!Connected) return;
        try
        {
            if ((op == "open" && value == "incidents" || op == "press") && DisplayStats != null)
                worker!.StandardInput.WriteLine(JsonSerializer.Serialize(new[] { "display-stats", DisplayStats() }));
            worker!.StandardInput.WriteLine(JsonSerializer.Serialize(new[] { op, value }));
            if (op != "answer")
            {
                Sent++;
                if (!saveButton && !op.StartsWith("plan-", StringComparison.Ordinal) &&
                    !op.StartsWith("layout-", StringComparison.Ordinal) &&
                    op is not ("mode" or "motion" or "route" or "services" or "region"
                    or "profile" or "bridge" or "voice" or "quic" or "watch" or "remember" or "edit" or "tor-paths"))
                    lastAction = Sent;
            }
        }
        catch (Exception e) when (e is IOException or InvalidOperationException)
        {
            Lost?.Invoke("Связь с модулем подключения прервана.");
        }
    }

    public async Task CloseAsync()
    {
        closing = true;
        try
        {
            if (worker is { HasExited: false })
            {
                if (acknowledged < Sent && acknowledged >= lastAction)
                {
                    closingSettings = new(TaskCreationOptions.RunContinuationsAsynchronously);
                    await Task.WhenAny(closingSettings.Task, Task.Delay(TimeSpan.FromSeconds(2)));
                }
                worker.StandardInput.Close();
                await worker.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(15));
            }
        }
        catch (Exception e) when (e is TimeoutException or IOException or InvalidOperationException) { }
        finally { Dispose(); }
    }

    public void Dispose()
    {
        closing = true;
        job?.Dispose();
        worker?.Dispose();
    }
}
