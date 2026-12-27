using System.IO;
using System.Reflection;
using System.Text.RegularExpressions;
using System.Windows;

namespace Flurux.Desktop;

public partial class App : Application
{
    private static readonly string? Marker = typeof(App).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>()
        .SingleOrDefault(item => item.Key == "FluruxBuild")?.Value;
    private static readonly string? ExpectedId = Environment.GetEnvironmentVariable("FLURUX_BUILD_ID");
    private static readonly string ProductVersion = typeof(App).Assembly.GetName().Version!.ToString(3);
    internal static bool StableBuild { get; } = IsStableRelease(Marker, ExpectedId);

    internal static bool IsStableRelease(string? marker, string? expected) =>
        marker is not null && (string.IsNullOrEmpty(expected) || marker == expected) &&
        Regex.IsMatch(marker, @"\Astable-" + Regex.Escape(ProductVersion) + @"-[0-9a-f]{40}-[0-9]{1,20}\z",
            RegexOptions.CultureInvariant);

    private EventWaitHandle? activation;
    private RegisteredWaitHandle? listener;

    protected override void OnStartup(StartupEventArgs e)
    {
        if (e.Args is ["--software"])
            System.Windows.Media.RenderOptions.ProcessRenderMode = System.Windows.Interop.RenderMode.SoftwareOnly;
        base.OnStartup(e);
        if (e.Args is ["--self-test"])
        {
            ShutdownMode = ShutdownMode.OnExplicitShutdown;
            if (!string.IsNullOrEmpty(ExpectedId) &&
                (ExpectedId != Marker || ExpectedId.StartsWith("stable-", StringComparison.Ordinal) != StableBuild))
            {
                Shutdown(12);
                return;
            }
            _ = SelfTestAsync();
            return;
        }
        try
        {
            activation = new EventWaitHandle(false, EventResetMode.AutoReset,
                StableBuild ? @"Local\FLURUX.Desktop.Stable" : $@"Local\FLURUX.Desktop.Dev.{ProductVersion}",
                new NamedWaitHandleOptions { CurrentUserOnly = true }, out var first);
            if (!first)
            {
                activation.Set();
                Shutdown();
                return;
            }
            var window = new MainWindow();
            listener = ThreadPool.RegisterWaitForSingleObject(activation, (_, _) =>
                Dispatcher.InvokeAsync(() =>
                {
                    if (window.WindowState == WindowState.Minimized) window.WindowState = WindowState.Normal;
                    window.Activate();
                }), null, Timeout.Infinite, false);
            window.Show();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
            or System.ComponentModel.Win32Exception)
        {
            MessageBox.Show("Windows не разрешила создать локальный сеанс. Код " + ex.HResult,
                "FLURUX 1.1.0", MessageBoxButton.OK, MessageBoxImage.Error);
            Shutdown(1);
        }
    }

    private async Task SelfTestAsync()
    {
        // Use the distributed binaries and protocol, without opening a visible window.
        int result = 1;
        try
        {
            using var client = new CoreClient();
            var finished = new TaskCompletionSource<Snapshot>(TaskCreationOptions.RunContinuationsAsynchronously);
            client.Changed += state =>
            {
                if (state.Status is not ("idle" or "running")) finished.TrySetResult(state);
            };
            await client.ConnectAsync(Path.Combine(AppContext.BaseDirectory, "FLURUX.Core.exe"));
            var start = await client.CommandAsync("Tests.Start", new { scenario = "success" });
            var end = await finished.Task.WaitAsync(TimeSpan.FromSeconds(15));
            await client.ShutdownAsync();
            if (end.Status == "succeeded" && end.Step == 4 && end.OperationId == start.OperationId
                && end.ExitCode == 0 && client.ExitCode == 0) result = 0;
        }
        catch (Exception ex)
        {
            System.Diagnostics.Trace.TraceError("Self-test HRESULT {0}", ex.HResult);
        }
        Shutdown(result);
    }

    protected override void OnExit(ExitEventArgs e)
    {
        listener?.Unregister(null);
        activation?.Dispose();
        base.OnExit(e);
    }
}
