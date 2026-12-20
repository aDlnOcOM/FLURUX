using System.IO;
using System.Windows;

namespace Flurux.Desktop;

public partial class App : Application
{
    private Mutex? instance;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        if (e.Args is ["--self-test"])
        {
            ShutdownMode = ShutdownMode.OnExplicitShutdown;
            _ = SelfTestAsync();
            return;
        }
        instance = new Mutex(true, @"Local\FLURUX.Desktop.090.Dev", out var first);
        if (!first)
        {
            Shutdown();
            return;
        }
        try { new MainWindow().Show(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
            or System.ComponentModel.Win32Exception)
        {
            MessageBox.Show("Windows не разрешила создать локальный сеанс. Код " + ex.HResult,
                "FLURUX 0.9.0-dev", MessageBoxButton.OK, MessageBoxImage.Error);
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
        instance?.Dispose();
        base.OnExit(e);
    }
}
