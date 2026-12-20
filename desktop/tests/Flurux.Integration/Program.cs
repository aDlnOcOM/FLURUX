using Flurux.Desktop;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json.Nodes;
using System.Windows;
using System.Windows.Automation.Peers;
using System.Windows.Automation.Provider;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;

internal static class Program
{
    private static void Check(bool value, string step)
    {
        if (!value) throw new InvalidOperationException(step);
        Console.WriteLine("PASS " + step);
    }

    private static async Task Until(Func<bool> condition)
    {
        var elapsed = Stopwatch.StartNew();
        while (!condition())
        {
            if (elapsed.Elapsed > TimeSpan.FromSeconds(10)) throw new TimeoutException();
            await Task.Delay(30);
        }
    }

    private static async Task ProtocolAsync(string core)
    {
        foreach (string file in new[] { "hello", "start" })
        {
            var fixture = JsonNode.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "fixtures", file + ".json")))!;
            var request = Wire.Request(fixture["method"]!.ToString(), fixture["params"]!,
                Guid.Parse(fixture["request_id"]!.ToString()));
            Check(JsonNode.DeepEquals(fixture, JsonNode.Parse(request.AsSpan(4))), "wire " + file);
        }
        using var invalid = new MemoryStream(BitConverter.GetBytes(Wire.Limit + 1));
        try { await Wire.ReadAsync(invalid, default); throw new Exception("oversize"); }
        catch (InvalidDataException) { Console.WriteLine("PASS size limit"); }
        using var client = new CoreClient();
        var hello = await client.ConnectAsync(core);
        Check(hello.Status == "idle", "handshake");
        using var process = Process.GetProcessById(client.ProcessId);
        _ = process.Handle;
        var operation = Guid.NewGuid();
        var start = await client.CommandAsync("Tests.Start", new { scenario = "success" }, operation);
        Check(start.Status == "running" && start.OperationId == operation, "worker started");
        var replay = await client.CommandAsync("Tests.Start", new { scenario = "success" }, operation);
        Check(replay.OperationId == operation && replay.Kind == "response", "idempotent start");
        var busy = await client.CommandAsync("Tests.Start", new { scenario = "failure" });
        Check(busy.ReasonId == "busy", "concurrent start refused");
        var conflict = await client.CommandAsync("Tests.Start", new { scenario = "failure" }, operation);
        Check(conflict.ReasonId == "id_conflict", "conflicting ID refused");
        var again = await client.ConnectAsync(core);
        Check(again.OperationId == operation && again.Status == "running" && process.Id == client.ProcessId, "reconnect in flight");
        var stale = await client.CommandAsync("Operations.Cancel", new { operation_id = Guid.NewGuid() });
        Check(stale.ReasonId == "stale_operation" && stale.Status == "running", "stale cancellation");
        var stop = await client.CommandAsync("Operations.Cancel", new { operation_id = operation });
        Check(stop.Status == "cancelled", "cancel");
        var current = await client.CommandAsync("System.GetState");
        Check(current.StateRevision == stop.StateRevision && current.Status == "cancelled", "snapshot");
        var ended = await client.CommandAsync("Tests.Start", new { scenario = "success" }, operation);
        Check(ended.Status == "cancelled", "no replay after cancellation");
        await client.ShutdownAsync();
        Check(process.HasExited && client.ExitCode == 0, "clean shutdown");
        using var crash = new CoreClient();
        await crash.ConnectAsync(core);
        using var child = Process.GetProcessById(crash.ProcessId);
        _ = child.Handle;
        await crash.CommandAsync("Tests.Start", new { scenario = "success" });
        crash.Dispose();
        await child.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(2));
        Check(child.HasExited, "owner job cleanup");
        using var interrupted = new CoreClient();
        await interrupted.ConnectAsync(core);
        using var owned = Process.GetProcessById(interrupted.ProcessId);
        await interrupted.CommandAsync("Tests.Start", new { scenario = "success" });
        owned.Kill();
        await owned.WaitForExitAsync();
        await Until(() => !interrupted.Online);
        var restarted = await interrupted.ConnectAsync(core);
        Check(restarted.Status == "idle" && restarted.OperationId == null, "clean restart after Core exit");
        await interrupted.ShutdownAsync();
    }

    private static void Capture(MainWindow window, string folder, string name)
    {
        window.UpdateLayout();
        var body = (FrameworkElement)window.Content;
        var bmp = new RenderTargetBitmap((int)body.ActualWidth, (int)body.ActualHeight, 96, 96, PixelFormats.Pbgra32);
        bmp.Render(body);
        var png = new PngBitmapEncoder();
        png.Frames.Add(BitmapFrame.Create(bmp));
        using var f = File.Create(Path.Combine(folder, name + ".png"));
        png.Save(f);
    }

    private static async Task WindowAsync(string core, string folder)
    {
        using var model = new Dashboard(core);
        var window = new MainWindow(model)
        {
            ShowActivated = false, ShowInTaskbar = false, WindowStartupLocation = WindowStartupLocation.Manual,
            Left = -16000, Top = -16000
        };
        window.Show();
        await Until(() => model.Online && model.CanAct);
        Check(model.Simple && !model.CanExport, "Dumb-mode");
        Capture(window, folder, "FLURUX-0.9.1-dev");
        var run = new ButtonAutomationPeer(window.Run);
        ((IInvokeProvider)run.GetPattern(PatternInterface.Invoke)!).Invoke();
        await Until(() => model.Running);
        await Until(() => model.CanExport);
        Check(model.Progress == 4 && model.Result == "Код 0", "complete through UI");
        var report = model.Report();
        Check(report.Contains("Код 0") && !report.Contains(core) && !report.Contains(Environment.UserName + "\\"),
            "local report");
        File.WriteAllText(Path.Combine(folder, "sample.txt"), report, Encoding.UTF8);
        var toggle = new CheckBoxAutomationPeer(window.ModeToggle);
        ((IToggleProvider)toggle.GetPattern(PatternInterface.Toggle)!).Toggle();
        Check(!model.Simple, "full mode");
        model.Simulate = true;
        await model.ActAsync();
        await Until(() => model.CanExport);
        Check(model.Progress == 3 && model.Result == "Код 42", "controlled failure");
        window.Width = 800;
        window.Height = 590;
        await Task.Delay(160);
        Capture(window, folder, "FLURUX-0.9.1-dev-detail");
        var edge = window.Options.TranslatePoint(new Point(0, window.Options.ActualHeight), window.Shell);
        Check(edge.Y <= window.Shell.ActualHeight - 42, "options visible at 800x590");
        await model.ActAsync();
        await model.ActAsync();
        Check(model.Result == "Отменено", "UI cancel");
        window.Close();
        await Until(() => !window.IsVisible);
    }

    private static async Task WorkspaceAsync(string core, string folder, string workspace)
    {
        using var model = new Dashboard(core);
        using var backend = new WorkspaceClient(workspace);
        RouteState? state = null;
        backend.Changed += s => state = s;
        backend.Lost += reason => Console.Error.WriteLine(reason);
        var window = new MainWindow(model, backend)
        {
            ShowActivated = false, ShowInTaskbar = false, WindowStartupLocation = WindowStartupLocation.Manual,
            Left = -16000, Top = -16000
        };
        window.Show();
        try
        {
            await Until(() => state != null && window.Connect.IsEnabled);
            Check(window.Country.Items.Count >= 30 && window.Route.Items.Count == 3, "route and region choices");
            Check(state!.Simple && !state.Active && state.Status == "Отключено", "real workspace ready");
            Capture(window,folder,"home");
            window.Country.SelectedIndex = 1;
            await Until(() => state.Region == (string)window.Country.Items[1]);
            window.Route.SelectedIndex = 1;
            await Until(() => state.Route == "Zapret-FLURUX" && window.Flags.IsVisible);
            window.Services.SelectedIndex = 1;
            await Until(() => state.Services == "Только YouTube" && !window.Voice.IsEnabled);
            var toggle = new CheckBoxAutomationPeer(window.ModeToggle);
            ((IToggleProvider)toggle.GetPattern(PatternInterface.Toggle)!).Toggle();
            await Until(() => !state.Simple && window.Tools.IsVisible);
            Capture(window,folder,"full");
            window.Route.SelectedIndex = 2;
            await Until(() => window.Dual.IsVisible);
            window.Width = 800;
            window.Height = 590;
            await Task.Delay(150);
            Capture(window, folder, "combined");
            backend.Send("motion","on");
            await Until(() => window.Rotor.Moving);
            var frames = window.Rotor.Frames;
            await Until(() => window.Rotor.Frames > frames + 3);
            Check(true, "3D animation advances");
            var motion = new ButtonAutomationPeer(window.Motion);
            ((IInvokeProvider)motion.GetPattern(PatternInterface.Invoke)!).Invoke();
            await Until(() => state.Motion == "off" && !window.Rotor.Moving);
            frames = window.Rotor.Frames;
            await Task.Delay(280);
            Check(window.Rotor.Frames == frames, "pause stops frame work");
            backend.Send("motion","on");
            await Until(() => window.Rotor.Moving);
            window.WindowState = WindowState.Minimized;
            await Until(() => !window.Rotor.Moving);
            window.WindowState = WindowState.Normal;
            await Until(() => window.Rotor.Moving);
            Check(true, "minimize and restore");
        }
        finally
        {
            window.Close();
            await Until(() => !window.IsVisible);
        }
    }

    [STAThread]
    private static int Main(string[] args)
    {
        var app = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
        app.Startup += async (_, _) =>
        {
            try
            {
                var core = Path.GetFullPath(args[0]);
                var folder = Directory.CreateDirectory(args[1]).FullName;
                if (args.Length == 3) await WorkspaceAsync(core, folder, Path.GetFullPath(args[2]));
                else
                {
                    await ProtocolAsync(core);
                    await WindowAsync(core, folder);
                }
                app.Shutdown(0);
            }
            catch (Exception error)
            {
                Console.Error.WriteLine(error);
                app.Shutdown(1);
            }
        };
        return app.Run();
    }
}
