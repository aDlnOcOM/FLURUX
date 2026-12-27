using Flurux.Desktop;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json.Nodes;
using System.Windows;
using System.Windows.Automation.Peers;
using System.Windows.Controls;
using System.Windows.Input;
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

    private static async Task Until(Func<bool> condition, int timeoutSeconds = 10)
    {
        var elapsed = Stopwatch.StartNew();
        while (!condition())
        {
            if (elapsed.Elapsed > TimeSpan.FromSeconds(timeoutSeconds)) throw new TimeoutException();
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
        for (int attempt = 0; attempt < 8; attempt++)
        {
            using var fast = new CoreClient();
            await fast.ConnectAsync(core);
            await fast.ShutdownAsync();
            Check(fast.ExitCode == 0, "shutdown acknowledgement " + (attempt + 1));
        }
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

    private static void CheckChannel(MainWindow window)
    {
        var marker = Environment.GetEnvironmentVariable("FLURUX_BUILD_ID");
        var version = typeof(MainWindow).Assembly.GetName().Version!.ToString(3);
        var valid = $"stable-{version}-{new string('b', 40)}-12345";
        Check(Flurux.Desktop.App.IsStableRelease(valid, null) &&
            Flurux.Desktop.App.IsStableRelease(valid, valid) &&
            !Flurux.Desktop.App.IsStableRelease(valid, valid + "0") &&
            !Flurux.Desktop.App.IsStableRelease(valid.Replace(version, "0.0.0"), null) &&
            !Flurux.Desktop.App.IsStableRelease(valid.Replace("stable-", "dev-"), null) &&
            !Flurux.Desktop.App.IsStableRelease(valid + "\n", null) &&
            !Flurux.Desktop.App.IsStableRelease(null, null), "desktop rejects foreign and malformed release markers");
        bool stable = marker?.StartsWith("stable-", StringComparison.Ordinal) == true;
        Check(Flurux.Desktop.App.StableBuild == stable && window.BuildLabel.Text.StartsWith(version, StringComparison.Ordinal)
            && window.BuildLabel.Text.Contains("DEV", StringComparison.Ordinal) != stable
            && window.Title.Contains("DEV", StringComparison.Ordinal) != stable, "desktop title matches the requested channel");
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
        CheckChannel(window);
        Check(window.WindowStyle == WindowStyle.None &&
            System.Windows.Shell.WindowChrome.GetWindowChrome(window) is
                { UseAeroCaptionButtons: false, CaptionHeight: > 0 } chrome &&
            chrome.ResizeBorderThickness.Left > 0 &&
            new[] { window.MinimizeButton, window.Zoom, window.CloseButton }.All(b =>
                b.IsVisible && b.Focusable && b.ToolTip != null &&
                !string.IsNullOrWhiteSpace(System.Windows.Automation.AutomationProperties.GetName(b))),
            "single custom title bar with named controls and resize handles");
        Check(model.Simple && !model.CanExport, "Dumb-mode");
        Click(window.CoreButton);
        await Until(() => model.Running && model.CanAct && window.MovingBlocks == 0);
        window.UpdateLayout();
        double ratio = window.CoreCard.ActualWidth * window.CoreCard.ActualHeight /
            (window.Shell.ActualWidth * window.Shell.ActualHeight);
        Check(window.Home.IsVisible && window.CoreOverlay.IsVisible && ratio is > .11 and < .14 &&
            window.CoreSteps.Items.Count == 4 && Children<Button>(window.CoreCard).Count() == 1,
            "compact overlay with four steps and one button");
        Check(model.Checks[2].State == "active", "live process responses");
        await Until(() => window.TorInterface.Text.StartsWith("Адаптер TOR · ", StringComparison.Ordinal)
            && !window.TorInterface.Text.EndsWith("…", StringComparison.Ordinal));
        Check(!window.TorInterface.Text.Contains("подключён"), "native adapter status is separate from exit verification");
        Capture(window,folder,"core-running");
        window.DismissCore();
        Check(window.Home.IsVisible && !window.CoreOverlay.IsVisible && model.Running, "dismiss preserves the test");
        Click(window.CoreButton);
        await Until(() => model.CanExport);
        Check(model.Progress == 4 && model.Result == "Код 0", "complete through UI");
        await Until(() => window.MovingBlocks == 0);
        Check(model.Checks.All(s => s.State == "ok") && window.CoreOutcome.Text == "Проверка пройдена", "success summary");
        Capture(window, folder, "FLURUX-1.1.0");
        var report = model.Report();
        Check(report.Contains("Код 0") && !report.Contains(core) && !report.Contains(Environment.UserName + "\\"),
            "local report");
        File.WriteAllText(Path.Combine(folder, "sample.txt"), report, Encoding.UTF8);
        var toggle = new CheckBoxAutomationPeer(window.ModeToggle);
        ((IToggleProvider)toggle.GetPattern(PatternInterface.Toggle)!).Toggle();
        Check(!model.Simple, "full mode");
        model.Simulate = true;
        Click(window.Run);
        await Until(() => model.Running);
        await Until(() => model.CanExport);
        Check(model.Progress == 3 && model.Result == "Код 42", "controlled failure");
        window.Width = 800;
        window.Height = 590;
        await Task.Delay(160);
        Capture(window, folder, "FLURUX-1.1.0-detail");
        var edge = window.CoreCard.TranslatePoint(new Point(0, window.CoreCard.ActualHeight), window.Shell);
        Check(edge.Y <= window.Shell.ActualHeight - 42 && model.Checks[2].State == "error" &&
            window.CoreOutcome.Text.Contains("этапе 3") && window.CoreOutcome.Text.Contains("42"), "failure location at 800x590");
        Click(window.Run);
        await Until(() => model.Running && model.CanAct);
        Click(window.Run);
        await Until(() => model.CanExport);
        Check(model.Result == "Отменено" && model.Outcome == "Проверка отменена", "UI cancel");
        window.Close();
        await Until(() => !window.IsVisible);
    }

    private static IEnumerable<T> Children<T>(DependencyObject parent) where T : DependencyObject
    {
        for (int i=0; i<VisualTreeHelper.GetChildrenCount(parent); i++)
        {
            var child = VisualTreeHelper.GetChild(parent,i);
            if (child is T found) yield return found;
            foreach (var item in Children<T>(child)) yield return item;
        }
    }

    private static void Click(Button button)
    {
        if (!button.IsEnabled) throw new InvalidOperationException("disabled button " + button.Content);
        button.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
    }

    private static void CheckPlanning(MainWindow window, RouteState idle, string folder)
    {
        // Exercise layout with deterministic session data, without touching a user's network.
        var sample = idle with {
            Active = true, CanPlan = true, Tor = true, Rotate = true,
            Enabled = true, Status = "Подключено", Action = "Отключиться",
            Hint = "Tor работает в окне Edge и программах с SOCKS5.",
            CurrentRoute = "TOR", Route = "TOR", TorScope = "Всё, кроме исключений",
            Notice = "", Exit = "Нидерланды · 192.0.2.4 · 91 мс", Region = "Германия",
            MultiPath = true, AutoPaths = false, Paths = "Несколько путей",
            LivePaths = "Связаны · 2   /   Принимают данные · 1",
            Comparison = [
                new("Маршрут", "TOR", "TOR"),
                new("Выбор страны", "Нидерланды", "Германия"),
                new("Транспорт TOR", "Прямое подключение", "Прямое подключение"),
                new("Область TOR", "Только SOCKS5 и окно Edge", "Всё, кроме исключений"),
                new("Пути TOR", "Пути · авто", "Несколько путей")
            ]
        };
        window.Display(sample);
        Capture(window, folder, "plan-compact");
        Check(window.PlanPanel.IsVisible && window.LiveActions.IsVisible && window.MultiPath.IsEnabled &&
            !window.Rotor.IsVisible && !window.Components.IsEnabled && window.PlanSummary.Text.Contains("3") &&
            window.LiveBackup.IsVisible && !window.IdleActions.IsVisible &&
            window.TorPaths.TranslatePoint(new Point(0,window.TorPaths.ActualHeight),window).Y < window.ActualHeight - 34 &&
            window.Country.TranslatePoint(new Point(0,window.Country.ActualHeight),window).Y < window.ActualHeight - 42,
            "session fixture keeps next country, live actions and comparison at 800x590");
        Click(window.ComparePlan);
        window.UpdateLayout();
        Check(window.PlanDetails.IsVisible && window.PlanRows.Items.Count == 5 &&
            window.ExitText.Text.Contains("Нидерланды") && window.Country.Text == "Германия" &&
            window.LivePaths.Text.Contains("Принимают") && window.TorPaths.Text == "Несколько путей",
            "session fixture separates measured status and planned options");
        window.Display(sample with { Simple = true, Comparison = [new("Пути TOR", "Пути · авто", "Один путь")] });
        Check(window.PlanDetails.IsVisible && window.PlanSummary.Text.Contains("Один путь") &&
            window.SimplePreferences.IsVisible, "mode change keeps comparison expanded");
        window.Display(sample with { Route = "Zapret-FLURUX", CanPlan = false });
        Check(!window.Rotate.IsVisible && window.Same.IsVisible && window.Copy.IsVisible &&
            !window.Route.IsEnabled && window.RouteLabel.Text == "TOR",
            "session fixture hides rotation to an invisible country and locks edits on stop");
        window.Width = 1050;
        window.Height = 850;
        window.Display(sample);
        Capture(window, folder, "plan-compare");
        Click(window.ComparePlan);
        Check(!window.PlanDetails.IsVisible && window.Rotor.IsVisible, "comparison folds on a large window");
        window.Display(idle);
        window.Width = 800;
        window.Height = 590;
        window.UpdateLayout();
        Check(!window.PlanPanel.IsVisible && !window.LiveActions.IsVisible &&
            window.PlanRows.Items.Count == 0 && window.Route.IsEnabled && window.IdleActions.IsVisible,
            "stopped session clears comparison and restores draft");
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
            Check(state!.Simple && !state.Active && state.Status == "Отключено" && !window.Sidebar.IsVisible && window.SimplePreferences.IsVisible, "real workspace ready");
            CheckChannel(window);
            Capture(window,folder,"home");
            Check(window.TorRouting.IsVisible && state.Route == "TOR", "dedicated TOR route");
            window.MultiPath.IsChecked = true;
            await Until(() => state.MultiPath && state.Paths == "Несколько путей");
            Click(window.TorScope);
            await Until(() => state.Editor?.Key == "dialog1" && window.MovingBlocks == 0);
            var scope = Children<ComboBox>(window.EditorBody).Single();
            scope.SelectedIndex = 3;
            await Until(() => Children<TextBox>(window.EditorBody).Count(box => box.IsEnabled && !box.IsReadOnly) >= 2);
            await Task.Delay(250);
            Capture(window,folder,"tor-scope");
            TextBox SiteRules() => Children<TextBox>(window.EditorBody)
                .Single(b => System.Windows.Automation.AutomationProperties.GetName(b) == "Сайты и сети TOR");
            Button AuditAction(string text) => Children<Button>(window.EditorBody)
                .Single(b => b.Content is TextBlock label && label.Text == text);
            bool Mentions(string text) => Children<TextBlock>(window.EditorBody).Any(b => b.Text.Contains(text));
            const string sample = "example.test, EXAMPLE.test\nshop.example.test\nportal.example.ru\n192.0.2.0/24 192.0.2.7";
            SiteRules().Text = sample;
            Click(AuditAction("Проверить списки…"));
            await Until(() => state.Editor?.Key == "dialog2" && window.MovingBlocks == 0 && Mentions("Повторов 1"));
            var findings = Children<ListBox>(window.EditorBody).Single();
            Check(findings.Items.Count == 4, "TOR list overlap count");
            findings.SelectedIndex = 1;
            await Until(() => Mentions("Перекрытия · Входит в домены РФ"));
            Capture(window,folder,"tor-audit");
            Click(AuditAction("Убрать повторы"));
            await Until(() => Mentions("Повторов убрано · 1"));
            Check(!AuditAction("Убрать повторы").IsEnabled, "TOR duplicate removal only once");
            Click(AuditAction("Отменить очистку"));
            await Until(() => Mentions("Исходный черновик восстановлен"));
            Children<ListBox>(window.EditorBody).Single().SelectedIndex = 2;
            await Until(() => Mentions("Перекрытия · Входит в другую сеть"));
            Click(AuditAction("Перейти к записи"));
            await Until(() => state.Editor?.Key == "dialog1" && window.MovingBlocks == 0);
            await Until(() => SiteRules().SelectedText == "192.0.2.7");
            Check(true, "TOR audit selects the correct token in a multiline list");
            Check(SiteRules().Text.Replace("\r\n","\n") == sample, "TOR cleanup undo restores the draft");
            Click(AuditAction("Сравнить…"));
            await Until(() => state.Editor?.Key == "dialog2" && window.MovingBlocks == 0 && Mentions("База РФ"));
            Check(Children<TextBox>(window.EditorBody).Any(b => b.IsReadOnly && b.Text.Contains("portal.example.ru")),
                "TOR comparison displays a read-only copy of unsaved rules");
            Capture(window,folder,"tor-comparison");
            Click(AuditAction("К спискам"));
            await Until(() => state.Editor?.Key == "dialog1" && window.MovingBlocks == 0);
            SiteRules().Text = "";
            Click(Children<Button>(window.EditorBody).Single(b => b.Content is TextBlock { Text: "Маршруты Windows…" }));
            await Until(() => state.Editor?.Key == "dialog2" && window.MovingBlocks == 0);
            Click(Children<Button>(window.EditorBody).Single(b => b.Content is TextBlock { Text: "Обновить снимок" }));
            await Until(() => Children<TextBlock>(window.EditorBody).Any(b => b.Text.StartsWith("Снимок от ")));
            Check(Children<TextBlock>(window.EditorBody).Any(b => b.Text == "Нет активного сеанса TOR"),
                "Windows route lookup does not imply a live TOR session");
            Capture(window,folder,"tor-windows");
            Click(window.EditorBack);
            await Until(() => state.Editor?.Key == "dialog1" && window.MovingBlocks == 0);
            Check(Children<ComboBox>(window.EditorBody).Single().SelectedIndex == 3, "TOR draft survives Windows lookup");
            Click(Children<Button>(window.EditorBody).Single(b => b.Content is TextBlock {Text: "Проверить правило…"}));
            await Until(() => state.Editor?.Key == "dialog2" && window.MovingBlocks == 0);
            var example = Children<TextBox>(window.EditorBody)
                .Single(b => System.Windows.Automation.AutomationProperties.GetName(b) == "Домен без https://");
            example.Text = "shop.example.ru";
            Click(Children<Button>(window.EditorBody).Single(b => b.Content is TextBlock { Text: "Рассчитать маршрут" }));
            await Until(() => Children<TextBlock>(window.EditorBody).Any(b => b.Text.Contains("Домены РФ · ru")));
            Check(Children<TextBlock>(window.EditorBody).Any(b => b.Text.Contains("Напрямую · виден ваш IP")),
                "offline TOR rule preview in nested editor");
            Capture(window,folder,"tor-preview");
            example.Text = "example.test";
            var addressField = Children<TextBox>(window.EditorBody)
                .Single(b => System.Windows.Automation.AutomationProperties.GetName(b) == "IP сайта · IPv4 или IPv6");
            var ruList = Path.Combine(workspace, "src", "route_manager", "assets", "tor-ru.txt");
            addressField.Text = File.ReadLines(ruList).First(line => !line.StartsWith('#')).Split('/')[0];
            Click(AuditAction("Рассчитать маршрут"));
            const string omitIps = "Отключить сети РФ в черновике";
            await Until(() => Mentions("Сети РФ · ") && AuditAction(omitIps).IsEnabled);
            Capture(window,folder,"tor-ru-warning");
            Click(AuditAction(omitIps));
            await Until(() => Mentions("Сети РФ выключены в черновике"));
            Check(!AuditAction(omitIps).IsEnabled, "TOR preview rechecks the draft without the RU network list");
            Click(window.EditorBack);
            await Until(() => state.Editor?.Key == "dialog1" && window.MovingBlocks == 0);
            Check(Children<ComboBox>(window.EditorBody).Single().SelectedIndex == 3, "TOR draft restored after preview");
            SiteRules().Text = "saved.example.test";
            Click(AuditAction("Сохранить"));
            await Until(() => state.TorScope == "Всё, кроме исключений" && Mentions("Сохранено."));
            Click(window.EditorBack);
            await Until(() => window.Home.IsVisible && state.Editor == null);
            window.MultiPath.IsChecked = false;
            await Until(() => !state.MultiPath && state.Paths == "Один путь");
            Check(true, "TOR scope and Conflux preference");
            Click(window.AutoPaths);
            await Until(() => state.AutoPaths && state.Paths == "Пути · авто" && !window.AutoPaths.IsEnabled);
            Check(!state.MultiPath, "Restore automatic TOR path selection on the dashboard");
            backend.Send("open","simple");
            await Until(() => state.Editor?.Key == "simple" && window.MovingBlocks == 0);
            Click(AuditAction("Производительность Tor…"));
            await Until(() => state.Editor?.Key == "dialog1" && window.MovingBlocks == 0);
            var trialButton = AuditAction("Длительный тест TOR");
            var position = trialButton.TranslatePoint(new Point(0,0),window);
            Check(position.Y >= 60 && position.Y + trialButton.ActualHeight < window.ActualHeight - 42 &&
                position.X >= 0 && position.X + trialButton.ActualWidth < window.ActualWidth,
                "TOR trial action is visible without scrolling");
            Capture(window,folder,"tor-performance");
            Click(trialButton);
            await Until(() => state.Editor?.Key == "services_test" && window.MovingBlocks == 0 && Mentions("Сравнение Conflux"));
            Check(!Mentions("Сервер UDP") && !Mentions("Сайт Discord"), "TOR playback trial excludes direct tests");
            Capture(window,folder,"tor-trial");
            Click(window.EditorBack);
            await Until(() => state.Editor?.Key == "simple" && window.MovingBlocks == 0);
            Click(window.EditorBack);
            await Until(() => state.Editor == null && window.Home.IsVisible && window.MovingBlocks == 0);
            Click(window.CoreButton);
            await Until(() => window.CoreOverlay.IsVisible && model.CanExport && window.MovingBlocks == 0);
            Check(window.Home.IsVisible && window.CoreSteps.Items.Count == 4 && window.Run.IsEnabled &&
                model.Progress == 4 && !state.Active, "core test keeps the current connection page");
            Capture(window,folder,"core-popup");
            window.DismissCore();
            Click(window.Toolbar.Children.OfType<Button>().First());
            await Until(() => window.Editor.IsVisible && state.Editor?.Key == "simple");
            if (SystemParameters.ClientAreaAnimation && !SystemParameters.HighContrast)
                Check(window.MovingBlocks >= 4, "staggered editor entrance");
            await Until(() => window.MovingBlocks == 0);
            Capture(window,folder,"preferences");
            Check(!window.Home.IsVisible && !window.CoreOverlay.IsVisible && !window.Rotor.Moving, "only editor is visible");
            var choice = Children<ComboBox>(window.EditorBody).First();
            choice.SelectedIndex = 1;
            await Until(() => state.Bridge == (string)choice.SelectedItem);
            Click(Children<Button>(window.EditorBody).First(b => b.Content is TextBlock { Text: "Готово" }));
            await Until(() => window.Home.IsVisible && window.Bridge.SelectedIndex == 1);
            Check(true,"preferences applied in place");
            foreach (var key in new[] {"incidents","guide","backup","settings","connection","zapret","flurux","cascade","mesh","dns","log","tests","help"})
            {
                backend.Send("open",key);
                await Until(() => window.Editor.IsVisible && state.Editor?.Key == (key == "incidents" ? "dialog1" : key));
                await Until(() => window.MovingBlocks == 0);
                Check(state.Editor!.Content.Kind.Length > 0 && window.EditorBody.Children.Count > 0, "inline " + key);
                Capture(window,folder,key);
                if (key == "incidents")
                {
                    Click(Children<Button>(window.EditorBody).First(b => b.Content is TextBlock { Text: "Снимок среды" }));
                    await Until(() => Children<TextBox>(window.EditorBody).Any(box =>
                        box.IsReadOnly && box.Text.Contains("Снимок среды №") && box.Text.Contains("WPF · уровень")), 35);
                    Capture(window, folder, "environment");
                    Click(Children<Button>(window.EditorBody).First(b => b.Content is TextBlock { Text: "Подготовить ZIP…" }));
                    await Until(() => state.Editor?.Key == "dialog2" && window.MovingBlocks == 0);
                    var hardware = Children<CheckBox>(window.EditorBody).Single(b =>
                        b.Content is TextBlock { Text: "Оборудование без названий моделей" });
                    ComboBox Files() => Children<ComboBox>(window.EditorBody).Single();
                    Check(hardware.IsChecked == false && !Files().Items.Contains("hardware.json"), "hardware is opt-in");
                    var peer = new CheckBoxAutomationPeer(hardware);
                    ((IToggleProvider)peer.GetPattern(PatternInterface.Toggle)!).Toggle();
                    await Until(() => Files().Items.Contains("hardware.json"));
                    Files().SelectedItem = "hardware.json";
                    await Until(() => Children<TextBox>(window.EditorBody).Any(box => box.IsReadOnly
                        && box.Text.Contains("\"sources\"") && !box.Text.Contains("\"name\"")
                        && !box.Text.Contains("\"session_id\"") && !box.Text.Contains("\"model\"")));
                    await Until(() => window.MovingBlocks == 0);
                    Capture(window, folder, "hardware-preview");
                    var undo = new CheckBoxAutomationPeer(Children<CheckBox>(window.EditorBody).Single(b =>
                        b.Content is TextBlock { Text: "Оборудование без названий моделей" }));
                    ((IToggleProvider)undo.GetPattern(PatternInterface.Toggle)!).Toggle();
                    await Until(() => !Files().Items.Contains("hardware.json") &&
                        Children<TextBox>(window.EditorBody).Any(box => box.IsReadOnly && box.Text.Contains("FLURUX 1.1.0")));
                    Check(Files().SelectedItem is "summary.txt", "removing hardware restores the redacted summary");
                    Click(window.EditorBack);
                    await Until(() => state.Editor?.Key == "dialog1");
                }
                if (key == "flurux")
                {
                    Click(Children<Button>(window.EditorBody).First(b => b.Content is "Итог"));
                    await Until(() => Children<TextBox>(window.EditorBody)
                        .Any(box => box.IsReadOnly && box.Text.Contains("После автоподбора")));
                    await Until(() => window.MovingBlocks == 0);
                    Check(window.Editor.IsVisible && !window.Home.IsVisible &&
                        Children<ComboBox>(window.EditorBody).Any(box => box.Items.Count == 3),
                        "offline selection review in current window");
                    Check(Children<Button>(window.EditorBody).Any(b => b.Content is TextBlock { Text: "Открыть JSON…" } && b.IsEnabled)
                        && Children<Button>(window.EditorBody).Any(b => b.Content is TextBlock { Text: "Сохранить JSON…" } && !b.IsEnabled),
                        "review import available and export waits for a report");
                    Check(Children<Button>(window.EditorBody).Any(b => b.Content is TextBlock { Text: "Замеры" } && !b.IsEnabled),
                        "service measurements wait for a matching diagnostic run");
                    Check(Children<Button>(window.EditorBody).Any(b => b.Content is TextBlock { Text: "Этапы" } && !b.IsEnabled),
                        "timeline waits for a recorded attempt");
                    Check(Children<Button>(window.EditorBody).Any(b => b.Content is TextBlock { Text: "Задачи" } && !b.IsEnabled),
                        "task review waits for a recorded attempt");
                    Capture(window, folder, "selection-review");
                }
                if (key=="help")
                {
                    var topics = Children<ListBox>(window.EditorBody).Single();
                    topics.UpdateLayout();
                    var second = (ListBoxItem)topics.ItemContainerGenerator.ContainerFromIndex(1);
                    foreach (double x in new[] { 5.0, 35.0, second.ActualWidth - 5.0 })
                    {
                        var point = second.TranslatePoint(new Point(x, second.ActualHeight / 2), topics);
                        var hit = topics.InputHitTest(point) as DependencyObject;
                        Check(hit != null && ItemsControl.ContainerFromElement(topics,hit) == second,
                            "help row accepts a single click across its width");
                    }
                    topics.SelectedIndex = 1;
                    await Until(() => Children<TextBox>(window.EditorBody).Any(box =>
                        box.IsReadOnly && box.Text.Contains("Переключатель Dumb-mode")));
                    topics.SelectedIndex = 2;
                    await Until(() => Children<TextBox>(window.EditorBody).Any(box =>
                        box.IsReadOnly && box.Text.Contains("winws.exe") && box.Text.Contains("winws2.exe")));
                    Check(topics.SelectedIndex == 2, "single help selections open two different articles");
                    Capture(window,folder,"help-selection");
                    var query = Children<TextBox>(window.EditorBody).First(b => !b.IsReadOnly);
                    query.Text = "Discord";
                    await Until(() => Children<ListBox>(window.EditorBody).Single().Items.Count is >0 and <40);
                    Check(query.Text == "Discord", "help search survives refresh");
                    Children<TextBox>(window.EditorBody).First(b => !b.IsReadOnly).Text = "Сравнение Zapret";
                    await Until(() => Children<TextBox>(window.EditorBody).Any(box =>
                        box.IsReadOnly && box.Text.Contains("winws.exe") && box.Text.Contains("winws2.exe")
                        && box.Text.Contains("Zapret-FLURUX") && box.Text.Contains("Автоподбор")));
                    await Until(() => window.MovingBlocks == 0);
                    Check(window.Editor.IsVisible && !window.Home.IsVisible, "inline Zapret comparison");
                    Capture(window, folder, "zapret-comparison");
                }
                Click(window.EditorBack);
                await Until(() => window.Home.IsVisible);
            }
            backend.Send("system");
            await Until(() => window.Question.IsVisible);
            Click(window.AnswerNo);
            await Until(() => !window.Question.IsVisible && window.Home.IsEnabled);
            Check(true, "administrator prompt dismissed in place");
            window.Country.SelectedIndex = 1;
            await Until(() => state.Region == (string)window.Country.Items[1]);
            window.Route.SelectedIndex = 1;
            await Until(() => state.Route == "Zapret-FLURUX" && window.Flags.IsVisible);
            window.Services.SelectedIndex = 1;
            await Until(() => state.Services == "Только YouTube" && !window.Voice.IsEnabled);
            var toggle = new CheckBoxAutomationPeer(window.ModeToggle);
            ((IToggleProvider)toggle.GetPattern(PatternInterface.Toggle)!).Toggle();
            // The ScrollViewer creates its content presenter on the first layout after the mode switch.
            await Until(() => !state.Simple && window.Sidebar.IsVisible && window.Sidebar.IsArrangeValid &&
                window.EditorNav.IsLoaded && window.EditorNav.ActualHeight > 0 &&
                Children<Button>(window.Sidebar).Any(button => button.Tag as string == "home" && button.IsVisible));
            var pageKeys = Children<Button>(window.Sidebar).Select(button => button.Tag).OfType<string>().ToArray();
            Check(pageKeys.Length == 13 && pageKeys.Distinct().Count() == 13,
                "all 13 navigation sections are present exactly once after layout");
            Button Section(string key) => Children<Button>(window.Sidebar).Single(b => b.Tag as string == key);
            bool Active(string key) => System.Windows.Automation.AutomationProperties.GetItemStatus(Section(key)) == "Открыто";
            Check(Active("home") && window.PinnedNav.IsVisible && window.Sidebar.ActualWidth > 150 &&
                !window.SimplePreferences.IsVisible && !window.Tools.IsVisible &&
                Children<Button>(window.Sidebar).All(b => b.Focusable && !string.IsNullOrEmpty(
                    System.Windows.Automation.AutomationProperties.GetName(b))), "full navigation has accessible names and a single home marker");
            Capture(window,folder,"full");
            Click(window.ToggleSidebar);
            await Until(() => window.Sidebar.ActualWidth < 80);
            Click(window.ToggleSidebar);
            await Until(() => window.Sidebar.ActualWidth > 150);
            Click(Section("cascade"));
            await Until(() => state.Editor?.Key == "cascade" && Active("cascade"));
            await Until(() => window.MovingBlocks == 0);
            Capture(window,folder,"navigation");
            var nested = Children<Button>(window.EditorBody).First(b => b.Content is string label && label.StartsWith("Вход"));
            string path = state.Editor!.Path;
            Click(nested);
            await Until(() => state.Editor?.Path != path);
            Check(window.Editor.IsVisible && Children<PasswordBox>(window.EditorBody).Any(), "nested route tab and masked password");
            Click(Section("dns"));
            await Until(() => state.Editor?.Key == "dns");
            Check(Children<ComboBox>(window.EditorBody).Any(b=>b.Items.Count>3), "DNS loaded without native window");
            Click(Section("settings"));
            await Until(() => Active("settings"));
            Click(window.AppearanceButton);
            await Until(() => window.Appearance.IsVisible && window.MenuChoice.SelectedIndex == 2);
            window.DensityChoice.SelectedIndex = 1;
            window.MotionChoice.SelectedIndex = 1;
            await Until(() => state.Layout?.Density == "compact" && state.Motion == "reduced");
            Check(Section("home").Height <= 32 && window.Editor.Margin.Left == 14, "compact navigation and editor");
            CheckBox Pin(string key) => window.PinChoices.Children.OfType<CheckBox>().Single(box => (string)box.Tag == key);
            foreach (var key in new[] { "dns", "flurux", "mesh" })
            {
                var peer = new CheckBoxAutomationPeer(Pin(key));
                ((IToggleProvider)peer.GetPattern(PatternInterface.Toggle)!).Toggle();
                await Until(() => state.Layout!.Pins.Contains(key));
            }
            Check(!Pin("tests").IsEnabled && Pin("dns").IsEnabled &&
                window.EditorNav.Children[1] == Section("dns") && window.EditorNav.Children[3] == Section("mesh"),
                "pin limit, ordering and unique navigation");
            Capture(window,folder,"appearance");
            Click(window.ResetAppearance);
            await Until(() => state.Layout is { Density: "normal", Menu: "auto", Pins.Length: 0 } && state.Motion == "system");
            Check(state.Route == "Zapret-FLURUX" && state.Services == "Только YouTube" && window.MenuChoice.SelectedIndex == 0 &&
                Pin("tests").IsEnabled && window.EditorNav.Children[1] == Section("incidents"),
                "appearance reset preserves the selected route and services");
            Click(window.AppearanceButton);
            TextBox LocalPort() => Children<TextBox>(window.EditorBody).Single(b =>
                System.Windows.Automation.AutomationProperties.GetName(b) == "Порт SOCKS5");
            string savedPort = LocalPort().Text;
            LocalPort().Text = "19876";
            Click(Section("mesh"));
            await Until(() => Active("mesh"));
            Click(Section("log"));
            await Until(() => Active("log"));
            Click(Section("home"));
            await Until(() => Active("home") && window.Home.IsVisible);
            Click(Section("settings"));
            await Until(() => Active("settings"));
            Check(LocalPort().Text == "19876", "fast page switch preserves pending editor changes");
            LocalPort().Text = savedPort;
            Click(Section("home"));
            await Until(() => Active("home"));

            void SearchKey(Key key)
            {
                var args = new KeyEventArgs(Keyboard.PrimaryDevice, PresentationSource.FromVisual(window), Environment.TickCount, key)
                    { RoutedEvent = Keyboard.PreviewKeyDownEvent };
                window.RaiseEvent(args);
                if (!args.Handled) throw new InvalidOperationException("unhandled search key " + key);
            }

            void PickSetting(string name)
            {
                if (!window.Finder.IsVisible) Click(window.FindSettings);
                window.Query.Text = name;
                Check(window.Finder.IsVisible && window.Matches.SelectedIndex == 0, "search results for " + name);
                SearchKey(Key.Enter);
            }
            Click(window.FindSettings);
            SearchKey(Key.Down);
            Check(window.Matches.SelectedIndex == 1, "Down selects a search result from the input");
            SearchKey(Key.Up);
            Check(window.Matches.SelectedIndex == 0, "Up restores the first result");
            window.Query.Text = "нет такой настройки";
            Check(window.Matches.Items.Count == 0 && window.NoMatch.IsVisible && !window.WorkspaceHost.IsEnabled,
                "empty search keeps the underlying workspace inactive");
            window.Query.Text = "";
            await Task.Delay(150);
            Capture(window,folder,"search");
            int lastResult = window.Matches.Items.Count - 1;
            window.Matches.SelectedIndex = lastResult;
            window.Matches.ScrollIntoView(window.Matches.SelectedItem);
            SearchKey(Key.Enter);
            await Until(() => Active("help"));
            Click(window.EditorBack);
            await Until(() => window.Finder.IsVisible);
            Check(window.Matches.SelectedIndex == lastResult && FocusManager.GetFocusedElement(window) is ListBoxItem &&
                Children<ScrollViewer>(window.Matches).First().VerticalOffset > 0,
                "search returns to the focused result and keeps scroll position");
            PickSetting("путь");
            await Until(() => state.Editor?.Key == "dialog1" && !window.Sidebar.IsVisible && window.MovingBlocks == 0);
            Check(FocusManager.GetFocusedElement(window) is CheckBox paths &&
                System.Windows.Automation.AutomationProperties.GetName(paths) == "Несколько путей · Conflux",
                "path search focuses Conflux without changing it");
            Click(window.EditorBack);
            await Until(() => window.Finder.IsVisible);
            Check(window.Query.Text == "путь" && window.Matches.SelectedIndex == 0, "Back restores the previous query");
            PickSetting("исключения");
            await Until(() => state.Editor?.Key == "dialog1" && window.MovingBlocks == 0);
            Check(FocusManager.GetFocusedElement(window) == SiteRules() && SiteRules().Text.Contains("saved.example.test"),
                "exclusion search reaches the saved TOR list");
            Click(window.EditorBack);
            await Until(() => window.Finder.IsVisible);
            PickSetting("порты TLS");
            await Until(() => state.Editor?.Key == "flurux" && Mentions("Порты TLS") && window.MovingBlocks == 0);
            Click(window.EditorBack);
            await Until(() => window.Finder.IsVisible);
            PickSetting("голос");
            await Until(() => Active("flurux") && Mentions("Discord · голос") && window.MovingBlocks == 0);
            Check(FocusManager.GetFocusedElement(window) is CheckBox voice &&
                System.Windows.Automation.AutomationProperties.GetName(voice) == "Discord · голос и STUN",
                "voice search opens the rules tab without toggling voice");
            Capture(window,folder,"search-voice");
            Click(Section("home"));
            await Until(() => Active("home") && window.Home.IsVisible);
            Click(Section("tor-scope"));
            await Until(() => state.Editor?.Key == "dialog1" && !window.Sidebar.IsVisible);
            Click(window.EditorBack);
            await Until(() => Active("home") && window.Home.IsVisible);
            Click(Section("zapret"));
            await Until(() => state.Editor?.Key == "zapret");
            await Until(() => window.MovingBlocks == 0);
            Check(window.EditorHead.Opacity == 1 && window.EditorBody.Opacity == 1, "rapid navigation settles");
            Click(window.EditorBack);
            await Until(() => window.Home.IsVisible);
            window.Route.SelectedIndex = 2;
            await Until(() => window.Dual.IsVisible);
            window.Width = 800;
            window.Height = 590;
            await Until(() => window.Sidebar.ActualWidth < 80 && window.Sidebar.IsArrangeValid &&
                window.Connect.IsArrangeValid && window.Components.IsArrangeValid);
            Check(window.Sidebar.ActualWidth < 80 && window.PinnedNav.IsVisible && window.FindLabel.Visibility == Visibility.Collapsed &&
                window.Connect.TranslatePoint(new Point(0,0),window).Y + window.Connect.ActualHeight < window.ActualHeight - 42,
                "800x590 keeps compact navigation and Connect in view");
            Check(window.Components.TranslatePoint(new Point(0,0),window).Y + window.Components.ActualHeight < window.ActualHeight - 42,
                "small screen shows secondary connection controls");
            Capture(window, folder, "combined");
            Click(window.FindSettings);
            await Task.Delay(150);
            Capture(window,folder,"compact-search");
            SearchKey(Key.Escape);
            Check(!window.Finder.IsVisible && window.WorkspaceHost.IsEnabled, "Esc dismisses only search");
            Click(Section("cascade"));
            await Until(() => Active("cascade") && window.MovingBlocks == 0);
            Capture(window,folder,"compact-routes");
            Click(Section("home"));
            await Until(() => window.Home.IsVisible && Active("home"));
            ((IToggleProvider)toggle.GetPattern(PatternInterface.Toggle)!).Toggle();
            await Until(() => state.Simple && window.SimplePreferences.IsVisible && !window.Sidebar.IsVisible);
            ((IToggleProvider)toggle.GetPattern(PatternInterface.Toggle)!).Toggle();
            await Until(() => !state.Simple && Active("home"));
            Check(window.Dual.IsVisible && state.Route == "Zapret-FLURUX + Tor", "mode switch keeps combined route");
            await Until(() => state.Revision >= backend.Sent && window.MovingBlocks == 0);
            CheckPlanning(window, state, folder);
            backend.Send("motion","on");
            await Until(() => window.Rotor.Moving);
            var frames = window.Rotor.Frames;
            await Until(() => window.Rotor.Frames > frames + 3);
            Check(true, "3D animation advances");
            await Until(() => window.Rotor.ActiveInterval.HasValue || window.Rotor.BackgroundInterval.HasValue);
            Check(backend.DisplayStats?.Invoke().Split(',').Length == 6, "WPF frame statistics");
            var menu = window.Motion.ContextMenu!;
            var reduced = menu.Items.OfType<MenuItem>().Single(i => (string)i.Tag == "reduced");
            reduced.RaiseEvent(new RoutedEventArgs(MenuItem.ClickEvent));
            await Until(() => state.Motion == "reduced" && window.Rotor.Preference == "reduced");
            Check(menu.Items.Count == 4, "motion menu and reduced mode");
            backend.Send("motion","on");
            await Until(() => state.Motion == "on" && window.Rotor.Moving);
            var motion = new ButtonAutomationPeer(window.Motion);
            ((IInvokeProvider)motion.GetPattern(PatternInterface.Invoke)!).Invoke();
            await Until(() => state.Motion == "off" && !window.Rotor.Moving);
            frames = window.Rotor.Frames;
            await Task.Delay(280);
            Check(window.Rotor.Frames == frames, "pause stops frame work");
            backend.Send("open","settings");
            await Until(() => window.Editor.IsVisible);
            Check(window.MovingBlocks == 0 && window.EditorHead.Opacity == 1, "reduced motion");
            Click(window.EditorBack);
            await Until(() => window.Home.IsVisible);
            backend.Send("motion","on");
            await Until(() => window.Rotor.Moving);
            window.WindowState = WindowState.Minimized;
            await Until(() => !window.Rotor.Moving);
            window.WindowState = WindowState.Normal;
            await Until(() => window.Rotor.Moving);
            Check(true, "minimize and restore");
            // Close in the same dispatcher turn. No delay to let the controller catch up.
            backend.Send("motion","reduced");
            backend.Send("layout-menu","icons");
            backend.Send("layout-density","compact");
            backend.Send("layout-pin","tests");
            backend.Send("region","Германия");
        }
        finally
        {
            window.Close();
            await Until(() => !window.IsVisible);
        }
        using var restored = new WorkspaceClient(workspace);
        RouteState? snapshot = null;
        restored.Changed += s => snapshot = s;
        restored.Start();
        try
        {
            await Until(() => snapshot != null);
            Check(snapshot!.Layout is { Menu: "icons", Density: "compact", Pins: ["tests"] },
                "navigation preferences survive immediate close and restart");
            Check(!snapshot!.Simple && snapshot.Motion == "reduced" && snapshot.Region == "Германия" &&
                snapshot.Route == "Zapret-FLURUX + Tor" && snapshot.Services == "Только YouTube",
                "preferences survive immediate close and process restart");

            static bool Includes(EditorNode node, string text) =>
                node.Text.Contains(text) || node.Items.Any(child => Includes(child, text));
            Check(snapshot.AutoPaths && !snapshot.MultiPath && snapshot.TorScope == "Всё, кроме исключений",
                "TOR scope and automatic path selection persist after restart");
            restored.Send("tor-scope","");
            await Until(() => snapshot.Editor?.Key == "dialog1");
            Check(Includes(snapshot.Editor!.Content, "saved.example.test"), "TOR saved exclusion survives restart");
            restored.Send("back","");
            await Until(() => snapshot.Editor == null);
            restored.Send("open","log");
            await Until(() => snapshot.Editor?.Key == "log");
            var journal = snapshot.Editor!.Content;
            Check(Includes(journal, "только в памяти") ||
                (Includes(journal, "Сеанс завершён") && Includes(journal, "Текущий сеанс")),
                "journal restored in the second process or opted out");
        }
        finally { await restored.CloseAsync(); }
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
