using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Automation;

namespace Flurux.Desktop;

public partial class MainWindow
{
    private readonly WorkspaceClient? workspace;
    private RouteState? routeState;
    private bool rendering;
    private static Visibility ShowIf(bool show) => show ? Visibility.Visible : Visibility.Collapsed;

    private void InitializeWorkspace(WorkspaceClient client)
    {
        int? input = null;
        PreviewMouseDown += (_, e) => input = Math.Clamp(unchecked(Environment.TickCount - e.Timestamp), 0, 60000);
        PreviewKeyDown += (_, e) => input = Math.Clamp(unchecked(Environment.TickCount - e.Timestamp), 0, 60000);
        client.DisplayStats = () => {
            var dpi = (int)Math.Round(System.Windows.Media.VisualTreeHelper.GetDpi(this).PixelsPerInchX);
            var software = System.Windows.Media.RenderOptions.ProcessRenderMode == System.Windows.Interop.RenderMode.SoftwareOnly;
            return FormattableString.Invariant($"{dpi},{Rotor.ActiveInterval},{Rotor.BackgroundInterval},{input},{(software ? 1 : 0)},{Rotor.Preference}");
        };
        var modes = new ContextMenu { Background = Motion.Background, Foreground = Motion.Foreground };
        foreach (var (key, title) in new[] { ("system", "Авто · как в Windows"), ("reduced", "Упрощённая анимация"), ("off", "Без анимации"), ("on", "Всегда включена") })
        {
            var item = new MenuItem { Header = title, Tag = key };
            item.Click += (_, _) => client.Send("motion", key);
            modes.Items.Add(item);
        }
        modes.Opened += (_, _) => {
            foreach (MenuItem item in modes.Items) item.IsChecked = (string)item.Tag == Rotor.Preference;
        };
        Motion.ContextMenu = modes;
        editorSurface = new EditorSurface(EditorBody,client);
        BuildNavigation();
        client.Asked += ShowPrompt;
        Motion.IsEnabled = ModeToggle.IsEnabled = false;
        client.Changed += Display;
        client.Lost += message =>
        {
            routeState = null;
            ResetSearchTarget();
            HideSearch(false);
            currentSection = "";
            Sidebar.Visibility = ToggleSidebar.Visibility = SystemVpn.Visibility = Visibility.Collapsed;
            prompt = null;
            Question.Visibility = Visibility.Collapsed;
            Alerts.IsEnabled = Home.IsEnabled = Editor.IsEnabled = true;
            ShowHome();
            HomeStatus.Text = "Нет связи";
            HomeHint.Text = message;
            Controls.IsEnabled = Toolbar.IsEnabled = Tools.IsEnabled = false;
            Motion.IsEnabled = ModeToggle.IsEnabled = false;
            Reserve.Visibility = Recovery.Visibility = Notice.Visibility = Browser.Visibility = Visibility.Collapsed;
            Rotor.Running = false;
            Connect.Content = "Повторить запуск";
            Connect.IsEnabled = true;
        };
        void ModeChanged(object sender, RoutedEventArgs e)
        {
            if (rendering) return;
            ResetSearchTarget();
            if (Editor.IsVisible) LeaveEditor();
            client.Send("mode", ModeToggle.IsChecked == true ? "on" : "off");
        }
        ModeToggle.Checked += ModeChanged;
        ModeToggle.Unchecked += ModeChanged;
        PreviewKeyDown += (_, e) =>
        {
            if (e.Handled || CoreOverlay.IsVisible) return;
            if (SearchKey(e)) return;
            if (e.Key == Key.Escape && e.OriginalSource is ComboBox { IsDropDownOpen:true }) return;
            if (prompt != null)
            {
                if (e.Key == Key.Escape) { Answer(false); e.Handled = true; }
                return;
            }
            if (e.Key == Key.Tab && Keyboard.Modifiers.HasFlag(ModifierKeys.Control) && Sidebar.IsVisible)
            {
                CycleTab(Keyboard.Modifiers.HasFlag(ModifierKeys.Shift) ? -1 : 1);
                e.Handled = true;
            }
            else if (e.Key == Key.F1 && client.Connected && ModeToggle.IsEnabled)
            {
                ResetSearchTarget();
                editorSurface.Flush();
                client.Send("open", "help");
                e.Handled = true;
            }
            else if (e.Key == Key.Escape && Editor.IsVisible) { LeaveEditor(); e.Handled = true; }
        };
        Loaded += (_, _) => client.Start();
    }

    private void ShowHome()
    {
        DismissCore();
        editorSurface?.Clear();
        Editor.Visibility = Visibility.Collapsed;
        Home.Visibility = Visibility.Visible;
        Bottom.Text = "ПОДКЛЮЧЕНИЕ";
        BottomRight.Text = "FLURUX  /  1.1.0";
        if (IsLoaded)
        {
            Connect.Focus();
            AnimatePage([HomeBar,MainHero,Controls,Tools,Notice]);
        }
    }

    private void Display(RouteState state)
    {
        if (closing) return;
        rendering = true;
        try
        {
            var before = routeState;
            routeState = state;
            if (state.Choices is { } choices)
            {
                Route.ItemsSource = choices["route"];
                Country.ItemsSource = DualCountry.ItemsSource = choices["region"];
                Bridge.ItemsSource = DualBridge.ItemsSource = choices["bridge"];
                Profile.ItemsSource = choices["profile"];
                Services.ItemsSource = choices["services"];
            }
            if (state.Revision >= workspace!.Sent)
            {
                model.Simple = state.Simple;
                Route.SelectedItem = state.Route;
                Country.SelectedItem = DualCountry.SelectedItem = state.Region;
                Bridge.SelectedItem = DualBridge.SelectedItem = state.Bridge;
                Services.SelectedItem = state.Services;
                Profile.SelectedItem = state.Profile;
                Voice.IsChecked = Services.SelectedIndex != 1 && state.Voice;
                Quic.IsChecked = state.Quic;
                Watch.IsChecked = state.Watch;
                Remember.IsChecked = state.Remember;
                MultiPath.IsChecked = state.MultiPath;
            }
            Motion.IsEnabled = Toolbar.IsEnabled = Tools.IsEnabled = Controls.IsEnabled = true;
            Sidebar.IsEnabled = prompt == null && !CoreOverlay.IsVisible;
            ToggleSidebar.IsEnabled = Sidebar.IsEnabled && !Finder.IsVisible;
            bool onlyTor = Route.SelectedIndex == 0, both = Route.SelectedIndex == 2;
            CountryColumn.Visibility = BridgeColumn.Visibility = ShowIf(onlyTor);
            ServicesColumn.Visibility = ProfileColumn.Visibility = Flags.Visibility = ShowIf(!onlyTor);
            Dual.Visibility = ShowIf(both);
            TorRouting.Visibility = ShowIf(onlyTor);
            TorScope.Content = "Область · " + state.TorScope + "…";
            MultiPath.IsEnabled = !state.Active;
            AutoPaths.IsEnabled = !state.Active && !state.AutoPaths;
            TorPaths.Text = state.Paths;
            Route.IsEnabled = Bridge.IsEnabled = DualBridge.IsEnabled = Services.IsEnabled =
                Profile.IsEnabled = Flags.IsEnabled = !state.Active;
            Country.IsEnabled = DualCountry.IsEnabled = !state.Active || state.Rotate;
            Voice.IsEnabled = Services.SelectedIndex != 1;
            Remember.IsEnabled = Profile.SelectedIndex == 0;
            HomeStatus.Text = state.Status;
            HomeHint.Text = state.Hint;
            RouteLabel.Text = state.CurrentRoute.ToUpperInvariant();
            Connect.Content = state.Action;
            Connect.IsEnabled = state.Enabled && state.Revision >= workspace.Sent;
            FailureReport.Visibility = ShowIf(state.FailureAvailable);
            Browser.Visibility = Copy.Visibility = Probe.Visibility = ShowIf(state.Tor);
            Rotate.Visibility = Same.Visibility = ShowIf(state.Rotate);
            Chat.Visibility = ShowIf(state.Discord);
            YT.Visibility = ShowIf(state.Youtube);
            Live.Visibility = ShowIf(state.Youtube || state.Discord);
            ExitText.Visibility = ShowIf(state.Exit.Length > 0);
            ExitText.Text = state.Exit;
            Notice.Text = state.Notice;
            Notice.Visibility = ShowIf(state.Notice.Length > 0);
            Components.IsEnabled = !state.Inspecting;
            Components.Content = state.Inspecting ? "Идёт проверка…" : "Проверить компоненты";
            ReserveText.Text = state.Reserve;
            Reserve.Visibility = ShowIf(state.Reserve.Length > 0);
            RecoveryText.Text = state.Recovery;
            Recovery.Visibility = ShowIf(state.Recovery.Length > 0);
            Rotor.Running = state.Active;
            Rotor.Preference = state.Motion;
            if (state.Motion is "off" or "reduced") transition.Stop();
            if (state.Revision >= workspace.Sent) DisplayEditor(state);
            var active = Rotor.MotionEnabled;
            Motion.Content = active ? "\uE769" : "\uE768";
            Motion.ToolTip = (active ? "Пауза анимации" : "Включить анимацию") + " · Режимы — правая кнопка или Shift+F10";
            AutomationProperties.SetName(Motion, (string)Motion.ToolTip);
            if (before == null || !before.Saved.SelectMany(x=>x).SequenceEqual(state.Saved.SelectMany(x=>x)))
            {
                var selected = Saved.SelectedValue;
                Saved.ItemsSource = state.Saved.Select(x => new KeyValuePair<string,string>(x[0],x[1])).ToArray();
                Saved.DisplayMemberPath = "Value";
                Saved.SelectedValuePath = "Key";
                Saved.SelectedValue = selected;
                if (Saved.SelectedIndex < 0 && state.Saved.Length > 0) Saved.SelectedIndex = 0;
                SavedRow.Visibility = ShowIf(state.Saved.Length > 0);
            }
        }
        finally { rendering = false; }
    }

    private void OpenSaved(object sender, RoutedEventArgs e)
    {
        if (Saved.SelectedValue is string id) workspace?.Send("saved", id);
    }
    private void Selected(object sender, SelectionChangedEventArgs e)
    {
        if (!rendering && sender is ComboBox { Tag: string key, SelectedItem: string value })
            workspace?.Send(key,value);
    }
    private void Flag(object sender, RoutedEventArgs e)
    {
        if (!rendering && sender is CheckBox { Tag: string key } button)
            workspace?.Send(key, button.IsChecked == true ? "on" : "off");
    }
    private void Page(object sender, RoutedEventArgs e)
    {
        ResetSearchTarget();
        editorSurface?.Flush();
        var page = (string)((Button)sender).Tag;
        workspace?.Send("open", page == "preferences" ? model.Simple ? "simple" : "settings" : page);
    }
    private void Command(object sender, RoutedEventArgs e)
    {
        var parts = ((string)((Button)sender).Tag).Split(':', 2);
        workspace?.Send(parts[0], parts.Length == 2 ? parts[1] : "");
    }
    private void ConnectRoute(object sender, RoutedEventArgs e)
    {
        if (workspace == null) return;
        Connect.IsEnabled = false;
        if (routeState == null) workspace.Start();
        else workspace.Send(routeState.Active ? "stop" : "start");
    }
    private void ToggleMotion(object sender, RoutedEventArgs e) =>
        workspace?.Send("motion", Rotor.MotionEnabled ? "off" : "on");
}
