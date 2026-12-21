using System.ComponentModel;
using System.IO;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Input;
using Microsoft.Win32;

namespace Flurux.Desktop;

public partial class MainWindow : Window
{
    private readonly Dashboard model;
    private bool closing, finished;

    public MainWindow() : this(new Dashboard(Path.Combine(AppContext.BaseDirectory, "FLURUX.Core.exe")),
        new WorkspaceClient(AppContext.BaseDirectory)) { }
    internal MainWindow(Dashboard dashboard, WorkspaceClient? workspace = null)
    {
        InitializeComponent();
        DataContext = model = dashboard;
        this.workspace = workspace;
        PreviewKeyDown += CoreKeys;
        ShowHome();
        if (workspace != null) InitializeWorkspace(workspace);
        Loaded += async (_, _) => await model.ConnectAsync();
        SizeChanged += (_, _) =>
        {
            var compact = ActualHeight < 700;
            HomeStatus.FontSize = ActualWidth < 900 ? 26 : 34;
            HomeIntro.Margin = compact ? new Thickness(20,12,0,12) : new Thickness(28,24,0,24);
        };
        StateChanged += (_, _) =>
        {
            if (WindowState == WindowState.Minimized) transition.Stop();
            bool maximized = WindowState == WindowState.Maximized;
            Zoom.Content = maximized ? "\uE923" : "\uE922";
            AutomationProperties.SetName(Zoom, maximized ? "Восстановить размер" : "Развернуть");
            Shell.Margin = maximized ? SystemParameters.WindowResizeBorderThickness : new Thickness();
        };
    }
    private void Minimize(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;
    private void Maximize(object sender, RoutedEventArgs e) => WindowState =
        WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
    private void Exit(object sender, RoutedEventArgs e) => Close();
    private async void ShowTest(object sender, RoutedEventArgs e)
    {
        if (prompt != null || CoreOverlay.IsVisible) return;
        CoreOverlay.Visibility = Visibility.Visible;
        AnimatePage([CoreCard]);
        // Reopening the card shows the current run or its last result.
        if (!model.Running && !model.CanExport && model.CanAct) await model.ActAsync();
        if (CoreOverlay.IsVisible) Run.Focus();
    }

    private async void RunTest(object sender, RoutedEventArgs e)
    {
        await model.ActAsync();
        if (CoreOverlay.IsVisible) Run.Focus();
    }

    private void CoreKeys(object sender, KeyEventArgs e)
    {
        if (!CoreOverlay.IsVisible) return;
        if (e.Key == Key.Escape) DismissCore();
        else if (e.Key == Key.S && Keyboard.Modifiers == ModifierKeys.Control) Save();
        else if (e.Key != Key.F1) return;
        e.Handled = true;
    }

    private void DismissCoreOutside(object sender, MouseButtonEventArgs e)
    {
        if (e.OriginalSource != CoreOverlay) return;
        e.Handled = true;
        DismissCore();
    }

    internal void DismissCore()
    {
        if (CoreOverlay.Visibility != Visibility.Visible) return;
        transition.Stop();
        CoreOverlay.Visibility = Visibility.Collapsed;
        if (CoreButton.IsVisible) CoreButton.Focus();
    }

    private async void Save()
    {
        if (!model.CanExport) return;
        var snapshot = model.Report();
        var dialog = new SaveFileDialog { FileName = "FLURUX-Core.txt", DefaultExt = ".txt", Filter = "Текстовый отчёт|*.txt" };
        if (dialog.ShowDialog(this) != true) return;
        try { await File.WriteAllTextAsync(dialog.FileName, snapshot); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            ShowPrompt(new EditorPrompt(0, "Сохранение отчёта", "Не удалось сохранить отчёт. Выберите другую папку.", "ok", true));
        }
    }
    protected override async void OnClosing(CancelEventArgs e)
    {
        if (!finished)
        {
            e.Cancel = true;
            if (closing) return;
            closing = true;
            transition.Stop();
            editorSurface?.Clear();
            IsEnabled = false;
            await Task.Yield();
            await Task.WhenAll(model.CloseAsync(), workspace?.CloseAsync() ?? Task.CompletedTask);
            finished = true;
            Close();
            return;
        }
        base.OnClosing(e);
    }
}
