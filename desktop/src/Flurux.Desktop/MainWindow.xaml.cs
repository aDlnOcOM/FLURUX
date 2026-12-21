using System.ComponentModel;
using System.IO;
using System.Windows;
using System.Windows.Automation;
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
        if (workspace != null) InitializeWorkspace(workspace);
        Loaded += async (_, _) => await model.ConnectAsync();
        SizeChanged += (_, _) =>
        {
            var compact = ActualHeight < 700;
            HomeStatus.FontSize = Headline.FontSize = ActualWidth < 900 ? 26 : 34;
            HomeIntro.Margin = compact ? new Thickness(20,12,0,12) : new Thickness(28,24,0,24);
            ContentGrid.Margin = compact ? new Thickness(22, 12, 22, 12) : new Thickness(30, 23, 30, 18);
            Heading.Margin = new Thickness(0, 0, 0, compact ? 10 : 18);
            Hero.MinHeight = compact ? 190 : 268;
            Intro.Margin = compact ? new Thickness(20, 12, 0, 12) : new Thickness(28, 24, 0, 24);
            Run.Margin = new Thickness(0, compact ? 12 : 20, 0, 0);
            Summary.Margin = new Thickness(0, compact ? 10 : 16, 0, 0);
            Summary.Padding = compact ? new Thickness(18, 10, 18, 10) : new Thickness(22, 17, 22, 15);
            Metrics.Margin = new Thickness(0, 0, 0, compact ? 10 : 18);
            ReportRow.Padding = new Thickness(0, compact ? 8 : 14, 0, 0);
            Options.Margin = new Thickness(0, compact ? 10 : 14, 0, 0);
            Options.Padding = new Thickness(12, compact ? 6 : 12, 12, compact ? 6 : 12);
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
    private async void Reconnect(object sender, RoutedEventArgs e) => await model.ConnectAsync();
    private async void RunTest(object sender, RoutedEventArgs e) => await model.ActAsync();

    private async void Save(object sender, RoutedEventArgs e)
    {
        if (!model.CanExport) return;
        var snapshot = model.Report();
        var dialog = new SaveFileDialog { FileName = "FLURUX-M1.txt", DefaultExt = ".txt", Filter = "Текстовый отчёт|*.txt" };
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
