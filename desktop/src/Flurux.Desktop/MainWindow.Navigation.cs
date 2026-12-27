using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using Path = System.Windows.Shapes.Path;

namespace Flurux.Desktop;

public partial class MainWindow
{
    // Paths share a 20 × 20 box. Keep the outline and the selected marker distinct at small sizes.
    private sealed record Section(string Key, string Title, string Icon);

    private static readonly Section[] Sections = [
        new("home", "Подключение", "M10,2 V10 M5,4.5 A7.5,7.5 0 1 0 15,4.5"),
        new("incidents", "Диагностика", "M1.5,10 H5 L8,3 L12,17 L15,10 H18.5"),
        new("tests", "Тесты", "M2,16 V4 H17 V16 Z M5,12 L8,9 L11,11 L15,7"),
        new("log", "Журнал", "M4,2 H13 L17,6 V18 H4 Z M7,7 H10 M7,10.5 H14 M7,14 H12"),
        new("connection", "Все маршруты", "M6,5 A2,2 0 1 1 2,5 A2,2 0 1 1 6,5 H13 A2.5,2.5 0 0 1 13,10 H7 A2.5,2.5 0 0 0 7,15 H14 M14,15 A2,2 0 1 1 18,15 A2,2 0 1 1 14,15"),
        new("tor-scope", "TOR", "M10,2 A8,8 0 1 0 18,10 M10,2 V18 M10,5.5 A4.5,4.5 0 1 0 14.5,10 M13,7 L17.5,2.5 M14,2.5 H17.5 V6"),
        new("zapret", "Zapret", "M10,2 L17,5 V9 Q17,14 10,18 Q3,14 3,9 V5 Z M7,10 L9,12 L13,8"),
        new("flurux", "Zapret-FLURUX", "M2,2.5 H18 V13 L13.5,17.5 H2 Z M7,14 V6 H14 M7,10 H12"),
        new("cascade", "Каскады", "M2,6 L10,2 L18,6 L10,10 Z M2,10 L10,14 L18,10 M2,14 L10,18 L18,14"),
        new("mesh", "Mesh", "M8,4 A2,2 0 1 1 12,4 A2,2 0 1 1 8,4 M2,15 A2,2 0 1 1 6,15 A2,2 0 1 1 2,15 M14,15 A2,2 0 1 1 18,15 A2,2 0 1 1 14,15 M9,6 L5,13 M11,6 L15,13 M6,15 H14"),
        new("dns", "База DNS", "M2,10 A8,8 0 1 1 18,10 A8,8 0 1 1 2,10 M2,10 H18 M10,2 C5,6 5,14 10,18 C15,14 15,6 10,2"),
        new("settings", "Настройки", "M2,5 H6 M10,5 H18 M6,5 A2,2 0 1 0 10,5 A2,2 0 1 0 6,5 M2,14 H11 M15,14 H18 M11,14 A2,2 0 1 0 15,14 A2,2 0 1 0 11,14"),
        new("help", "Справка", "M2,10 A8,8 0 1 1 18,10 A8,8 0 1 1 2,10 M7.5,7.8 C7.5,4.6 12.5,4.6 12.5,7.8 C12.5,10 10,9.4 10,11.8 M10,14.5 V14.7")
    ];
    private readonly Dictionary<string,Button> navigation = [];
    private readonly List<TextBlock> navigationLabels = [];
    private readonly TextBlock routesHeading = new() { Text = "МАРШРУТЫ", FontSize = 11,
        FontWeight = FontWeights.SemiBold, Margin = new Thickness(12,8,0,4) };
    private bool? compactOverride;
    private string currentSection = "";

    private void BuildNavigation()
    {
        routesHeading.Foreground = (Brush)FindResource("Muted");
        foreach (var section in Sections)
        {
            if (section.Key == "connection") EditorNav.Children.Add(routesHeading);
            var button = new Button { Style = (Style)FindResource("SidebarButton"), Tag = section.Key,
                ToolTip = section.Title + (section.Key == "help" ? " · F1" : "") };
            AutomationProperties.SetName(button, section.Title);
            ToolTipService.SetPlacement(button, System.Windows.Controls.Primitives.PlacementMode.Right);
            ToolTipService.SetShowsToolTipOnKeyboardFocus(button, true);
            var icon = new Path { Data = Geometry.Parse(section.Icon), StrokeThickness = 1.55,
                Width = 20, Height = 20, StrokeLineJoin = PenLineJoin.Round,
                StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round };
            icon.SetBinding(Path.StrokeProperty, new Binding("Foreground") { Source = button });
            var label = new TextBlock { Text = section.Title, VerticalAlignment = VerticalAlignment.Center };
            var line = new DockPanel();
            line.Children.Add(new Grid { Width = 41, Children = { icon } });
            line.Children.Add(label);
            button.Content = line;
            button.Click += (_,_) => Navigate(section.Key);
            navigationLabels.Add(label);
            navigation.Add(section.Key,button);
            var group = section.Key is "settings" or "help" ? PinnedNav : EditorNav;
            group.Children.Add(button);
        }
        Sidebar.SizeChanged += (_,e) => {
            if (!e.HeightChanged) return;
            var height = Math.Clamp(Math.Floor((e.NewSize.Height - 68) / (navigation.Count + 1)), 30, 44);
            foreach (var button in navigation.Values) button.Height = height;
            FindSettings.Height = height;
        };
        SizeChanged += (_,e) => {
            if (!e.WidthChanged) return;
            if ((e.NewSize.Width < 980) != (e.PreviousSize.Width < 980)) compactOverride = null;
            LayoutNavigation();
        };
        HomeContent.SizeChanged += (_,e) => {
            FullHeading.Visibility = ShowIf(!model.Simple && e.NewSize.Width >= 510);
            FitHero();
        };
        LayoutNavigation();
    }

    private void LayoutNavigation()
    {
        bool compact = compactOverride ?? ActualWidth < 980;
        Sidebar.Width = compact ? 62 : 194;
        string title = compact ? "Развернуть меню" : "Свернуть меню";
        ToggleSidebar.ToolTip = title;
        AutomationProperties.SetName(ToggleSidebar,title);
        FindLabel.Visibility = routesHeading.Visibility = ShowIf(!compact);
        foreach (var label in navigationLabels) label.Visibility = ShowIf(!compact);
    }

    private void ToggleNavigation(object sender, RoutedEventArgs args)
    {
        compactOverride = Sidebar.Width > 62;
        LayoutNavigation();
    }

    private void DisplayNavigation(RouteState state)
    {
        string key = state.Editor?.Key ?? "home";
        bool full = !state.Simple;
        bool available = full && navigation.ContainsKey(key);
        Sidebar.Visibility = ToggleSidebar.Visibility = ShowIf(available);
        SimplePreferences.Visibility = SimpleDiagnostics.Visibility = SimpleHelp.Visibility = ShowIf(!full);
        FullHeading.Visibility = ShowIf(full && HomeContent.ActualWidth >= 510);
        SystemVpn.Visibility = ShowIf(full);
        Tools.Visibility = ShowIf(full && state.Saved.Length > 0);
        if (!available && Finder.IsVisible) HideSearch(false);
        string selected = available ? key : "";
        if (currentSection == selected) return;
        currentSection = selected;
        foreach (var item in navigation)
            AutomationProperties.SetItemStatus(item.Value,item.Key == selected ? "Открыто" : "");
    }

    private void Navigate(string key)
    {
        if (workspace == null || !Sidebar.IsEnabled || !Sidebar.IsVisible || prompt != null ||
            CoreOverlay.IsVisible || Finder.IsVisible) return;
        ResetSearchTarget();
        editorSurface?.Flush();
        if (key == "home")
        {
            if (Editor.IsVisible || routeState?.Revision < workspace.Sent) workspace.Send("back");
            else { Home.ScrollToHome(); Connect.Focus(); }
        }
        else if (key == "tor-scope") workspace.Send(key);
        else workspace.Send("open",key);
    }

    private void CycleTab(int direction)
    {
        // Transient dialogs have their own Back action, and must not trap Ctrl+Tab.
        var pages = Sections.Where(s => s.Key is not ("incidents" or "tor-scope")).ToArray();
        int index = Array.FindIndex(pages, s => s.Key == currentSection);
        Navigate(pages[(index + direction + pages.Length) % pages.Length].Key);
    }
}
