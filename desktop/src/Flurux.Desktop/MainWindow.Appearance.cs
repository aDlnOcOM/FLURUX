using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;

namespace Flurux.Desktop;

public partial class MainWindow
{
    private DesktopLayout layout = new("normal", "auto", []);
    private readonly Dictionary<string, CheckBox> pins = [];
    private static readonly string[] MenuOptions = ["auto", "icons", "labels"];
    private static readonly string[] MotionOptions = ["system", "reduced", "off", "on"];

    private void BuildAppearance()
    {
        DensityChoice.ItemsSource = new[] { "Обычная", "Компактная" };
        MenuChoice.ItemsSource = new[] { "По ширине окна", "Только значки", "С названиями" };
        MotionChoice.ItemsSource = new[] { "Как в Windows", "Упрощённая", "Выключена", "Включена" };
        foreach (var item in Sections.Where(item => item.Key is not ("home" or "settings" or "help")))
        {
            var pin = new CheckBox { Style = (Style)FindResource("Switch"), Content = item.Title,
                Tag = item.Key, Margin = new Thickness(0, 4, 16, 4) };
            AutomationProperties.SetName(pin, "Закрепить раздел " + item.Title);
            void ChangePin(object sender, RoutedEventArgs e)
            {
                if (!rendering) workspace?.Send("layout-pin", item.Key);
            }
            pin.Checked += ChangePin;
            pin.Unchecked += ChangePin;
            pins.Add(item.Key, pin);
            PinChoices.Children.Add(pin);
        }
    }

    private void SetAppearance(bool visible)
    {
        Appearance.Visibility = ShowIf(visible);
        AppearanceButton.Content = visible ? "Скрыть вид" : "Вид окна";
        AutomationProperties.SetName(AppearanceButton, visible ? "Скрыть настройки вида" : "Настроить вид окна");
        if (visible)
        {
            EditorScroll.ScrollToHome();
            DensityChoice.Focus();
        }
    }

    private void ToggleAppearance(object sender, RoutedEventArgs e) => SetAppearance(!Appearance.IsVisible);

    private void ResetLayout(object sender, RoutedEventArgs e) => workspace?.Send("layout-reset");

    private void AppearanceChoice(object sender, SelectionChangedEventArgs e)
    {
        if (rendering || sender is not ComboBox { SelectedIndex: >= 0 } box) return;
        int index = box.SelectedIndex;
        if (box == MotionChoice) workspace?.Send("motion", MotionOptions[index]);
        if (box == MenuChoice) workspace?.Send("layout-menu", MenuOptions[index]);
        if (box == DensityChoice) workspace?.Send("layout-density", index == 1 ? "compact" : "normal");
    }

    private void DisplayAppearance(RouteState state)
    {
        var next = state.Layout ?? new DesktopLayout("normal", "auto", []);
        bool reorder = !layout.Pins.SequenceEqual(next.Pins);
        bool resize = layout.Density != next.Density || layout.Menu != next.Menu;
        layout = next;
        MenuColumn.Visibility = PinsPanel.Visibility = ShowIf(!state.Simple);
        AppearanceRow.Columns = state.Simple ? 2 : 3;
        DensityChoice.SelectedIndex = layout.Density == "compact" ? 1 : 0;
        MenuChoice.SelectedIndex = Array.IndexOf(MenuOptions, layout.Menu);
        MotionChoice.SelectedIndex = Array.IndexOf(MotionOptions, state.Motion);
        PinsNote.Text = $"Закрепить под «Подключением» · {layout.Pins.Length} из 3";
        foreach (var (key, pin) in pins)
        {
            bool selected = layout.Pins.Contains(key);
            pin.IsChecked = selected;
            pin.IsEnabled = selected || layout.Pins.Length < 3;
        }
        if (reorder)
        {
            EditorNav.Children.Clear();
            EditorNav.Children.Add(navigation["home"]);
            foreach (var key in layout.Pins) EditorNav.Children.Add(navigation[key]);
            foreach (var section in Sections.Where(section => pins.ContainsKey(section.Key)))
            {
                bool pinned = layout.Pins.Contains(section.Key);
                var item = navigation[section.Key];
                item.ToolTip = section.Title + (pinned ? " · Закреплено" : "");
                if (section.Key == "connection") EditorNav.Children.Add(routesHeading);
                if (!pinned) EditorNav.Children.Add(item);
            }
        }
        if (resize || reorder)
        {
            LayoutNavigation();
            ApplyDensity();
        }
    }

    private void ApplyDensity()
    {
        bool dense = layout.Density == "compact";
        bool small = ActualHeight < 640 || dense;
        double height = Math.Clamp(Math.Floor((Sidebar.ActualHeight - 68) / (navigation.Count + 1)), 30, dense ? 32 : 44);
        foreach (var button in navigation.Values) button.Height = height;
        FindSettings.Height = height;
        Editor.Margin = dense ? new Thickness(14, 7, 14, 6) : new Thickness(24, 12, 24, 10);
        HomeStatus.FontSize = ActualWidth < 900 || small ? 26 : 34;
        HomeContent.Margin = small ? new Thickness(16,8,16,8) : new Thickness(24,12,24,14);
        HomeBar.Margin = new Thickness(0,0,0,small ? 6 : 12);
        FitHero();
        HomeIntro.Margin = small ? new Thickness(18,8,0,8) :
            ActualHeight < 700 ? new Thickness(20,12,0,12) : new Thickness(28,24,0,24);
        HomeStatus.Margin = small ? new Thickness(0,4,0,3) : new Thickness(0,8,0,6);
        MainActions.Margin = new Thickness(0,small ? 8 : 15,0,0);
        Controls.Margin = new Thickness(0,small ? 8 : 12,0,0);
        Controls.Padding = small ? new Thickness(14,8,14,8) : new Thickness(18,13,18,13);
    }
}
