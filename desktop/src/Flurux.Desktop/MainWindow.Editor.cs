using System.Windows;
using System.Windows.Input;
using System.Windows.Controls;
using System.Windows.Automation;
using System.Windows.Media;

namespace Flurux.Desktop;

public partial class MainWindow
{
    private EditorSurface? editorSurface;
    private readonly PageMotion transition = new();
    private EditorPrompt? prompt;
    private IInputElement? previousFocus;
    internal int MovingBlocks => transition.Count;

    private void AnimatePage(IEnumerable<FrameworkElement> blocks) =>
        transition.Enter(IsLoaded && WindowState != WindowState.Minimized && Rotor.MotionEnabled && Rotor.Preference != "reduced", blocks);

    private static readonly (string Key,string Title)[] Sections = [
        ("connection","Маршруты"),("zapret","Zapret"),("flurux","Zapret-FLURUX"),("cascade","Каскады"),
        ("mesh","Mesh"),("dns","База DNS"),("settings","Настройки"),("log","Журнал"),("tests","Тесты"),("help","Справка")
    ];
    private int selectedTab = -1;

    private void BuildNavigation()
    {
        foreach (var (key, title) in Sections)
        {
            var tab = new Button { Content = title, Style = (Style)FindResource("Nav"), Tag = key, Padding = new Thickness(8,6,8,6) };
            tab.Click += Page;
            EditorNav.Children.Add(tab);
        }
    }

    private void CycleTab(int direction)
    {
        selectedTab = (selectedTab + direction + Sections.Length) % Sections.Length;
        editorSurface?.Flush();
        workspace?.Send("open",Sections[selectedTab].Key);
    }

    private void HighlightSection(int index)
    {
        selectedTab = index;
        EditorNav.Visibility = ShowIf(index >= 0);
        EditorTitle.Visibility = ShowIf(index < 0);
        for (int i = 0; i < EditorNav.Children.Count; i++)
        {
            var tab = (Button)EditorNav.Children[i];
            if (i == index)
            {
                tab.Background = (Brush)FindResource("Gold");
                tab.Foreground = Brushes.Black;
            }
            else
            {
                tab.ClearValue(Control.BackgroundProperty);
                tab.ClearValue(Control.ForegroundProperty);
            }
            AutomationProperties.SetItemStatus(tab,i == index ? "Открыто" : "");
        }
    }

    private void DisplayEditor(RouteState state)
    {
        var page = state.Editor;
        ModeToggle.IsEnabled = prompt is null && page?.Key != "guide" && page?.Key.StartsWith("dialog") != true;
        if (page == null)
        {
            if (Editor.Visibility == Visibility.Visible) ShowHome();
            return;
        }
        DismissCore();
        Home.Visibility = Visibility.Collapsed;
        Editor.Visibility = Visibility.Visible;
        EditorTitle.Text = page.Title;
        EditorError.Text = state.Fault;
        EditorError.Visibility = ShowIf(state.Fault.Length > 0);
        Bottom.Text = page.Title.ToUpperInvariant();
        BottomRight.Text = "FLURUX  /  1.1.0";
        bool changed = editorSurface!.Show(page);
        editorSurface.Motion(state.Motion,state.Active);
        if (changed)
        {
            int index = state.Simple ? -1 : Array.FindIndex(Sections, s => s.Key == page.Key);
            HighlightSection(index);
            EditorScroll.ScrollToHome();
            if (index < 0) EditorBack.Focus();
            else ((Button)EditorNav.Children[index]).Focus();
            editorSurface.RevealSelection(page);
            AnimatePage(editorSurface.Blocks);
        }
    }

    private void ReturnToPage(object sender, RoutedEventArgs e) => LeaveEditor();
    private void LeaveEditor()
    {
        editorSurface?.Flush();
        workspace?.Send("back");
    }

    private void ShowPrompt(EditorPrompt item)
    {
        DismissCore();
        previousFocus = Keyboard.FocusedElement;
        prompt = item;
        QuestionTitle.Text = item.Title;
        QuestionText.Text = item.Text;
        bool ask = item.Kind is "yesno" or "okcancel";
        AnswerNo.Visibility = ShowIf(ask);
        AnswerYes.Content = item.Kind == "yesno" ? "Да" : "ОК";
        AnswerNo.Content = item.Kind == "yesno" ? "Нет" : "Отмена";
        Alerts.IsEnabled = Home.IsEnabled = Editor.IsEnabled = ModeToggle.IsEnabled = false;
        Question.Visibility = Visibility.Visible;
        (ask ? AnswerNo : AnswerYes).Focus();
        AnimatePage([QuestionCard]);
    }

    private void AcceptPrompt(object sender, RoutedEventArgs e) => Answer(true);
    private void RejectPrompt(object sender, RoutedEventArgs e) => Answer(false);
    private void Answer(bool confirm)
    {
        if (prompt is not { } current) return;
        prompt = null;
        transition.Stop();
        Question.Visibility = Visibility.Collapsed;
        Alerts.IsEnabled = Home.IsEnabled = Editor.IsEnabled = true;
        ModeToggle.IsEnabled = routeState != null && routeState.Editor?.Key != "guide" &&
            routeState.Editor?.Key.StartsWith("dialog") != true;
        if (previousFocus is UIElement { IsVisible: true } control) control.Focus();
        previousFocus = null;
        if (current.Id > 0) workspace?.Send("answer", current.Id + (confirm ? ":yes" : ":no"));
    }
}
