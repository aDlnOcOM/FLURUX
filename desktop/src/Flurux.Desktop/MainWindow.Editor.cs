using System.Windows;
using System.Windows.Input;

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

    private void DisplayEditor(RouteState state)
    {
        var page = state.Editor;
        DisplayNavigation(state);
        ModeToggle.IsEnabled = !Finder.IsVisible && prompt is null && page?.Key != "guide" && page?.Key.StartsWith("dialog") != true;
        if (page == null)
        {
            if (Editor.Visibility == Visibility.Visible) ShowHome();
            FinishSearchNavigation(null);
            return;
        }
        DismissCore();
        Home.Visibility = Visibility.Collapsed;
        Editor.Visibility = Visibility.Visible;
        EditorTitle.Text = Sidebar.IsVisible && navigation.TryGetValue(page.Key, out var tab)
            ? System.Windows.Automation.AutomationProperties.GetName(tab) : page.Title;
        EditorError.Text = state.Fault;
        EditorError.Visibility = ShowIf(state.Fault.Length > 0);
        Bottom.Text = EditorTitle.Text.ToUpperInvariant();
        BottomRight.Text = "FLURUX  /  1.1.0";
        bool changed = editorSurface!.Show(page);
        editorSurface.Motion(state.Motion,state.Active);
        if (changed)
        {
            EditorScroll.ScrollToHome();
            if (Sidebar.IsVisible && navigation.TryGetValue(page.Key, out var active)) active.Focus();
            else EditorBack.Focus();
            editorSurface.RevealSelection(page);
            AnimatePage(editorSurface.Blocks);
        }
        FinishSearchNavigation(page);
    }

    private void ReturnToPage(object sender, RoutedEventArgs e) => LeaveEditor();
    private void LeaveEditor()
    {
        editorSurface?.Flush();
        if (ReturnToSearch()) return;
        workspace?.Send("back");
    }

    private void ShowPrompt(EditorPrompt item)
    {
        DismissCore();
        HideSearch(true);
        previousFocus = Keyboard.FocusedElement;
        prompt = item;
        QuestionTitle.Text = item.Title;
        QuestionText.Text = item.Text;
        bool ask = item.Kind is "yesno" or "okcancel";
        AnswerNo.Visibility = ShowIf(ask);
        AnswerYes.Content = item.Kind == "yesno" ? "Да" : "ОК";
        AnswerNo.Content = item.Kind == "yesno" ? "Нет" : "Отмена";
        ToggleSidebar.IsEnabled = Sidebar.IsEnabled = false;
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
        ToggleSidebar.IsEnabled = Sidebar.IsEnabled = true;
        Alerts.IsEnabled = Home.IsEnabled = Editor.IsEnabled = true;
        ModeToggle.IsEnabled = routeState != null && routeState.Editor?.Key != "guide" &&
            routeState.Editor?.Key.StartsWith("dialog") != true;
        if (previousFocus is UIElement { IsVisible: true } control) control.Focus();
        previousFocus = null;
        if (current.Id > 0) workspace?.Send("answer", current.Id + (confirm ? ":yes" : ":no"));
    }
}
