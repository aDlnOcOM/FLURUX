using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Threading;

namespace Flurux.Desktop;

public partial class MainWindow
{
    private sealed record Destination(string Title, string Hint, string Keywords, string Page,
        string Field, string Preference = "", string Fallback = "")
    {
        public string Key => Page switch
        {
            "tor-scope" => "dialog1",
            "flurux-rules" or "flurux-limits" or "flurux-auto" => "flurux",
            _ => Page
        };
    }

    private sealed record Match(Destination Destination, string Value)
    {
        public string Title => Destination.Title;
        public string Hint => Destination.Hint;
        public string AccessibleName => $"{Title} {Value}. {Hint}";
    }

    // Search only this catalogue. Do not index forms, text entered by the user or logs.
    private static readonly Destination[] Destinations = [
        new("Пути TOR · Conflux", "Выбор одного или нескольких путей для следующего подключения.",
            "путь путей каналы мультипуть тор конфлюкс", "tor-scope", "Несколько путей · Conflux", "paths"),
        new("Голос Discord", "Правила для голосовых вызовов и STUN в Zapret-FLURUX.",
            "дискорд звонки микрофон звук voice stun", "flurux-rules", "Discord · голос и STUN", "voice"),
        new("Исключения TOR", "Сайты и сети. Для редактирования выберите «Всё, кроме исключений».",
            "домены адреса исключить список тор ip сети", "tor-scope", "Сайты и сети TOR", "scope", "Область действия TOR"),
        new("Программы TOR", "Выбор приложений для системного маршрута.",
            "exe приложение процесс тор раздельное туннелирование", "tor-scope", "Программы TOR", "scope", "Область действия TOR"),
        new("Область действия TOR", "Маршрут для всего устройства, выбранных программ или SOCKS5.",
            "туннель адаптер tun тор vpn", "tor-scope", "Область действия TOR", "scope"),
        new("Видео TOR", "Профиль производительности, качество YouTube и длительные тесты.",
            "буфер видео скорость conflux тор", "settings", "Производительность Tor…"),
        new("Транспорт TOR", "Способ подключения к сети Tor.",
            "мосты obfs4 snowflake webtunnel тор", "settings", "Транспорт"),
        new("Мосты TOR", "Строки мостов для выбранного транспорта.",
            "bridge bridges строки тор", "settings", "Строки мостов"),
        new("Порт SOCKS5", "Локальный порт прокси Tor для приложений.",
            "socks сокс тор прокси", "settings", "Порт SOCKS5"),
        new("Файл tor.exe", "Путь к исполняемому файлу Tor.",
            "установка папка тор", "settings", "Файл tor.exe"),
        new("YouTube", "Правила для сайта, видео и превью в Zapret-FLURUX.",
            "ютуб ролики видео", "flurux-rules", "YouTube · сайт, видео и превью", "youtube"),
        new("Сайт и медиа Discord", "Правила для страниц и файлов Discord в Zapret-FLURUX.",
            "дискорд картинки", "flurux-rules", "Discord · сайт и медиа", "discord"),
        new("QUIC и HTTP/3", "Обработка трафика выбранных сайтов в Zapret-FLURUX.",
            "http3 udp", "flurux-rules", "QUIC / HTTP/3 для выбранных сайтов", "quic"),
        new("Списки и исключения Zapret-FLURUX", "Собственные правила для доменов и IP.",
            "мои списки исключить адрес сеть", "flurux-rules", "Списки и исключения"),
        new("Мои списки доменов и IP", "Участие пользовательских списков в профиле Zapret-FLURUX.",
            "пользовательские адреса", "flurux-rules", "Мои списки доменов и IP", "lists"),
        new("Игровой чат", "Переход к настройкам игрового чата в Zapret-FLURUX.",
            "игра game голос связь", "flurux-rules", "Игровой чат ↗"),
        new("Семейство IP", "Выбор IPv4 или IPv6 для Zapret и Zapret-FLURUX.",
            "ipv4 ipv6 сеть", "flurux-limits", "Семейство IP"),
        new("Порты TLS", "Порты TCP для Zapret-FLURUX.",
            "tcp лимиты", "flurux-limits", "Порты TLS"),
        new("Порты QUIC", "Порты UDP для Zapret-FLURUX.",
            "udp лимиты", "flurux-limits", "Порты QUIC"),
        new("Автоповтор", "Повторный подбор после двух сбоев в Zapret-FLURUX.",
            "автоподбор восстановление", "flurux-auto", "Повторять подбор после двух сбоев", "watch"),
        new("Помощник настройки", "Проверка выбранных параметров и пояснения к ним.",
            "опросник мастер первый запуск", "settings", "Помощник настройки"),
        new("Каскады", "Профили и параметры входа и выхода.", "цепочка прокси ssh vpn", "cascade", ""),
        new("База DNS", "Выбор и проверка DNS.", "днс сервер doh dot", "dns", ""),
        new("Mesh", "Параметры подключения устройств.", "меш сеть", "mesh", ""),
        new("Журнал", "События подключения и предыдущих сеансов.", "лог ошибки история", "log", ""),
        new("Тесты", "Проверки доступности и скорости соединения.", "пинг задержка udp web video game", "tests", ""),
        new("Справка", "Статьи о функциях приложения.", "инструкция помощь документация", "help", ""),
    ];

    private IInputElement? searchFocus;
    private Destination? pendingMatch;
    private string? searchPage;
    private bool reopenSearch;
    private static string NormalizeQuery(string text) => text.ToLowerInvariant().Replace('ё','е');

    private void FilterSettings(bool restore)
    {
        string[] words = NormalizeQuery(Query.Text).Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var selected = restore ? (Matches.SelectedItem as Match)?.Destination : null;
        string CurrentValue(Destination destination)
        {
            string value = routeState?.Preferences?.GetValueOrDefault(destination.Preference) ?? "";
            return value.Length > 0 && destination.Key == "flurux"
                ? "В профиле · " + value.ToLowerInvariant() : value;
        }
        var results = Destinations
            .Where(d => words.All(NormalizeQuery($"{d.Title} {d.Keywords} {d.Hint}").Contains))
            .OrderByDescending(d => words.Length > 0 && words.All(NormalizeQuery(d.Title).Contains))
            .Select(d => new Match(d,CurrentValue(d)))
            .ToArray();
        int index = Array.FindIndex(results, r => r.Destination == selected);
        if (!restore || Matches.ItemsSource is not Match[] previous || !results.SequenceEqual(previous))
        {
            Matches.ItemsSource = results;
            Matches.SelectedIndex = results.Length == 0 ? -1 : Math.Max(index,0);
            if (Matches.SelectedItem != null) Matches.ScrollIntoView(Matches.SelectedItem);
        }
        QueryHint.Visibility = ShowIf(Query.Text.Length == 0);
        NoMatch.Visibility = ShowIf(results.Length == 0);
        MatchCount.Text = $"Найдено · {results.Length}      ↑ ↓  Выбор      Enter  Перейти";
    }

    private void ShowSearch(object sender, RoutedEventArgs args) => OpenSearch(false);
    private void OpenSearch(bool restore)
    {
        if (!Sidebar.IsVisible || !Sidebar.IsEnabled || prompt != null || CoreOverlay.IsVisible || Finder.IsVisible)
            return;
        editorSurface?.Flush();
        searchFocus = Keyboard.FocusedElement;
        WorkspaceHost.IsEnabled = ToggleSidebar.IsEnabled = ModeToggle.IsEnabled = Alerts.IsEnabled = false;
        Finder.Visibility = Visibility.Visible;
        FilterSettings(true);
        if (restore && Matches.SelectedItem != null)
        {
            Matches.UpdateLayout();
            if (Matches.ItemContainerGenerator.ContainerFromItem(Matches.SelectedItem) is ListBoxItem row)
            {
                row.Focus();
                return;
            }
        }
        Query.Focus();
        Query.SelectAll();
    }

    private void SearchChanged(object sender, TextChangedEventArgs args)
    {
        if (Finder.IsVisible) FilterSettings(false);
    }

    private void SearchOutside(object sender, MouseButtonEventArgs args)
    {
        if (args.OriginalSource != Finder) return;
        args.Handled = true;
        HideSearch(true);
    }

    private void CloseSearch(object sender, RoutedEventArgs args) => HideSearch(true);
    private void HideSearch(bool restore)
    {
        if (Finder.Visibility != Visibility.Visible) return;
        Finder.Visibility = Visibility.Collapsed;
        WorkspaceHost.IsEnabled = Alerts.IsEnabled = true;
        ToggleSidebar.IsEnabled = ModeToggle.IsEnabled = routeState != null && prompt == null;
        if (restore && searchFocus is UIElement { IsVisible: true } control) control.Focus();
        searchFocus = null;
    }

    private bool SearchKey(KeyEventArgs e)
    {
        if (!Finder.IsVisible)
        {
            if (e.Key != Key.K || Keyboard.Modifiers != ModifierKeys.Control || !Sidebar.IsVisible) return false;
            OpenSearch(false);
        }
        else if (e.Key == Key.Escape) HideSearch(true);
        else if (e.Key == Key.Enter && !CloseFind.IsKeyboardFocusWithin) OpenMatch();
        else if (e.Key is Key.Up or Key.Down && Query.IsKeyboardFocusWithin && Matches.Items.Count > 0)
        {
            Matches.SelectedIndex = Math.Clamp(Matches.SelectedIndex + (e.Key == Key.Up ? -1 : 1),0,Matches.Items.Count-1);
            Matches.ScrollIntoView(Matches.SelectedItem);
        }
        else if (e.Key == Key.K && Keyboard.Modifiers == ModifierKeys.Control)
        {
            Query.Focus();
            Query.SelectAll();
        }
        else return true; // Keep normal text editing and Tab traversal inside the overlay.
        e.Handled = true;
        return true;
    }

    private void ChooseMatch(object sender, MouseButtonEventArgs args)
    {
        if (args.OriginalSource is DependencyObject child &&
            ItemsControl.ContainerFromElement(Matches,child) is ListBoxItem { IsSelected: true })
        {
            args.Handled = true;
            OpenMatch();
        }
    }

    private void OpenMatch()
    {
        if (!Finder.IsVisible || Matches.SelectedItem is not Match hit || workspace == null) return;
        HideSearch(false);
        ResetSearchTarget();
        pendingMatch = hit.Destination;
        if (pendingMatch.Page == "tor-scope") workspace.Send("tor-scope");
        else workspace.Send("open",pendingMatch.Page);
    }

    private void ResetSearchTarget()
    {
        pendingMatch = null;
        searchPage = null;
        reopenSearch = false;
    }

    private bool ReturnToSearch()
    {
        if (routeState?.Editor?.Key is not string key || key != searchPage) return false;
        searchPage = null;
        if (key == "dialog1")
        {
            reopenSearch = true;
            return false; // Close the TOR editor before revealing the search.
        }
        OpenSearch(true);
        return true;
    }

    private void FinishSearchNavigation(EditorPage? page)
    {
        if (reopenSearch && Sidebar.IsVisible)
        {
            reopenSearch = false;
            Dispatcher.InvokeAsync(() => OpenSearch(true),DispatcherPriority.Loaded);
        }
        if (searchPage != null && page?.Key != searchPage && page?.Key?.StartsWith("dialog") != true)
            searchPage = null;
        if (pendingMatch is not { } match) return;
        pendingMatch = null;
        if (page?.Key != match.Key) return;
        searchPage = page.Key;
        if (match.Field.Length == 0) return;
        // Never direct someone looking for exclusions into the inclusion list.
        string field = match.Field == "Сайты и сети TOR" &&
            routeState?.Preferences?.GetValueOrDefault("scope") != "Всё, кроме исключений"
            ? match.Fallback : match.Field;
        if (!editorSurface!.RevealField(field,match.Fallback))
        {
            EditorError.Text = "Поле сейчас недоступно. Проверьте параметры выбранного профиля.";
            EditorError.Visibility = Visibility.Visible;
        }
    }
}
