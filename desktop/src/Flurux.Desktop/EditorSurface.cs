using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;

namespace Flurux.Desktop;

// The controller owns validation and persistence. Keep WPF controls alive across status updates.
internal sealed class EditorSurface(StackPanel host, WorkspaceClient client)
{
    private readonly List<(int Slot, Action<EditorNode> Update)> bindings = [];
    private readonly Dictionary<int, FrameworkElement> controls = [];
    private readonly List<FrameworkElement> blocks = [];
    private readonly DispatcherTimer debounce = new() { Interval = TimeSpan.FromMilliseconds(140) };
    private readonly Dictionary<int,string> drafts = [];
    private bool applying;
    private int cursor;
    private EditorPage? page;
    private Rings? rotor;
    public void Motion(string preference, bool running)
    {
        if (rotor == null) return;
        rotor.Preference = preference;
        rotor.Running = running;
    }
    public IEnumerable<FrameworkElement> Blocks => blocks;
    private static readonly Brush PanelBrush = Paint(25,28,33), FieldBrush = Paint(37,41,48), Ink = Paint(25,23,17);
    private static Brush Paint(byte r, byte g, byte b)
    {
        var brush = new SolidColorBrush(Color.FromRgb(r,g,b));
        brush.Freeze();
        return brush;
    }
    private Style Style(string name) => (Style)host.FindResource(name);
    private Brush Gold => (Brush)host.FindResource("Gold");

    public void Clear()
    {
        debounce.Stop();
        debounce.Tick -= SendDrafts;
        drafts.Clear();
        page = null;
        rotor = null;
        blocks.Clear();
        bindings.Clear();
        controls.Clear();
        host.Children.Clear();
    }

    public void Flush()
    {
        debounce.Stop();
        foreach (var (key, value) in drafts) client.Send("edit", $"{key}:{value}");
        drafts.Clear();
    }

    private void SendDrafts(object? sender, EventArgs args) => Flush();
    private void Edit(int id, string value)
    {
        if (applying) return;
        drafts[id] = value;
        debounce.Stop();
        debounce.Start();
    }

    private void Send(string op, int id, int? index = null, bool saveButton = false)
    {
        if (applying) return;
        Flush();
        client.Send(op, index is null ? id.ToString() : $"{id}:{index}", saveButton);
    }

    public bool Show(EditorPage next)
    {
        bool navigate = page?.Key != next.Key || page.Path != next.Path;
        bool rebuild = navigate || !page!.Content.SameLayout(next.Content);
        applying = true;
        try
        {
            if (rebuild)
            {
                var focus = controls.FirstOrDefault(pair => pair.Value.IsKeyboardFocusWithin).Key;
                int caret = Keyboard.FocusedElement is TextBox entry ? entry.CaretIndex : 0;
                Flush();
                Clear();
                debounce.Tick += SendDrafts;
                cursor = 0;
                var root = Build(next.Content, true);
                host.Children.Add(root);
                if (blocks.Count == 0) blocks.Add(root);
                if (!navigate && focus != 0 && controls.TryGetValue(focus, out var replacement))
                {
                    replacement.Focus();
                    if (replacement is TextBox text) text.CaretIndex = Math.Min(caret, text.Text.Length);
                }
            }
            else
            {
                var nodes = Flatten(next.Content).ToArray();
                foreach (var (slot, update) in bindings) update(nodes[slot]);
            }
            page = next;
            return navigate;
        }
        finally { applying = false; }
    }

    public bool RevealField(string name, string fallback)
    {
        FrameworkElement? Find(string label) => controls.Values.FirstOrDefault(c =>
            c.IsEnabled && AutomationProperties.GetName(c) == label);
        var field = Find(name) ?? (fallback.Length == 0 ? null : Find(fallback));
        if (field == null) return false;
        host.Dispatcher.InvokeAsync(() =>
        {
            if (!field.IsVisible || !field.IsEnabled) return;
            field.Focus();
            field.BringIntoView();
        }, DispatcherPriority.Loaded);
        return true;
    }

    public void RevealSelection(EditorPage next)
    {
        // Only navigate once. Subsequent status updates must preserve typing and focus.
        var node = Flatten(next.Content).FirstOrDefault(n => n.Kind == "text" && n.SelectStart >= 0);
        if (node == null || !controls.TryGetValue(node.Id, out var view) || view is not TextBox box) return;
        host.Dispatcher.InvokeAsync(() =>
        {
            if (!box.IsVisible || box.IsReadOnly || box.Text != node.Text ||
                node.SelectStart > box.Text.Length || node.SelectLength < 0 ||
                node.SelectLength > box.Text.Length - node.SelectStart) return;
            box.Focus();
            box.Select(node.SelectStart, node.SelectLength);
            box.BringIntoView();
            int line = box.GetLineIndexFromCharacterIndex(node.SelectStart);
            if (line >= 0) box.ScrollToLine(line);
        }, DispatcherPriority.Loaded);
    }

    private static IEnumerable<EditorNode> Flatten(EditorNode n)
    {
        yield return n;
        foreach (var child in n.Items)
            foreach (var item in Flatten(child)) yield return item;
    }

    private FrameworkElement Build(EditorNode node, bool section = false, bool inRow = false)
    {
        int slot = cursor++;
        int id = node.Id;
        void Bind(Action<EditorNode> action)
        {
            bindings.Add((slot,action));
            action(node);
        }
        var kind = node.Kind;
        FrameworkElement view;
        switch (kind)
        {
            case "stack":
                var stack = new StackPanel();
                foreach (var item in node.Items)
                    stack.Children.Add(Build(item,section));
                return stack;
            case "fields":
                var fields = new Grid();
                foreach (var item in node.Items)
                {
                    var box = Build(item);
                    Grid.SetColumn(box,fields.Children.Count);
                    box.Margin = new Thickness(0,0,8,0);
                    box.VerticalAlignment = VerticalAlignment.Bottom;
                    fields.ColumnDefinitions.Add(new ColumnDefinition { Width = item.Kind == "button" ? GridLength.Auto : new GridLength(1,GridUnitType.Star) });
                    fields.Children.Add(box);
                }
                view=fields;
                break;
            case "columns":
            case "panes":
                var columns = new Grid();
                var parts = node.Items.Select(item => Build(item,section)).ToArray();
                foreach (var part in parts)
                {
                    columns.ColumnDefinitions.Add(new ColumnDefinition());
                    columns.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                    columns.Children.Add(part);
                }
                bool? wide = null;
                void Arrange(double width)
                {
                    bool side = width >= (kind == "panes" ? 680 : parts.Length == 3 ? 600 : 790);
                    if (wide == side) return;
                    wide = side;
                    for (int i=0; i<parts.Length; i++)
                    {
                        var part = parts[i];
                        Grid.SetRow(part,side ? 0 : i);
                        Grid.SetColumn(part,side ? i : 0);
                        Grid.SetColumnSpan(part,side ? 1 : parts.Length);
                        columns.ColumnDefinitions[i].Width = new GridLength(kind == "panes" && i == 1 ? 2 : 1,GridUnitType.Star);
                        part.Margin = new Thickness(side && i>0 ? 6 : 0,4,side && i<parts.Length-1 ? 6 : 0,6);
                    }
                }
                Arrange(host.ActualWidth);
                columns.SizeChanged += (_,e) => Arrange(e.NewSize.Width);
                return columns;
            case "hero":
                var hero = new Grid { MinHeight = 165 };
                hero.ColumnDefinitions.Add(new ColumnDefinition());
                hero.ColumnDefinitions.Add(new ColumnDefinition());
                hero.Children.Add(Build(node.Items[0]));
                rotor = new Rings { ClipToBounds = true, IsHitTestVisible = false };
                Grid.SetColumn(rotor,1);
                hero.Children.Add(rotor);
                view = new Border { Background=Paint(23,25,29), CornerRadius=new CornerRadius(9),
                    BorderThickness = new Thickness(1), BorderBrush=Paint(74,67,53), Padding=new Thickness(22,8,10,8), Child=hero };
                break;
            case "card":
                view = new Border { Background = PanelBrush, CornerRadius = new CornerRadius(8), Padding = new Thickness(18,12,18,14),
                    Child = Build(node.Items[0]) };
                break;
            case "pair":
                var pair = new Grid();
                pair.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(34, GridUnitType.Star), MaxWidth = 240 });
                pair.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(66, GridUnitType.Star) });
                pair.Children.Add(Build(node.Items[0]));
                var input = Build(node.Items[1]);
                Grid.SetColumn(input,1);
                pair.Children.Add(input);
                if (node.Items.Length==3)
                {
                    var action=Build(node.Items[2]);
                    action.Margin=new Thickness(8,0,0,0);
                    action.VerticalAlignment=VerticalAlignment.Center;
                    pair.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                    Grid.SetColumn(action,2);
                    pair.Children.Add(action);
                }
                view = pair;
                break;
            case "row":
                var row = new WrapPanel();
                foreach (var item in node.Items)
                    row.Children.Add(Build(item,false,true));
                view = row;
                break;
            case "label":
                bool heading = node.Style is "Section.TLabel" or "CardHeading.TLabel" or "HeroTitle.TLabel" or "Score.TLabel";
                var label = new TextBlock { TextWrapping = TextWrapping.Wrap, VerticalAlignment = VerticalAlignment.Center,
                    FontWeight = heading ? FontWeights.SemiBold : FontWeights.Normal, FontSize = node.Style == "HeroTitle.TLabel" ? 27 : heading ? 18 : 14,
                    LineHeight = node.Style == "HeroTitle.TLabel" ? 34 : heading ? 25 : 20 };
                if (node.Style.Contains("Muted")) label.Foreground = (Brush)host.FindResource("Muted");
                if (node.Style is "Meta.TLabel" or "Kicker.TLabel") label.Foreground = Gold;
                Bind(n => label.Text = n.Text);
                view = label;
                break;
            case "button":
                var button = new Button { Style = Style("Nav"), HorizontalAlignment = HorizontalAlignment.Left, VerticalAlignment = VerticalAlignment.Center };
                if (node.Style.StartsWith("Primary")) Accent(button);
                var caption = new TextBlock { TextWrapping = TextWrapping.Wrap };
                button.Content = caption;
                button.Click += (_,_) => Send("press",id,saveButton: caption.Text is "Сохранить настройки" or "Сохранить" or "Готово");
                Bind(n => caption.Text = n.Text);
                view = button;
                break;
            case "toggle":
                var check = new CheckBox { Style = Style("Switch"), HorizontalAlignment = HorizontalAlignment.Left };
                var message = new TextBlock { TextWrapping = TextWrapping.Wrap, Foreground=Paint(244,245,246) };
                check.Content = message;
                check.Loaded += (_,_) =>
                {
                    if (check.Parent is not FrameworkElement owner) return;
                    void Fit() => message.MaxWidth = Math.Max(110,owner.ActualWidth - 90);
                    Fit();
                    owner.SizeChanged += (_,_) => Fit();
                };
                // UI Automation toggles the state without raising Click. Send once
                // for either input path. Send ignores backend-driven refreshes.
                check.Checked += (_,_) => Send("press",id);
                check.Unchecked += (_,_) => Send("press",id);
                Bind(n => { message.Text = n.Text; check.IsChecked = n.Checked; });
                view = check;
                break;
            case "choice":
                var combo = new ComboBox { IsEditable = !node.Readonly, IsTextSearchEnabled = node.Readonly };
                combo.SelectionChanged += (_,_) =>
                {
                    if (!applying && combo.SelectedIndex >= 0)
                    {
                        drafts.Remove(id);
                        Send("pick",id,combo.SelectedIndex);
                    }
                };
                combo.AddHandler(TextBoxBase.TextChangedEvent, new TextChangedEventHandler((_,_) =>
                {
                    if (combo.IsEditable && combo.SelectedIndex < 0 && combo.IsKeyboardFocusWithin) Edit(id,combo.Text);
                }));
                Bind(n =>
                {
                    if (drafts.ContainsKey(id)) return;
                    combo.IsEditable = !n.Readonly;
                    if (combo.ItemsSource is not string[] options || !options.SequenceEqual(n.Choices)) combo.ItemsSource = n.Choices;
                    if (combo.SelectedIndex != n.Index) combo.SelectedIndex = n.Index;
                    if (combo.Text != n.Text) combo.Text = n.Text;
                });
                if (inRow) combo.Width = 257;
                view = combo;
                break;
            case "entry":
            case "text":
                bool multi = kind == "text";
                var text = new TextBox { Style = Style("Input"), AcceptsReturn = multi, MaxLength = 131072,
                    TextWrapping = multi ? TextWrapping.Wrap : TextWrapping.NoWrap,
                    VerticalScrollBarVisibility = multi ? ScrollBarVisibility.Auto : ScrollBarVisibility.Hidden };
                if (multi)
                {
                    text.Height = Math.Clamp(node.Index * 20 + 24, 82, 326);
                    text.VerticalContentAlignment = VerticalAlignment.Top;
                }
                text.TextChanged += (_,_) => Edit(id,text.Text);
                Bind(n =>
                {
                    text.IsReadOnly = n.Readonly;
                    if (!drafts.ContainsKey(id) && text.Text != n.Text)
                    {
                        text.Text = n.Text;
                        if (multi) text.ScrollToHome();
                    }
                });
                if (inRow) text.Width = 210;
                view = text;
                break;
            case "password":
                var password = new PasswordBox { Style = Style("Input"), MaxLength = 32768 };
                password.PasswordChanged += (_,_) => Edit(id,password.Password);
                var hint = new TextBlock { Foreground = (Brush)host.FindResource("Muted"), Margin = new Thickness(11,0,0,0),
                    Text = "Сохранено · введите для замены", IsHitTestVisible = false, VerticalAlignment = VerticalAlignment.Center };
                var secret = new Grid();
                secret.Children.Add(password);
                secret.Children.Add(hint);
                bool filled = node.Filled;
                void Hint() => hint.Visibility = filled && password.Password.Length == 0 && !password.IsKeyboardFocusWithin
                    ? Visibility.Visible : Visibility.Collapsed;
                password.IsKeyboardFocusWithinChanged += (_,_) => Hint();
                Bind(n =>
                {
                    filled = n.Filled;
                    if (!filled && !drafts.ContainsKey(id)) password.Clear();
                    Hint();
                });
                if (inRow) secret.Width = 260;
                view = secret;
                break;
            case "tabs":
            case "menu":
                var tabs = new WrapPanel();
                if (kind == "menu") tabs.Children.Add(new TextBlock { Text = node.Text, VerticalAlignment=VerticalAlignment.Center, Margin=new Thickness(4,0,10,0) });
                for (int i=0; i<node.Choices.Length; i++)
                {
                    int index=i;
                    var tab = new Button { Style = Style("Nav"), Content = node.Choices[i] };
                    tab.Click += (_,_) => Send("pick",id,index);
                    if (index == node.Index) Accent(tab);
                    tabs.Children.Add(tab);
                }
                view = tabs;
                break;
            case "list":
            case "table":
                var list = new ListBox { Background = FieldBrush, BorderThickness = new Thickness(0),
                    MinHeight = 100, MaxHeight = kind == "list" ? 324 : 280 };
                ScrollViewer.SetHorizontalScrollBarVisibility(list, kind == "list" ? ScrollBarVisibility.Disabled : ScrollBarVisibility.Auto);
                if (kind == "list") list.Cursor = Cursors.Hand;
                list.SelectionChanged += (_,_) =>
                {
                    if (list.SelectedIndex >= 0) Send("pick",id,list.SelectedIndex);
                };
                if (kind == "table")
                {
                    list.MouseDoubleClick += (_,_) => Send("activate",id);
                    list.KeyDown += (_,e) => { if (e.Key == Key.Return) Send("activate",id); };
                }
                EditorNode? last = null;
                Bind(n =>
                {
                    bool update = last == null || !last.Choices.SequenceEqual(n.Choices) ||
                        last.Rows.Length != n.Rows.Length || !last.Rows.Zip(n.Rows).All(p => p.First.SequenceEqual(p.Second));
                    if (update)
                    {
                        if (kind == "list")
                            list.ItemsSource = n.Choices.Select(value => new TextBlock { Text = value, TextWrapping = TextWrapping.Wrap }).ToArray();
                        else list.ItemsSource = n.Rows.Select(r => TableRow(r,false)).ToArray();
                        last = n;
                    }
                    if (list.SelectedIndex != n.Index) list.SelectedIndex = n.Index;
                    if (update && list.SelectedItem != null) list.ScrollIntoView(list.SelectedItem);
                });
                if (kind == "table")
                {
                    var table = new StackPanel();
                    var headings = new ScrollViewer { Content = TableRow(node.Choices,true), Focusable = false,
                        HorizontalScrollBarVisibility = ScrollBarVisibility.Hidden, VerticalScrollBarVisibility = ScrollBarVisibility.Disabled };
                    list.AddHandler(ScrollViewer.ScrollChangedEvent,new ScrollChangedEventHandler((_,e) => headings.ScrollToHorizontalOffset(e.HorizontalOffset)));
                    table.Children.Add(headings);
                    table.Children.Add(list);
                    view = table;
                }
                else view = list;
                break;
            case "progress":
                var progress = new ProgressBar { Height=4, Background=FieldBrush, Foreground=Gold, BorderThickness=new Thickness(0) };
                Bind(n=>progress.Value=n.Index);
                view=progress;
                break;
            default:
                view = new Border { Background = Paint(53,57,65), Height = 1 };
                break;
        }
        if (id > 0)
        {
            controls[id] = view;
            Bind(n =>
            {
                view.IsEnabled = !n.Disabled;
                var name = n.Name.Length > 0 ? n.Name : n.Kind is "button" or "toggle" ? n.Text : "";
                if (name.Length > 0) AutomationProperties.SetName(view,name);
            });
            view.LostKeyboardFocus += (_,_) => Flush();
        }
        view.Margin = new Thickness(0,kind is "row" or "pair" ? 1 : 4,inRow ? 8 : 0,kind is "row" or "pair" ? 1 : 4);
        if (section) blocks.Add(view);
        return view;
    }

    private void Accent(Button button)
    {
        button.Background = Gold;
        button.Foreground = Ink;
    }

    private FrameworkElement TableRow(string[] cells, bool heading)
    {
        var row = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(heading ? 11 : 0,3,0,3) };
        for (int i = 0; i < cells.Length; i++)
        {
            var cell = new TextBlock { Text = cells[i], Width = i == 0 ? 242 : 135, TextWrapping = TextWrapping.Wrap, Padding = new Thickness(0,0,10,0) };
            if (heading) cell.Foreground = Gold;
            row.Children.Add(cell);
        }
        return row;
    }
}
