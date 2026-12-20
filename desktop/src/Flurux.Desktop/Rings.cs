using System.Windows;
using System.Windows.Media;
using System.Windows.Threading;

namespace Flurux.Desktop;

// Oblique projection of hollow machined drums. WPF retains the drawing while idle.
public sealed class Rings : FrameworkElement
{
    public static readonly DependencyProperty RunningProperty = DependencyProperty.Register(
        nameof(Running), typeof(bool), typeof(Rings), new PropertyMetadata(false, (d, _) => ((Rings)d).Update()));
    public bool Running { get => (bool)GetValue(RunningProperty); set => SetValue(RunningProperty, value); }
    private readonly DispatcherTimer timer = new(DispatcherPriority.Background) { Interval = TimeSpan.FromMilliseconds(33) };
    private Window? host;
    private double phase;
    private static readonly Brush[] Silver = Palette(205, 212, 217), Gold = Palette(255, 207, 106);
    private static readonly Pen[] SilverEdges = Edges(Silver), GoldEdges = Edges(Gold);
    private static Pen[] Edges(Brush[] palette) => palette.Select(color =>
    {
        var edge = new Pen(color, .48);
        edge.Freeze();
        return edge;
    }).ToArray();
    private static readonly Pen Axis = new(new SolidColorBrush(Color.FromArgb(95, 220, 180, 82)), .8);
    private static readonly Pen GridStroke = new(new SolidColorBrush(Color.FromArgb(32, 154, 163, 179)), .6);

    public Rings()
    {
        timer.Tick += (_, _) => { phase += .062; InvalidateVisual(); };
        Loaded += (_, _) =>
        {
            host = Window.GetWindow(this);
            if (host != null) host.StateChanged += OnState;
            SystemParameters.StaticPropertyChanged += OnState;
            Update();
        };
        Unloaded += (_, _) =>
        {
            if (host != null) host.StateChanged -= OnState;
            SystemParameters.StaticPropertyChanged -= OnState;
            host = null;
            timer.Stop();
        };
        IsVisibleChanged += (_, _) => Update();
    }
    private void OnState(object? sender, EventArgs e) => Update();
    private void Update()
    {
        timer.IsEnabled = Running && IsVisible && host != null &&
            host.WindowState != WindowState.Minimized && SystemParameters.ClientAreaAnimation;
    }
    private static Brush[] Palette(int r, int g, int b) => Enumerable.Range(0, 128).Select(i =>
    {
        static byte Map(int value, int level) => (byte)Math.Min(255, value * level / 105);
        var brush = new SolidColorBrush(Color.FromRgb(Map(r, i), Map(g, i), Map(b, i)));
        brush.Freeze();
        return (Brush)brush;
    }).ToArray();

    protected override void OnRender(DrawingContext dc)
    {
        double scale = Math.Min(ActualWidth / 450, ActualHeight / 255);
        if (scale <= 0) return;
        dc.PushTransform(new TranslateTransform(ActualWidth / 2, ActualHeight / 2));
        dc.PushTransform(new ScaleTransform(scale, scale));
        for (int y = -105; y <= 105; y += 15)
            for (int x = -210; x <= 210; x += 15)
                dc.DrawLine(GridStroke, new Point(x, y), new Point(x + 1.6, y));
        dc.PushTransform(new RotateTransform(-13));
        dc.DrawLine(Axis, new(-222, 0), new(222, 0));
        foreach (var offset in new[] { -158, -142, 153, 166 })
            dc.DrawEllipse(null, Axis, new(offset, 0), 40, 81);
        foreach (var x in new[] { -178, 186 })
        {
            dc.DrawLine(new Pen(Gold[113], 1.2), new(x, -4), new(x, 4));
            dc.DrawLine(new Pen(Gold[113], 1.2), new(x - 4, 0), new(x + 4, 0));
        }
        for (int k = 0; k < 6; ++k)
        {
            bool gold = k is 1 or 3;
            double x = (k - 2.5) * (44 + Math.Sin(phase) * 3);
            double radius = 71 + k * 2.2;
            double width = gold ? 8 : k == 5 ? 9 : 22;
            DrawDrum(dc, x, radius, width, gold, phase * (gold ? -1 : 1) + k * .7);
        }
        dc.Pop(); dc.Pop(); dc.Pop();
    }

    private static void DrawDrum(DrawingContext dc, double x, double r, double width, bool gold, double angle)
    {
        Brush[] material = gold ? Gold : Silver;
        double inner = r - (gold ? 5 : 9);
        double projection = .48 + Math.Sin(angle) * .025;
        Point Vertex(double a, double radius, double shift) =>
            new Point(x + Math.Cos(a) * radius * projection + shift, Math.Sin(a) * radius);
        void Face(Point a, Point b, Point c, Point d, double light)
        {
            var shape = new StreamGeometry();
            using (var s = shape.Open())
            {
                s.BeginFigure(a, true, true);
                s.LineTo(b, true, false); s.LineTo(c, true, false); s.LineTo(d, true, false);
            }
            shape.Freeze();
            int index = Math.Clamp((int)light, 8, 127);
            dc.DrawGeometry(material[index], (gold ? GoldEdges : SilverEdges)[index], shape);
        }
        const int segments = 96;
        double delta = Math.Tau / segments;
        for (int i = 0; i < segments; i++)
        {
            double a = i * delta + angle, b = a + delta;
            bool outside = Math.Cos(a + delta * .5) < 0;
            double radius = outside ? r : inner;
            double light = 51 + 36 * Math.Cos(2 * a + .85) + 23 * Math.Pow(Math.Cos(3 * a - .8), 12);
            if (!outside) light = 88 - light * .64;
            if (!gold && outside && i % 2 == 0) light *= .56;
            Face(Vertex(a, radius, -width), Vertex(b, radius, -width), Vertex(b, radius, 0), Vertex(a, radius, 0), light);
        }
        for (int i = 0; i < segments; i++)
        {
            double a = i * delta + angle, b = a + delta;
            double light = 76 + 37 * Math.Cos(2 * a - 1) + 17 * Math.Cos(5 * a + .4);
            Face(Vertex(a, inner, 0), Vertex(b, inner, 0), Vertex(b, r, 0), Vertex(a, r, 0), light);
        }
        dc.DrawEllipse(null, new Pen(material[107], .72), new(x, 0), r * projection, r);
    }
}
