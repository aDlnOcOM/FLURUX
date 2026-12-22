using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Media3D;
using System.Windows.Threading;

namespace Flurux.Desktop;

// Geometry and materials live for the lifetime of the control. Only the rig moves.
public sealed class Rings : Grid
{
    public static readonly DependencyProperty RunningProperty = DependencyProperty.Register(
        nameof(Running), typeof(bool), typeof(Rings), new PropertyMetadata(false, (d, _) => ((Rings)d).Update()));
    public bool Running { get => (bool)GetValue(RunningProperty); set => SetValue(RunningProperty, value); }
    private string preference = "system";
    public string Preference
    {
        get => preference;
        set { if (value == preference) return; preference = value; Update(); }
    }
    public bool MotionEnabled => preference == "on" || preference != "off" && SystemParameters.ClientAreaAnimation;
    internal int? ActiveInterval { get; private set; }
    internal int? BackgroundInterval { get; private set; }
    private bool? previousFocus;
    private TimeSpan previousFrame;
    private bool observing;

    private void StopObservation()
    {
        if (observing) CompositionTarget.Rendering -= ObserveFrame;
        observing = false;
    }

    private void ObserveFrame(object? sender, EventArgs e)
    {
        StopObservation();
        if (e is not RenderingEventArgs frame || host == null) return;
        if (previousFocus == host.IsActive && frame.RenderingTime > previousFrame)
        {
            int ms = (int)Math.Min((frame.RenderingTime - previousFrame).TotalMilliseconds, 60000);
            if (host.IsActive) ActiveInterval = ms;
            else BackgroundInterval = ms;
        }
        previousFocus = host.IsActive;
        previousFrame = frame.RenderingTime;
    }
    internal bool Moving => timer.IsEnabled;
    internal long Frames { get; private set; }
    private readonly DispatcherTimer timer = new(DispatcherPriority.Background);
    private readonly Model3DGroup scene = new();
    private readonly OrthographicCamera view = new(new Point3D(0,0,580), new Vector3D(0,0,-1), new Vector3D(0,1,0), 450);
    private readonly AxisAngleRotation3D yaw = new(new Vector3D(0,1,0), -29);
    private readonly AxisAngleRotation3D roll = new(new Vector3D(0,0,1), 13);
    private readonly List<(AxisAngleRotation3D Spin, AxisAngleRotation3D Tilt, TranslateTransform3D Offset)> parts = [];
    private static readonly DrawingGuide Guide = new();
    private Window? host;
    private long last;
    private double phase, blend;

    public Rings()
    {
        IsHitTestVisible = false;
        var viewport = new Viewport3D { Camera = view, ClipToBounds = false, IsHitTestVisible = false };
        var world = new Model3DGroup();
        world.Children.Add(new AmbientLight(Color.FromRgb(64,65,69)));
        world.Children.Add(new DirectionalLight(Color.FromRgb(212,211,204), new Vector3D(-.48,-.85,-.52)));
        world.Children.Add(new DirectionalLight(Color.FromRgb(149,156,167), new Vector3D(.38,.95,-.36)));
        world.Children.Add(new DirectionalLight(Color.FromRgb(127,123,110), new Vector3D(.4,-.5,1)));
        world.Children.Add(scene);
        var rig = new Transform3DGroup();
        rig.Children.Add(new RotateTransform3D(yaw));
        rig.Children.Add(new RotateTransform3D(roll));
        scene.Transform = rig;
        for (int i = 0; i < 6; i++)
        {
            var gold = i is 1 or 3;
            var spin = new AxisAngleRotation3D(new Vector3D(1,0,0), 0);
            var tilt = new AxisAngleRotation3D(new Vector3D(0,1,0), 0);
            var offset = new TranslateTransform3D();
            var pose = new Transform3DGroup();
            pose.Children.Add(new RotateTransform3D(spin));
            pose.Children.Add(new RotateTransform3D(tilt));
            pose.Children.Add(offset);
            var drum = Drum(70 + i * 2.25, gold ? 8 : i == 5 ? 10 : 23, gold, i == 5);
            drum.Transform = pose;
            scene.Children.Add(drum);
            parts.Add((spin,tilt,offset));
        }
        viewport.Children.Add(new ModelVisual3D { Content = world });
        Children.Add(viewport);
        Pose();
        timer.Tick += Advance;
        Loaded += (_, _) =>
        {
            host = Window.GetWindow(this);
            if (host != null)
            {
                host.StateChanged += OnState;
                host.Activated += OnState;
                host.Deactivated += OnState;
            }
            SystemParameters.StaticPropertyChanged += OnState;
            Update();
        };
        Unloaded += (_, _) =>
        {
            if (host != null)
            {
                host.StateChanged -= OnState;
                host.Activated -= OnState;
                host.Deactivated -= OnState;
            }
            SystemParameters.StaticPropertyChanged -= OnState;
            host = null;
            timer.Stop();
            StopObservation();
        };
        IsVisibleChanged += (_, _) => Update();
        SizeChanged += (_, _) =>
        {
            view.Width = Math.Max(450, 263 * ActualWidth / Math.Max(1, ActualHeight));
            Update();
        };
    }

    private void OnState(object? sender, EventArgs e) => Update();

    private void Update()
    {
        if (!IsVisible || host == null || host.WindowState == WindowState.Minimized ||
            !MotionEnabled || ActualWidth < 1 || ActualHeight < 1)
        {
            timer.Stop();
            StopObservation();
            previousFocus = null;
            return;
        }
        int fps = !host.IsActive ? 8 : preference == "reduced" ? 12 : RenderCapability.Tier == 0 ? (Running ? 22 : 14) : (Running ? 45 : 26);
        timer.Interval = TimeSpan.FromSeconds(1.0 / fps);
        if (!timer.IsEnabled)
        {
            previousFocus = null;
            last = Stopwatch.GetTimestamp();
            timer.Start();
        }
    }

    private void Advance(object? sender, EventArgs e)
    {
        long now = Stopwatch.GetTimestamp();
        var elapsed = Stopwatch.GetElapsedTime(last,now);
        double dt = Math.Min(.1, elapsed.TotalSeconds);
        if (!observing) {
            observing = true;
            CompositionTarget.Rendering += ObserveFrame;
        }
        last = now;
        blend += ((Running ? 1 : 0) - blend) * (1 - Math.Exp(-dt * 3.5));
        phase += dt * (.56 + blend * .86);
        Pose();
        Frames++;
    }

    private void Pose()
    {
        yaw.Angle = -29 + 3.7 * Math.Sin(phase * .78);
        roll.Angle = 12 + 2.4 * Math.Sin(phase * .54 + .4);
        for (int i = 0; i < parts.Count; i++)
        {
            var (spin, tilt, offset) = parts[i];
            double wave = phase * 1.25 - i * .84;
            spin.Angle = (phase * (i is 1 or 3 ? -43 : 24 + 3 * i) + 18 * i) % 360;
            tilt.Angle = Math.Sin(wave) * (2 + blend);
            offset.OffsetX = (i - 2.5) * (49 + 2.5 * Math.Sin(phase)) + Math.Sin(wave) * 3;
            offset.OffsetY = Math.Cos(wave) * (2.3 + 2 * blend);
            offset.OffsetZ = Math.Sin(wave) * 2;
        }
    }

    private static Model3DGroup Drum(double radius, double width, bool gold, bool polished)
    {
        var group = new Model3DGroup();
        var surfaces = new[] { new MeshGeometry3D(), new MeshGeometry3D(), new MeshGeometry3D() };
        double h = width / 2, r = radius, inner = r - (gold ? 5 : polished ? 6 : 10);
        double bevel = gold ? 1.1 : 1.65;
        (double X, double R)[] profile = [
            (-h, r-bevel), (-h+bevel,r), (h-bevel,r), (h,r-bevel),
            (h,inner+bevel), (h-bevel,inner), (-h+bevel,inner), (-h,inner+bevel)
        ];
        const int count = 96;
        for (int i = 0; i < count; i++)
        {
            double a = i * Math.Tau/count, b = (i+1) * Math.Tau/count;
            static Point3D Vertex((double X,double R) p, double t) => new(p.X,p.R*Math.Cos(t),p.R*Math.Sin(t));
            for (int edge = 0; edge < profile.Length; edge++)
            {
                var p = profile[edge];
                var q = profile[(edge+1) % profile.Length];
                int material = edge % 2 == 0 ? 2 :
                    edge == 5 || !gold && !polished && edge == 1 && i % 2 == 0 ||
                    (gold || polished) && edge == 1 && i % 24 == 0 ? 1 : 0;
                var mesh = surfaces[material];
                int first = mesh.Positions.Count;
                var p0 = Vertex(p,a);
                var p1 = Vertex(p,b);
                var q0 = Vertex(q,a);
                var normal = Vector3D.CrossProduct(p1-p0,q0-p0);
                normal.Normalize();
                mesh.Positions.Add(p0); mesh.Positions.Add(p1);
                mesh.Positions.Add(Vertex(q,b)); mesh.Positions.Add(q0);
                for (int v = 0; v < 4; v++) mesh.Normals.Add(normal);
                foreach (int ix in new[] {0,1,2,0,2,3}) mesh.TriangleIndices.Add(first+ix);
            }
        }
        Color[] colors = gold
            ? [Color.FromRgb(231,173,69),Color.FromRgb(125,82,27),Color.FromRgb(255,217,135)]
            : [Color.FromRgb(179,186,194),Color.FromRgb(86,94,104),Color.FromRgb(217,222,230)];
        for (int m = 0; m < surfaces.Length; m++)
        {
            var metal = new MaterialGroup();
            metal.Children.Add(new DiffuseMaterial(new SolidColorBrush(colors[m])));
            metal.Children.Add(new SpecularMaterial(new SolidColorBrush(
                gold ? Color.FromRgb(255,225,160) : Color.FromRgb(242,246,255)), m == 1 ? 66 : 32));
            var model = new GeometryModel3D(surfaces[m], metal);
            model.Freeze();
            group.Children.Add(model);
        }
        return group;
    }

    // The guide is retained separately from the mesh and never rebuilt during a spin.
    private sealed class DrawingGuide
    {
        public readonly DrawingGroup Art = new();
        public DrawingGuide()
        {
            using (var dc = Art.Open())
            {
                var axis = new Pen(new SolidColorBrush(Color.FromArgb(104,220,180,82)), .8);
                var grid = new Pen(new SolidColorBrush(Color.FromArgb(40,154,163,179)), .65);
                var mark = new Pen(new SolidColorBrush(Color.FromRgb(240,204,131)), 1.2);
                for (int y = -105; y <= 105; y += 15)
                    for (int x = -210; x <= 210; x += 15)
                        dc.DrawLine(grid, new Point(x,y), new Point(x+1.6,y));
                dc.PushTransform(new RotateTransform(-12));
                dc.DrawLine(axis, new(-222,0), new(222,0));
                foreach (int x in new[] {-155,-142,149,161}) dc.DrawEllipse(null,axis,new(x,0),39,80);
                foreach (int x in new[] {-184,184})
                {
                    dc.DrawLine(mark,new(x,-4),new(x,4)); dc.DrawLine(mark,new(x-4,0),new(x+4,0));
                }
                dc.Pop();
            }
            Art.Freeze();
        }
    }

    protected override void OnRender(DrawingContext dc)
    {
        base.OnRender(dc);
        double scale = Math.Min(ActualWidth / 450, ActualHeight / 263);
        if (scale <= 0) return;
        dc.PushTransform(new TranslateTransform(ActualWidth / 2, ActualHeight / 2));
        dc.PushTransform(new ScaleTransform(scale, scale));
        dc.DrawDrawing(Guide.Art);
        dc.Pop(); dc.Pop();
    }
}
