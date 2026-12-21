using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Animation;

namespace Flurux.Desktop;

// Layout stays at the final size. All blocks share one short, interruptible transition.
internal sealed class PageMotion
{
    private readonly List<(FrameworkElement Block, TranslateTransform Offset)> active = [];
    private static readonly IEasingFunction Ease = new CubicEase { EasingMode = EasingMode.EaseOut };
    public int Count => active.Count;
    public void Stop()
    {
        foreach (var (block, offset) in active)
        {
            block.BeginAnimation(UIElement.OpacityProperty, null);
            offset.BeginAnimation(TranslateTransform.YProperty, null);
            if (block.RenderTransform == offset) block.ClearValue(UIElement.RenderTransformProperty);
        }
        active.Clear();
    }

    public void Enter(bool enabled, IEnumerable<FrameworkElement> blocks)
    {
        Stop();
        if (!enabled || !SystemParameters.ClientAreaAnimation || SystemParameters.HighContrast) return;
        var visible = blocks.Where(x => x.Visibility == Visibility.Visible).Distinct().ToArray();
        for (int i = 0; i < visible.Length; i++)
        {
            var block = visible[i];
            var offset = new TranslateTransform();
            active.Add((block, offset));
            block.RenderTransform = offset;
            int delay = Math.Min(i * 34, 120);
            var opacity = Curve(.0, 1, delay, 180);
            var slide = Curve(9, 0, delay, 220);
            if (i == visible.Length - 1)
                slide.Completed += (_, _) =>
                {
                    if (active.Count > 0 && active[^1].Offset == offset) Stop();
                };
            block.BeginAnimation(UIElement.OpacityProperty, opacity);
            offset.BeginAnimation(TranslateTransform.YProperty, slide);
        }
    }

    private static DoubleAnimationUsingKeyFrames Curve(double start, double end, int delay, int duration)
    {
        var curve = new DoubleAnimationUsingKeyFrames { FillBehavior = FillBehavior.Stop };
        curve.KeyFrames.Add(new DiscreteDoubleKeyFrame(start, TimeSpan.Zero));
        if (delay != 0) curve.KeyFrames.Add(new DiscreteDoubleKeyFrame(start, TimeSpan.FromMilliseconds(delay)));
        curve.KeyFrames.Add(new EasingDoubleKeyFrame(end, TimeSpan.FromMilliseconds(delay + duration), Ease));
        return curve;
    }
}
