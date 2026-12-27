using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;

namespace Flurux.Desktop;

public partial class MainWindow
{
    // WindowChrome still owns caption hit testing and the invisible resize area.
    private const int CornerPreference = 33, BorderColor = 34;
    private const uint NoBorder = 0xFFFFFFFE, DefaultColor = 0xFFFFFFFF;
    private HwndSource? chromeSource;

    [DllImport("dwmapi.dll", ExactSpelling = true)]
    private static extern int DwmSetWindowAttribute(nint hwnd, int attribute, ref uint value, int size);

    protected override void OnSourceInitialized(EventArgs e)
    {
        base.OnSourceInitialized(e);
        if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 22000)) return;
        chromeSource = HwndSource.FromHwnd(new WindowInteropHelper(this).Handle);
        if (chromeSource == null) return;
        chromeSource.AddHook(OnChromeMessage);
        ApplyFrame(chromeSource.Handle);
    }

    private static void ApplyFrame(nint hwnd)
    {
        uint corner = 1; // DWMWCP_DONOTROUND
        uint color = SystemParameters.HighContrast ? DefaultColor : NoBorder;
        // Unsupported attributes leave the functional WPF title bar in place.
        _ = DwmSetWindowAttribute(hwnd, CornerPreference, ref corner, sizeof(uint));
        _ = DwmSetWindowAttribute(hwnd, BorderColor, ref color, sizeof(uint));
    }

    private nint OnChromeMessage(nint hwnd, int message, nint wParam, nint lParam, ref bool handled)
    {
        // WM_THEMECHANGED, WM_DWMCOMPOSITIONCHANGED, WM_SETTINGCHANGE
        if (message is 0x031A or 0x031E or 0x001A)
            Dispatcher.InvokeAsync(() =>
            {
                if (chromeSource is { IsDisposed: false } source) ApplyFrame(source.Handle);
            });
        return 0;
    }

    protected override void OnClosed(EventArgs e)
    {
        if (chromeSource is { IsDisposed: false }) chromeSource.RemoveHook(OnChromeMessage);
        chromeSource = null;
        base.OnClosed(e);
    }
}
