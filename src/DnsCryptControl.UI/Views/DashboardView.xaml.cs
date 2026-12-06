using System.Windows;
using DnsCryptControl.UI.ViewModels;
using ContentDialog = Wpf.Ui.Controls.ContentDialog;
using ContentDialogHost = Wpf.Ui.Controls.ContentDialogHost;

namespace DnsCryptControl.UI.Views;

/// <summary>
/// The Dashboard tab's view. Bound via <c>DataContext</c> to the injected
/// <c>DashboardViewModel</c> from <c>MainWindowViewModel.Dashboard</c> (set in
/// <c>MainWindow.xaml</c>). Code-behind is view PLUMBING only: the poll-loop
/// start/stop lifecycle is driven by <c>MainWindow</c>'s tab-selection forwarding, and the
/// handlers here wire navigation and the shell's Easy Crypt dialog host.
/// </summary>
public partial class DashboardView
{
    private bool _easyCryptDialogOpen;

    public DashboardView()
    {
        InitializeComponent();
    }

    /// <summary>
    /// The query activity link uses <see cref="MainWindow.NavigateToQueryMonitor"/>, which runs
    /// the full tab lifecycle. Null-safe: design-time hosts and view-level tests have no
    /// <see cref="MainWindow"/> ancestor — the click is then a no-op. Navigation never
    /// enables query logging; the consent gate lives in the Query Monitor tab.
    /// </summary>
    private void OpenQueryMonitor_Click(object sender, RoutedEventArgs e)
    {
        if (Window.GetWindow(this) is MainWindow mainWindow)
        {
            mainWindow.NavigateToQueryMonitor();
        }
    }

    private void OpenResolvers_Click(object sender, RoutedEventArgs e)
    {
        if (Window.GetWindow(this) is MainWindow mainWindow) mainWindow.NavigateToResolvers();
    }

    private async void OpenEasyCrypt_Click(object sender, RoutedEventArgs e)
    {
        if (_easyCryptDialogOpen || DataContext is not DashboardViewModel vm || Window.GetWindow(this) is not { } window ||
            ContentDialogHost.GetForWindow(window) is not { } host || TryFindResource("EasyCryptDialog") is not ContentDialog dialog)
            return;

        _easyCryptDialogOpen = true;
        try
        {
            vm.PrepareEasyCryptMenu();
            dialog.DataContext = vm;
            dialog.DialogHostEx = host;
            await dialog.ShowAsync(CancellationToken.None).ConfigureAwait(true);
        }
        finally
        {
            vm.CancelEasyCryptPreflightCommand.Execute(null);
            _easyCryptDialogOpen = false;
        }
    }
}
