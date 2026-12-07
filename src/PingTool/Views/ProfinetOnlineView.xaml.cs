using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using PingTool.ViewModels;

namespace PingTool.Views;

public partial class ProfinetOnlineView : UserControl
{
    public ProfinetOnlineView()
    {
        InitializeComponent();
    }

    private void ProfinetDevicesGrid_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (!IsInsideDataGridRow(e.OriginalSource as DependencyObject))
        {
            return;
        }

        if (DataContext is ProfinetOnlineViewModel vm && vm.PingSelectedCommand.CanExecute(null))
        {
            vm.PingSelectedCommand.Execute(null);
        }
    }

    private static bool IsInsideDataGridRow(DependencyObject? source)
    {
        var current = source;
        while (current is not null)
        {
            if (current is DataGridRow)
            {
                return true;
            }

            current = current is Visual or System.Windows.Media.Media3D.Visual3D
                ? VisualTreeHelper.GetParent(current)
                : LogicalTreeHelper.GetParent(current);
        }

        return false;
    }
}
