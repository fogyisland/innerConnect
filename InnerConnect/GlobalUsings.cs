// 同时启用 WPF 与 Windows Forms 后，部分简单类型名在两个命名空间中都存在。
// 这里统一指定为本程序使用的 WPF 类型，避免 CS0104 歧义。
global using Application = System.Windows.Application;
global using Window = System.Windows.Window;
global using UserControl = System.Windows.Controls.UserControl;
global using MessageBox = System.Windows.MessageBox;
global using MessageBoxButton = System.Windows.MessageBoxButton;
global using MessageBoxImage = System.Windows.MessageBoxImage;
global using MessageBoxResult = System.Windows.MessageBoxResult;
global using TextBlock = System.Windows.Controls.TextBlock;
global using SaveFileDialog = Microsoft.Win32.SaveFileDialog;
global using OpenFileDialog = Microsoft.Win32.OpenFileDialog;
global using Visibility = System.Windows.Visibility;
global using KeyEventArgs = System.Windows.Input.KeyEventArgs;
