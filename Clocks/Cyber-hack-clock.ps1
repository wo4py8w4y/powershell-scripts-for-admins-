Add-Type -AssemblyName PresentationCore, PresentationFramework, WindowsBase

$Runspace = [runspacefactory]::CreateRunspace()
$Runspace.ApartmentState = 'STA'
$Runspace.Open()

$PowerShell = [powershell]::Create()
$PowerShell.Runspace = $Runspace

[void]$PowerShell.AddScript({
    [xml]$xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        WindowStyle="None" WindowStartupLocation="CenterScreen" SizeToContent="WidthAndHeight" 
        ShowInTaskbar="False" ResizeMode="NoResize" Title="CyberClock" AllowsTransparency="True" 
        Background="Transparent" Topmost="True">
    <Border Background="#0D0E15" CornerRadius="4" Padding="25" BorderBrush="#00FFC8" BorderThickness="1.5">
        <Border.Effect>
            <DropShadowEffect Color="#00FFC8" BlurRadius="12" ShadowDepth="0" Opacity="0.5"/>
        </Border.Effect>
        <StackPanel Orientation="Vertical">
            <StackPanel Orientation="Horizontal" HorizontalAlignment="Center">
                <TextBlock x:Name="TimeText" Text="12:00:00" FontSize="48" FontWeight="Bold" 
                           Foreground="#00FFC8" FontFamily="Courier New">
                    <TextBlock.Effect>
                        <DropShadowEffect Color="#00FFC8" BlurRadius="8" ShadowDepth="0" Opacity="0.8"/>
                    </TextBlock.Effect>
                </TextBlock>
                <TextBlock x:Name="AmPm" Text="AM" FontSize="16" FontWeight="Bold" 
                           Foreground="#FF0055" Margin="10,12,0,0" FontFamily="Courier New"/>
            </StackPanel>
            
            <Rectangle Height="1" Fill="#00FFC8" Margin="0,8" Opacity="0.4"/>

            <TextBlock x:Name="DateText" Text="2026-03-31 // TUESDAY" FontSize="13" FontWeight="Bold" 
                       Foreground="#FF0055" HorizontalAlignment="Center" FontFamily="Courier New"/>
        </StackPanel>
    </Border>
</Window>
"@

    $reader = (New-Object System.Xml.XmlNodeReader $xaml)
    $Window = [Windows.Markup.XamlReader]::Load($reader)

    $TimeText = $Window.FindName("TimeText")
    $AmPm     = $Window.FindName("AmPm")
    $DateText = $Window.FindName("DateText")

    $Update = {
        $now = Get-Date
        if ($null -ne $TimeText) { $TimeText.Text = $now.ToString("hh:mm:ss") }
        if ($null -ne $AmPm)     { $AmPm.Text     = $now.ToString("tt") }
        if ($null -ne $DateText) { $DateText.Text = "$($now.ToString('yyyy-MM-dd')) // $($now.ToString('dddd').ToUpper())" }
    }

    $Window.Add_SourceInitialized({
        $timer = New-Object System.Windows.Threading.DispatcherTimer
        $timer.Interval = [TimeSpan]"0:0:1.0"
        $timer.Add_Tick({ $Update.Invoke() })
        $timer.Start()
    })

    $Window.Add_MouseLeftButtonDown({ $This.DragMove() })
    $Window.Add_MouseRightButtonUp({ $This.Close() })

    $Update.Invoke()
    $Window.ShowDialog() | Out-Null
})

[void]$PowerShell.BeginInvoke()
