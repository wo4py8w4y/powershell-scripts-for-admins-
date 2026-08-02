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
        ShowInTaskbar="False" ResizeMode="NoResize" Title="FlipClock" AllowsTransparency="True" 
        Background="Transparent" Topmost="True">
    <Border Background="#1E1E1E" CornerRadius="12" Padding="20" BorderBrush="#333333" BorderThickness="2">
        <Border.Effect>
            <DropShadowEffect Color="Black" BlurRadius="15" ShadowDepth="5" Opacity="0.6"/>
        </Border.Effect>
        <StackPanel Orientation="Vertical" HorizontalAlignment="Center">
            <StackPanel Orientation="Horizontal" HorizontalAlignment="Center">
                <!-- Hours -->
                <Grid Margin="5">
                    <Border Background="#2B2B2B" CornerRadius="8" Width="90" Height="110" BorderBrush="#444444" BorderThickness="1"/>
                    <TextBlock x:Name="Hours" Text="00" FontSize="60" FontWeight="Bold" Foreground="#EEEEEE" 
                               HorizontalAlignment="Center" VerticalAlignment="Center" FontFamily="Courier New"/>
                    <Rectangle Height="2" Fill="#1E1E1E" VerticalAlignment="Center"/>
                </Grid>

                <TextBlock Text=":" FontSize="50" FontWeight="Bold" Foreground="#888888" VerticalAlignment="Center" Margin="2,0"/>

                <!-- Minutes -->
                <Grid Margin="5">
                    <Border Background="#2B2B2B" CornerRadius="8" Width="90" Height="110" BorderBrush="#444444" BorderThickness="1"/>
                    <TextBlock x:Name="Minutes" Text="00" FontSize="60" FontWeight="Bold" Foreground="#EEEEEE" 
                               HorizontalAlignment="Center" VerticalAlignment="Center" FontFamily="Courier New"/>
                    <Rectangle Height="2" Fill="#1E1E1E" VerticalAlignment="Center"/>
                </Grid>

                <!-- AM/PM -->
                <Border Background="#333333" CornerRadius="4" Height="30" Padding="6,2" VerticalAlignment="Bottom" Margin="8,0,0,10">
                    <TextBlock x:Name="AmPm" Text="AM" FontSize="14" FontWeight="Bold" Foreground="#FFA500" VerticalAlignment="Center"/>
                </Border>
            </StackPanel>

            <Border Background="#121212" CornerRadius="6" Margin="5,12,5,0" Padding="10,6">
                <TextBlock x:Name="DateText" Text="MONDAY, JANUARY 01" FontSize="13" FontWeight="SemiBold" 
                           Foreground="#AAAAAA" HorizontalAlignment="Center"/>
            </Border>
        </StackPanel>
    </Border>
</Window>
"@

    $reader = (New-Object System.Xml.XmlNodeReader $xaml)
    $Window = [Windows.Markup.XamlReader]::Load($reader)

    $Hours    = $Window.FindName("Hours")
    $Minutes  = $Window.FindName("Minutes")
    $AmPm     = $Window.FindName("AmPm")
    $DateText = $Window.FindName("DateText")

    $Update = {
        $now = Get-Date
        if ($null -ne $Hours)    { $Hours.Text    = $now.ToString("hh") }
        if ($null -ne $Minutes)  { $Minutes.Text  = $now.ToString("mm") }
        if ($null -ne $AmPm)     { $AmPm.Text     = $now.ToString("tt") }
        if ($null -ne $DateText) { $DateText.Text = $now.ToString("dddd, MMMM dd, yyyy").ToUpper() }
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