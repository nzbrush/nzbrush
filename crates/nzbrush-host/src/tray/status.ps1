$ErrorActionPreference = 'Stop'
if (![Environment]::UserInteractive) { exit 1 }
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$hostProcess = [System.Diagnostics.Process]::GetProcessById([int]$env:NZBRUSH_TRAY_PID)
$icon = New-Object System.Windows.Forms.NotifyIcon
$timer = New-Object System.Windows.Forms.Timer
$menu = New-Object System.Windows.Forms.ContextMenuStrip
$reader = [System.IO.StreamReader]::new([Console]::OpenStandardInput())
try {
    $icon.Icon = [System.Drawing.SystemIcons]::Application
    $icon.Text = 'NZBrush'
    $status = $menu.Items.Add('NZBrush')
    $status.Enabled = $false
    $open = { Start-Process -FilePath $env:NZBRUSH_TRAY_URL }
    $menu.Items.Add('Open Web UI').add_Click($open)
    $menu.Items.Add('Pause downloads').add_Click({ [Console]::WriteLine('pause') })
    $menu.Items.Add('Pause for 15 min').add_Click({ [Console]::WriteLine('pause15') })
    $menu.Items.Add('Resume downloads').add_Click({ [Console]::WriteLine('resume') })
    $menu.Items.Add('Pause post-processing').add_Click({ [Console]::WriteLine('pausepp') })
    $menu.Items.Add('Resume post-processing').add_Click({ [Console]::WriteLine('resumepp') })
    $icon.ContextMenuStrip = $menu
    $icon.add_MouseClick({
        if ($_.Button -eq [System.Windows.Forms.MouseButtons]::Left) { & $open }
    })
    $icon.Visible = $true
    $script:line = $reader.ReadLineAsync()
    $timer.Interval = 250
    $timer.add_Tick({
        if ($hostProcess.HasExited) { [System.Windows.Forms.Application]::ExitThread(); return }
        if ($script:line.IsCompleted) {
            $text = $script:line.GetAwaiter().GetResult()
            if ($null -eq $text) { [System.Windows.Forms.Application]::ExitThread(); return }
            $status.Text = $text
            $icon.Text = $text.Substring(0, [Math]::Min(63, $text.Length))
            $script:line = $reader.ReadLineAsync()
        }
    })
    $timer.Start()
    [System.Windows.Forms.Application]::Run()
} finally {
    $timer.Dispose()
    $icon.Visible = $false
    $icon.Dispose()
    $menu.Dispose()
    $reader.Dispose()
    $hostProcess.Dispose()
}
