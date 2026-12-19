$ErrorActionPreference = 'Stop'
if (![Environment]::UserInteractive) { exit 1 }
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$hostProcess = [System.Diagnostics.Process]::GetProcessById([int]$env:NZBRUSH_TRAY_PID)
$icon = New-Object System.Windows.Forms.NotifyIcon
$timer = New-Object System.Windows.Forms.Timer
try {
    $icon.Icon = [System.Drawing.SystemIcons]::Application
    $icon.Text = 'NZBrush'
    $icon.add_Click({ Start-Process -FilePath $env:NZBRUSH_TRAY_URL })
    $icon.Visible = $true
    $timer.Interval = 2000
    $timer.add_Tick({ if ($hostProcess.HasExited) { [System.Windows.Forms.Application]::ExitThread() } })
    $timer.Start()
    [System.Windows.Forms.Application]::Run()
} finally {
    $timer.Dispose()
    $icon.Visible = $false
    $icon.Dispose()
    $hostProcess.Dispose()
}
