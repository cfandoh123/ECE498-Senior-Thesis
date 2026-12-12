$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms.DataVisualization
Add-Type -AssemblyName System.Drawing

$assetDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$coldPath = Join-Path $assetDir 'latency-cold-panel.png'
$warmPath = Join-Path $assetDir 'latency-warm-panel.png'
$outputPath = Join-Path $assetDir 'dot-performance-latency.png'
$colors = @(
    [System.Drawing.Color]::FromArgb(52, 104, 132),
    [System.Drawing.Color]::FromArgb(119, 158, 112),
    [System.Drawing.Color]::FromArgb(216, 145, 73)
)

function New-Panel([string]$Title, [string]$Path, [bool]$IsCold) {
    $chart = [System.Windows.Forms.DataVisualization.Charting.Chart]::new()
    $chart.Width = 950
    $chart.Height = 700
    $chart.BackColor = [System.Drawing.Color]::White
    $chart.AntiAliasing = [System.Windows.Forms.DataVisualization.Charting.AntiAliasingStyles]::All
    $chart.TextAntiAliasingQuality = [System.Windows.Forms.DataVisualization.Charting.TextAntiAliasingQuality]::High

    $area = [System.Windows.Forms.DataVisualization.Charting.ChartArea]::new('Main')
    $area.AxisY.Minimum = 0
    $area.AxisY.Maximum = if ($IsCold) { 20 } else { 3 }
    $area.AxisY.Interval = if ($IsCold) { 5 } else { 1 }
    $area.AxisY.Title = 'Median latency (ms)'
    $area.AxisX.Title = if ($IsCold) { 'Transport profile' } else { 'Warm query type' }
    $area.AxisY.MajorGrid.LineColor = [System.Drawing.Color]::FromArgb(222, 229, 233)
    $area.AxisX.MajorGrid.Enabled = $false
    $area.AxisY.LabelStyle.Font = [System.Drawing.Font]::new('Arial', 17)
    $area.AxisX.LabelStyle.Font = [System.Drawing.Font]::new('Arial', 16)
    $area.AxisY.TitleFont = [System.Drawing.Font]::new('Arial', 17)
    $area.AxisX.TitleFont = [System.Drawing.Font]::new('Arial', 17)
    $area.Position = [System.Windows.Forms.DataVisualization.Charting.ElementPosition]::new(5, 13, 90, 78)
    $chart.ChartAreas.Add($area)

    $titleItem = $chart.Titles.Add($Title)
    $titleItem.Font = [System.Drawing.Font]::new('Arial', 22, [System.Drawing.FontStyle]::Bold)
    $titleItem.ForeColor = [System.Drawing.Color]::FromArgb(23, 54, 77)

    if ($IsCold) {
        $series = [System.Windows.Forms.DataVisualization.Charting.Series]::new('First lookup')
        $series.ChartArea = 'Main'
        $series.ChartType = [System.Windows.Forms.DataVisualization.Charting.SeriesChartType]::Column
        $series.IsValueShownAsLabel = $true
        $series.LabelFormat = '0.00'
        $names = @('Plaintext', 'Opportunistic', 'Authenticated DoT')
        $values = @(10.06, 16.07, 16.33)
        for ($i = 0; $i -lt $names.Count; $i++) {
            $pointIndex = $series.Points.AddXY($names[$i], $values[$i])
            $series.Points[$pointIndex].Color = $colors[$i]
            $series.Points[$pointIndex].LabelForeColor = [System.Drawing.Color]::FromArgb(32, 49, 61)
            $series.Points[$pointIndex].Font = [System.Drawing.Font]::new('Arial', 15, [System.Drawing.FontStyle]::Bold)
        }
        $chart.Series.Add($series)
    }
    else {
        $legend = [System.Windows.Forms.DataVisualization.Charting.Legend]::new('Modes')
        $legend.Docking = [System.Windows.Forms.DataVisualization.Charting.Docking]::Bottom
        $legend.Font = [System.Drawing.Font]::new('Arial', 14)
        $chart.Legends.Add($legend)
        $names = @('Plaintext', 'Opportunistic', 'Authenticated DoT')
        $values = @(@(2.29, 1.26), @(2.06, 1.28), @(2.06, 1.27))
        $categories = @('New name, reused connection', 'Cached answer')
        for ($i = 0; $i -lt $names.Count; $i++) {
            $series = [System.Windows.Forms.DataVisualization.Charting.Series]::new($names[$i])
            $series.ChartArea = 'Main'
            $series.ChartType = [System.Windows.Forms.DataVisualization.Charting.SeriesChartType]::Column
            $series.Color = $colors[$i]
            $series.IsValueShownAsLabel = $true
            $series.LabelFormat = '0.00'
            $series.LabelForeColor = [System.Drawing.Color]::FromArgb(32, 49, 61)
            $series.Font = [System.Drawing.Font]::new('Arial', 13, [System.Drawing.FontStyle]::Bold)
            for ($j = 0; $j -lt $categories.Count; $j++) {
                [void]$series.Points.AddXY($categories[$j], $values[$i][$j])
            }
            $chart.Series.Add($series)
        }
    }

    $chart.SaveImage($Path, [System.Windows.Forms.DataVisualization.Charting.ChartImageFormat]::Png)
    $chart.Dispose()
}

New-Panel 'Cold first lookup' $coldPath $true
New-Panel 'Warm lookup paths' $warmPath $false

$cold = [System.Drawing.Bitmap]::new($coldPath)
$warm = [System.Drawing.Bitmap]::new($warmPath)
$combined = [System.Drawing.Bitmap]::new(1900, 700)
$graphics = [System.Drawing.Graphics]::FromImage($combined)
$graphics.Clear([System.Drawing.Color]::White)
$graphics.DrawImage($cold, 0, 0, 950, 700)
$graphics.DrawImage($warm, 950, 0, 950, 700)
$combined.SetResolution(300, 300)
$combined.Save($outputPath, [System.Drawing.Imaging.ImageFormat]::Png)

$graphics.Dispose()
$combined.Dispose()
$cold.Dispose()
$warm.Dispose()
Remove-Item -LiteralPath $coldPath, $warmPath
Write-Output $outputPath
