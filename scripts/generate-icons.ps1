Add-Type -AssemblyName System.Drawing

$outDir = Join-Path (Split-Path -Parent $PSScriptRoot) "icons"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

function New-ShieldIcon {
    param([int]$Size, [string]$OutPath)

    $bmp = New-Object System.Drawing.Bitmap($Size, $Size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.Clear([System.Drawing.Color]::Transparent)

    $s = [float]$Size

    # Outer rounded badge background (deep academic navy -> teal gradient)
    $pad = $s * 0.04
    $w = $s - ($pad * 2)
    $r = $s * 0.24
    $bgPath = New-Object System.Drawing.Drawing2D.GraphicsPath
    $bgPath.AddArc($pad, $pad, $r * 2, $r * 2, 180, 90)
    $bgPath.AddArc($pad + $w - $r * 2, $pad, $r * 2, $r * 2, 270, 90)
    $bgPath.AddArc($pad + $w - $r * 2, $pad + $w - $r * 2, $r * 2, $r * 2, 0, 90)
    $bgPath.AddArc($pad, $pad + $w - $r * 2, $r * 2, $r * 2, 90, 90)
    $bgPath.CloseFigure()

    $rect = New-Object System.Drawing.RectangleF(0, 0, $s, $s)
    $c1 = [System.Drawing.Color]::FromArgb(255, 11, 45, 92)     # #0B2D5C navy
    $c2 = [System.Drawing.Color]::FromArgb(255, 14, 116, 144)   # #0E7490 teal
    $bgBrush = New-Object System.Drawing.Drawing2D.LinearGradientBrush($rect, $c1, $c2, 45)
    $g.FillPath($bgBrush, $bgPath)

    # Shield silhouette
    $shield = New-Object System.Drawing.Drawing2D.GraphicsPath
    $cx = $s * 0.5
    $topY = $s * 0.16
    $shoulderY = $s * 0.27
    $midY = $s * 0.56
    $botY = $s * 0.85
    $halfW = $s * 0.30

    $pts = [System.Drawing.PointF[]]@(
        (New-Object System.Drawing.PointF($cx, $topY)),
        (New-Object System.Drawing.PointF(($cx + $halfW), $shoulderY)),
        (New-Object System.Drawing.PointF(($cx + $halfW), $midY))
    )
    $shield.AddLine($pts[0], $pts[1])
    $shield.AddLine($pts[1], $pts[2])
    $shield.AddBezier(
        ($cx + $halfW), $midY,
        ($cx + $halfW * 0.92), ($s * 0.72),
        ($cx + $halfW * 0.42), ($s * 0.80),
        $cx, $botY
    )
    $shield.AddBezier(
        $cx, $botY,
        ($cx - $halfW * 0.42), ($s * 0.80),
        ($cx - $halfW * 0.92), ($s * 0.72),
        ($cx - $halfW), $midY
    )
    $shield.AddLine(($cx - $halfW), $midY, ($cx - $halfW), $shoulderY)
    $shield.CloseFigure()

    $shieldBrush = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
        $rect,
        [System.Drawing.Color]::FromArgb(255, 255, 255, 255),
        [System.Drawing.Color]::FromArgb(255, 219, 245, 247),
        90
    )
    $g.FillPath($shieldBrush, $shield)

    # Checkmark inside shield (emerald accent)
    $penWidth = [Math]::Max([float]1.6, [float]($s * 0.095))
    $checkPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255, 16, 150, 108), $penWidth)
    $checkPen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
    $checkPen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
    $checkPen.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round

    $checkPts = [System.Drawing.PointF[]]@(
        (New-Object System.Drawing.PointF(($s * 0.36), ($s * 0.50))),
        (New-Object System.Drawing.PointF(($s * 0.46), ($s * 0.61))),
        (New-Object System.Drawing.PointF(($s * 0.65), ($s * 0.40)))
    )
    $g.DrawLines($checkPen, $checkPts)

    $bmp.Save($OutPath, [System.Drawing.Imaging.ImageFormat]::Png)
    $checkPen.Dispose()
    $shieldBrush.Dispose()
    $shield.Dispose()
    $bgBrush.Dispose()
    $bgPath.Dispose()
    $g.Dispose()
    $bmp.Dispose()
}

New-ShieldIcon -Size 16 -OutPath (Join-Path $outDir "icon-16.png")
New-ShieldIcon -Size 48 -OutPath (Join-Path $outDir "icon-48.png")
New-ShieldIcon -Size 128 -OutPath (Join-Path $outDir "icon-128.png")
Write-Output "Icons generated in $outDir"
