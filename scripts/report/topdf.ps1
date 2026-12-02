param([string]$in, [string]$out)
$w = New-Object -ComObject Word.Application
$w.Visible = $false
$w.DisplayAlerts = 0
try {
  $d = $w.Documents.Open($in, $false, $false)
  foreach ($t in $d.TablesOfContents) { $t.Update() }
  $d.Fields.Update() | Out-Null
  $d.Save()
  $d.ExportAsFixedFormat($out, 17)
  "pages: " + $d.ComputeStatistics(2) + "  words: " + $d.ComputeStatistics(0)
  $d.Close($false)
} finally { $w.Quit() }
