param(
    [Parameter(Mandatory = $true)]
    [string]$CsvPath
)

$ErrorActionPreference = 'Stop'

$resolvedCsv = (Resolve-Path -LiteralPath $CsvPath).Path
$rows = @(Import-Csv -LiteralPath $resolvedCsv)
if ($rows.Count -eq 0) {
    throw "CSV contains no ciphertext rows: $resolvedCsv"
}

$expectedColumns = @(
    'scheme',
    'construction',
    'source_value_type',
    'ciphertext_index',
    'u_source',
    'v_source',
    'u_decompressed',
    'v_decompressed',
    'v_tail_decompressed',
    'secret_values',
    'target_pattern',
    'selection_seed'
)

$actualColumns = @($rows[0].PSObject.Properties.Name)
if (($actualColumns -join ',') -ne ($expectedColumns -join ',')) {
    throw "Unexpected CSV schema in $resolvedCsv"
}

function Encode-Html([object]$Value) {
    return [System.Net.WebUtility]::HtmlEncode([string]$Value)
}

function Get-Hamming-Distance([string]$Left, [string]$Right) {
    if ($Left.Length -ne $Right.Length) {
        throw 'Codewords have different lengths.'
    }

    $distance = 0
    for ($index = 0; $index -lt $Left.Length; $index++) {
        if ($Left[$index] -ne $Right[$index]) {
            $distance++
        }
    }
    return $distance
}

function Get-Bit-Spans([string]$Bits) {
    $builder = [System.Text.StringBuilder]::new()
    for ($index = 0; $index -lt $Bits.Length; $index++) {
        $bit = $Bits[$index]
        $className = if ($bit -eq '1') { 'bit bit-one' } else { 'bit bit-zero' }
        $null = $builder.AppendFormat(
            '<span class="{0}" aria-label="bit {1}: {2}">{2}</span>',
            $className,
            $index + 1,
            $bit
        )
    }
    return $builder.ToString()
}

$csvBaseName = [System.IO.Path]::GetFileNameWithoutExtension($resolvedCsv)
$runNumber = if ($csvBaseName -match '_(\d+)$') { $Matches[1] } else { '?' }
$htmlPath = [System.IO.Path]::ChangeExtension($resolvedCsv, '.html')

$schemeOrder = @('Kyber512', 'Kyber768', 'Kyber1024')
$constructionOrder = @('original', 'zero_tail')
$groupReports = @()

foreach ($scheme in $schemeOrder) {
    foreach ($construction in $constructionOrder) {
        $groupRows = @(
            $rows |
                Where-Object {
                    $_.scheme -eq $scheme -and
                    $_.construction -eq $construction
                } |
                Sort-Object { [int]$_.ciphertext_index }
        )

        if ($groupRows.Count -eq 0) {
            continue
        }

        $secretValues = @($groupRows[0].secret_values -split ';')
        $codewords = @()
        for ($secretIndex = 0; $secretIndex -lt $secretValues.Count; $secretIndex++) {
            $codeword = [System.Text.StringBuilder]::new()
            foreach ($row in $groupRows) {
                if ($row.target_pattern.Length -ne $secretValues.Count) {
                    throw "Target pattern length mismatch in $scheme/$construction"
                }
                $null = $codeword.Append($row.target_pattern[$secretIndex])
            }
            $codewords += $codeword.ToString()
        }

        $minimumDistance = [int]::MaxValue
        for ($left = 0; $left -lt $codewords.Count; $left++) {
            for ($right = $left + 1; $right -lt $codewords.Count; $right++) {
                $distance = Get-Hamming-Distance $codewords[$left] $codewords[$right]
                if ($distance -lt $minimumDistance) {
                    $minimumDistance = $distance
                }
            }
        }
        if ($minimumDistance -eq [int]::MaxValue) {
            $minimumDistance = 0
        }

        $groupReports += [pscustomobject]@{
            Scheme = $scheme
            Construction = $construction
            Rows = $groupRows
            SecretValues = $secretValues
            Codewords = $codewords
            MinimumDistance = $minimumDistance
            CorrectableBits = [Math]::Max(0, [Math]::Floor(($minimumDistance - 1) / 2))
            SourceType = $groupRows[0].source_value_type
            Seed = $groupRows[0].selection_seed
        }
    }
}

$html = [System.Text.StringBuilder]::new()
$null = $html.AppendLine('<!doctype html>')
$null = $html.AppendLine('<html lang="en">')
$null = $html.AppendLine('<head>')
$null = $html.AppendLine('<meta charset="utf-8">')
$null = $html.AppendLine('<meta name="viewport" content="width=device-width, initial-scale=1">')
$null = $html.AppendLine("<title>Chosen-Ciphertext Codebooks #$(Encode-Html $runNumber)</title>")
$null = $html.AppendLine(@'
<style>
:root {
  color-scheme: light dark;
  --bg: #f4f7fb;
  --surface: #ffffff;
  --surface-soft: #eef3f9;
  --text: #172033;
  --muted: #657188;
  --border: #d8e0eb;
  --accent: #2157c8;
  --accent-soft: #dce8ff;
  --one-bg: #2157c8;
  --one-text: #ffffff;
  --zero-bg: #e7edf5;
  --zero-text: #344055;
  --success: #17704a;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #101520;
    --surface: #171e2b;
    --surface-soft: #202a3a;
    --text: #edf3ff;
    --muted: #aab6ca;
    --border: #334057;
    --accent: #8eb1ff;
    --accent-soft: #263a63;
    --one-bg: #80a7ff;
    --one-text: #0d1830;
    --zero-bg: #303b4d;
    --zero-text: #e1e9f8;
    --success: #75d6aa;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font-family: Inter, ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif;
  line-height: 1.45;
}
.page { max-width: 1220px; margin: 0 auto; padding: 32px 22px 64px; }
.hero { margin-bottom: 24px; }
h1 { margin: 0 0 6px; font-size: clamp(26px, 4vw, 42px); font-weight: 650; letter-spacing: -0.025em; }
.subtitle { margin: 0; color: var(--muted); }
.summary {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 12px;
  margin: 24px 0;
}
.metric {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 14px;
  padding: 16px 18px;
}
.metric strong { display: block; font-size: 26px; font-weight: 650; }
.metric span { color: var(--muted); font-size: 13px; }
.jump-list { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 28px; }
.jump-list a {
  color: var(--accent);
  background: var(--accent-soft);
  padding: 7px 11px;
  border-radius: 999px;
  text-decoration: none;
  font-size: 13px;
  font-weight: 600;
}
.codebook {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 16px;
  margin: 18px 0;
  overflow: hidden;
}
.codebook-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 18px;
  padding: 20px 22px;
  border-bottom: 1px solid var(--border);
}
.codebook h2 { margin: 0 0 4px; font-size: 21px; font-weight: 650; }
.meta { color: var(--muted); font-size: 13px; }
.distance { display: flex; gap: 18px; text-align: right; white-space: nowrap; }
.distance strong { display: block; color: var(--success); font-size: 20px; }
.distance span { color: var(--muted); font-size: 12px; }
.content { padding: 18px 22px 22px; }
.section-label { margin: 0 0 10px; color: var(--muted); font-size: 12px; font-weight: 700; letter-spacing: .08em; text-transform: uppercase; }
.matrix-wrap, .table-wrap { overflow-x: auto; }
.matrix { width: 100%; border-collapse: collapse; margin-bottom: 14px; }
.matrix th, .matrix td { padding: 7px 8px; border-bottom: 1px solid var(--border); text-align: left; }
.matrix th { width: 76px; color: var(--muted); font-size: 12px; }
.bits { display: inline-flex; gap: 3px; min-width: max-content; vertical-align: middle; }
.bit {
  display: inline-grid;
  place-items: center;
  width: 23px;
  height: 23px;
  border-radius: 5px;
  font: 600 12px/1 ui-monospace, SFMono-Regular, Consolas, monospace;
}
.bit-one { background: var(--one-bg); color: var(--one-text); }
.bit-zero { background: var(--zero-bg); color: var(--zero-text); }
.legend { color: var(--muted); font-size: 12px; margin: 8px 0 18px; }
.legend .bit { width: 20px; height: 20px; margin: 0 3px 0 8px; }
details { border-top: 1px solid var(--border); padding-top: 14px; }
summary { cursor: pointer; color: var(--accent); font-weight: 600; }
table.data { width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 13px; }
table.data th, table.data td { border-bottom: 1px solid var(--border); padding: 8px 9px; text-align: right; white-space: nowrap; }
table.data th { color: var(--muted); background: var(--surface-soft); font-weight: 650; }
table.data th:first-child, table.data td:first-child { text-align: center; }
table.data td.pattern { text-align: left; }
.empty { color: var(--muted); }
footer { margin-top: 28px; color: var(--muted); font-size: 12px; }
@media (max-width: 700px) {
  .page { padding: 22px 14px 44px; }
  .summary { grid-template-columns: 1fr; }
  .codebook-head { flex-direction: column; }
  .distance { text-align: left; }
  .content, .codebook-head { padding-left: 15px; padding-right: 15px; }
}
@media print {
  body { background: #fff; }
  .page { max-width: none; padding: 0; }
  .codebook { break-inside: avoid; }
  details > * { display: block !important; }
}
</style>
'@)
$null = $html.AppendLine('</head>')
$null = $html.AppendLine('<body>')
$null = $html.AppendLine('<main class="page">')
$null = $html.AppendLine('<header class="hero">')
$null = $html.AppendLine("<h1>Chosen-Ciphertext Codebooks <span class=""run-number"">#$(Encode-Html $runNumber)</span></h1>")
$null = $html.AppendLine("<p class=""subtitle"">Human-readable companion to <code>$(Encode-Html ([System.IO.Path]::GetFileName($resolvedCsv)))</code></p>")
$null = $html.AppendLine('</header>')
$null = $html.AppendLine('<section class="summary" aria-label="Run summary">')
$null = $html.AppendLine("<div class=""metric""><strong>$($rows.Count)</strong><span>chosen ciphertexts</span></div>")
$null = $html.AppendLine("<div class=""metric""><strong>$($groupReports.Count)</strong><span>codebooks</span></div>")
$null = $html.AppendLine("<div class=""metric""><strong>$($schemeOrder.Count)</strong><span>Kyber parameter sets</span></div>")
$null = $html.AppendLine('</section>')
$null = $html.AppendLine('<nav class="jump-list" aria-label="Codebook sections">')
foreach ($report in $groupReports) {
    $anchor = ($report.Scheme + '-' + $report.Construction).ToLowerInvariant()
    $constructionLabel = if ($report.Construction -eq 'zero_tail') { 'zero-tail' } else { 'original' }
    $null = $html.AppendLine("<a href=""#$anchor"">$(Encode-Html $report.Scheme) &middot; $constructionLabel</a>")
}
$null = $html.AppendLine('</nav>')

foreach ($report in $groupReports) {
    $anchor = ($report.Scheme + '-' + $report.Construction).ToLowerInvariant()
    $constructionLabel = if ($report.Construction -eq 'zero_tail') { 'Zero-tail construction' } else { 'Original construction' }
    $sourceLabel = if ($report.SourceType -eq 'compressed_code') { 'compressed input codes' } else { 'pre-compression integers' }

    $null = $html.AppendLine("<section class=""codebook"" id=""$anchor"">")
    $null = $html.AppendLine('<header class="codebook-head">')
    $null = $html.AppendLine('<div>')
    $null = $html.AppendLine("<h2>$(Encode-Html $report.Scheme) &middot; $constructionLabel</h2>")
    $null = $html.AppendLine("<div class=""meta"">$($report.Rows.Count) ciphertexts &middot; $sourceLabel &middot; seed $(Encode-Html $report.Seed)</div>")
    $null = $html.AppendLine('</div>')
    $null = $html.AppendLine('<div class="distance">')
    $null = $html.AppendLine("<div><strong>$($report.MinimumDistance)</strong><span>minimum distance</span></div>")
    $null = $html.AppendLine("<div><strong>$($report.CorrectableBits)</strong><span>correctable bits</span></div>")
    $null = $html.AppendLine('</div>')
    $null = $html.AppendLine('</header>')
    $null = $html.AppendLine('<div class="content">')
    $null = $html.AppendLine('<p class="section-label">Codeword for each secret value</p>')
    $null = $html.AppendLine('<div class="matrix-wrap"><table class="matrix"><tbody>')
    for ($secretIndex = 0; $secretIndex -lt $report.SecretValues.Count; $secretIndex++) {
        $secretValue = Encode-Html $report.SecretValues[$secretIndex]
        $bits = Get-Bit-Spans $report.Codewords[$secretIndex]
        $null = $html.AppendLine("<tr><th scope=""row"">s = $secretValue</th><td><span class=""bits"">$bits</span></td></tr>")
    }
    $null = $html.AppendLine('</tbody></table></div>')
    $null = $html.AppendLine('<p class="legend"><span class="bit bit-zero">0</span>message bit 0 <span class="bit bit-one">1</span>message bit 1</p>')
    $null = $html.AppendLine("<details><summary>Show all $($report.Rows.Count) ciphertext values</summary>")
    $null = $html.AppendLine('<div class="table-wrap"><table class="data">')
    $null = $html.AppendLine('<thead><tr><th>#</th><th>u source</th><th>v source</th><th>u decompressed</th><th>v decompressed</th><th>v tail</th><th>Target pattern</th></tr></thead><tbody>')
    foreach ($row in $report.Rows) {
        $tail = if ([string]::IsNullOrWhiteSpace($row.v_tail_decompressed)) { '<span class="empty">&mdash;</span>' } else { Encode-Html $row.v_tail_decompressed }
        $pattern = Get-Bit-Spans $row.target_pattern
        $null = $html.AppendLine('<tr>')
        $null = $html.AppendLine("<td>$(Encode-Html $row.ciphertext_index)</td>")
        $null = $html.AppendLine("<td>$(Encode-Html $row.u_source)</td>")
        $null = $html.AppendLine("<td>$(Encode-Html $row.v_source)</td>")
        $null = $html.AppendLine("<td>$(Encode-Html $row.u_decompressed)</td>")
        $null = $html.AppendLine("<td>$(Encode-Html $row.v_decompressed)</td>")
        $null = $html.AppendLine("<td>$tail</td>")
        $null = $html.AppendLine("<td class=""pattern""><span class=""bits"">$pattern</span></td>")
        $null = $html.AppendLine('</tr>')
    }
    $null = $html.AppendLine('</tbody></table></div></details>')
    $null = $html.AppendLine('</div></section>')
}

$null = $html.AppendLine('<footer>All distances are recomputed from the target patterns stored in the CSV.</footer>')
$null = $html.AppendLine('</main>')
$null = $html.AppendLine('</body>')
$null = $html.AppendLine('</html>')

Set-Content -LiteralPath $htmlPath -Value $html.ToString() -Encoding UTF8
Write-Host "Created $htmlPath"
