param(
    [Parameter(Mandatory = $true, ValueFromRemainingArguments = $true)]
    [string[]]$Paths
)

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$utf8 = [System.Text.Encoding]::UTF8

$rulesPath = Join-Path $PSScriptRoot 'audit_rules.json'
$rules = [System.IO.File]::ReadAllText($rulesPath, $utf8) | ConvertFrom-Json

function Find-WordHits {
    param([string[]]$Lines, [string[]]$Words)
    $hits = New-Object System.Collections.Generic.List[string]
    for ($i = 0; $i -lt $Lines.Count; $i++) {
        foreach ($w in $Words) {
            if ($Lines[$i].Contains($w)) {
                $hits.Add("L$($i + 1):$w")
            }
        }
    }
    return ,$hits
}

function Test-PairedMarker {
    param([string]$Text, [string]$Marker)
    $escaped = [regex]::Escape($Marker)
    $cnt = ([regex]::Matches($Text, $escaped)).Count
    return @{
        Balanced = (($cnt % 2) -eq 0)
        Pairs    = [math]::Floor($cnt / 2)
    }
}

$periodChar   = [string][char]0x3002
$dashStr      = ([string][char]0x2014) + ([string][char]0x2014)
$notButRegex  = '\u4e0d\u662f[^\uff0c\u3002\uff01\uff1f\r\n]{1,22}[\uff0c,]?\s*\u800c\u662f'
$althButRegex = '\u867d\u7136[^\uff0c\u3002\uff01\uff1f\r\n]{1,25}[\uff0c,]?\s*(?:\u4f46\u662f|\u4f46|\u53ef)'
$tipBoxRegex  = '^>\s*\*?\*?(?:\u907f\u5751|\u63d0\u793a|\u6ce8\u610f|\u5c0f\u8d34\u58eb)[\uff1a:]'
$qishiRegex   = '\u5176\u5b9e'
$selfQARegex  = '[\uff1f?]\s*\u5176\u5b9e'
$jiAdjRegex   = '\u6781(?:\u7b80\u5355|\u51b7\u9759|\u7cbe\u660e|\u6b7b|\u96be\u559d|\u5c11|\u6df1)'
$endPunctRe   = '[\u3002\uff01\uff1f?~\u201d"\u2019\x27=+\*]$'
$picPrefix    = '*' + [char]0x3010
$num1 = ([string][char]0x7b2c) + [char]0x4e00
$num2 = ([string][char]0x7b2c) + [char]0x4e8c
$num3 = ([string][char]0x7b2c) + [char]0x4e09

$exitCode = 0

foreach ($rawPath in $Paths) {
    if (-not (Test-Path -LiteralPath $rawPath)) {
        Write-Output "[ERROR] File not found: $rawPath"
        $exitCode = 2
        continue
    }

    $item  = Get-Item -LiteralPath $rawPath
    $text  = [System.IO.File]::ReadAllText($item.FullName, $utf8)
    $lines = $text -split "\r?\n"

    $fails = New-Object System.Collections.Generic.List[string]
    $warns = New-Object System.Collections.Generic.List[string]

    $hanCount = ([regex]::Matches($text, '[\u4e00-\u9fff]')).Count
    $periods  = ([regex]::Matches($text, [regex]::Escape($periodChar))).Count
    $dashes   = ([regex]::Matches($text, [regex]::Escape($dashStr))).Count

    $bodyLines = New-Object System.Collections.Generic.List[hashtable]
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $trimmed = $lines[$i].Trim()
        if ($trimmed -ne '') {
            $bodyLines.Add(@{ Line = ($i + 1); Text = $trimmed })
        }
    }

    # 0. Title check (from filename BaseName when Chinese title present)
    $title = $item.BaseName
    $titleHan = ([regex]::Matches($title, '[\u4e00-\u9fff]')).Count
    if ($titleHan -ge 4) {
        $titleLen = $title.Length
        if ($titleLen -gt 25) {
            $fails.Add("Title too long ($titleLen>25, target 10-21 or 6-9)")
        } elseif ($titleLen -lt 6 -or $titleLen -gt 21) {
            $warns.Add("Title length $titleLen outside 6-21 range")
        }
        $ancHits = @($rules.title_banned_ancient | Where-Object { $title.Contains($_) })
        if ($ancHits.Count -gt 0) {
            $fails.Add('Title contains banned ancient term: ' + ($ancHits -join ', '))
        }
        $tSensHits = @($rules.net_sensitive_words | Where-Object { $title.Contains($_) })
        if ($tSensHits.Count -gt 0) {
            $fails.Add('Title contains sensitive word: ' + ($tSensHits -join ', '))
        }
        $tBanHits = @($rules.wechat_banned_words | Where-Object { $title.Contains($_) })
        if ($tBanHits.Count -gt 0) {
            $fails.Add('Title contains WeChat prohibited word: ' + ($tBanHits -join ', '))
        }
        $tPatHits = @($rules.title_banned_patterns | Where-Object { $title -match $_ })
        if ($tPatHits.Count -gt 0) {
            $fails.Add('Title hits banned template/toxic pattern: ' + ($tPatHits -join ', '))
        }
        $tClicheHits = @($rules.title_warn_cliches | Where-Object { $title.Contains($_) })
        if ($tClicheHits.Count -gt 0) {
            $warns.Add('Title uses AI cliche metaphor: ' + ($tClicheHits -join ', '))
        }
    }

    # 1. Slogan check
    $sloganId = $null
    if ($bodyLines.Count -gt 0) {
        $first = $bodyLines[0].Text
        $cleanFirst = $first -replace '^>\s*', ''
        foreach ($prop in $rules.slogans.PSObject.Properties) {
            if ($prop.Value -eq $cleanFirst) {
                $sloganId = $prop.Name
                break
            }
        }
        if ($null -ne $sloganId -and -not $first.StartsWith('>')) {
            $warns.Add('First line Slogan should start with > blockquote')
        }
    }

    # 2. Word-list scans
    $netHits = Find-WordHits -Lines $lines -Words $rules.net_sensitive_words
    if ($netHits.Count -gt 0) {
        $fails.Add('Sensitive words hit: ' + ($netHits -join ', '))
    }

    $wxBanHits = Find-WordHits -Lines $lines -Words $rules.wechat_banned_words
    if ($wxBanHits.Count -gt 0) {
        $fails.Add('WeChat prohibited words hit: ' + ($wxBanHits -join ', '))
    }

    $wxWarnHits = Find-WordHits -Lines $lines -Words $rules.wechat_ad_warn_words
    if ($wxWarnHits.Count -gt 0) {
        $warns.Add('WeChat risk/ad-claim phrase (verify context): ' + ($wxWarnHits -join ', '))
    }

    $connHits = Find-WordHits -Lines $lines -Words $rules.written_connectors
    if ($connHits.Count -gt 0) {
        $fails.Add('Written AI connectors hit: ' + ($connHits -join ', '))
    }

    $aiHits = Find-WordHits -Lines $lines -Words $rules.ai_patch_words
    if ($aiHits.Count -gt 1) {
        $fails.Add("AI patch words exceeded ($($aiHits.Count)>1): " + ($aiHits -join ', '))
    } elseif ($aiHits.Count -eq 1) {
        $warns.Add("1 AI patch word found (limit 1, target 0): $($aiHits[0])")
    }

    $demoHits = Find-WordHits -Lines $lines -Words $rules.spec_demo_phrases
    if ($demoHits.Count -gt 0) {
        $fails.Add('Spec demo phrase copied: ' + ($demoHits -join ', '))
    }

    # 3. Bad openings
    $startIdx = if ($null -ne $sloganId) { 1 } else { 0 }
    $endIdx   = [math]::Min($startIdx + 3, $bodyLines.Count)
    for ($i = $startIdx; $i -lt $endIdx; $i++) {
        $bl = $bodyLines[$i]
        foreach ($pat in $rules.bad_opening_patterns) {
            if ($bl.Text -match $pat) {
                $fails.Add("L$($bl.Line) banned AI opening: $($bl.Text)")
            }
        }
    }

    # 4. Syntax & template checks
    $notBut = ([regex]::Matches($text, $notButRegex)).Count
    if ($notBut -gt 2) {
        $fails.Add("Too many not-A-but-B sentences ($notBut>2)")
    } elseif ($notBut -eq 2) {
        $warns.Add('not-A-but-B count reached limit 2')
    }

    $althBut = ([regex]::Matches($text, $althButRegex)).Count
    if ($althBut -gt 2) {
        $fails.Add("Too many although-but sentences ($althBut>2)")
    }

    if ($text.Contains($num1) -and $text.Contains($num2) -and $text.Contains($num3)) {
        $warns.Add('Contains First/Second/Third markers; verify not numbered template')
    }
    if (([regex]::IsMatch($text, '(?m)^#{1,3}\s*0?1\b')) -and ([regex]::IsMatch($text, '(?m)^#{1,3}\s*0?2\b'))) {
        $fails.Add('Banned 01/02 numbered headings detected')
    }

    $tipLines = New-Object System.Collections.Generic.List[string]
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i].Trim() -match $tipBoxRegex) {
            $tipLines.Add("L$($i + 1)")
        }
    }
    if ($tipLines.Count -gt 0) {
        $fails.Add('Banned tip blockquote detected: ' + ($tipLines -join ', '))
    }

    # 4b. Stealth AI habit warnings (Qishi frequency, self-Q&A board transition, Ji+adj)
    $qishiCnt = ([regex]::Matches($text, $qishiRegex)).Count
    if ($qishiCnt -gt 3) {
        $warns.Add("Filler word 'qishi' repeated too often ($qishiCnt>3)")
    }
    if ([regex]::IsMatch($text, $selfQARegex)) {
        $warns.Add("Self-Q&A board transition ('?...qishi') detected")
    }
    $jiAdjCnt = ([regex]::Matches($text, $jiAdjRegex)).Count
    if ($jiAdjCnt -ge 2) {
        $warns.Add("Overused 'ji+adj' AI phrasing ($jiAdjCnt hits)")
    }

    # 5. Custom Markdown markers
    $hl   = Test-PairedMarker -Text $text -Marker '=='
    $ul   = Test-PairedMarker -Text $text -Marker '++'
    $bold = Test-PairedMarker -Text $text -Marker '**'

    if (-not $hl.Balanced)   { $fails.Add('Unclosed == highlight marker') }
    elseif ($hl.Pairs -gt 8) { $warns.Add("Too many == highlights ($($hl.Pairs)); check whether the page looks cluttered") }

    if (-not $ul.Balanced)   { $fails.Add('Unclosed ++ underline marker') }
    elseif ($ul.Pairs -gt 8) { $warns.Add("Too many ++ underlines ($($ul.Pairs)); check whether the page looks cluttered") }

    if (-not $bold.Balanced)   { $fails.Add('Unclosed ** bold marker') }
    elseif ($bold.Pairs -gt 5) { $warns.Add("Bold count above 5 ($($bold.Pairs))") }

    if ($dashes -gt 3) {
        $fails.Add("Dash count above 3 ($dashes)")
    }

    if ($bodyLines.Count -gt 0) {
        $lastLine = $bodyLines[$bodyLines.Count - 1]
        if ($lastLine.Text -match '\*\*[^*]+\*\*') {
            $warns.Add("Final paragraph L$($lastLine.Line) contains bold; verify not bold summary")
        }
    }

    # 6. Mobile readability & periods
    $longParas = New-Object System.Collections.Generic.List[string]
    $brokenPeriods = New-Object System.Collections.Generic.List[string]
    foreach ($bl in $bodyLines) {
        $t = $bl.Text
        if ($t.StartsWith('#') -or $t.StartsWith('>') -or $t.StartsWith($picPrefix)) { continue }
        $pHan = ([regex]::Matches($t, '[\u4e00-\u9fff]')).Count
        if ($pHan -gt 120) {
            $longParas.Add("L$($bl.Line)($pHan)")
        }
        if ($t.Contains($periodChar) -and ($t -notmatch $endPunctRe)) {
            $brokenPeriods.Add("L$($bl.Line)")
        }
    }
    if ($longParas.Count -gt 0) {
        $warns.Add('Long paragraphs (>120 Han chars): ' + ($longParas -join ', '))
    }
    if ($brokenPeriods.Count -gt 0) {
        $warns.Add('Mid-period paragraph missing end punctuation: ' + ($brokenPeriods -join ', '))
    }
    if ($hanCount -lt 750 -or $hanCount -gt 2000) {
        $warns.Add("Han char count $hanCount outside typical 750-1800 range")
    }

    $sloganLabel = if ($null -ne $sloganId) { "#$sloganId" } else { 'UNMATCHED' }
    Write-Output "=== AUDIT: $($item.Name) ==="
    Write-Output "Stats: Han=$hanCount | Slogan=$sloganLabel | ==:$($hl.Pairs) | ++:$($ul.Pairs) | **:$($bold.Pairs) | --:$dashes | Periods=$periods"

    if ($fails.Count -gt 0) {
        Write-Output '[FAIL]'
        foreach ($f in $fails) { Write-Output "  - $f" }
        $exitCode = 1
    }
    if ($warns.Count -gt 0) {
        Write-Output '[WARN]'
        foreach ($w in $warns) { Write-Output "  - $w" }
    }
    if ($fails.Count -eq 0 -and $warns.Count -eq 0) {
        Write-Output '[PASS] All automated checks passed!'
    } elseif ($fails.Count -eq 0) {
        Write-Output '[PASS WITH WARNS]'
    }
    Write-Output ''
}

exit $exitCode
