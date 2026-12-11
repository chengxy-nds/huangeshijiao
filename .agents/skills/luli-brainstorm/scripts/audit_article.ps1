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

$periodChar = [string][char]0x3002
$endPunctRe = '[\u3002\uff01\uff1f?~\u201d"\u2019\x27=+\*]$'
$picPrefix  = '*' + [char]0x3010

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

    $bodyLines = New-Object System.Collections.Generic.List[hashtable]
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $trimmed = $lines[$i].Trim()
        if ($trimmed -ne '') {
            $bodyLines.Add(@{ Line = ($i + 1); Text = $trimmed })
        }
    }

    # 1. Title hard guardrails (platform 64-char limit + banned words)
    $title = $item.BaseName
    $titleHan = ([regex]::Matches($title, '[\u4e00-\u9fff]')).Count
    if ($titleHan -ge 4) {
        $titleLen = $title.Length
        if ($titleLen -gt 64) {
            $fails.Add("Title exceeds WeChat 64-char platform limit ($titleLen>64)")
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

    # 2. Compliance & anti-oiliness word scans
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

    $unquotedLines = @($lines | ForEach-Object { $_ -replace '\u201c[^\u201d]*\u201d', '' })
    $connHits = Find-WordHits -Lines $unquotedLines -Words $rules.written_connectors
    if ($connHits.Count -gt 0) {
        $fails.Add('Written AI connectors hit: ' + ($connHits -join ', '))
    }

    $oilHits = Find-WordHits -Lines $lines -Words $rules.coach_oil_words
    if ($oilHits.Count -gt 0) {
        $fails.Add('Oily/AI-cliche phrasing hit: ' + ($oilHits -join ', '))
    }

    if ($null -ne $rules.ai_cliche_warns) {
        $clicheWarns = Find-WordHits -Lines $lines -Words $rules.ai_cliche_warns
        if ($clicheWarns.Count -gt 0) {
            $warns.Add('Suspected AI cliche phrase (rewrite in plain speech): ' + ($clicheWarns -join ', '))
        }
    }

    # 3. Markdown marker pairing check
    $hl   = Test-PairedMarker -Text $text -Marker '=='
    $ul   = Test-PairedMarker -Text $text -Marker '++'
    $bold = Test-PairedMarker -Text $text -Marker '**'

    if (-not $hl.Balanced)   { $fails.Add('Unclosed == highlight marker') }
    if (-not $ul.Balanced)   { $fails.Add('Unclosed ++ underline marker') }
    if (-not $bold.Balanced) { $fails.Add('Unclosed ** bold marker') }

    # 4. Mobile readability, anti-AI-table & punctuation sanity
    $longParas = New-Object System.Collections.Generic.List[string]
    $brokenPeriods = New-Object System.Collections.Generic.List[string]
    $tableLines = New-Object System.Collections.Generic.List[string]
    foreach ($bl in $bodyLines) {
        $t = $bl.Text
        if ($t -match '^\|.+\|$') {
            $tableLines.Add("L$($bl.Line)")
            continue
        }
        if ($t.StartsWith('#') -or $t.StartsWith('>') -or $t.StartsWith($picPrefix)) { continue }
        $pHan = ([regex]::Matches($t, '[\u4e00-\u9fff]')).Count
        if ($pHan -gt 140) {
            $longParas.Add("L$($bl.Line)($pHan)")
        }
        if ($t.Contains($periodChar) -and ($t -notmatch $endPunctRe)) {
            $brokenPeriods.Add("L$($bl.Line)")
        }
    }
    if ($tableLines.Count -gt 0) {
        $fails.Add('Markdown table in body (strong AI-manual signal; weave into prose): ' + ($tableLines -join ', '))
    }
    if ($longParas.Count -gt 0) {
        $warns.Add('Long paragraphs (>140 Han chars): ' + ($longParas -join ', '))
    }
    if ($brokenPeriods.Count -gt 0) {
        $warns.Add('Mid-period paragraph missing end punctuation: ' + ($brokenPeriods -join ', '))
    }
    if ($hanCount -lt 800 -or $hanCount -gt 3200) {
        $warns.Add("Han char count $hanCount outside 800-3200 range")
    }

    Write-Output "=== AUDIT: $($item.Name) ==="
    Write-Output "Stats: Han=$hanCount | ==:$($hl.Pairs) | ++:$($ul.Pairs) | **:$($bold.Pairs)"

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
