param(
    [Parameter(Mandatory = $true, ValueFromRemainingArguments = $true)]
    [string[]]$Paths
)

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$Slogans = @{
    1 = '我是陆离，琢磨怎么赚钱这事我上瘾，顺便写下来'
    2 = '我是陆离，这个号聊钱，聊得比较实在'
    3 = '我是陆离，聊赚钱这件事，只说我自己想明白了的'
}

$NetSensitiveWords = @(
    '搞钱', '第一桶金', '无货源', '薅羊毛', '信息差变现', '认知变现',
    '暴利', '躺赚', '稳赚不赔', '月入过万', '割韭菜', '收割者',
    '副业刚需', '普通人逆袭', '顺遂'
)

$WrittenConnectors = @(
    '因此', '然而', '与此同时', '不仅如此', '这意味着', '不可否认', '总而言之'
)

$AiPatchWords = @(
    '实打实的', '说白了', '说到底', '毫无疑问', '毋庸置疑',
    '一个量级', '不在一个量级', '不在一个维度', '水到渠成', '顺理成章',
    '赋能', '抓手', '底层逻辑', '封装', '反观', '反过来看',
    '核心在于', '关键在于', '本质上', '值得注意的是', '需要指出的是',
    '换句话说', '永远有生存空间', '学生思维', '消费者视角',
    '成年人世界', '往深了扒', '再往深里看一层', '想通了这一层'
)

$SpecDemoPhrases = @(
    '说到这我忍不住多嘴一句',
    '我一直有个挺刻薄',
    '我一直有个挺扎心的观察',
    '前阵子在某个二手群里',
    '这事儿往深了扒'
)

$BadOpeningPatterns = @(
    '^聊起.+很多人',
    '^不知道你有没有过这种体验',
    '^在当今.+的时代'
)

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

$exitCode = 0

foreach ($rawPath in $Paths) {
    if (-not (Test-Path -LiteralPath $rawPath)) {
        Write-Output "[ERROR] 文件不存在: $rawPath"
        $exitCode = 2
        continue
    }

    $item = Get-Item -LiteralPath $rawPath
    $text = [System.IO.File]::ReadAllText($item.FullName, [System.Text.Encoding]::UTF8)
    $lines = $text -split "\r?\n"

    $fails = New-Object System.Collections.Generic.List[string]
    $warns = New-Object System.Collections.Generic.List[string]

    $hanCount = ([regex]::Matches($text, '[\u4e00-\u9fff]')).Count
    $periods  = ([regex]::Matches($text, '。')).Count
    $dashes   = ([regex]::Matches($text, '——')).Count

    $bodyLines = New-Object System.Collections.Generic.List[hashtable]
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $trimmed = $lines[$i].Trim()
        if ($trimmed -ne '') {
            $bodyLines.Add(@{ Line = ($i + 1); Text = $trimmed })
        }
    }

    # 1. Slogan check
    $sloganId = $null
    if ($bodyLines.Count -gt 0) {
        $first = $bodyLines[0].Text
        $cleanFirst = $first -replace '^>\s*', ''
        foreach ($k in $Slogans.Keys) {
            if ($Slogans[$k] -eq $cleanFirst) {
                $sloganId = $k
                break
            }
        }
        if ($null -eq $sloganId) {
            $preview = if ($first.Length -gt 30) { $first.Substring(0, 30) } else { $first }
            $warns.Add("首行未匹配固定 Slogan（当前：$preview）")
        } elseif (-not $first.StartsWith('>')) {
            $warns.Add('首行 Slogan 建议使用引用块 > 排版')
        }
    }

    # 2. Word-list scans
    $netHits = Find-WordHits -Lines $lines -Words $NetSensitiveWords
    if ($netHits.Count -gt 0) {
        $fails.Add('命中网赚/玄学禁词: ' + ($netHits -join ', '))
    }

    $connHits = Find-WordHits -Lines $lines -Words $WrittenConnectors
    if ($connHits.Count -gt 0) {
        $fails.Add('命中书面连接词: ' + ($connHits -join ', '))
    }

    $aiHits = Find-WordHits -Lines $lines -Words $AiPatchWords
    if ($aiHits.Count -gt 1) {
        $fails.Add("AI 补丁词超标($($aiHits.Count)>1): " + ($aiHits -join ', '))
    } elseif ($aiHits.Count -eq 1) {
        $warns.Add("出现 1 处 AI 补丁词（上限 1，力求 0）: $($aiHits[0])")
    }

    $demoHits = Find-WordHits -Lines $lines -Words $SpecDemoPhrases
    if ($demoHits.Count -gt 0) {
        $fails.Add('疑似照搬规范示范句: ' + ($demoHits -join ', '))
    }

    # 3. Bad openings
    $startIdx = if ($null -ne $sloganId) { 1 } else { 0 }
    $endIdx = [math]::Min($startIdx + 3, $bodyLines.Count)
    for ($i = $startIdx; $i -lt $endIdx; $i++) {
        $bl = $bodyLines[$i]
        foreach ($pat in $BadOpeningPatterns) {
            if ($bl.Text -match $pat) {
                $fails.Add("L$($bl.Line) 命中禁止 AI 开头句式: $($bl.Text)")
            }
        }
    }

    # 4. Syntax & template checks
    $notBut = ([regex]::Matches($text, '不是[^，。！？\r\n]{1,22}[，,]?\s*而是')).Count
    if ($notBut -gt 2) {
        $fails.Add("「不是…而是…」二元句式过多($notBut>2)")
    } elseif ($notBut -eq 2) {
        $warns.Add('「不是…而是…」已达上限 2 次，注意节奏')
    }

    $althoughBut = ([regex]::Matches($text, '虽然[^，。！？\r\n]{1,25}[，,]?\s*(?:但是|但|可)')).Count
    if ($althoughBut -gt 2) {
        $fails.Add("「虽然…但是/但…」句式过多($althoughBut>2)")
    }

    if ($text.Contains('第一') -and $text.Contains('第二') -and $text.Contains('第三')) {
        $warns.Add('文中同时出现「第一/第二/第三」，确认未写成编号体')
    }
    if (([regex]::IsMatch($text, '(?m)^#{1,3}\s*0?1\b')) -and ([regex]::IsMatch($text, '(?m)^#{1,3}\s*0?2\b'))) {
        $fails.Add('命中禁止的 01/02 编号小标题结构')
    }

    $tipLines = New-Object System.Collections.Generic.List[string]
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i].Trim() -match '^>\s*\*?\*?(?:避坑|提示|注意|小贴士)[：:]') {
            $tipLines.Add("L$($i + 1)")
        }
    }
    if ($tipLines.Count -gt 0) {
        $fails.Add('禁止使用「避坑/提示」说明书引用框: ' + ($tipLines -join ', '))
    }

    # 5. Custom Markdown markers
    $hl   = Test-PairedMarker -Text $text -Marker '=='
    $ul   = Test-PairedMarker -Text $text -Marker '++'
    $bold = Test-PairedMarker -Text $text -Marker '**'

    if (-not $hl.Balanced)   { $fails.Add('== 高亮标记未闭合（出现奇数次）') }
    elseif ($hl.Pairs -gt 8) { $warns.Add("== 高亮偏多($($hl.Pairs) 处，建议 3-6 处)") }

    if (-not $ul.Balanced)   { $fails.Add('++ 下划线标记未闭合（出现奇数次）') }
    elseif ($ul.Pairs -gt 8) { $warns.Add("++ 下划线偏多($($ul.Pairs) 处，建议 2-6 处)") }

    if (-not $bold.Balanced)   { $fails.Add('** 加粗标记未闭合（出现奇数次）') }
    elseif ($bold.Pairs -gt 5) { $warns.Add("加粗数量超过建议上限($($bold.Pairs)>5，含引用内小标可酌情评估)") }

    if ($dashes -gt 3) {
        $fails.Add("破折号 —— 超标($dashes>3)")
    }

    if ($bodyLines.Count -gt 0) {
        $lastLine = $bodyLines[$bodyLines.Count - 1]
        if ($lastLine.Text -match '\*\*[^*]+\*\*') {
            $warns.Add("最后一段 L$($lastLine.Line) 包含加粗，确认非结尾总结加粗")
        }
    }

    # 6. Mobile readability & periods
    $longParas = New-Object System.Collections.Generic.List[string]
    $brokenPeriods = New-Object System.Collections.Generic.List[string]
    foreach ($bl in $bodyLines) {
        $t = $bl.Text
        if ($t.StartsWith('#') -or $t.StartsWith('>') -or $t.StartsWith('*【')) { continue }
        $pHan = ([regex]::Matches($t, '[\u4e00-\u9fff]')).Count
        if ($pHan -gt 120) {
            $longParas.Add("L$($bl.Line)($($pHan)字)")
        }
        if ($t.Contains('。') -and ($t -notmatch '[。！？?~\u201d"\u2019\x27=+\*]$')) {
            $brokenPeriods.Add("L$($bl.Line)")
        }
    }
    if ($longParas.Count -gt 0) {
        $warns.Add('存在偏长段落(>120汉字，手机可能超4行): ' + ($longParas -join ', '))
    }
    if ($brokenPeriods.Count -gt 0) {
        $warns.Add('段内含句号但段尾缺收尾标点: ' + ($brokenPeriods -join ', '))
    }
    if ($hanCount -lt 900 -or $hanCount -gt 2000) {
        $warns.Add("总汉字数 $hanCount 超出常规建议区间(1000-1800)")
    }

    $sloganLabel = if ($null -ne $sloganId) { "#$sloganId" } else { '未匹配' }
    Write-Output "=== 审计报告: $($item.Name) ==="
    Write-Output "统计: 汉字 $hanCount | Slogan $sloganLabel | ==高亮 $($hl.Pairs) | ++下划线 $($ul.Pairs) | **加粗 $($bold.Pairs) | ——破折号 $dashes | 句号 $periods"

    if ($fails.Count -gt 0) {
        Write-Output "`n[FAIL - 必须修复]"
        foreach ($f in $fails) { Write-Output "  - $f" }
        $exitCode = 1
    }
    if ($warns.Count -gt 0) {
        Write-Output "`n[WARN - 人工复核]"
        foreach ($w in $warns) { Write-Output "  - $w" }
    }
    if ($fails.Count -eq 0 -and $warns.Count -eq 0) {
        Write-Output "`n[PASS] 全部硬指标通过！"
    } elseif ($fails.Count -eq 0) {
        Write-Output "`n[PASS WITH WARNS] 无硬性违规，请人工确认 WARN 项。"
    }
    Write-Output ''
}

exit $exitCode