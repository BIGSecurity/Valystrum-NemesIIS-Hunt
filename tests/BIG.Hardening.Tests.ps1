# Copyright (c) 2026 Valystrum and contributors. MIT License.
BeforeAll {
    $path = Join-Path $PSScriptRoot '..\src\Valystrum-NemesIIS-Hunt.ps1'
    $source = Get-Content -LiteralPath $path -Raw
    $tokens = $null; $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($source,[ref]$tokens,[ref]$errors)
    if ($errors) { throw ($errors | Out-String) }
    $functions = $ast.FindAll({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in 'Get-FindingCategory','Get-Assessment','ConvertTo-SafeCsvField','Test-LocalFixedPath','Protect-EvidenceDetail'}, $true)
    foreach ($fn in $functions) { . ([scriptblock]::Create($fn.Extent.Text)) }
}
Describe 'BIG preview classification' {
    It 'does not classify missing patches as compromise' {
        Get-FindingCategory 'Patch' 'High' | Should -Be 'Exposure'
        Get-Assessment @([pscustomobject]@{Category='Exposure'}) @([pscustomobject]@{Status='Available'}) | Should -Be 'NO_INDICATORS_IDENTIFIED'
    }
    It 'flags relevant Defender detections as compromise indicators' {
        Get-FindingCategory 'Defender relevant detection' 'High' | Should -Be 'CompromiseIndicator'
        Get-Assessment @([pscustomobject]@{Category='CompromiseIndicator'}) @([pscustomobject]@{Status='Unavailable'}) | Should -Be 'COMPROMISE_INDICATORS_DETECTED'
    }
    It 'keeps generic suspicious findings distinct' {
        Get-FindingCategory 'IIS log: Attacker IP (IoC)' 'High' | Should -Be 'Investigation'
    }
    It 'reports incomplete coverage rather than a clean result' {
        Get-Assessment @() @([pscustomobject]@{Status='Unavailable'}) | Should -Be 'ASSESSMENT_INCOMPLETE'
    }
    It 'neutralizes spreadsheet formulas' {
        ConvertTo-SafeCsvField '=1+1' | Should -Be "'=1+1"
        ConvertTo-SafeCsvField '  @SUM(1)' | Should -Be "'  @SUM(1)"
    }
    It 'rejects non-local paths before filesystem access' {
        Test-LocalFixedPath '\\example.invalid\share\file' | Should -BeFalse
        Test-LocalFixedPath 'relative.txt' | Should -BeFalse
    }
}

Describe 'Evidence redaction' {
    It 'preserves file and process metadata' {
        $detail = '2026-12-11 | service ExampleSvc | C:\Windows\System32\example.exe | PID 123'
        Protect-EvidenceDetail $detail | Should -Be $detail
    }
    It 'redacts common assignments while preserving context' {
        $detail = 'user=example;password="FAKE TEST VALUE";server=example.invalid'
        Protect-EvidenceDetail $detail | Should -Be 'user=example;password=[REDACTED];server=example.invalid'
    }
    It 'redacts machine keys and bearer tokens' {
        Protect-EvidenceDetail 'validationKey="FAKEKEY" Authorization: Bearer FAKE_TOKEN' | Should -Be 'validationKey=[REDACTED] Authorization: Bearer [REDACTED]'
    }
    It 'retains IIS URI and masks query tokens' {
        Protect-EvidenceDetail 'GET /app.aspx?token=FAKE_TOKEN&mode=read 200' | Should -Be 'GET /app.aspx?token=[REDACTED]&mode=read 200'
    }
}
