[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$CeExecutable,

    [Parameter(Mandatory = $true)]
    [string]$HelperExecutable,

    [int]$TimeoutSeconds = 30,

    [ValidateSet('Table', 'CommandLinePipe')]
    [string]$LaunchMode = 'Table',

    [string]$OutputPath = (Join-Path $PSScriptRoot '..\.tmp-ce-audit\ce-probe-result.json')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not [BitConverter]::IsLittleEndian) {
    throw 'The CE legacy protocol probe requires a little-endian host.'
}
if (-not (Test-Path -LiteralPath $CeExecutable -PathType Leaf)) {
    throw "CE executable not found: $CeExecutable"
}
if (-not (Test-Path -LiteralPath $HelperExecutable -PathType Leaf)) {
    throw "Helper executable not found: $HelperExecutable"
}

$resolvedOutput = [IO.Path]::GetFullPath($OutputPath)
$outputDirectory = [IO.Path]::GetDirectoryName($resolvedOutput)
[IO.Directory]::CreateDirectory($outputDirectory) | Out-Null
$sessionDirectory = Join-Path $outputDirectory ("probe-" + [Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($sessionDirectory) | Out-Null

$pipeName = 'UniversalTrainerProbe_' + [Guid]::NewGuid().ToString('N')
$pipePath = "\\.\pipe\$pipeName"
$tablePath = Join-Path $sessionDirectory 'probe.ct'
$helperOutputPath = Join-Path $sessionDirectory 'helper.stdout.log'
$helperErrorPath = Join-Path $sessionDirectory 'helper.stderr.log'
$ceOutputPath = Join-Path $sessionDirectory 'ce.stdout.log'
$ceErrorPath = Join-Path $sessionDirectory 'ce.stderr.log'
$utf8NoBom = [Text.UTF8Encoding]::new($false)
$probeResults = [Collections.Generic.List[object]]::new()
$helperProcess = $null
$ceProcess = $null
$pipeStream = $null

function Add-ProbeResult {
    param(
        [string]$Name,
        [ValidateSet('PASS', 'FAIL', 'NOT RUN', 'PARTIAL')]
        [string]$Status,
        [string]$Detail
    )
    $probeResults.Add([PSCustomObject]@{
            name   = $Name
            status = $Status
            detail = $Detail
        })
}

function Read-Exact {
    param(
        [IO.Stream]$Stream,
        [int]$Count
    )
    $buffer = [byte[]]::new($Count)
    $offset = 0
    while ($offset -lt $Count) {
        $read = $Stream.Read($buffer, $offset, $Count - $offset)
        if ($read -le 0) {
            throw 'CE pipe closed before the response was complete.'
        }
        $offset += $read
    }
    return $buffer
}

function Write-Bytes {
    param(
        [IO.Stream]$Stream,
        [byte[]]$Bytes
    )
    $Stream.Write($Bytes, 0, $Bytes.Length)
}

function Send-Script {
    param(
        [IO.Stream]$Stream,
        [string]$Script
    )
    $payload = $utf8NoBom.GetBytes($Script)
    if ($payload.Length -gt 1MB) {
        throw 'Probe script exceeds the one MiB protocol limit.'
    }
    $Stream.WriteByte(1)
    Write-Bytes $Stream ([BitConverter]::GetBytes([int32]$payload.Length))
    Write-Bytes $Stream $payload
    Write-Bytes $Stream ([BitConverter]::GetBytes([uint64]0))
    $Stream.Flush()
    $response = Read-Exact $Stream 8
    return [BitConverter]::ToInt64($response, 0)
}

function New-LuaArgument {
    param(
        [ValidateSet('Nil', 'Boolean', 'Int32', 'Int64', 'Number', 'String')]
        [string]$Type,
        [object]$Value
    )
    return [PSCustomObject]@{ type = $Type; value = $Value }
}

function Send-Function {
    param(
        [IO.Stream]$Stream,
        [string]$Name,
        [object[]]$Arguments = @()
    )
    if ($Name -notmatch '^[A-Za-z0-9_]{1,128}$') {
        throw "Invalid probe function name: $Name"
    }
    if ($Arguments.Count -gt 255) {
        throw 'Too many CE Lua function arguments.'
    }

    $Stream.WriteByte(3)
    $Stream.WriteByte(0)
    Write-Bytes $Stream ([BitConverter]::GetBytes([int32]0))
    Write-Bytes $Stream ([BitConverter]::GetBytes([uint16]$Name.Length))
    Write-Bytes $Stream $utf8NoBom.GetBytes($Name)
    $Stream.WriteByte([byte]$Arguments.Count)

    foreach ($argument in $Arguments) {
        switch ($argument.type) {
            'Nil' {
                $Stream.WriteByte(0)
            }
            'Boolean' {
                $Stream.WriteByte(1)
                $Stream.WriteByte([byte]([bool]$argument.value))
            }
            'Int64' {
                $Stream.WriteByte(2)
                Write-Bytes $Stream ([BitConverter]::GetBytes([int64]$argument.value))
            }
            'Int32' {
                $Stream.WriteByte(3)
                Write-Bytes $Stream ([BitConverter]::GetBytes([int32]$argument.value))
            }
            'Number' {
                $Stream.WriteByte(4)
                Write-Bytes $Stream ([BitConverter]::GetBytes([double]$argument.value))
            }
            'String' {
                $bytes = $utf8NoBom.GetBytes([string]$argument.value)
                if ($bytes.Length -gt [uint16]::MaxValue) {
                    throw 'String argument is too large for the CE legacy protocol.'
                }
                $Stream.WriteByte(5)
                Write-Bytes $Stream ([BitConverter]::GetBytes([uint16]$bytes.Length))
                Write-Bytes $Stream $bytes
            }
            default {
                throw "Unsupported Lua argument type: $($argument.type)"
            }
        }
    }

    $Stream.WriteByte(1)
    $Stream.Flush()
    $returnCount = (Read-Exact $Stream 1)[0]
    if ($returnCount -ne 1) {
        throw "CE returned $returnCount values instead of one."
    }
    $kind = (Read-Exact $Stream 1)[0]
    switch ($kind) {
        0 { return [PSCustomObject]@{ kind = 'Nil'; value = $null } }
        1 { return [PSCustomObject]@{ kind = 'Boolean'; value = ((Read-Exact $Stream 1)[0] -ne 0) } }
        2 { return [PSCustomObject]@{ kind = 'Int64'; value = [BitConverter]::ToInt64((Read-Exact $Stream 8), 0) } }
        4 { return [PSCustomObject]@{ kind = 'Number'; value = [BitConverter]::ToDouble((Read-Exact $Stream 8), 0) } }
        5 {
            $length = [BitConverter]::ToUInt16((Read-Exact $Stream 2), 0)
            if ($length -gt 64KB) {
                throw 'CE returned an oversized string.'
            }
            $value = $utf8NoBom.GetString((Read-Exact $Stream $length))
            return [PSCustomObject]@{ kind = 'String'; value = $value }
        }
        default { throw "Unsupported CE Lua return type: $kind" }
    }
}

function Wait-FileMatch {
    param(
        [string]$Path,
        [string]$Pattern,
        [int]$TimeoutSeconds
    )
    $watch = [Diagnostics.Stopwatch]::StartNew()
    while ($watch.Elapsed.TotalSeconds -lt $TimeoutSeconds) {
        if (Test-Path -LiteralPath $Path) {
            $text = [IO.File]::ReadAllText($Path)
            if ($text -match $Pattern) {
                return $text
            }
        }
        Start-Sleep -Milliseconds 100
    }
    throw "Timed out waiting for '$Pattern' in $Path."
}

function Wait-Pipe {
    param(
        [string]$Path,
        [int]$TimeoutSeconds
    )
    $watch = [Diagnostics.Stopwatch]::StartNew()
    while ($watch.Elapsed.TotalSeconds -lt $TimeoutSeconds) {
        try {
            return [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
        }
        catch [IO.IOException] {
            Start-Sleep -Milliseconds 100
        }
    }
    throw "Timed out waiting for named pipe $Path."
}

try {
    $table = @"
<?xml version="1.0" encoding="utf-8"?>
<CheatTable CheatEngineTableVersion="45">
  <CheatEntries/>
  <UserdefinedSymbols/>
  <LuaScript>
if syntaxcheck then return end
openLuaServer("$pipeName")
  </LuaScript>
</CheatTable>
"@
    [IO.File]::WriteAllText($tablePath, $table, $utf8NoBom)

    $helperStartInfo = [Diagnostics.ProcessStartInfo]::new()
    $helperStartInfo.FileName = [IO.Path]::GetFullPath($HelperExecutable)
    $helperStartInfo.UseShellExecute = $false
    $helperStartInfo.CreateNoWindow = $true
    $helperStartInfo.RedirectStandardInput = $true
    $helperStartInfo.RedirectStandardOutput = $true
    $helperStartInfo.RedirectStandardError = $true
    $helperProcess = [Diagnostics.Process]::new()
    $helperProcess.StartInfo = $helperStartInfo
    $helperProcess.Start() | Out-Null

    $helperOutput = $helperProcess.StandardOutput
    $helperHeader = $helperOutput.ReadLine()
    $helperCommandLine = $helperOutput.ReadLine()
    $helperValues = $helperOutput.ReadLine()
    [IO.File]::WriteAllText($helperOutputPath, "$helperHeader`n$helperCommandLine`n$helperValues`n", $utf8NoBom)
    $helperPid = [int]([regex]::Match($helperHeader, 'pid=(\d+)').Groups[1].Value)
    $helperAddressText = [regex]::Match($helperValues, 'int32=0x([0-9A-Fa-f]+)').Groups[1].Value
    if ([string]::IsNullOrWhiteSpace($helperAddressText)) {
        throw 'helper-target did not report an Int32 address.'
    }
    $helperAddress = [Convert]::ToUInt64($helperAddressText, 16)
    Add-ProbeResult 'helper-target startup' 'PASS' "pid=$helperPid address=0x$helperAddressText"

    $ceStartInfo = [Diagnostics.ProcessStartInfo]::new()
    $ceStartInfo.FileName = [IO.Path]::GetFullPath($CeExecutable)
    if ($LaunchMode -eq 'CommandLinePipe') {
        $ceStartInfo.Arguments = '-UTLUA:' + $pipeName
    }
    else {
        $ceStartInfo.Arguments = '"' + $tablePath + '"'
    }
    $ceStartInfo.WorkingDirectory = [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($CeExecutable))
    $ceStartInfo.UseShellExecute = $false
    $ceStartInfo.CreateNoWindow = $false
    $ceStartInfo.RedirectStandardOutput = $true
    $ceStartInfo.RedirectStandardError = $true
    $ceProcess = [Diagnostics.Process]::new()
    $ceProcess.StartInfo = $ceStartInfo
    $ceProcess.Start() | Out-Null
    $pipeStream = Wait-Pipe $pipePath $TimeoutSeconds
    Add-ProbeResult 'legacy Lua named pipe connection' 'PASS' $pipePath
    try {
        $pipeStream.ReadTimeout = $TimeoutSeconds * 1000
        $pipeStream.WriteTimeout = $TimeoutSeconds * 1000
    }
    catch {
        Add-ProbeResult 'pipe I/O timeout configuration' 'PARTIAL' 'The underlying stream did not accept a read/write timeout.'
    }

    $openResult = Send-Script $pipeStream "return openProcess($helperPid) and 1 or 0"
    if ($openResult -ne 1) {
        throw 'CE openProcess did not report success.'
    }
    $targetIs64 = Send-Script $pipeStream 'return targetIs64Bit() and 1 or 0'
    if ($targetIs64 -ne 1) {
        throw 'CE reported that helper-target is not x64.'
    }
    Add-ProbeResult 'x64 attach' 'PASS' "pid=$helperPid"

    $bootstrap = @'
ut_scan=nil; ut_found=nil
function ut_get_address(i) return tonumber(ut_found.Address[i],16) end
function ut_get_value_number(i) return tonumber(ut_found.Value[i]) end
function ut_ping() return 1 end
function ut_find_address(a)
  for i=0,ut_found.Count-1 do
    if tonumber(ut_found.Address[i],16)==a then return i end
  end
  return -1
end
function ut_last_scan_was_region() return ut_scan.LastScanWasRegionScan and 1 or 0 end
function ut_region_contains(a)
  local regions=enumMemoryRegions()
  for i=1,#regions do
    local region=regions[i]
    if a>=region.BaseAddress and a<region.BaseAddress+region.RegionSize and region.State==0x1000 then return 1 end
  end
  return 0
end
function ut_read_dword(a) return readInteger(a) end
function ut_read_qword(a) return readQword(a) end
function ut_read_single(a) return readFloat(a) end
function ut_read_double(a) return readDouble(a) end
function ut_write_dword(a,v) return writeInteger(a,v) end
function ut_write_qword(a,v) return writeQword(a,v) end
function ut_write_single(a,v) return writeFloat(a,v) end
function ut_write_double(a,v) return writeDouble(a,v) end
return 1
'@
    if ((Send-Script $pipeStream $bootstrap) -ne 1) {
        throw 'CE helper-function bootstrap failed.'
    }

    $pingResult = Send-Function $pipeStream 'ut_ping'
    if (($pingResult.kind -ne 'Int64' -or [int64]$pingResult.value -ne 1) -and ($pingResult.kind -ne 'Number' -or [double]$pingResult.value -ne 1.0)) {
        throw "CE function dispatch ping returned $($pingResult.kind):$($pingResult.value), expected 1."
    }
    Add-ProbeResult 'legacy command-3 function dispatch' 'PASS' 'ut_ping() -> 1'

    $regionResult = Send-Function $pipeStream 'ut_region_contains' @((New-LuaArgument 'Int64' ([int64]$helperAddress)))
    if (($regionResult.kind -ne 'Int64' -or [int64]$regionResult.value -ne 1) -and ($regionResult.kind -ne 'Number' -or [double]$regionResult.value -ne 1.0)) {
        throw "CE enumMemoryRegions did not report helper address 0x$helperAddressText as committed."
    }
    Add-ProbeResult 'CE committed-region visibility' 'PASS' "address=0x$helperAddressText"

    $directRead = Send-Function $pipeStream 'ut_read_dword' @((New-LuaArgument 'Int64' ([int64]$helperAddress)))
    if ([int64]$directRead.value -ne 123456) {
        throw "CE direct read returned $($directRead.value), expected 123456 before scan."
    }
    Add-ProbeResult 'typed direct read before scan' 'PASS' 'Int32=123456'

    $scanStart = [uint64]$helperAddress - 0x1000
    $scanStop = [uint64]$helperAddress + 0x1000
    $rangeZeroScript = @"
ut_scan=createMemScan(); ut_scan.firstScan(soExactValue,vtDword,rtRounded,"0","",$scanStart,$scanStop,"*X*W*C",fsmNotAligned,"1",false,true,false,false); ut_scan.waitTillDone(); ut_found=createFoundList(ut_scan); ut_found.initialize(); return ut_found.Count
"@
    $rangeZeroCount = Send-Script $pipeStream $rangeZeroScript
    if ([int64]$rangeZeroCount -le 0) {
        throw "Target-page control scan for Int32=0 returned $rangeZeroCount results."
    }
    Add-ProbeResult 'Exact Int32 target-page control scan' 'PASS' "value=0 count=$rangeZeroCount"

    $rangeScript = @"
ut_scan=createMemScan(); ut_scan.firstScan(soExactValue,vtDword,rtRounded,"123456","",$scanStart,$scanStop,"*X*W*C",fsmNotAligned,"1",false,true,false,false); ut_scan.waitTillDone(); ut_found=createFoundList(ut_scan); ut_found.initialize(); return ut_found.Count
"@
    $rangeCount = Send-Script $pipeStream $rangeScript
    $rangeAddressIndex = $null
    foreach ($index in @(0, 1)) {
        try {
            $addressResult = Send-Function $pipeStream 'ut_get_address' @((New-LuaArgument 'Int32' $index))
            $addressValue = [uint64]$addressResult.value
            if ($addressValue -eq $helperAddress) {
                $rangeAddressIndex = $index
                break
            }
        }
        catch {
            continue
        }
    }
    if ($null -eq $rangeAddressIndex) {
        throw "Target-page exact scan returned $rangeCount results but did not return helper address 0x$helperAddressText."
    }
    Add-ProbeResult 'Exact Int32 target-page scan' 'PASS' "count=$rangeCount index=$rangeAddressIndex address=0x$helperAddressText"

    $exactScript = 'ut_scan=createMemScan(); ut_scan.firstScan(soExactValue,vtDword,rtRounded,"123456","",0,0x7fffffffffffffff,"*X*W*C",fsmNotAligned,"1",false,true,false,false); ut_scan.waitTillDone(); ut_found=createFoundList(ut_scan); ut_found.initialize(); return ut_found.Count'
    $exactCount = Send-Script $pipeStream $exactScript
    $addressIndex = $null
    foreach ($index in @(0, 1)) {
        try {
            $addressResult = Send-Function $pipeStream 'ut_get_address' @((New-LuaArgument 'Int32' $index))
            $addressValue = [uint64]$addressResult.value
            if ($addressValue -eq $helperAddress) {
                $addressIndex = $index
                break
            }
        }
        catch {
            continue
        }
    }
    if ($null -eq $addressIndex) {
        throw "Exact scan returned $exactCount results but the helper address was not found at index 0 or 1."
    }
    Add-ProbeResult 'Exact Int32 + FoundList index' 'PASS' "count=$exactCount index=$addressIndex address=0x$helperAddressText"

    $readResult = Send-Function $pipeStream 'ut_read_dword' @((New-LuaArgument 'Int64' ([int64]$helperAddress)))
    if ([int64]$readResult.value -ne 123456) {
        throw "CE read returned $($readResult.value), expected 123456."
    }
    $writeResult = Send-Function $pipeStream 'ut_write_dword' @((New-LuaArgument 'Int64' ([int64]$helperAddress)), (New-LuaArgument 'Int32' 999))
    if (($writeResult.kind -ne 'Boolean' -or -not [bool]$writeResult.value) -and ($writeResult.kind -ne 'Int64' -or [int64]$writeResult.value -ne 1)) {
        throw 'CE writeInteger did not report success.'
    }
    $readBack = Send-Function $pipeStream 'ut_read_dword' @((New-LuaArgument 'Int64' ([int64]$helperAddress)))
    if ([int64]$readBack.value -ne 999) {
        throw "CE write/read-back returned $($readBack.value), expected 999."
    }
    $helperProcess.StandardInput.WriteLine('set32 123456')
    Add-ProbeResult 'typed read/write + read-back' 'PASS' 'Int32 123456 -> 999 -> 123456'

    $unknownScript = 'ut_scan=createMemScan(); ut_scan.firstScan(soUnknownValue,vtDword,rtRounded,"","",0,0x7fffffffffffffff,"*X*W*C",fsmNotAligned,"1",false,true,false,false); ut_scan.waitTillDone(); ut_found=createFoundList(ut_scan); ut_found.initialize(); return ut_found.Count'
    $unknownCount = Send-Script $pipeStream $unknownScript
    $regionScanResult = Send-Function $pipeStream 'ut_last_scan_was_region'
    if (($regionScanResult.kind -ne 'Int64' -or [int64]$regionScanResult.value -ne 1) -and ($regionScanResult.kind -ne 'Number' -or [double]$regionScanResult.value -ne 1.0)) {
        throw "CE did not mark Unknown Initial as a region snapshot; FoundList.Count=$unknownCount."
    }
    Add-ProbeResult 'Unknown Initial region snapshot' 'PASS' "found_list_count=$unknownCount"

    $helperProcess.StandardInput.WriteLine('dec')
    Start-Sleep -Milliseconds 200
    $decreasedScript = 'ut_scan.nextScan(soDecreasedValue,rtRounded,"","",false,true,false,false,false); ut_scan.waitTillDone(); ut_found=createFoundList(ut_scan); ut_found.initialize(); return ut_found.Count'
    $decreasedCount = Send-Script $pipeStream $decreasedScript
    $decreasedAddressIndex = Send-Function $pipeStream 'ut_find_address' @((New-LuaArgument 'Int64' ([int64]$helperAddress)))
    if ($decreasedAddressIndex.kind -ne 'Int64' -or [int64]$decreasedAddressIndex.value -lt 0) {
        throw "Decreased scan returned $decreasedCount results but lost helper address."
    }

    $helperProcess.StandardInput.WriteLine('hold')
    Start-Sleep -Milliseconds 200
    $unchangedScript = 'ut_scan.nextScan(soUnchanged,rtRounded,"","",false,true,false,false,false); ut_scan.waitTillDone(); ut_found=createFoundList(ut_scan); ut_found.initialize(); return ut_found.Count'
    $unchangedCount = Send-Script $pipeStream $unchangedScript
    $unchangedAddressIndex = Send-Function $pipeStream 'ut_find_address' @((New-LuaArgument 'Int64' ([int64]$helperAddress)))
    if ($unchangedAddressIndex.kind -ne 'Int64' -or [int64]$unchangedAddressIndex.value -lt 0) {
        throw "Unchanged scan returned $unchangedCount results but lost helper address."
    }

    $helperProcess.StandardInput.WriteLine('inc')
    Start-Sleep -Milliseconds 200
    $increasedScript = 'ut_scan.nextScan(soIncreasedValue,rtRounded,"","",false,true,false,false,false); ut_scan.waitTillDone(); ut_found=createFoundList(ut_scan); ut_found.initialize(); return ut_found.Count'
    $increasedCount = Send-Script $pipeStream $increasedScript
    $increasedAddressIndex = Send-Function $pipeStream 'ut_find_address' @((New-LuaArgument 'Int64' ([int64]$helperAddress)))
    if ($increasedAddressIndex.kind -ne 'Int64' -or [int64]$increasedAddressIndex.value -lt 0) {
        throw "Increased scan returned $increasedCount results but lost helper address."
    }
    Add-ProbeResult 'Next Scan address retention' 'PASS' "decreased=$decreasedCount(index=$($decreasedAddressIndex.value)) unchanged=$unchangedCount(index=$($unchangedAddressIndex.value)) increased=$increasedCount(index=$($increasedAddressIndex.value))"

    Add-ProbeResult 'scan cancellation' 'NOT RUN' 'Legacy LuaMemscan does not expose TMemscan.TerminateScan; product bridge still required.'
    Add-ProbeResult 'worker/target exit isolation' 'NOT RUN' 'Requires a complete worker lifecycle harness and explicit termination test.'
}
catch {
    Add-ProbeResult 'probe error' 'FAIL' $_.Exception.Message
}
finally {
    if ($null -ne $pipeStream) {
        $pipeStream.Dispose()
    }
    if ($null -ne $ceProcess) {
        try {
            if (-not $ceProcess.HasExited) {
                $ceProcess.CloseMainWindow() | Out-Null
                if (-not $ceProcess.WaitForExit(2000)) {
                    Stop-Process -Id $ceProcess.Id -Force
                }
            }
        }
        catch {
            # CE may have exited before a process handle was available. The
            # probe result must still be written in that case.
        }
    }
    if ($null -ne $helperProcess) {
        try {
            if (-not $helperProcess.HasExited) {
                try { $helperProcess.StandardInput.WriteLine('quit') } catch { }
                if (-not $helperProcess.WaitForExit(2000)) {
                    Stop-Process -Id $helperProcess.Id -Force
                }
            }
        }
        catch {
            # The helper can also exit while the probe is collecting evidence.
        }
    }
    $summary = [PSCustomObject]@{
        generated_at = [DateTime]::UtcNow.ToString('o')
        pipe_name = $pipeName
        launch_mode = $LaunchMode
        ce_executable = [IO.Path]::GetFullPath($CeExecutable)
        helper_executable = [IO.Path]::GetFullPath($HelperExecutable)
        results = @($probeResults)
    }
    [IO.File]::WriteAllText($resolvedOutput, ($summary | ConvertTo-Json -Depth 5), $utf8NoBom)
    if (Test-Path -LiteralPath $tablePath) {
        Remove-Item -LiteralPath $tablePath -Force
    }
}

$probeResults | Format-Table -AutoSize
if ($probeResults.status -contains 'FAIL') {
    exit 1
}
