# gh_proxy 管理员全链路验证（需要管理员/UAC）
# 流程：install -> run -> Schannel/git/ssh 验证 -> stop -> uninstall -> 校验还原
$ErrorActionPreference = 'Continue'
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$Root = Split-Path -Parent $ScriptDir
$Exe = Join-Path $Root 'gh_proxy.exe'
$Hosts = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$Tmp = Join-Path $ScriptDir 'tmp\admin'
$ResultFile = Join-Path $Tmp 'result.txt'
$RunLog = Join-Path $Tmp 'proxy_run.log'
$CertScript = Join-Path $Root 'scripts\make-certs.ps1'
$NL = [Environment]::NewLine

New-Item -ItemType Directory -Force -Path $Tmp | Out-Null
Set-Content -LiteralPath $ResultFile -Value '' -Encoding UTF8

$script:Failures = 0
function Log([string]$Message) {
  $line = "$(Get-Date -Format 'HH:mm:ss') $Message"
  Add-Content -LiteralPath $ResultFile -Value $line -Encoding UTF8
  Write-Host $line
}
function Check([string]$Name, [bool]$Ok, [string]$Detail = '') {
  if (-not $Ok) { $script:Failures++ }
  $tag = 'FAIL'
  if ($Ok) { $tag = 'PASS' }
  Log ("[" + $tag + "] " + $Name + $(if ($Detail) { " - " + $Detail } else { '' }))
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Log '[FAIL] 需要管理员权限运行此脚本'
  exit 3
}
if (-not (Test-Path -LiteralPath $Exe)) {
  Log '[FAIL] 缺少 gh_proxy.exe，请先 build.bat'
  exit 2
}
if (-not (Test-Path -LiteralPath $CertScript)) {
  Log '[FAIL] 缺少 scripts/make-certs.ps1'
  exit 2
}

function Wait-Port([int]$Port, [int]$TimeoutSeconds = 20) {
  $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
  while ((Get-Date) -lt $deadline) {
    $client = New-Object System.Net.Sockets.TcpClient
    try {
      $client.Connect('127.0.0.1', $Port)
      if ($client.Connected) { $client.Close(); return $true }
    } catch { }
    finally { $client.Dispose() }
    Start-Sleep -Milliseconds 300
  }
  return $false
}

$proxyProcess = $null
try {
  Log '== 清理历史状态（分步卸载） =='
  Get-Process -Name gh_proxy -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
  Start-Sleep -Milliseconds 300
  & $Exe uninstall-hosts --yes --no-elevate 2>&1 | ForEach-Object { Log "  $_" }
  & $Exe uninstall-cert --yes --no-elevate 2>&1 | ForEach-Object { Log "  $_" }

  Log '== install-cert（只安装证书） =='
  & $Exe install-cert --yes --verbose 2>&1 | ForEach-Object { Log "  $_" }
  Check 'install-cert 退出码为 0' ($LASTEXITCODE -eq 0) "exit=$LASTEXITCODE"

  $leaf = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq 'CN=github.com' }
  Check 'LocalMachine\\My 存在 CN=github.com 叶证书' ($null -ne $leaf)
  $ca = Get-ChildItem Cert:\LocalMachine\Root | Where-Object { $_.Subject -like 'CN=gh_proxy Local Root CA*' }
  Check 'LocalMachine\\Root 存在本地根 CA' ($null -ne $ca)
  $hostsBefore = Get-Content -LiteralPath $Hosts -Raw
  Check 'install-cert 未修改 hosts' (-not ($hostsBefore -match 'gh_proxy managed block'))

  Log '== install-hosts（只写入 hosts） =='
  & $Exe install-hosts --yes --verbose 2>&1 | ForEach-Object { Log "  $_" }
  Check 'install-hosts 退出码为 0' ($LASTEXITCODE -eq 0) "exit=$LASTEXITCODE"

  $hostsText = Get-Content -LiteralPath $Hosts -Raw
  Check 'hosts 写入受管块' ($hostsText -match 'gh_proxy managed block BEGIN')
  Check 'hosts 指向 127.0.0.1 github.com' ($hostsText -match '(?m)^127\.0\.0\.1\s+github\.com\s*$')

  $resolved = @([System.Net.Dns]::GetHostAddresses('github.com') | ForEach-Object { $_.IPAddressToString })
  Check 'hosts 生效：github.com -> 127.0.0.1' ($resolved -contains '127.0.0.1') ($resolved -join ',')
  $leafCount = @(Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq 'CN=github.com' }).Count
  Check 'install-hosts 未重复安装证书' ($leafCount -eq 1) ("leafCount=" + $leafCount)

  Log '== run =='
  $proxyProcess = Start-Process -FilePath $Exe -ArgumentList @('run', '--yes', '--verbose', '--log-file', $RunLog) -PassThru -WindowStyle Hidden
  $ready = (Wait-Port 22) -and (Wait-Port 80) -and (Wait-Port 443)
  Check '代理监听 22/80/443' $ready
  Start-Sleep -Seconds 1

  Log '== HTTPS 经代理（Schannel 信任本地 CA） =='
  $httpsPlain = (& curl.exe -sS -o NUL -w '%{http_code}' --max-time 30 'https://github.com/torvalds/linux.git/info/refs?service=git-upload-pack' 2>&1) -join ''
  Log ("[INFO] curl 默认（启用吊销检查）输出: " + $httpsPlain)
  $httpsCode = (& curl.exe -sS --ssl-no-revoke -o NUL -w '%{http_code}' --max-time 40 'https://github.com/torvalds/linux.git/info/refs?service=git-upload-pack' 2>&1) -join ''
  Log '[INFO] 本地 CA 无 CRL，curl/git 的 Schannel 吊销检查需关闭（--ssl-no-revoke / http.schannelCheckRevoke=false）'
  Check 'curl https 返回 200' ($httpsCode.Trim() -eq '200') ("code=" + $httpsCode.Trim())

  Log '== git 经代理（Schannel 后端） =='
  $env:GIT_TERMINAL_PROMPT = '0'
  $gitPlain = & git -c http.sslBackend=schannel ls-remote https://github.com/octocat/Hello-World.git HEAD 2>&1
  $gitPlainExit = $LASTEXITCODE
  $gitPlainText = ($gitPlain -join $NL)
  if ($gitPlainExit -eq 0) {
    Log '[INFO] git 默认（吊销检查开启）可用'
  } else {
    Log ('[INFO] git 默认（吊销检查开启）失败: ' + $gitPlainText.Split($NL)[0])
  }
  $gitOut = & git -c http.sslBackend=schannel -c http.schannelCheckRevoke=false ls-remote https://github.com/octocat/Hello-World.git HEAD 2>&1
  Check 'git ls-remote 成功（schannelCheckRevoke=false）' ($LASTEXITCODE -eq 0) (($gitOut -join ' ').Trim())

  Log '== HTTP :80 Host 改写 =='
  $httpHead = & curl.exe -sSI --max-time 40 'http://github.com/torvalds/linux.git/info/refs?service=git-upload-pack' 2>&1
  $httpText = ($httpHead -join $NL)
  Check 'curl http 返回 301' ($httpText -match 'HTTP/1\.1 301') ($httpText.Split($NL)[0])
  Check '301 指向镜像域名' ($httpText -match '(?i)location: https://gh\.eo\.ksable\.top/')

  Log '== SSH :22 转发 =='
  if (Get-Command ssh.exe -ErrorAction SilentlyContinue) {
    try {
      $knownHosts = Join-Path $Tmp 'known_hosts'
      $sshOut = & ssh.exe -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=$knownHosts -o ConnectTimeout=20 -T git@github.com 2>&1
      $sshText = ($sshOut -join $NL)
      Check 'ssh 完成握手（auth 失败也算通过）' ($sshText -match 'Permission denied \(publickey\)|Hi ') (($sshOut | Select-Object -First 3) -join ' | ')
    } catch {
      Check 'ssh 测试执行' $false $_.Exception.Message
    }
  } else {
    Log '[SKIP] 未找到 ssh.exe'
  }
} catch {
  $script:Failures++
  Log ('[FAIL] 未预期异常: ' + $_.Exception.Message)
}
finally {
  Log '== 停止代理并分步卸载 =='
  if ($proxyProcess -and -not $proxyProcess.HasExited) {
    & taskkill.exe /F /T /PID $proxyProcess.Id 2>&1 | ForEach-Object { Log "  $_" }
    Start-Sleep -Milliseconds 800
  }

  Log '== uninstall-hosts（只移除 hosts） =='
  & $Exe uninstall-hosts --yes --no-elevate 2>&1 | ForEach-Object { Log "  $_" }
  $hostsAfter = Get-Content -LiteralPath $Hosts -Raw
  Check '卸载后 hosts 无受管块' (-not ($hostsAfter -match 'gh_proxy managed block'))
  $leafStill = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq 'CN=github.com' }
  Check 'uninstall-hosts 后叶证书仍存在（分步卸载生效）' ($null -ne $leafStill)

  Log '== uninstall-cert（只删除证书） =='
  & $Exe uninstall-cert --yes --no-elevate 2>&1 | ForEach-Object { Log "  $_" }
  $leafAfter = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq 'CN=github.com' }
  $caAfter = Get-ChildItem Cert:\LocalMachine\Root | Where-Object { $_.Subject -like 'CN=gh_proxy Local Root CA*' }
  Check '卸载后叶证书已移除' ($null -eq $leafAfter)
  Check '卸载后根 CA 已移除' ($null -eq $caAfter)

  if ($script:Failures -eq 0) { Log 'RESULT=PASS' } else { Log "RESULT=FAIL failures=$script:Failures" }
}
if ($script:Failures -eq 0) { exit 0 } else { exit 1 }
