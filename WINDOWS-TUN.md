# AvenRoute Windows x64 TUN

普通代理模式可直接运行，Wintun 模式需要 Windows 管理员权限。便携包随附 Wintun 0.14.1 的 amd64 DLL 和许可文本 `WINTUN-LICENSE.txt`。驱动与内核须放在同一目录。CI 从官方 ZIP 提取驱动并分别固定 ZIP 和 DLL 的 SHA-256，缺件或不匹配即停止打包。

## 预检与重载

`AvenRoute.exe --check config.yaml` 默认总超时 30 秒，可传 `--check-timeout 5`。
`--offline` 只读本地文件和已有缓存。需要 DNS 才能确定是否与捕获网段冲突时，离线检查会失败。
`GET /configs` 的 `tun.enabled` 和 `tun.route-address` 表示运行配置。重载不重建适配器，
调整 TUN 或监听地址后应查看 `warnings` 并重启。动态 GEOIP、GEOSITE 规则仍需在隔离环境验证。

## 普通代理

完整解压，然后在 PowerShell 中运行：

    .\AvenRoute.exe -f .\avenroute.example.yaml

## Wintun

1. 复制示例 YAML，在有管理员权限的 PowerShell 中使用复制件启动。
2. 在配置中添加或编辑顶层 `tun` 节：

       tun:
         enable: true
         device: AvenRoute
         mtu: 1500
         auto-route: false

3. 进程输出 `TUN <设备名>` 表示已打开 Wintun 会话。以上示例未启用自动路由。若需内核管理路由，请配置 `auto-route: true` 和显式 `route-address`，并检查 `TUN-ROUTES` 行。配置路由时需让内核自身的出站、DNS 和健康检查保持走物理出口。
4. 先用单个测试目的地址确认包能通，再扩大捕获范围。可选 `dns-hijack: ["any:53", "tcp://any:53"]` 作用于已经进入 TUN 的流量。
5. 在前台按 Ctrl+C 停止。由外部配置的路由也应由同一工具清理。

启动失败时，先看 stderr；明确启用 TUN 时，内核会在驱动、网卡地址、MTU 或会话配置失败后退出。无管理员 Windows 实测覆盖缺 DLL、无效 DLL、拒绝当前目录的 DLL，以及退出后端口释放。实际接管网卡和管理员退出恢复仍待验收。

[Wintun 官方文档与驱动](https://www.wintun.net/)

## 0.2.2 隔离机验收（四层均 UNVERIFIED）

限有授权的 Windows x64 隔离机，管理员 PowerShell，先做系统快照。关闭生产代理和 VPN。
在独立受保护的新目录解压候选 ZIP。测试网关须能从物理默认接口到达受控的
203.0.113.7:8080 HTTP 服务（/probe 返回可核对的唯一内容，保存服务日志）。
此地址只用于隔离实验。没有测试网关时跳过真实转发，记录 UNVERIFIED。
没有默认物理接口、已有同名设备、目标路由或旧恢复记录时先停下换干净环境。
记录每一步的 stdout、stderr、退出码及前后快照。不要用本流程操作日常网络。

1. 文件层核对解压目录的 EXE 和 DLL，分别与本次构建记录比对。文件存在无法证明加载。
2. 加载层查看子进程实际模块的完整路径及 SHA-256。
3. 适配器层对照新设备、接口索引、会话输出和路由数量。零路由只表示设备就绪。
4. 数据面层核对真实往返、路由命中、设备计数和停止后恢复。仅有路由行不足以证明接管。

```powershell
$bin = (Resolve-Path .\AvenRoute.exe).Path
$lab = (Get-Location).Path
$dev = 'AR022-Test'
$prefix = '203.0.113.0/24'
Get-FileHash -Algorithm SHA256 -LiteralPath $bin,"$lab\wintun.dll"
if ((Get-NetAdapter -IncludeHidden -Name $dev -ErrorAction SilentlyContinue) -or
    (Get-NetRoute -DestinationPrefix $prefix -ErrorAction SilentlyContinue) -or
    (Test-Path .\tun-routes.json)) { throw 'Use a clean lab' }
function Show-ArLabState {
    Get-NetAdapter -IncludeHidden | Format-Table Name,ifIndex,Status,InterfaceGuid
    netsh interface ipv4 show route
    netsh interface ipv6 show route
    if (Test-Path .\tun-routes.json) { Get-Content .\tun-routes.json }
}
function Start-ArLabCore([string]$case) {
    $env:AVENROUTE_STOP_FILE = Join-Path $lab "$case.stop"
    if (Test-Path $env:AVENROUTE_STOP_FILE) { throw 'Use a fresh case name' }
    $child = Start-Process -FilePath $bin -ArgumentList '-f',"$case.yaml" -WorkingDirectory $lab -WindowStyle Hidden -PassThru -RedirectStandardOutput "$lab\$case.out" -RedirectStandardError "$lab\$case.err"
    for ($i=0; $i -lt 60 -and !$child.HasExited; $i++) {
        if (Select-String -Path "$case.out" -Pattern '^TUN AR022-Test ') { break }
        Start-Sleep -Milliseconds 250
    }
    return $child
}
function Stop-ArLabCore($child) {
    New-Item -Path $env:AVENROUTE_STOP_FILE -ItemType File | Out-Null
    if (!$child.WaitForExit(15000) -or $child.ExitCode -ne 0) { throw 'Stop failed' }
    Show-ArLabState
}
$env:AVENROUTE_TUN_ENABLE = '1'
Show-ArLabState
$cfg = "mixed-port: 0`ntun: {enable: true, device: $dev, auto-route: true, route-address: [$prefix]}`nrules: ['MATCH,DIRECT']"
$cfg.Replace($prefix,'198.18.0.0/15') | Set-Content conflict.yaml -Encoding ascii
$cfg.Replace($prefix,'') | Set-Content zero.yaml -Encoding ascii
foreach ($case in 'explicit','kill','recover') { $cfg | Set-Content "$case.yaml" -Encoding ascii }
& $bin --check --offline conflict.yaml
if (!$LASTEXITCODE) { throw 'Conflict not rejected' }
& $bin -f conflict.yaml
if (!$LASTEXITCODE) { throw 'Conflict not rejected at startup' }
Show-ArLabState
```

两次冲突都应包含 198.18.0.0/15 和 TUN IPv4，无就绪行、无路由变化。
以下分段执行。若未就绪，先检查进程和日志，停止该测试子进程再排查。
不要覆盖 stop 文件变量后再停止旧进程。

```powershell
$p = Start-ArLabCore zero
Get-Content zero.out,zero.err
(Get-Process -Id $p.Id).Modules | Where-Object ModuleName -eq 'wintun.dll' | ForEach-Object { Get-FileHash $_.FileName }
Show-ArLabState
Stop-ArLabCore $p
```

应见 TUN-ROUTES 0 和 AR022-Test，无测试前缀。正常停止后设备与路由恢复基线。
接下来分别在接管前和接管中读取受控服务，核对内容、服务日志、所选接口和双向计数。

```powershell
curl.exe --noproxy '*' --max-time 5 http://203.0.113.7:8080/probe
$p = Start-ArLabCore explicit
Get-Content explicit.out,explicit.err
Show-ArLabState
Find-NetRoute -RemoteIPAddress 203.0.113.7
Get-NetAdapterStatistics -Name $dev
curl.exe --noproxy '*' --max-time 5 http://203.0.113.7:8080/probe
Get-NetAdapterStatistics -Name $dev
Stop-ArLabCore $p
Find-NetRoute -RemoteIPAddress 203.0.113.7
```

应见 TUN-ROUTES 1、命中测试接口、收发增长、服务日志匹配。正常退出后核对前缀、
适配器、日志文件是否清理。强杀只针对本次创建且确认已就绪的进程对象。

```powershell
$p = Start-ArLabCore kill
Get-Content kill.out,kill.err
if ($p.HasExited -or !(Select-String -Path kill.out -Pattern '^TUN-ROUTES 1$')) { throw 'Not ready' }
Show-ArLabState
Stop-Process -InputObject $p -Force
$p.WaitForExit()
Show-ArLabState
$p = Start-ArLabCore recover
Get-Content recover.out,recover.err
Show-ArLabState
Stop-ArLabCore $p
& $bin --recover-tun
Show-ArLabState
Remove-Item Env:AVENROUTE_TUN_ENABLE,Env:AVENROUTE_STOP_FILE
```

区分强杀后立即残留与下次启动恢复。有待恢复记录时应先看到 TUN-RECOVERED 和计数，
再出现一条测试路由。正常停止后再恢复应为 0。保留异常证据，若有残留或无法判断归属，
停止测试并还原隔离机快照，不手工清除其他接口的路由。

### 0.1.7 恢复输出

`AvenRoute.exe --recover-tun` 成功输出 TUN-RECOVERED 和计数（包含 0），失败输出 TUN-RECOVERED-FAILED 和原因。损坏记录可用 `AvenRoute.exe --recover-tun --force` 在取得排他锁后隔离。无法确认归属的路由不会被删除，请用 netsh 和 Get-NetAdapter 复查。便携版客户端要求受保护的 Program Files 一级子目录，系统代理作用于当前提权账户。
