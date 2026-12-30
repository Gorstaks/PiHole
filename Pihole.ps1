<#
.SYNOPSIS
    PiHole for Windows - system-wide ad/tracker/malware blocking with persistent null routes (IPv4).

.DESCRIPTION
    Resolves ad/tracker domains to IPs and adds them as persistent routes with gateway 0.0.0.0,
    so no application on the machine can reach them. Routes are written straight into
    HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\PersistentRoutes (the same place
    "route add -p" writes), which is fast even for tens of thousands of routes.

    Lite : the Ceprkac browser blocklist (embedded below, ~340 domains). Applied live, no reboot.
    Full : EasyList + EasyPrivacy + AdGuard Base domains, plus malware/botnet IP feeds.
           First run needs a lot of DNS lookups. Needs a reboot to become active.

.PARAMETER Mode
    Lite (default) or Full.

.PARAMETER GenerateReg
    Build PiholeLite.reg (Lite) or PiHole.reg (Full) next to the script instead of changing
    the system. Does not need Administrator.

.PARAMETER Remove
    Remove every PiHole route (gateway 0.0.0.0, metric 1) and the scheduled task.

.PARAMETER Schedule
    Also register a daily 3 AM scheduled task that re-runs this script in the same mode.

.PARAMETER MaxDomains
    Full mode only: resolve only the first N domains (quick test). 0 = all.

.PARAMETER Blocklist
    Lite mode only: path to a custom domain list (one per line) instead of the embedded one.

.PARAMETER ExportDomains
    Only save the domain list (Domains-Lite.txt or Domains-Full.txt, one per line, next to the script)
    and exit. No DNS lookups, no routes, no Administrator needed. Use it to feed Pac\Update-Pac.ps1.
.PARAMETER IncludeSharedCdn
    Do not skip IPs in Cloudflare/Google/Fastly ranges. These are shared with legitimate sites,
    and blocking them breaks large parts of the web. Off by default.

.EXAMPLE
    .\Pihole.ps1                          # Lite, apply now
    .\Pihole.ps1 -Mode Full -Schedule     # Full, apply, daily refresh
    .\Pihole.ps1 -GenerateReg             # build PiholeLite.reg
    .\Pihole.ps1 -Mode Full -GenerateReg  # build PiHole.reg
    .\Pihole.ps1 -Remove
#>
[CmdletBinding()]
param (
    [ValidateSet('Lite', 'Full')][string]$Mode = 'Lite',
    [switch]$GenerateReg,
    [switch]$Remove,
    [switch]$Schedule,
    [int]$MaxDomains = 0,
    [string]$Blocklist,
    [switch]$IncludeSharedCdn,
    [switch]$ExportDomains
)

$ErrorActionPreference = 'Stop'
# Preserve Windows TLS defaults. Legacy PowerShell hosts need TLS 1.2 explicitly.
if ([Net.ServicePointManager]::SecurityProtocol -ne 0) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]3072
    if ([Enum]::IsDefined([Net.SecurityProtocolType], 'Tls13')) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
    }
}
$RegPath  = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\PersistentRoutes'
$RegKey   = 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\PersistentRoutes'
$TaskName = 'PiHole-RouteUpdate'
$LogFile  = Join-Path $env:TEMP 'PiHole.log'
$Root     = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$LiveApplyLimit = 3000   # apply with "route add" right away only up to this many new routes

$FilterLists = @(
    'https://easylist.to/easylist/easylist.txt',
    'https://easylist.to/easylist/easyprivacy.txt',
    'https://filters.adtidy.org/windows/filters/2.txt'
)
$ThreatLists = @(
    'https://www.spamhaus.org/drop/drop.txt',
    'https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt',
    'https://feodotracker.abuse.ch/downloads/ipblocklist.txt',
    'http://cinsscore.com/list/ci-badguys.txt',
    'https://iplists.firehol.org/files/firehol_level3.netset'
)

# Ranges shared with legitimate sites. Skipped unless -IncludeSharedCdn.
$SharedRanges = @(
    # Cloudflare
    '173.245.48.0/20','103.21.244.0/22','103.22.200.0/22','103.31.4.0/22','141.101.64.0/18',
    '108.162.192.0/18','190.93.240.0/20','188.114.96.0/20','197.234.240.0/22','198.41.128.0/17',
    '162.158.0.0/15','104.16.0.0/13','104.24.0.0/14','172.64.0.0/13','131.0.72.0/22',
    # Google
    '142.250.0.0/15','172.217.0.0/16','216.58.192.0/19','74.125.0.0/16','64.233.160.0/19',
    '108.177.0.0/17','173.194.0.0/16','209.85.128.0/17','216.239.32.0/19','192.178.0.0/15',
    # Fastly
    '151.101.0.0/16'
)

# Never blocked, whatever the lists say (public DNS resolvers). Any route covering one of these is dropped.
$NeverBlock = @('1.1.1.1','1.0.0.1','8.8.8.8','8.8.4.4','9.9.9.9','149.112.112.112','208.67.222.222','208.67.220.220','94.140.14.14','94.140.15.15','45.90.28.0','45.90.30.0')

# Lite list: same domains as Ceprkac\blocklist.txt
$EmbeddedBlocklist = @'
2mdn.net
2o7.net
33across.com
a.mouseflow.com
a.realsrv.com
ad.doubleclick.net
adblade.com
adbrite.com
adc3-launch.adcolony.com
adcolony.com
adform.com
adform.net
adfox.yandex.ru
adfstat.yandex.ru
adm.hotjar.com
admob.com
adnxs.com
adnxs.net
adroll.com
ads.facebook.com
ads.google.com
ads.linkedin.com
ads.pinterest.com
ads.reddit.com
ads.tiktok.com
ads.trafficjunky.net
ads.yahoo.com
ads.yap.yahoo.com
ads.youtube.com
ads30.adcolony.com
adsafeprotected.com
ads-api.tiktok.com
ads-api.twitter.com
adscale.com
ads-dev.pinterest.com
adsdk.yandex.ru
adserver.unityads.unity3d.com
adserver.yahoo.com
adservetx.media.net
adservice.google.co.in
adservice.google.com
adsfs.oppomobile.com
adsonar.com
adspecs.yahoo.com
adsrv.org
adsrvr.org
ads-sg.tiktok.com
ads-twitter.com
adtago.s3.amazonaws.com
adtech.de
adtech.yahooinc.com
advertising.twitter.com
advertising.yahoo.com
advertising-api-eu.amazon.com
advice-ads.s3.amazonaws.com
adx.ads.oppomobile.com
afs.googlesyndication.com
amazonaax.com
amazon-adsystem.com
amazonclix.com
amplitude.com
an.facebook.com
an.yandex.ru
analytics.facebook.com
analytics.oneplus.cn
analytics.pinterest.com
analytics.pointdrive.linkedin.com
analytics.query.yahoo.com
analytics.s3.amazonaws.com
analytics.samsungknox.com
analytics.tiktok.com
analytics.twitter.com
analytics.yahoo.com
analytics.youtube.com
analytics-api.samsunghealthcn.com
analyticsengine.s3.amazonaws.com
analytics-sg.tiktok.com
api.ad.xiaomi.com
api.bugsnag.com
api.luckyorange.com
api.mouseflow.com
api-adservices.apple.com
api-hotjar.com
app.bugsnag.com
app.getsentry.com
appmetrica.yandex.com
appmetrica.yandex.ru
appnexus.com
assoc-amazon.com
auction.unityads.unity3d.com
awaps.yandex.ru
awsync.yandex.ru
bannerflow.com
bdapi-ads.realmemobile.com
bdapi-in-ads.realmemobile.com
beap.gemini.yahoo.com
bidswitch.net
bigdata.ssp.samsung.com
bizible.com
bluekai.com
books-analytics-events.apple.com
browser.sentry-cdn.com
bs.yandex.ru
bs-meta.yandex.ru
business-api.tiktok.com
byteoversea.com
careers.hotjar.com
casalemedia.com
cdn.fastclick.net
cdn.luckyorange.com
cdn.mouseflow.com
cdn.trafficjunky.net
cdn-test.mouseflow.com
chartbeat.com
ck.ads.oppomobile.com
claritybt.freshmarketer.com
clck.yandex.ru
click.googleanalytics.com
click.oneplus.cn
click.oneplus.com
comet.yahoo.com
comscore.com
config.samsungads.com
config.unityads.unity3d.com
connect.facebook.net
contentad.com
contextweb.com
crazyegg.com
criteo.com
cs.luckyorange.net
d.reddit.com
data.ads.oppomobile.com
data.mistat.india.xiaomi.com
data.mistat.intl.xiaomi.com
data.mistat.rus.xiaomi.com
data.mistat.xiaomi.com
demdex.net
displayads.com
doubleclick.net
doubleverify.com
eloqua.com
events.hotjar.io
events.reddit.com
events.redditmedia.com
events3alt.adcolony.com
exelate.com
exoclick.com
exosrv.com
exoticads.com
extmaps-api.yandex.net
eyeota.net
fastclick.com
fastclick.net
flurry.com
freshmarketer.com
fullstory.com
fwtracks.freshmarketer.com
ganon.yahoo.com
gemini.yahoo.com
geo.yahoo.com
global.adserver.yahoo.com
globalapi.ad.xiaomi.com
googleads.g.doubleclick.net
googleadservices.com
google-analytics.com
googlesyndication.com
googletagmanager.com
googletagservices.com
grs.hicloud.com
gtm.mouseflow.com
heap.io
hotjar.com
hotjar-analytics.com
hubspot.com
iadsdk.apple.com
identify.hotjar.com
indexww.com
informer.yandex.ru
inmobi.com
insights.hotjar.com
inspectlet.com
iot-eu-logser.realme.com
iot-logser.realme.com
juicyads.com
kiks.yandex.ru
kissmetrics.com
krux.com
lijit.com
liveintent.com
log.byteoversea.com
log.fc.yahoo.com
log.pinterest.com
logbak.hicloud.com
loggly.com
logservice.hicloud.com
logservice1.hicloud.com
luckyorange.com
luckyorange.net
m.doubleclick.net
m.yap.yahoo.com
magsrv.com
main.exoclick.com
marketingsolutions.yahoo.com
marketo.com
mathtag.com
mc.yandex.ru
media.fastclick.net
media.net
mediavisor.doubleclick.net
metrics.apple.com
metrics.data.hicloud.com
metrics.icloud.com
metrics.mzstatic.com
metrics2.data.hicloud.com
metrika.yandex.ru
mgid.com
mixpanel.com
moatads.com
mookie1.com
mouseflow.com
nativeads.com
newrelic.com
nexac.com
nmetrics.samsung.com
notes-analytics-events.apple.com
notify.bugsnag.com
nr-data.net
o2.mouseflow.com
offerwall.yandex.net
omniture.com
onesignal.com
open.oneplus.net
openx.net
optimizely.com
outbrain.com
padsdel.com
pagead2.googleadservices.com
pagead2.googlesyndication.com
pardot.com
partner.googleadservices.com
partnerads.ysm.yahoo.com
pclick.yahoo.com
pingdom.net
pixel.facebook.com
pixel.reddit.com
pubads.g.doubleclick.net
pubmatic.com
pushwoosh.com
quantcast.com
quantserve.com
realsrv.com
realtime.luckyorange.com
rereddit.com
revcontent.com
rfihub.com
rlcdn.com
rubiconproject.com
rubiconproject.net
s.magsrv.com
samsungadhub.com
samsungads.com
samsung-com.112.2o7.net
sascdn.com
scorecardresearch.com
script.hotjar.com
sdkconfig.ad.intl.xiaomi.com
sdkconfig.ad.xiaomi.com
securemetrics.apple.com
segment.com
segment.io
serving-sys.com
sessions.bugsnag.com
settings.luckyorange.net
share.yandex.ru
sharethrough.com
simpli.fi
sitescout.com
smartadserver.com
smetrics.samsung.com
sovrn.com
spotxchange.com
springserve.com
ssl.google-analytics.com
static.ads-twitter.com
static.doubleclick.net
static.exoclick.com
static.hotjar.com
static.media.net
stats.g.doubleclick.net
stats.wp.com
stocks-analytics-events.apple.com
supportmetrics.apple.com
surveys.hotjar.com
syndication.exoclick.com
syndication.realsrv.com
taboola.com
tapad.com
teads.tv
tealiumiq.com
tidaltv.com
tools.mouseflow.com
tracking.intl.miui.com
tracking.miui.com
tracking.rus.miui.com
tradedesk.com
trafficjunky.com
trafficjunky.net
trafficstars.com
treasuredata.com
triplelift.com
trk.pinterest.com
trk2.pinterest.com
tsyndicate.com
turn.com
tynt.com
udcm.yahoo.com
undertone.com
unityads.unity3d.com
upload.luckyorange.net
video-stats.video.google.com
visualwebsiteoptimizer.com
vungle.com
w1.luckyorange.com
w55c.net
wd.adcolony.com
weather-analytics-events.apple.com
weborama.com
webtrends.com
webview.unityads.unity3d.com
widgets.pinterest.com
yahooinc.com
yandexadexchange.net
yieldmo.com
youtube.cleverads.vn
youtubeads.googleapis.com
zemanta.com
zergnet.com
zqtk.net
'@

# ---------------------------------------------------------------- helpers

function Write-Log {
    param ([string]$Message, [string]$Level = 'INFO')
    $entry = '[{0}] [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    Add-Content -Path $LogFile -Value $entry -ErrorAction SilentlyContinue
    $color = switch ($Level) { 'ERROR' { 'Red' } 'WARN' { 'Yellow' } 'OK' { 'Green' } default { 'Gray' } }
    Write-Host $entry -ForegroundColor $color
}

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function ConvertTo-UInt32 ([string]$Ip) {
    $b = ([Net.IPAddress]::Parse($Ip)).GetAddressBytes()
    [uint32]([uint32]$b[0] * 16777216 + [uint32]$b[1] * 65536 + [uint32]$b[2] * 256 + [uint32]$b[3])
}

function ConvertFrom-UInt32 ([uint32]$N) {
    '{0}.{1}.{2}.{3}' -f ([math]::Floor($N / 16777216) % 256), ([math]::Floor($N / 65536) % 256), ([math]::Floor($N / 256) % 256), ($N % 256)
}

function ConvertTo-Mask ([int]$Prefix) {
    if ($Prefix -le 0) { return '0.0.0.0' }
    ConvertFrom-UInt32 ([uint32]([math]::Pow(2, 32) - [math]::Pow(2, 32 - $Prefix)))
}

$NeverParsed = @($NeverBlock | ForEach-Object { ConvertTo-UInt32 $_ })

# Parsed once: shared ranges as @(start, end)
$SharedParsed = foreach ($r in $SharedRanges) {
    $ip, $p = $r.Split('/')
    $start = ConvertTo-UInt32 $ip
    , @($start, [uint32]($start + [math]::Pow(2, 32 - [int]$p) - 1))
}

function Test-Skippable {
    # Private, loopback, link-local, multicast, reserved, and (optionally) shared CDN ranges.
    param ([string]$Ip, [int]$Prefix = 32)
    $n = ConvertTo-UInt32 $Ip
    $o1 = [math]::Floor($n / 16777216)
    $o2 = [math]::Floor($n / 65536) % 256
    if ($o1 -in 0, 10, 127 -or $o1 -ge 224) { return $true }
    if ($o1 -eq 192 -and $o2 -eq 168) { return $true }
    if ($o1 -eq 172 -and $o2 -ge 16 -and $o2 -le 31) { return $true }
    if ($o1 -eq 169 -and $o2 -eq 254) { return $true }
    if ($o1 -eq 100 -and $o2 -ge 64 -and $o2 -le 127) { return $true }
    $end = [uint32]($n + [math]::Pow(2, 32 - $Prefix) - 1)
    foreach ($v in $NeverParsed) { if ($n -le $v -and $end -ge $v) { return $true } }
    if (-not $IncludeSharedCdn) {
        $end = [uint32]($n + [math]::Pow(2, 32 - $Prefix) - 1)
        foreach ($r in $SharedParsed) { if ($n -le $r[1] -and $end -ge $r[0]) { return $true } }
    }
    $false
}

function Get-Url ([string]$Url) {
    $h = @{ 'User-Agent' = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) PiHole-RouteBlocker/2.0' }
    (Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 90 -Headers $h).Content
}

# ---------------------------------------------------------------- sources

function Get-LiteDomains {
    $text = if ($Blocklist) { Get-Content -Raw -Path $Blocklist } else { $EmbeddedBlocklist }
    $set = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($line in ($text -split "`r?`n")) {
        $d = $line.Trim()
        if ($d -and -not $d.StartsWith('#') -and $d -match '^[a-z0-9][a-z0-9.\-]*\.[a-z]{2,}$') { [void]$set.Add($d) }
    }
    $set
}

# Options that still mean "block the whole domain". Anything else (paths, $script, $image, $popup,
# $domain=, $cookie=, $redirect=, $csp=, $removeparam=, ...) only applies in some contexts and is skipped.
$WholeDomainOptions = @('third-party', '3p', 'all', 'important', 'document', 'doc')

function Get-FilterDomains {
    $set = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $allowed = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($url in $FilterLists) {
        try {
            $count = 0
            foreach ($line in ((Get-Url $url) -split "`n")) {
                $line = $line.Trim()
                # Exception rules (@@||domain^) mark domains the list authors say must keep working
                if ($line -match '^@@\|\|([a-z0-9][a-z0-9.\-]*\.[a-z]{2,})\^') { [void]$allowed.Add($Matches[1]); continue }
                # Only ||domain^ or ||domain^$options, with nothing after ^ except options
                if ($line -notmatch '^\|\|([a-z0-9][a-z0-9.\-]*\.[a-z]{2,})\^\|?(?:\$(.+))?$') { continue }
                $domain = $Matches[1]
                if ($Matches[2]) {
                    $opts = @($Matches[2].Split(',') | ForEach-Object { $_.Trim().ToLower() })
                    if (@($opts | Where-Object { $WholeDomainOptions -notcontains $_ }).Count -gt 0) { continue }
                }
                if ($set.Add($domain)) { $count++ }
            }
            Write-Log "$count new domains from $url"
        } catch { Write-Log "Download failed: $url ($($_.Exception.Message))" 'WARN' }
    }
    $removed = 0
    foreach ($d in $allowed) { if ($set.Remove($d)) { $removed++ } }
    if ($removed) { Write-Log "$removed domains dropped because the lists also allow them (@@ rules)" }
    $set
}

# Returns hashtable "ip,mask" -> $true for threat feed entries (CIDRs keep their real mask).
function Get-ThreatRoutes {
    $routes = @{}
    foreach ($url in $ThreatLists) {
        try {
            $count = 0
            foreach ($line in ((Get-Url $url) -split "`n")) {
                $t = ($line -replace '[;#].*$', '').Trim()
                if ($t -notmatch '^(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?') { continue }
                $ip = $Matches[1]; $p = if ($Matches[2]) { [int]$Matches[2] } else { 32 }
                if ($p -lt 8 -or $p -gt 32) { continue }
                try { if (Test-Skippable $ip $p) { continue } } catch { continue }
                $net = ConvertFrom-UInt32 ((ConvertTo-UInt32 $ip) -band [uint32]([math]::Pow(2, 32) - [math]::Pow(2, 32 - $p)))
                $routes["$net,$(ConvertTo-Mask $p)"] = $true
                $count++
            }
            Write-Log "$count routes from $url"
        } catch { Write-Log "Download failed: $url ($($_.Exception.Message))" 'WARN' }
    }
    $routes
}

# Resolve domains (A records) in parallel batches. Returns hashtable "ip,255.255.255.255" -> $true.
function Resolve-Domains ([string[]]$Domains) {
    $routes = @{}
    $ok = 0; $fail = 0; $batch = 300
    for ($i = 0; $i -lt $Domains.Count; $i += $batch) {
        $slice = $Domains[$i..([math]::Min($i + $batch, $Domains.Count) - 1)]
        $tasks = [Threading.Tasks.Task[]]@($slice | ForEach-Object { [Net.Dns]::GetHostAddressesAsync($_) })
        try { [void][Threading.Tasks.Task]::WaitAll($tasks, 20000) } catch { }
        foreach ($t in $tasks) {
            if ($t.IsCompleted -and -not $t.IsFaulted -and -not $t.IsCanceled) {
                $ok++
                foreach ($a in $t.Result) {
                    if ($a.AddressFamily -ne 'InterNetwork') { continue }
                    $ip = $a.ToString()
                    if (-not (Test-Skippable $ip)) { $routes["$ip,255.255.255.255"] = $true }
                }
            } else { $fail++ }
        }
        if (($i / $batch) % 10 -eq 9 -or ($i + $batch) -ge $Domains.Count) {
            Write-Log ("Resolved {0}/{1} domains ({2} failed), {3} IPs" -f [math]::Min($i + $batch, $Domains.Count), $Domains.Count, $fail, $routes.Count)
        }
    }
    $routes
}

function Get-Routes {
    $routes = @{}
    if ($Mode -eq 'Lite') {
        $domains = @(Get-LiteDomains)
        Write-Log "Lite: $($domains.Count) domains"
        foreach ($k in (Resolve-Domains $domains).Keys) { $routes[$k] = $true }
    } else {
        foreach ($k in (Get-ThreatRoutes).Keys) { $routes[$k] = $true }
        Write-Log "Threat routes: $($routes.Count)"
        $domains = @(Get-FilterDomains)
        if ($MaxDomains -gt 0 -and $domains.Count -gt $MaxDomains) { $domains = $domains[0..($MaxDomains - 1)] }
        Write-Log "Full: resolving $($domains.Count) domains (this takes a while)"
        foreach ($k in (Resolve-Domains $domains).Keys) { $routes[$k] = $true }
    }
    $routes
}

# ---------------------------------------------------------------- actions

function Write-RegFile ($Routes) {
    $file = Join-Path $Root $(if ($Mode -eq 'Lite') { 'PiholeLite.reg' } else { 'PiHole.reg' })
    $sorted = $Routes.Keys | Sort-Object { ConvertTo-UInt32 ($_.Split(',')[0]) }
    $lines = [Collections.Generic.List[string]]::new()
    $lines.Add('Windows Registry Editor Version 5.00')
    $lines.Add('')
    $lines.Add("; PiHole for Windows - $Mode - generated $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') - $($Routes.Count) routes")
    $lines.Add('; Import with: regedit /s <file>   then reboot.   Undo with: Pihole.ps1 -Remove')
    $lines.Add('')
    $lines.Add("[$RegKey]")
    foreach ($r in $sorted) { $lines.Add("`"$r,0.0.0.0,1`"=`"`"") }
    [IO.File]::WriteAllLines($file, $lines, [Text.Encoding]::ASCII)
    Write-Log "Wrote $file ($($Routes.Count) routes)" 'OK'
}

function Add-Routes ($Routes) {
    if (-not (Test-Path $RegPath)) { New-Item -Path $RegPath -Force | Out-Null }
    $existing = @{}
    (Get-Item $RegPath).GetValueNames() | ForEach-Object { $existing[$_] = $true }
    $new = @($Routes.Keys | Where-Object { -not $existing.ContainsKey("$_,0.0.0.0,1") })
    Write-Log "$($new.Count) new routes ($($Routes.Count - $new.Count) already present)"
    $hklm = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\PersistentRoutes', $true)
    try { foreach ($r in $new) { $hklm.SetValue("$r,0.0.0.0,1", '', 'String') } } finally { $hklm.Close() }

    if ($new.Count -gt 0 -and $new.Count -le $LiveApplyLimit) {
        foreach ($r in $new) {
            $ip, $mask = $r.Split(',')
            & route.exe add $ip MASK $mask 0.0.0.0 METRIC 1 2>&1 | Out-Null
        }
        Write-Log "Routes active now and after reboot." 'OK'
    } elseif ($new.Count -gt 0) {
        Write-Log "Routes saved. Reboot to activate them (too many to apply live)." 'OK'
    }
}

function Remove-Routes {
    $removed = 0
    if (Test-Path $RegPath) {
        $hklm = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\PersistentRoutes', $true)
        try {
            foreach ($name in $hklm.GetValueNames()) {
                if ($name -match '^(\d+\.\d+\.\d+\.\d+),(\d+\.\d+\.\d+\.\d+),0\.0\.0\.0,1$') {
                    & route.exe delete $Matches[1] MASK $Matches[2] 0.0.0.0 2>&1 | Out-Null
                    $hklm.DeleteValue($name)
                    $removed++
                }
            }
        } finally { $hklm.Close() }
    }
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Write-Log "Removed $removed routes and the scheduled task." 'OK'
}

function Register-UpdateTask {
    $script = if ($PSCommandPath) { $PSCommandPath } else { Join-Path $Root 'Pihole.ps1' }
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$script`" -Mode $Mode"
    $trigger = New-ScheduledTaskTrigger -Daily -At '3:00AM'
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force | Out-Null
    Write-Log "Scheduled task '$TaskName' registered (daily 3 AM, $Mode)." 'OK'
}

# ---------------------------------------------------------------- main

if ($ExportDomains) {
    $domains = if ($Mode -eq 'Lite') { @(Get-LiteDomains) } else { @(Get-FilterDomains) }
    $file = Join-Path $Root "Domains-$Mode.txt"
    [IO.File]::WriteAllLines($file, [string[]]@($domains | Sort-Object -Unique), [Text.Encoding]::ASCII)
    Write-Log "Wrote $file ($($domains.Count) domains)" 'OK'
    exit 0
}
if (-not $GenerateReg -and -not (Test-Admin)) {
    Write-Host 'Run this script as Administrator (or use -GenerateReg).' -ForegroundColor Red
    exit 1
}

if ($Remove) { Remove-Routes; exit 0 }

Write-Log "=== PiHole ($Mode) ===" 'OK'
$routes = Get-Routes
if ($routes.Count -eq 0) { Write-Log 'Nothing to block (no network?).' 'ERROR'; exit 1 }

if ($GenerateReg) { Write-RegFile $routes; exit 0 }

Add-Routes $routes
if ($Schedule) { Register-UpdateTask }
Write-Log "=== Done: $($routes.Count) routes ===" 'OK'
