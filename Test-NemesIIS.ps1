<#
.SYNOPSIS
    Audit NemesIIS (CVE-2026-142748) en lecture seule : correctifs, exposition, attaques dans les
    journaux IIS et traces sur le système. Un lancement, deux verdicts par serveur (vulnérabilité
    et attaque), un rapport HTML.

.DESCRIPTION
    Pour chaque serveur (local, liste, ou tous les serveurs de l'AD via WinRM) :

      CORRECTIFS   Version réelle de System.Web.dll comparée à la version corrigée, KB de décembre 2026,
                   MAJ Windows du 10/12/2026 (IIS2Bleed CVE-2026-145705 + CVE-2026-105519), redémarrage en attente.
      EXPOSITION   IIS actif, ASP.NET, pools en code managé.
      ATTAQUE      Requêtes NemesIIS dans les journaux IIS, en heure locale : IP source, type
                   (reconnaissance, charge, sonde d'exécution de code, commande système) et résultat probable
                   d'après le statut HTTP, la présence du dossier visé et les compilations ASP.NET
                   (Temporary ASP.NET Files) aux heures des requêtes. Journaux W3SVC et HTTPERR.
      JOURNAUX     Jours sans journal IIS et dernière écriture avant chaque trou (date une sauvegarde restaurée).
      TRACES       Fichiers connus de la campagne, web shells et pages récentes, tâches planifiées, services,
                   comptes locaux (ou, sur un contrôleur de domaine : comptes et ordinateurs créés, groupes
                   privilégiés, délégations, GPO modifiées), modules IIS, exécutables récents, démarrage
                   automatique, abonnements WMI, exclusions Defender. Les éléments signés par un éditeur
                   valide ou situés dans un logiciel connu sont classés « Info ».

    Rien n'est modifié sur les serveurs, sauf « netsh http flush logbuffer » qui écrit sur disque les
    journaux IIS encore en mémoire.

    Exports (dossier NemesIIS-audit-AAAAMMJJ-HHMM, sur le Bureau par défaut) :
      00-Rapport.html            rapport complet, à ouvrir dans un navigateur
      00-Rapport.txt             le rapport affiché à l'écran
      01-Synthese.csv            une ligne par serveur
      02-Requetes-NemesIIS.csv   chaque requête d'attaque
      03-IP-sources.csv          les adresses d'origine
      04-Traces-systeme.csv      les éléments trouvés sur le système
      05-Journaux-IIS.csv        l'inventaire des journaux IIS

    Lancé sans paramètre (double-clic via Audit-NemesIIS.cmd, ou exe), le script affiche un menu.

.PARAMETER ComputerName
    Serveurs à analyser.
.PARAMETER Local
    Analyse la machine locale sans menu.
.PARAMETER AllServersFromAD
    Tous les serveurs Windows actifs de l'AD (module ActiveDirectory requis).
.PARAMETER Credential
    Compte pour la connexion WinRM.
.PARAMETER Quick
    Correctifs uniquement, sans recherche de traces.
.PARAMETER Since
    Début de la période analysée, au format AAAA-MM-JJ (défaut : 2026-12-08, sortie du correctif).
.PARAMETER RestoreDate
    Date de la sauvegarde si le serveur a été restauré (AAAA-MM-JJ HH:mm). Les jours sans journal qui suivent
    sont marqués « période non restaurée » : ils concernent le serveur d'origine, pas celui qui est audité.
    S'applique à tous les serveurs analysés : à utiliser avec un seul serveur.
.PARAMETER KnownPathPattern
    Facultatif. Expression régulière de chemins de logiciels non signés à classer « Info ». Sans ce paramètre,
    un logiciel non signé est classé « Info » si son exécutable (et les scripts qu'il lance) existait déjà
    avant le début de la période : ce qui a été créé ou modifié pendant l'attaque reste « À valider ».
.PARAMETER OutputPath
    Dossier où créer le dossier d'export (défaut : Bureau).

.EXAMPLE
    .\Test-NemesIIS.ps1
.EXAMPLE
    .\Test-NemesIIS.ps1 -Local
.EXAMPLE
    .\Test-NemesIIS.ps1 -ComputerName SRV-WEB01, SRV-WEB02
.EXAMPLE
    .\Test-NemesIIS.ps1 -AllServersFromAD -Quick
.EXAMPLE
    .\Test-NemesIIS.ps1 -ComputerName SRV-WEB01 -RestoreDate '2026-12-11 23:00'
#>
#Requires -Version 5.1
[CmdletBinding(DefaultParameterSetName = 'Menu')]
param(
    [Parameter(ParameterSetName = 'List', Mandatory = $true, Position = 0)]
    [string[]]$ComputerName,

    [Parameter(ParameterSetName = 'Local', Mandatory = $true)]
    [switch]$Local,

    [Parameter(ParameterSetName = 'AD', Mandatory = $true)]
    [switch]$AllServersFromAD,

    [Parameter(ParameterSetName = 'List')]
    [Parameter(ParameterSetName = 'AD')]
    [System.Management.Automation.PSCredential]$Credential,

    [switch]$Quick,
    [datetime]$Since = '2026-12-08',
    [string]$KnownPathPattern,
    [string]$RestoreDate,
    [string]$OutputPath = [Environment]::GetFolderPath('Desktop'),
    [int]$MaxHits = 5000,
    [int]$ThrottleLimit = 16
)

$ErrorActionPreference = 'Stop'
$stamp    = Get-Date -Format 'yyyyMMdd-HHmm'
$enc      = if ($PSVersionTable.PSVersion.Major -ge 6) { 'utf8BOM' } else { 'UTF8' }
$inv      = [Globalization.CultureInfo]::InvariantCulture
$fromMenu = $false
$script:ReportText = New-Object System.Text.StringBuilder

trap {
    Write-Host "Erreur : $($_.Exception.Message) (ligne $($_.InvocationInfo.ScriptLineNumber))" -ForegroundColor Red
    if ($fromMenu) { Read-Host 'Appuyez sur Entrée pour fermer' | Out-Null }
    break
}

function Out-Line {
    param([string]$Text = '', [string]$Color = 'Gray')
    Write-Host $Text -ForegroundColor $Color
    [void]$script:ReportText.AppendLine($Text)
}

#region ===================================================================== COLLECTE (exécutée sur chaque serveur)

$Collect = {
    param([datetime]$Since, [bool]$Hunt, [int]$MaxHits, [string]$KnownPathPattern)
    $ErrorActionPreference = 'SilentlyContinue'
    $inv = [Globalization.CultureInfo]::InvariantCulture

    function Get-FileVer([string]$Path) {
        if (-not (Test-Path -LiteralPath $Path)) { return '' }
        $vi = (Get-Item -LiteralPath $Path).VersionInfo
        return ('{0}.{1}.{2}.{3}' -f $vi.FileMajorPart, $vi.FileMinorPart, $vi.FileBuildPart, $vi.FilePrivatePart)
    }
    function Format-Date($d) { if ($d) { return ([datetime]$d).ToString('yyyy-MM-dd HH:mm') }; return '' }
    function Test-SuspectText([string]$t) {
        return ($t -match '\\Users\\Public\\|\\AppData\\Local\\Temp\\|-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}|FromBase64String|DownloadString|DownloadFile|Invoke-WebRequest|IEX\s*\(|bitsadmin|mshta\s|certutil.+-urlcache|regsvr32.+/i:http')
    }
    function Get-ExePath([string]$Cmd) {
        if (-not $Cmd) { return '' }
        $c = [Environment]::ExpandEnvironmentVariables($Cmd.Trim())
        if ($c.StartsWith('"')) { $e = $c.IndexOf('"', 1); if ($e -gt 1) { return $c.Substring(1, $e - 1) } }
        $mm = [regex]::Match($c, '^(.+?\.(exe|dll|com|bat|cmd|ps1|vbs))(\s|$)', 'IgnoreCase')
        if ($mm.Success) { return $mm.Groups[1].Value }
        return ($c -split '\s')[0]
    }
    function Get-Signer([string]$Path) {
        $r = [pscustomobject]@{ Valid = $false; Text = '' }
        if (-not $Path) { $r.Text = 'chemin vide'; return $r }
        if (-not (Test-Path -LiteralPath $Path)) {
            $alt = Join-Path "$env:windir\System32" $Path
            if (Test-Path -LiteralPath $alt) { $Path = $alt } else { $r.Text = 'fichier introuvable'; return $r }
        }
        $s = Get-AuthenticodeSignature -LiteralPath $Path
        $r.Valid = ($s.Status -eq 'Valid')
        if ($s.SignerCertificate -and $s.SignerCertificate.Subject -match 'CN=("?)([^",]+)') { $r.Text = 'signé : ' + $Matches[2] }
        else { $r.Text = 'non signé' }
        if ($s.SignerCertificate -and -not $r.Valid) { $r.Text += " (signature $($s.Status))" }
        return $r
    }
    $lolbins = 'powershell.exe', 'pwsh.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'rundll32.exe', 'regsvr32.exe', 'certutil.exe', 'bitsadmin.exe'

    # Fichier présent avant le début de la période (ni créé ni modifié pendant l'attaque)
    function Test-Old([string]$Path) {
        if (-not $Path) { return $false }
        $pp = [Environment]::ExpandEnvironmentVariables($Path.Trim().Trim('"'))
        if (-not [IO.Path]::IsPathRooted($pp)) { $pp = Join-Path "$env:windir\System32" $pp }
        if (-not (Test-Path -LiteralPath $pp -PathType Leaf)) { return $false }
        $fi = Get-Item -LiteralPath $pp
        return ($fi.LastWriteTime -lt $Since -and $fi.CreationTime -lt $Since)
    }
    # Commande ancienne : son programme et les scripts qu'elle lance existaient avant la période.
    # Pour powershell.exe, cmd.exe..., seuls les scripts comptent (Windows Update modifie ces programmes).
    function Test-OldCommand([string]$Cmd) {
        if (-not $Cmd -or (Test-SuspectText $Cmd)) { return $false }
        $exe = Get-ExePath $Cmd
        $name = ''
        try { $name = ([IO.Path]::GetFileName($exe)).ToLower() } catch { }
        $scripts = @([regex]::Matches([Environment]::ExpandEnvironmentVariables($Cmd), '[A-Za-z]:\\[^"\r\n|<>]+?\.(ps1|bat|cmd|vbs|js|wsf|py)\b', 'IgnoreCase') | ForEach-Object { $_.Value })
        if ($lolbins -contains $name) {
            if ($scripts.Count -eq 0) { return $false }
        }
        elseif (-not (Test-Old $exe)) { return $false }
        foreach ($sc in $scripts) { if (-not (Test-Old $sc)) { return $false } }
        return $true
    }

    # ---------------------------------------------------------------- Système et correctifs
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $rebootPending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
                     (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')

    $svc = Get-CimInstance Win32_Service -Filter "Name='W3SVC'"
    $iisPresent = [bool]$svc
    $iisEtat = ''; $iisDisabled = $false
    if ($svc) { $iisEtat = '{0} ({1})' -f $svc.State, $svc.StartMode; $iisDisabled = ($svc.StartMode -eq 'Disabled' -and $svc.State -ne 'Running') }

    $ndp  = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full'
    $sw64 = Get-FileVer "$env:windir\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll"
    $sw32 = Get-FileVer "$env:windir\Microsoft.NET\Framework\v4.0.30319\System.Web.dll"
    $sw20 = Get-FileVer "$env:windir\Microsoft.NET\Framework64\v2.0.50727\System.Web.dll"
    if (-not $sw20) { $sw20 = Get-FileVer "$env:windir\Microsoft.NET\Framework\v2.0.50727\System.Web.dll" }

    $kbList = 'KB5137282', 'KB5137284', 'KB5137287', 'KB5137289', 'KB5137290', 'KB5137295', 'KB5134786',
              'KB5143580', 'KB5143588', 'KB5143581', 'KB5143582', 'KB5143584'
    $hotfixes = @()
    foreach ($h in @(Get-HotFix -Id $kbList -ErrorAction SilentlyContinue)) {
        $dt = ''
        try { if ($h.InstalledOn) { $dt = $h.InstalledOn.ToString('yyyy-MM-dd') } } catch { }
        $hotfixes += [pscustomobject]@{ Id = [string]$h.HotFixID; Date = $dt }
    }
    $lastDate = ''
    $last = Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
    if ($last) { $lastDate = $last.InstalledOn.ToString('yyyy-MM-dd') }

    $hp = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
    $http2 = -not (($hp.EnableHttp2Tls -eq 0) -and ($hp.EnableHttp2Cleartext -eq 0))
    $cs = Get-CimInstance Win32_ComputerSystem
    $isDC = ($cs.DomainRole -ge 4)

    # ---------------------------------------------------------------- Configuration IIS
    $aspNet4 = $false; $aspNet2 = $false; $poolsV4 = 0; $poolsV2 = 0; $siteCount = 0
    $roots = @(); $logDir = "$env:SystemDrive\inetpub\logs\LogFiles"; $x = $null; $siteNames = @{}
    $ah = "$env:windir\System32\inetsrv\config\applicationHost.config"
    if (Test-Path -LiteralPath $ah) {
        try {
            $x = New-Object System.Xml.XmlDocument
            $x.Load($ah)
            $defRt = 'v4.0'
            $d = $x.SelectSingleNode('//applicationPools/applicationPoolDefaults')
            if ($d -and $d.HasAttribute('managedRuntimeVersion')) { $defRt = $d.GetAttribute('managedRuntimeVersion') }
            foreach ($p in @($x.SelectNodes('//applicationPools/add'))) {
                $rt = $defRt
                if ($p.HasAttribute('managedRuntimeVersion')) { $rt = $p.GetAttribute('managedRuntimeVersion') }
                if ($rt -like 'v4*') { $poolsV4++ } elseif ($rt -like 'v2*') { $poolsV2++ }
            }
            $aspNet4 = ($null -ne $x.SelectSingleNode("//handlers/add[contains(@name,'-4.0')]")) -or
                       ($null -ne $x.SelectSingleNode("//isapiFilters/filter[starts-with(@name,'ASP.Net_4')]"))
            $aspNet2 = ($null -ne $x.SelectSingleNode("//isapiFilters/filter[starts-with(@name,'ASP.Net_2')]")) -or
                       ($null -ne $x.SelectSingleNode("//handlers/add[@name='PageHandlerFactory-Integrated']"))
            foreach ($s in @($x.SelectNodes('//sites/site'))) {
                $siteCount++
                $siteNames['W3SVC' + $s.GetAttribute('id')] = $s.GetAttribute('name')
                foreach ($app in @($s.SelectNodes('application'))) {
                    $vd = $app.SelectSingleNode("virtualDirectory[@path='/']")
                    if ($vd) { $roots += [Environment]::ExpandEnvironmentVariables($vd.GetAttribute('physicalPath')) }
                }
            }
            $lf = $x.SelectSingleNode('//sites/siteDefaults/logFile')
            if ($lf -and $lf.GetAttribute('directory')) { $logDir = [Environment]::ExpandEnvironmentVariables($lf.GetAttribute('directory')) }
        }
        catch { $x = $null }
    }
    $roots = @($roots | Where-Object { $_ } | Sort-Object -Unique)

    $mk = 0; $legacy = 0; $pragmas = 0; $mkDates = @()
    foreach ($root in $roots) {
        try {
            $wc = Join-Path $root 'web.config'
            if (-not (Test-Path -LiteralPath $wc)) { $legacy++; continue }
            $t = [IO.File]::ReadAllText($wc)
            if ($t -match '<machineKey[^>]*validationKey\s*=\s*"[0-9A-Fa-f]{40,}') { $mkDates += (Get-Item -LiteralPath $wc).LastWriteTime.ToString('yyyy-MM-dd HH:mm') }
            $tf = $null
            if ($t -match '<httpRuntime[^>]*targetFramework\s*=\s*"(\d+(\.\d+)*)') {
                $v = $Matches[1]; if ($v -notmatch '\.') { $v += '.0' }
                try { $tf = [version]$v } catch { }
            }
            if ($t -match '<machineKey[^>]*validationKey\s*=\s*"[0-9A-Fa-f]{40,}') { $mk++ }
            if ($t -match 'urlLinePragmas\s*=\s*"true"') { $pragmas++ }
            $explicitTrue  = $t -match 'UseLegacyPathHandling(\s*=\s*true|"\s+value\s*=\s*"true")'
            $explicitFalse = $t -match 'UseLegacyPathHandling(\s*=\s*false|"\s+value\s*=\s*"false")'
            if ($explicitTrue) { $legacy++ }
            elseif (-not $explicitFalse -and (-not $tf -or $tf -lt [version]'4.6.2')) { $legacy++ }
        }
        catch { }
    }

    # ---------------------------------------------------------------- Remédiations déjà faites (Rotate-IisSecrets)
    $rotations = @()
    foreach ($rd in @(Get-ChildItem -Path "$env:SystemDrive\IR" -Directory -Filter 'iis-rotation-*' -ErrorAction SilentlyContinue)) {
        $af = Join-Path $rd.FullName 'actions.csv'
        if (-not (Test-Path -LiteralPath $af)) { continue }
        $acts = @(Import-Csv -LiteralPath $af -Delimiter ';')
        $when = ''
        if ($rd.Name -match '(\d{8}-\d{6})$') { try { $when = [datetime]::ParseExact($Matches[1], 'yyyyMMdd-HHmmss', $inv).ToString('yyyy-MM-dd HH:mm') } catch { } }
        $rotations += [pscustomobject]@{
            Date        = $when
            Dossier     = $rd.FullName
            MachineKeys = @($acts | Where-Object { $_.Type -eq 'machineKey' -and $_.Resultat -eq 'OK' }).Count
            Comptes     = (@($acts | Where-Object { $_.Type -ne 'machineKey' } | ForEach-Object { "$($_.Cible) : $($_.Resultat)" }) -join ' ; ')
        }
    }

    # Dossiers aspnet_webadmin réellement présents (cibles de l'exploit)
    $sxs = @{}
    foreach ($dir in @(Get-ChildItem -LiteralPath "$env:windir\WinSxS" -Directory -Filter '*aspnet_webadmin*' -ErrorAction SilentlyContinue)) { $sxs[$dir.Name.ToLower()] = $true }

    # ---------------------------------------------------------------- Recherche de traces
    $traces = New-Object System.Collections.ArrayList
    $hits = New-Object System.Collections.ArrayList
    $logState = @{ Total = 0; HasBytes = $false; HttpErr = 0 }
    $logFiles = @()
    $histDays = @{}
    $taCount = 0; $taOldest = ''; $taMinutes = @()

    function Add-Trace([string]$Cat, [string]$Elt, [string]$Detail, [string]$Date, [string]$Niveau) {
        [void]$traces.Add([pscustomobject]@{ Categorie = $Cat; Element = $Elt; Detail = $Detail; Date = $Date; Niveau = $Niveau })
    }

    # Parcours de fichiers rapide qui ne suit pas les jonctions (ex. ProgramData\Application Data)
    function Get-FilesFast([string]$Root, [int]$MaxDepth = 15) {
        $out = New-Object System.Collections.Generic.List[System.IO.FileInfo]
        if (-not $Root -or -not (Test-Path -LiteralPath $Root)) { return , $out }
        $stack = New-Object System.Collections.Stack
        $stack.Push(@((New-Object System.IO.DirectoryInfo $Root), 0))
        while ($stack.Count -gt 0) {
            $item = $stack.Pop()
            $di = $item[0]; $depth = [int]$item[1]
            try { foreach ($f in $di.GetFiles()) { $out.Add($f) } } catch { }
            if ($depth -ge $MaxDepth) { continue }
            try {
                foreach ($sd in $di.GetDirectories()) {
                    if ([int]($sd.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0) { $stack.Push(@($sd, ($depth + 1))) }
                }
            }
            catch { }
        }
        return , $out
    }

    # Lecture d'un journal IIS (W3SVC) ou HTTP.sys (HTTPERR), colonnes lues d'après la ligne #Fields
    $q1 = [string][char]0x201C; $q2 = [string][char]0x201D
    $patterns = @('NEMESIIS', 'aspnet_webadmin', 'WinSxS', 'Shared(\+|%20| )Sub(\+|%20| )New', 'WScript\.Shell',
                  '%E2%80%9[CD]', '%E2%80%A8', ('/:[' + $q1 + $q2 + ']'), 'o_[a-z0-9]{6}\.txt', '/\.\.\./', 'X-VulTriggered')
    function Read-AttackLog([string]$Path, [string]$Site, [string]$SiteName, [string]$Day) {
        $fieldLines = @(Select-String -LiteralPath $Path -Pattern '^#Fields:' -ErrorAction SilentlyContinue)
        if ($Site -ne 'HTTPERR') { foreach ($fd in $fieldLines) { if ($fd.Line -match '\bsc-bytes\b') { $logState.HasBytes = $true } } }
        foreach ($m in @(Select-String -LiteralPath $Path -Pattern $patterns -ErrorAction SilentlyContinue)) {
            if ($m.Line.StartsWith('#')) { continue }
            $logState.Total = $logState.Total + 1
            if ($Site -eq 'HTTPERR') { $logState.HttpErr = $logState.HttpErr + 1 }
            if ($hits.Count -ge $MaxHits) { continue }
            $fl = $null
            foreach ($fd in $fieldLines) { if ($fd.LineNumber -lt $m.LineNumber) { $fl = $fd } else { break } }
            $h = @{}
            if ($fl) {
                $fields = $fl.Line.Substring(9).Trim().Split(' ')
                $v = $m.Line.Split(' ')
                $k = [array]::IndexOf($fields, 'cs-uri-stem')
                if ($k -lt 0) { $k = [array]::IndexOf($fields, 'cs-uri') }
                if ($k -ge 0 -and $v.Count -ge $fields.Count) {
                    $after = $fields.Count - $k - 1
                    for ($i = 0; $i -lt $k; $i++) { $h[$fields[$i]] = $v[$i] }
                    for ($j = 0; $j -lt $after; $j++) { $h[$fields[$k + 1 + $j]] = $v[$v.Count - $after + $j] }
                    $h['uri'] = ($v[$k..($v.Count - $after - 1)] -join ' ')
                }
            }
            $when = ''; $dayHit = $Day
            if ($h['date'] -and $h['time']) {
                try {
                    $utc = [datetime]::ParseExact($h['date'] + ' ' + $h['time'], 'yyyy-MM-dd HH:mm:ss', $inv)
                    $loc = [datetime]::SpecifyKind($utc, [DateTimeKind]::Utc).ToLocalTime()
                    $when = $loc.ToString('yyyy-MM-dd HH:mm:ss'); $dayHit = $loc.ToString('yyyy-MM-dd')
                }
                catch { }
            }
            $line = $m.Line
            $type = 'Reconnaissance'
            if ($line -match '(?i)aspnet_webadmin|WinSxS|/\.\.\./') { $type = 'Charge NemesIIS' }
            if ($line -match '(?i)X-Marker|X-VulTriggered|X-NemesIIS|NEMESIIS-R|MachineName') { $type = 'Sonde (exécution de code)' }
            if ($line -match '(?i)WScript\.Shell|whoami|cmd(\+|%20| )|Process\.Start|powershell') { $type = 'Commande système' }
            $uri = [string]$h['uri']
            if (-not $uri) { $uri = $line }
            $cible = ''; $cibleExiste = $null
            $mc = [regex]::Match($uri, 'WinSxS/([^/\s?]+)', 'IgnoreCase')
            if ($mc.Success) { $cible = $mc.Groups[1].Value; $cibleExiste = $sxs.ContainsKey($cible.ToLower()) }
            if ($uri.Length -gt 400) { $uri = $uri.Substring(0, 400) + '...' }
            [void]$hits.Add([pscustomobject]@{
                Heure = $when; Jour = $dayHit; IP = [string]$h['c-ip']; XFF = [string]$h['X-Forwarded-For']
                Statut = [string]$h['sc-status']; Raison = [string]$h['s-reason']; Octets = [string]$h['sc-bytes']
                Type = $type; Site = $Site; NomSite = $SiteName; Fichier = (Split-Path $Path -Leaf); Uri = $uri
                Cible = $cible; CibleExiste = $cibleExiste
            })
        }
    }

    if ($Hunt) {
        # Un seul parcours de Temp, ProgramData et Public (fichiers connus + exécutables récents)
        $scanFiles = New-Object System.Collections.Generic.List[System.IO.FileInfo]
        foreach ($dir in @("$env:windir\Temp", $env:ProgramData, $env:PUBLIC)) { foreach ($f in (Get-FilesFast $dir)) { $scanFiles.Add($f) } }

        # Fichiers connus de la campagne
        if (Test-Path -LiteralPath "$env:ProgramData\netsvc") { Add-Trace 'Fichier connu' "$env:ProgramData\netsvc" 'Dossier du mineur déposé via NemesIIS' '' 'Suspect' }
        $bad = @('gp.exe', 'netsvc.exe', 'nm-helper.exe', 'm15.dll')
        foreach ($f in $scanFiles) {
            $nm = $f.Name.ToLower()
            if ($bad -contains $nm) { Add-Trace 'Fichier connu' $f.FullName 'Outil connu de la campagne (GodPotato, XMRig ou voleur de machineKey)' (Format-Date $f.LastWriteTime) 'Suspect' }
            elseif ($f.DirectoryName -eq "$env:windir\Temp" -and $nm -match '^o_[a-z0-9]{6}\.txt$') { Add-Trace 'Fichier connu' $f.FullName 'Sortie de commande écrite par l''exploit public' (Format-Date $f.LastWriteTime) 'Suspect' }
            elseif ($f.DirectoryName -eq "$env:windir\Temp" -and $nm -eq 'svchost.exe') { Add-Trace 'Fichier connu' $f.FullName 'Faux svchost dans Temp' (Format-Date $f.LastWriteTime) 'Suspect' }
        }

        # Pages web : modifiées pendant la période, ou contenant du code typique d'un web shell
        $shellRx = '(?is)Request\s*[\.\[].{0,3000}?(Process\.Start|ProcessStartInfo|WScript\.Shell|cmd\.exe|powershell|Assembly\.Load)|(Process\.Start|ProcessStartInfo|WScript\.Shell|cmd\.exe|powershell|Assembly\.Load).{0,3000}?Request\s*[\.\[]'
        $shellRe = New-Object System.Text.RegularExpressions.Regex($shellRx, [System.Text.RegularExpressions.RegexOptions]::Compiled)
        $seenPages = @{}; $n = 0
        foreach ($root in $roots) {
            foreach ($f in (Get-FilesFast $root 12)) {
                if ($f.Extension -notmatch '^\.(aspx|ashx|asmx|asp|asax|cshtml|soap)$') { continue }
                if ($seenPages.ContainsKey($f.FullName)) { continue }
                $seenPages[$f.FullName] = $true
                $n++
                if ($n -gt 5000) { break }
                $recent = ($f.LastWriteTime -ge $Since) -or ($f.CreationTime -ge $Since)
                $shell = $false
                if ($f.Length -lt 1MB) { try { $shell = $shellRe.IsMatch([IO.File]::ReadAllText($f.FullName)) } catch { } }
                if ($shell) {
                    $niveau = 'À valider'; if ($recent) { $niveau = 'Suspect' }
                    $txt = 'Code typique d''un web shell (lit la requête et exécute du code)'
                    if ($recent) { $txt += ', modifiée pendant la période' }
                    Add-Trace 'Page web' $f.FullName $txt (Format-Date $f.LastWriteTime) $niveau
                }
                elseif ($recent) { Add-Trace 'Page web récente' $f.FullName 'Page créée ou modifiée pendant la période : vérifier qu''elle vient d''une mise à jour' (Format-Date $f.LastWriteTime) 'À valider' }
            }
        }

        # Tâches planifiées créées ou modifiées
        $taskRoot = "$env:windir\System32\Tasks"
        foreach ($f in @(Get-ChildItem -LiteralPath $taskRoot -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $Since })) {
            $rel = $f.FullName.Substring($taskRoot.Length)
            $cmd = ''; $user = ''
            try {
                $tx = New-Object System.Xml.XmlDocument
                $tx.Load($f.FullName)
                $parts = @()
                foreach ($ex in @($tx.SelectNodes("//*[local-name()='Exec']"))) {
                    $c = $ex.SelectSingleNode("*[local-name()='Command']")
                    $a = $ex.SelectSingleNode("*[local-name()='Arguments']")
                    $one = ''
                    if ($c) { $one = $c.InnerText }
                    if ($a) { $one = $one + ' ' + $a.InnerText }
                    $parts += $one.Trim()
                }
                $cmd = $parts -join ' ; '
                $u = $tx.SelectSingleNode("//*[local-name()='Principal']/*[local-name()='UserId']")
                if ($u) { $user = $u.InnerText }
            }
            catch { }
            $exe = Get-ExePath $cmd
            $sig = Get-Signer $exe
            $isLol = $false
            try { $isLol = $lolbins -contains ([IO.Path]::GetFileName($exe)).ToLower() } catch { }
            $niveau = 'À valider'
            if (Test-SuspectText $cmd) { $niveau = 'Suspect' }
            elseif ($rel -like '\Microsoft\*' -and (-not $cmd -or $cmd -match '^"?(%windir%|%systemroot%|C:\\Windows)\\')) { $niveau = 'Info' }
            elseif ($rel -like '\User_Feed_Synchronization*') { $niveau = 'Info' }
            elseif ($sig.Valid -and -not $isLol) { $niveau = 'Info' }
            elseif ($cmd -match $KnownPathPattern) { $niveau = 'Info' }
            elseif ($f.LastWriteTime -lt $Since -and (Test-OldCommand $cmd)) { $niveau = 'Info' }
            Add-Trace 'Tâche planifiée' $rel "Commande : $cmd | Compte : $user | $($sig.Text)" (Format-Date $f.LastWriteTime) $niveau
        }

        # Services hors dossiers Windows
        foreach ($s in @(Get-CimInstance Win32_Service)) {
            $pn = [string]$s.PathName
            if (-not $pn) { continue }
            if ($pn -match '^"?[A-Za-z]:\\Windows\\' -and -not (Test-SuspectText $pn)) { continue }
            $exe = Get-ExePath $pn
            $sig = Get-Signer $exe
            $niveau = 'À valider'
            if ((Test-SuspectText $pn) -or ($pn -match '\\Windows\\Temp\\|\\ProgramData\\[^\\]+\.exe')) { $niveau = 'Suspect' }
            elseif ($sig.Valid) { $niveau = 'Info' }
            elseif ($pn -match $KnownPathPattern -or (Test-OldCommand $pn)) { $niveau = 'Info' }
            Add-Trace 'Service' $s.Name "$pn | Compte : $($s.StartName) | État : $($s.State) | $($sig.Text)" '' $niveau
        }

        # Comptes : sur un contrôleur de domaine, contrôles AD ; sinon comptes locaux
        if ($isDC) {
            if (Get-Module -ListAvailable ActiveDirectory) {
                try {
                    Import-Module ActiveDirectory -ErrorAction Stop
                    foreach ($u in @(Get-ADUser -Filter { whenCreated -ge $Since } -Properties whenCreated, Enabled, MemberOf, Description)) {
                        $grp = (@($u.MemberOf | ForEach-Object { ($_ -split ',')[0] -replace '^CN=' }) -join ', ')
                        Add-Trace 'Compte AD créé' $u.SamAccountName "Activé : $($u.Enabled) | Groupes : $grp | $($u.Description)" (Format-Date $u.whenCreated) 'À valider'
                    }
                    foreach ($c in @(Get-ADComputer -Filter { whenCreated -ge $Since } -Properties whenCreated, OperatingSystem, 'mS-DS-CreatorSID')) {
                        $by = ''
                        $sid = $c.'mS-DS-CreatorSID'
                        if ($sid) {
                            try {
                                if ($sid -is [byte[]]) { $sid = New-Object System.Security.Principal.SecurityIdentifier($sid, 0) }
                                $by = $sid.Translate([System.Security.Principal.NTAccount]).Value
                            }
                            catch { $by = [string]$sid }
                        }
                        $det = "OS : $($c.OperatingSystem)"
                        if ($by) { $det += " | créé par $by (quota de jonction au domaine)" }
                        Add-Trace 'Ordinateur AD créé' $c.Name $det (Format-Date $c.whenCreated) 'À valider'
                    }
                    $dom = Get-ADDomain
                    $ds = $dom.DomainSID.Value
                    foreach ($id in @("$ds-512", "$ds-519", "$ds-518", 'S-1-5-32-544', 'S-1-5-32-548', 'S-1-5-32-549', 'S-1-5-32-551')) {
                        $g = $null
                        try { $g = Get-ADGroup -Identity $id -Properties whenChanged, member } catch { }
                        if (-not $g) { continue }
                        $members = @($g.member | ForEach-Object { ($_ -split ',')[0] -replace '^CN=' })
                        $niveau = 'Info'
                        if ($g.whenChanged -ge $Since) { $niveau = 'À valider' }
                        Add-Trace 'Groupe privilégié' $g.Name "Dernière modification : $(Format-Date $g.whenChanged) | Membres : $($members -join ', ')" (Format-Date $g.whenChanged) $niveau
                    }
                    foreach ($c in @(Get-ADComputer -LDAPFilter '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)')) {
                        Add-Trace 'Délégation AD' $c.Name 'Délégation contrainte basée sur les ressources configurée : technique de prise de contrôle connue, vérifier qu''elle est voulue' '' 'À valider'
                    }
                    if (Get-Module -ListAvailable GroupPolicy) {
                        Import-Module GroupPolicy -ErrorAction SilentlyContinue
                        foreach ($gp in @(Get-GPO -All | Where-Object { $_.ModificationTime -ge $Since })) {
                            Add-Trace 'GPO modifiée' $gp.DisplayName 'Stratégie modifiée pendant la période : les attaquants s''en servent pour déployer un rançongiciel' (Format-Date $gp.ModificationTime) 'À valider'
                        }
                    }
                }
                catch { Add-Trace 'Contrôle AD' 'ActiveDirectory' "Contrôles AD impossibles : $($_.Exception.Message)" '' 'Info' }
            }
        }
        else {
            $adminNames = @{}
            try {
                foreach ($am in @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop)) {
                    $adminNames[[string]$am.Name] = $true
                    Add-Trace 'Administrateur local' ([string]$am.Name) ([string]$am.ObjectClass) '' 'Info'
                }
            }
            catch { }
            if ($adminNames.Count -eq 0) {
                # Repli si Get-LocalGroupMember échoue (SID orphelin dans le groupe)
                try {
                    $gName = (Get-CimInstance Win32_Group -Filter "LocalAccount=True AND SID='S-1-5-32-544'").Name
                    $grp = [ADSI]"WinNT://$env:COMPUTERNAME/$gName,group"
                    foreach ($mbr in @($grp.Invoke('Members'))) {
                        $ap = [string]$mbr.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $mbr, $null)
                        $parts = ($ap -replace '^WinNT://', '') -split '/'
                        $nm = if ($parts.Count -ge 2) { $parts[-2] + '\' + $parts[-1] } else { $parts[-1] }
                        $adminNames[$nm] = $true
                        Add-Trace 'Administrateur local' $nm '' '' 'Info'
                    }
                }
                catch { }
            }
            if (Get-Command Get-LocalUser -ErrorAction SilentlyContinue) {
                foreach ($u in @(Get-LocalUser)) {
                    if (-not $u.Enabled) { continue }
                    $rid = ($u.SID.Value -split '-')[-1]
                    $isAdm = $adminNames.ContainsKey("$env:COMPUTERNAME\$($u.Name)")
                    $recent = $u.PasswordLastSet -and $u.PasswordLastSet -ge $Since
                    $niveau = 'Info'
                    if ($rid -ne '500' -and $recent -and $isAdm) { $niveau = 'Suspect' }
                    elseif ($rid -ne '500' -and $recent) { $niveau = 'À valider' }
                    Add-Trace 'Compte local actif' $u.Name "Administrateur : $(if ($isAdm) { 'oui' } else { 'non' }) | Dernière connexion : $(Format-Date $u.LastLogon) | Mot de passe défini le : $(Format-Date $u.PasswordLastSet)" '' $niveau
                }
            }
        }

        # Modules IIS globaux hors dossiers standards
        if ($x) {
            foreach ($gm in @($x.SelectNodes('//globalModules/add'))) {
                $img = [Environment]::ExpandEnvironmentVariables($gm.GetAttribute('image'))
                if ($img -match '\\inetsrv\\|\\Microsoft\.NET\\') { continue }
                $sig = Get-Signer $img
                $niveau = 'À valider'
                if ($sig.Valid -or $img -match $KnownPathPattern -or (Test-Old $img)) { $niveau = 'Info' }
                Add-Trace 'Module IIS global' $gm.GetAttribute('name') "$img | $($sig.Text)" '' $niveau
            }
        }

        # Exécutables et scripts récents.
        # Dossier créé pendant la période, Temp, Public ou racine de ProgramData : un fichier par ligne.
        # Dossier de logiciel déjà présent (mise à jour probable) : une seule ligne par logiciel.
        $n = 0
        $groups = [ordered]@{}
        foreach ($f in $scanFiles) {
            if ($f.LastWriteTime -lt $Since -or $f.Extension -notmatch '^\.(exe|dll|ps1|bat|cmd|vbs|js|hta|aspx)$') { continue }
            if ($f.FullName -match '\\ProgramData\\(Microsoft|Package Cache)\\') { continue }
            $sigTxt = ''; $valid = $false; $signer = ''
            if ($f.Extension -match '^\.(exe|dll)$') { $sig = Get-Signer $f.FullName; $sigTxt = ' | ' + $sig.Text; $valid = $sig.Valid; $signer = $sig.Text }
            $top = ''
            if ($f.FullName.StartsWith($env:ProgramData + '\', [StringComparison]::OrdinalIgnoreCase)) {
                $rest = $f.FullName.Substring($env:ProgramData.Length + 1)
                if ($rest.Contains('\')) { $top = Join-Path $env:ProgramData ($rest.Split('\')[0]) }
            }
            $topNew = $true
            if ($top) { try { $topNew = (Get-Item -LiteralPath $top -Force).CreationTime -ge $Since } catch { } }
            if ($f.FullName -match '\\Users\\Public\\' -or -not $top -or $topNew -or $f.FullName -match $KnownPathPattern) {
                $n++
                if ($n -gt 150) { continue }
                $niveau = 'À valider'
                if ($f.FullName -match '\\Users\\Public\\') { $niveau = 'Suspect' }
                elseif ($valid -or $f.FullName -match $KnownPathPattern) { $niveau = 'Info' }
                $where = ''
                if ($top -and $topNew) { $where = ' | dossier créé pendant la période' }
                Add-Trace 'Exécutable ou script récent' $f.FullName "$([math]::Round($f.Length / 1KB)) Ko$sigTxt$where" (Format-Date $f.LastWriteTime) $niveau
                continue
            }
            if (-not $groups.Contains($top)) { $groups[$top] = @{ Total = 0; Unsigned = 0; Signers = @{}; Newest = $f.LastWriteTime; Samples = @() } }
            $g = $groups[$top]
            $g.Total++
            if ($valid) { $g.Signers[($signer -replace '^signé : ', '')] = $true } else { $g.Unsigned++; if ($g.Samples.Count -lt 4) { $g.Samples += $f.Name } }
            if ($f.LastWriteTime -gt $g.Newest) { $g.Newest = $f.LastWriteTime }
        }
        foreach ($top in $groups.Keys) {
            $g = $groups[$top]
            $det = "$($g.Total) fichier(s) modifié(s) pendant la période dans un dossier de logiciel déjà présent (mise à jour ?)"
            if ($g.Signers.Count) { $det += " | signés : $(@($g.Signers.Keys) -join ', ')" }
            if ($g.Unsigned) { $det += " | $($g.Unsigned) non signé(s), par exemple : $($g.Samples -join ', ')" }
            $niveau = if ($g.Unsigned) { 'À valider' } else { 'Info' }
            Add-Trace 'Logiciel mis à jour' $top $det (Format-Date $g.Newest) $niveau
        }

        # Démarrage automatique
        foreach ($k in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
                         'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce')) {
            $p = Get-ItemProperty -LiteralPath $k
            if (-not $p) { continue }
            foreach ($prop in @($p.PSObject.Properties)) {
                if ($prop.Name -like 'PS*') { continue }
                $val = [string]$prop.Value
                $sig = Get-Signer (Get-ExePath $val)
                $niveau = 'Info'
                if ((Test-SuspectText $val) -or ($val -match '\\Windows\\Temp\\|\\ProgramData\\[^\\]+\.(exe|ps1|bat|vbs)')) { $niveau = 'Suspect' }
                elseif (-not $sig.Valid -and $val -notmatch $KnownPathPattern -and -not (Test-OldCommand $val)) { $niveau = 'À valider' }
                Add-Trace 'Démarrage automatique' $prop.Name "$val | $($sig.Text)" '' $niveau
            }
        }

        # Abonnements WMI (persistance classique)
        foreach ($c in @(Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer -ErrorAction SilentlyContinue)) {
            $cls = $c.CimClass.CimClassName
            if ($cls -eq 'CommandLineEventConsumer') { Add-Trace 'Abonnement WMI' ([string]$c.Name) "Commande : $($c.CommandLineTemplate)" '' 'Suspect' }
            elseif ($cls -eq 'ActiveScriptEventConsumer') { Add-Trace 'Abonnement WMI' ([string]$c.Name) "Script $($c.ScriptingEngine)" '' 'Suspect' }
        }

        # Exclusions Defender
        if (Get-Command Get-MpPreference -ErrorAction SilentlyContinue) {
            try {
                $mp = Get-MpPreference
                foreach ($e in @(@($mp.ExclusionPath) + @($mp.ExclusionProcess) | Where-Object { $_ -and $_ -notmatch '^N/A' })) {
                    Add-Trace 'Exclusion Defender' ([string]$e) 'Exclusion de l''antivirus Microsoft : vérifier qu''elle a été ajoutée volontairement' '' 'À valider'
                }
            }
            catch { }
        }

        # Journaux IIS (W3SVC). Les jours avec journal des 8 semaines précédentes servent de référence :
        # IIS ne crée le fichier du jour qu'à la première requête, un serveur sans trafic le week-end n'en a pas.
        if ($iisPresent -and (Test-Path -LiteralPath $logDir)) {
            & netsh.exe http flush logbuffer | Out-Null
            $histFrom = $Since.Date.AddDays(-56)
            foreach ($lf in @(Get-ChildItem -LiteralPath $logDir -Recurse -Filter *.log -File -ErrorAction SilentlyContinue)) {
                $dayDt = $null
                if ($lf.BaseName -match '(\d{6})$') { try { $dayDt = [datetime]::ParseExact($Matches[1], 'yyMMdd', $inv) } catch { } }
                if ($dayDt -and $dayDt -ge $histFrom -and $dayDt -lt $Since.Date) { $histDays[$dayDt.ToString('yyyy-MM-dd')] = $true }
                if ($lf.LastWriteTime -lt $Since.AddDays(-1)) { continue }
                $day = if ($dayDt) { $dayDt.ToString('yyyy-MM-dd') } else { '' }
                $siteName = [string]$siteNames[$lf.Directory.Name]
                $logFiles += [pscustomobject]@{ Site = $lf.Directory.Name; NomSite = $siteName; Fichier = $lf.Name; Jour = $day; TailleKo = [math]::Round($lf.Length / 1KB); Modifie = (Format-Date $lf.LastWriteTime) }
                Read-AttackLog $lf.FullName $lf.Directory.Name $siteName $day
            }
        }
        # Requêtes rejetées par HTTP.sys avant IIS (nom d'hôte inconnu, requête mal formée...)
        $heDir = "$env:windir\System32\LogFiles\HTTPERR"
        if ($iisPresent -and (Test-Path -LiteralPath $heDir)) {
            foreach ($lf in @(Get-ChildItem -LiteralPath $heDir -Filter *.log -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $Since.AddDays(-1) })) {
                Read-AttackLog $lf.FullName 'HTTPERR' 'HTTP.sys (rejets)' ''
            }
        }

        # Fichiers compilés par ASP.NET : une exploitation réussie compile la page piégée.
        # Date de référence = la plus récente des dates « plus ancien fichier » de chaque application,
        # pour ne pas conclure à tort si le dossier d'une application a été vidé (mise à jour .NET, purge).
        if ($iisPresent) {
            $mins = @{}; $oldest = $null
            foreach ($ta in @(Get-Item -Path "$env:windir\Microsoft.NET\Framework*\v*\Temporary ASP.NET Files" -ErrorAction SilentlyContinue | Where-Object { $_.PSIsContainer })) {
                foreach ($app in @(Get-ChildItem -LiteralPath $ta.FullName -Directory -ErrorAction SilentlyContinue)) {
                    $appOldest = $null
                    foreach ($f in (Get-FilesFast $app.FullName 20)) {
                        $taCount++
                        if (-not $appOldest -or $f.CreationTime -lt $appOldest) { $appOldest = $f.CreationTime }
                        if ($f.CreationTime -ge $Since) {
                            $key = $f.CreationTime.ToString('yyyy-MM-dd HH:mm')
                            if ($mins.ContainsKey($key)) { $mins[$key] = $mins[$key] + 1 } else { $mins[$key] = 1 }
                        }
                    }
                    if ($appOldest -and (-not $oldest -or $appOldest -gt $oldest)) { $oldest = $appOldest }
                }
            }
            if ($oldest) { $taOldest = $oldest.ToString('yyyy-MM-dd HH:mm') }
            $taMinutes = @($mins.Keys | ForEach-Object { [pscustomobject]@{ Minute = $_; Fichiers = $mins[$_] } })
        }
    }

    [pscustomobject]@{
        Produit = [string]$cv.ProductName; Build = [int]$cv.CurrentBuild; UBR = [int]$cv.UBR; RebootPending = [bool]$rebootPending; IsDC = [bool]$isDC
        IisPresent = $iisPresent; IisEtat = $iisEtat; IisDesactive = [bool]$iisDisabled
        NetRelease = [int]$ndp.Release; SystemWeb64 = $sw64; SystemWeb32 = $sw32; SystemWeb20 = $sw20
        Hotfixes = @($hotfixes); DerniereMaj = $lastDate; Http2 = [bool]$http2
        AspNet4 = [bool]$aspNet4; AspNet2 = [bool]$aspNet2; PoolsV4 = $poolsV4; PoolsV2 = $poolsV2; Sites = $siteCount
        MachineKeyExplicite = $mk; MachineKeyDates = @($mkDates); LegacyPath = $legacy; UrlLinePragmas = $pragmas
        Rotations = @($rotations); SxsCount = $sxs.Count
        Hunt = $Hunt; LogDir = $logDir; Hits = @($hits); HitsTotal = $logState.Total; HttpErrHits = $logState.HttpErr; LogHasBytes = [bool]$logState.HasBytes
        LogFiles = @($logFiles); LogHistoryDays = @($histDays.Keys); Traces = @($traces)
        TempAspCount = $taCount; TempAspOldest = $taOldest; TempAspMinutes = @($taMinutes)
    }
}

#endregion
#region ===================================================================== RÉFÉRENTIEL ET OUTILS

$netKbAll      = @('KB5137282', 'KB5137284', 'KB5137287', 'KB5137289', 'KB5137290', 'KB5137295', 'KB5134786')
$netKbExpected = @{
    14393 = 'KB5137295 (.NET 4.8) ou KB5134786 (.NET 3.5 / 4.6.2-4.7.2)'
    17763 = 'KB5137289 (.NET 4.8) ou KB5137290 (.NET 4.7.2)'
    20348 = 'KB5137284 (.NET 4.8.1) ou KB5137287 (.NET 4.8)'
    26100 = 'KB5137282'
}
$winKb  = @{ 14393 = @('KB5143581'); 17763 = @('KB5143582'); 20348 = @('KB5143584'); 26100 = @('KB5143580', 'KB5143588') }
$winUbr = @{ 20348 = 6019; 26100 = 34034 }

function ConvertTo-Version([string]$s) { if ($s) { try { return [version]$s } catch { } }; return $null }
function Get-SystemWebTarget($v) {
    if (-not $v) { return $null }
    if ($v.Major -eq 4 -and $v.Minor -eq 8 -and $v.Build -ge 9000) { return [version]'4.8.9366.0' }
    if ($v.Major -eq 4 -and $v.Minor -eq 8) { return [version]'4.8.4813.0' }
    return [version]'4.7.4152.0'
}
function Get-Net35Target([int]$Build) {
    if ($Build -le 14393) { return [version]'2.0.50727.8990' }
    if ($Build -le 17763) { return [version]'2.0.50727.9077' }
    return [version]'2.0.50727.9192'
}
function Test-PrivateIp([string]$ip) { return ($ip -match '^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|::1$|fe80:|f[cd][0-9a-f]{2}:)') }
function ConvertFrom-Iso([string]$s) {
    if (-not $s) { return $null }
    foreach ($f in @('yyyy-MM-dd HH:mm:ss', 'yyyy-MM-dd HH:mm', 'yyyy-MM-dd')) { try { return [datetime]::ParseExact($s, $f, $inv) } catch { } }
    return $null
}
function Format-Fr([string]$s, [string]$Fmt = 'dd/MM/yyyy HH:mm') { $d = ConvertFrom-Iso $s; if ($d) { return $d.ToString($Fmt) }; return $s }
function Get-HitResult([string]$Status, $CibleExiste, $Compile, [string]$Site) {
    if ($Site -eq 'HTTPERR') { return 'rejetée par HTTP.sys, non exécutée' }
    if ($Compile -eq $true) { return 'compilation observée : à analyser' }
    if ($Status -match '^3\d\d$') { return 'redirigée, non exécutée' }
    if ($Status -match '^4\d\d$') {
        if ($CibleExiste -eq $false) { return 'échec certain (cible absente)' }
        if ($Compile -eq $false) { return 'échec probable (aucune compilation)' }
        if ($CibleExiste -eq $true) { return 'à vérifier (cible présente)' }
        return 'rejetée, non exécutée'
    }
    if ($Status -match '^[25]\d\d$') {
        if ($Compile -eq $false) { return 'à vérifier (2xx/5xx sans compilation)' }
        return 'succès possible'
    }
    if ($Compile -eq $false) { return 'échec probable (aucune compilation)' }
    return 'statut inconnu'
}
function Test-Success([string]$r) { return ($r -eq 'succès possible' -or $r -like 'compilation*') }
function Test-Uncertain([string]$r) { return ($r -eq 'statut inconnu' -or $r -like 'à vérifier*') }
function Test-Failed([string]$r) { return ($r -like 'échec*' -or $r -like 'redirigée*' -or $r -like 'rejetée*') }
function Get-Ranges($Days) {
    $out = @(); $start = $null; $prev = $null
    foreach ($d in @($Days | Sort-Object)) {
        if ($null -eq $start) { $start = $d; $prev = $d; continue }
        if (($d - $prev).TotalDays -eq 1) { $prev = $d; continue }
        $out += [pscustomobject]@{ Start = $start; End = $prev }
        $start = $d; $prev = $d
    }
    if ($null -ne $start) { $out += [pscustomobject]@{ Start = $start; End = $prev } }
    return $out
}
function Format-Range($r) { if ($r.Start -eq $r.End) { return $r.Start.ToString('dd/MM') }; return $r.Start.ToString('dd/MM') + ' au ' + $r.End.ToString('dd/MM') }
function HE([string]$s) { return [System.Net.WebUtility]::HtmlEncode($s) }
function Get-FrHolidays([int]$Year) {
    # Jours fériés en France : dates fixes + lundi de Pâques, Ascension, lundi de Pentecôte
    $ga = $Year % 19; $gb = [math]::Floor($Year / 100); $gc = $Year % 100
    $gd = [math]::Floor($gb / 4); $ge = $gb % 4; $gf = [math]::Floor(($gb + 8) / 25); $gg = [math]::Floor(($gb - $gf + 1) / 3)
    $gh = (19 * $ga + $gb - $gd - $gg + 15) % 30; $gi = [math]::Floor($gc / 4); $gk = $gc % 4
    $gl = (32 + 2 * $ge + 2 * $gi - $gh - $gk) % 7; $gm = [math]::Floor(($ga + 11 * $gh + 22 * $gl) / 451)
    $eMonth = [int][math]::Floor(($gh + $gl - 7 * $gm + 114) / 31); $eDay = [int]((($gh + $gl - 7 * $gm + 114) % 31) + 1)
    $easter = New-Object DateTime($Year, $eMonth, $eDay)
    $list = @($easter.AddDays(1), $easter.AddDays(39), $easter.AddDays(50))
    foreach ($md in @('01-01', '05-01', '05-08', '07-14', '08-15', '11-01', '11-11', '12-25')) { $list += [datetime]::ParseExact("$Year-$md", 'yyyy-MM-dd', $inv) }
    return $list
}

#endregion
#region ===================================================================== MENU ET CIBLES

$mode = $PSCmdlet.ParameterSetName
if ($mode -eq 'Menu') {
    $fromMenu = $true
    try { $host.UI.RawUI.WindowTitle = 'Audit NemesIIS (CVE-2026-142748)' } catch { }
    Write-Host ''
    Write-Host '  ==================================================' -ForegroundColor Cyan
    Write-Host '    Audit NemesIIS (CVE-2026-142748) - lecture seule' -ForegroundColor Cyan
    Write-Host '  ==================================================' -ForegroundColor Cyan
    Write-Host "    1. Ce serveur ($env:COMPUTERNAME)"
    Write-Host '    2. Une liste de serveurs'
    Write-Host "    3. Tous les serveurs Windows de l'AD"
    Write-Host '    Q. Quitter'
    Write-Host ''
    do { $choice = ([string](Read-Host '  Votre choix')).Trim().ToUpper() } until (@('1', '2', '3', 'Q') -contains $choice)
    if ($choice -eq 'Q') { return }
    switch ($choice) {
        '1' { $mode = 'Local' }
        '2' {
            $mode = 'List'
            $in = ([string](Read-Host "  Noms des serveurs (séparés par des virgules ou des espaces), ou chemin d'un fichier .txt")).Trim().Trim('"')
            if ($in -and (Test-Path -LiteralPath $in -PathType Leaf)) {
                $ComputerName = @(Get-Content -LiteralPath $in | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -notmatch '^#' })
            }
            else { $ComputerName = @($in -split '[,;\s]+' | Where-Object { $_ }) }
            if ($ComputerName.Count -eq 0) { Write-Host '  Aucun serveur saisi.' -ForegroundColor Yellow; Read-Host '  Appuyez sur Entrée pour fermer' | Out-Null; return }
        }
        '3' { $mode = 'AD' }
    }
    if ((Read-Host '  Analyse complète avec recherche de traces ? Recommandé, plus long. (O/n)') -match '^(n|non|no)$') { $Quick = [switch]$true }
    if (-not $Quick) {
        $dIn = Read-Host "  Analyser depuis quelle date ? AAAA-MM-JJ, Entrée = $($Since.ToString('yyyy-MM-dd'))"
        if ($dIn) {
            try { $Since = [datetime]::ParseExact($dIn.Trim(), 'yyyy-MM-dd', $inv) }
            catch { Write-Host '  Date invalide : valeur par défaut conservée.' -ForegroundColor Yellow }
        }
        $single = ($mode -eq 'Local') -or ($mode -eq 'List' -and $ComputerName.Count -eq 1)
        do {
            $rIn = ''
            if ($single) { $rIn = ([string](Read-Host '  Serveur restauré depuis une sauvegarde ? Date de la sauvegarde AAAA-MM-JJ HH:mm, Entrée = non')).Trim() }
            $okR = $true
            if ($rIn) {
                $okR = $false
                foreach ($fmt in @('yyyy-MM-dd HH:mm', 'yyyy-MM-dd')) { try { [void][datetime]::ParseExact($rIn, $fmt, $inv); $okR = $true } catch { } }
                if ($okR) { $RestoreDate = $rIn } else { Write-Host '  Format attendu : 2026-12-11 23:00' -ForegroundColor Yellow }
            }
        } until ($okR)
    }
    if ($mode -ne 'Local' -and ((Read-Host '  Se connecter avec un autre compte que la session actuelle ? (o/N)') -match '^(o|oui|y|yes)$')) {
        $Credential = Get-Credential -Message 'Compte administrateur des serveurs'
    }
}

if ($mode -eq 'Local') {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) { throw 'Analyse locale : relancez en administrateur (clic droit > Exécuter en tant qu''administrateur).' }
}

switch ($mode) {
    'AD' {
        Import-Module ActiveDirectory
        $targets = @(Get-ADComputer -Filter "OperatingSystem -like '*Server*' -and Enabled -eq 'True'" -Properties OperatingSystem |
                     Sort-Object Name | Select-Object -ExpandProperty Name)
    }
    'List'  { $targets = @($ComputerName) }
    default { $targets = @() }
}

#endregion
#region ===================================================================== COLLECTE

$hunt = -not $Quick

# Logiciels connus non signés : facultatif, sinon reconnus par leur ancienneté
if (-not $KnownPathPattern) { $KnownPathPattern = '(?!)' }
$collectArgs = @($Since, [bool]$hunt, $MaxHits, $KnownPathPattern)
$raw = @(); $failures = @{}
$t0 = Get-Date
Write-Host ''
if ($targets.Count -eq 0) {
    Write-Host "Analyse de $env:COMPUTERNAME en cours$(if ($hunt) { ' (recherche de traces : quelques minutes)' })..." -ForegroundColor Cyan
    $o = & $Collect @collectArgs
    $o | Add-Member -NotePropertyName PSComputerName -NotePropertyValue $env:COMPUTERNAME -Force
    $raw = @($o)
}
else {
    Write-Host "Analyse de $($targets.Count) serveur(s) via WinRM$(if ($hunt) { ' (recherche de traces : quelques minutes)' })..." -ForegroundColor Cyan
    $remoteErrors = $null
    $icm = @{ ComputerName = $targets; ScriptBlock = $Collect; ArgumentList = $collectArgs; ThrottleLimit = $ThrottleLimit; ErrorAction = 'SilentlyContinue'; ErrorVariable = 'remoteErrors' }
    if ($Credential) { $icm.Credential = $Credential }
    $raw = @(Invoke-Command @icm)
    foreach ($e in @($remoteErrors)) {
        $name = [string]$e.TargetObject
        if (-not $name -and $e.OriginInfo) { $name = [string]$e.OriginInfo.PSComputerName }
        if (-not $name -and $e.Exception.Message -match '^\[([^\]]+)\]') { $name = $Matches[1] }
        if ($name -and -not $failures.ContainsKey($name)) { $failures[$name] = ($e.Exception.Message -split "`n")[0].Trim() }
    }
}
$duration = [math]::Round(((Get-Date) - $t0).TotalSeconds)

#endregion
#region ===================================================================== ANALYSE

$models    = New-Object System.Collections.Generic.List[object]
$allHits   = New-Object System.Collections.ArrayList
$allIps    = New-Object System.Collections.ArrayList
$allTraces = New-Object System.Collections.ArrayList
$allLogs   = New-Object System.Collections.ArrayList
$today     = (Get-Date).Date

$restoreAt = $null
if ($RestoreDate) {
    foreach ($fmt in @('yyyy-MM-dd HH:mm', 'yyyy-MM-dd')) { if (-not $restoreAt) { try { $restoreAt = [datetime]::ParseExact($RestoreDate.Trim(), $fmt, $inv) } catch { } } }
    if (-not $restoreAt) { throw "Date de restauration invalide : $RestoreDate (format attendu : AAAA-MM-JJ HH:mm)" }
}

foreach ($d in $raw) {
    $m = @{}
    $m.Srv = [string]$d.PSComputerName
    $m.Produit = $d.Produit; $m.Build = [int]$d.Build; $m.UBR = $d.UBR; $m.IsDC = [bool]$d.IsDC
    $m.Reboot = [bool]$d.RebootPending; $m.Hunt = [bool]$d.Hunt
    $m.IisPresent = [bool]$d.IisPresent; $m.IisEtat = $d.IisEtat; $m.AspNet4 = [bool]$d.AspNet4
    $m.Sites = $d.Sites; $m.PoolsV4 = $d.PoolsV4; $m.PoolsV2 = $d.PoolsV2; $m.Reachable = $true
    $todo = New-Object System.Collections.Generic.List[string]

    # ----- Correctifs
    $hf = @($d.Hotfixes)
    $kbIds = @($hf | ForEach-Object { [string]$_.Id })
    $patchDays = @($hf | Where-Object { $netKbAll -contains [string]$_.Id -and $_.Date } | ForEach-Object { ConvertFrom-Iso ([string]$_.Date) } | Sort-Object)
    $m.PatchDate = if ($patchDays.Count) { $patchDays[0] } else { $null }
    $m.KbTxt = @($hf | ForEach-Object { if ($_.Date) { "$($_.Id) le $(Format-Fr ([string]$_.Date) 'dd/MM/yyyy')" } else { $_.Id } }) -join ', '

    $sw64 = ConvertTo-Version $d.SystemWeb64; $sw32 = ConvertTo-Version $d.SystemWeb32
    $sw = if ($sw64) { $sw64 } else { $sw32 }
    $m.Sw = [string]$sw; $target = Get-SystemWebTarget $sw; $m.Target = [string]$target
    $net4Ok = $true
    if ($sw64 -and $sw64 -lt (Get-SystemWebTarget $sw64)) { $net4Ok = $false }
    if ($sw32 -and $sw32 -lt (Get-SystemWebTarget $sw32)) { $net4Ok = $false }
    $sw20 = ConvertTo-Version $d.SystemWeb20; $t20 = Get-Net35Target $m.Build
    $net35Ok = (-not $sw20) -or ($sw20 -ge $t20)
    if (-not $sw) { $m.Nem = 'N/A' }
    elseif ($net4Ok -and ($net35Ok -or $d.PoolsV2 -eq 0)) { $m.Nem = 'CORRIGÉ' }
    elseif ($m.Reboot) { $m.Nem = 'REDÉMARRAGE REQUIS' }
    else { $m.Nem = 'VULNÉRABLE' }

    $win = 'À VÉRIFIER'
    if ($winUbr.ContainsKey($m.Build) -and [int]$d.UBR -ge $winUbr[$m.Build]) { $win = 'OK' }
    elseif ($winKb.ContainsKey($m.Build) -and @($winKb[$m.Build] | Where-Object { $kbIds -contains $_ }).Count -gt 0) { $win = 'OK' }
    elseif ($m.Build -eq 14393 -and $kbIds -contains 'KB5134786') { $win = 'PARTIELLE' }
    elseif ($winKb.ContainsKey($m.Build)) {
        $lastUpd = ConvertFrom-Iso ([string]$d.DerniereMaj)
        if ($lastUpd -and $lastUpd -ge [datetime]'2026-12-10') { $win = 'PROBABLE' } else { $win = 'MANQUANTE' }
    }
    $m.Win = $win
    $winMissing = @('MANQUANTE', 'PARTIELLE') -contains $win
    $m.PatchOk = ($m.Nem -eq 'CORRIGÉ' -or $m.Nem -eq 'N/A') -and -not $winMissing
    $m.Exposed = [bool]($d.IisPresent -and -not $d.IisDesactive -and (($d.AspNet4 -and $d.PoolsV4 -gt 0) -or ($d.AspNet2 -and $d.PoolsV2 -gt 0)))

    # ----- Fichiers compilés par ASP.NET
    $taMin = @{}
    foreach ($x in @($d.TempAspMinutes)) { $taMin[[string]$x.Minute] = [int]$x.Fichiers }
    $taOldest = ConvertFrom-Iso ([string]$d.TempAspOldest)
    $m.TempAspOldest = $taOldest; $m.TempAspCount = [int]$d.TempAspCount

    # ----- Requêtes d'attaque
    $hits = @($d.Hits)
    $m.HitsTotal = [int]$d.HitsTotal; $m.HttpErrHits = [int]$d.HttpErrHits
    $enriched = New-Object System.Collections.ArrayList
    $checked = 0
    foreach ($h in $hits) {
        $rel = 'date du correctif inconnue'
        if ($m.PatchDate -and $h.Jour) {
            $hd = ConvertFrom-Iso ([string]$h.Jour)
            if ($hd -lt $m.PatchDate) { $rel = 'avant' } elseif ($hd -eq $m.PatchDate) { $rel = 'le jour même' } else { $rel = 'après' }
        }
        $compile = $null
        $ht = ConvertFrom-Iso ([string]$h.Heure)
        if ($ht -and $h.Type -ne 'Reconnaissance' -and $h.Site -ne 'HTTPERR' -and $taOldest -and $taOldest -le $ht) {
            $compile = $false
            for ($o = -1; $o -le 3; $o++) { if ($taMin.ContainsKey($ht.AddMinutes($o).ToString('yyyy-MM-dd HH:mm'))) { $compile = $true } }
            $checked++
        }
        $res = Get-HitResult ([string]$h.Statut) $h.CibleExiste $compile ([string]$h.Site)
        $row = [pscustomobject]@{
            Serveur = $m.Srv; 'Date et heure' = $h.Heure; 'IP source' = $h.IP; 'X-Forwarded-For' = $h.XFF; Statut = $h.Statut
            'Résultat probable' = $res; Type = $h.Type; 'Par rapport au correctif' = $rel
            'Cible WinSxS' = $h.Cible; 'Cible présente' = $(if ($null -eq $h.CibleExiste) { '' } elseif ($h.CibleExiste) { 'OUI' } else { 'non' })
            'Compilation ASP.NET' = $(if ($null -eq $compile) { '' } elseif ($compile) { 'OUI' } else { 'non' })
            Site = $(if ($h.Site -eq 'HTTPERR') { 'HTTP.sys (rejets)' } elseif ($h.NomSite) { "$($h.NomSite) ($($h.Site))" } else { $h.Site })
            Fichier = $h.Fichier; Requete = $h.Uri; Jour = $h.Jour
        }
        [void]$enriched.Add($row); [void]$allHits.Add($row)
    }
    $m.Hits = $enriched
    $attack = @($enriched | Where-Object { $_.Type -ne 'Reconnaissance' })
    $beforeRows = @($attack | Where-Object { $_.'Par rapport au correctif' -ne 'après' })
    $m.Before  = @($enriched | Where-Object { $_.'Par rapport au correctif' -eq 'avant' -or $_.'Par rapport au correctif' -like 'date*' }).Count
    $m.SameDay = @($enriched | Where-Object { $_.'Par rapport au correctif' -eq 'le jour même' }).Count
    $m.After   = @($enriched | Where-Object { $_.'Par rapport au correctif' -eq 'après' }).Count
    $m.Cmd     = @($enriched | Where-Object { $_.Type -eq 'Commande système' }).Count
    $m.Sondes  = @($enriched | Where-Object { $_.Type -eq 'Sonde (exécution de code)' }).Count
    $m.SuccessBefore = @($beforeRows | Where-Object { Test-Success $_.'Résultat probable' }).Count
    $m.UnknownBefore = @($beforeRows | Where-Object { Test-Uncertain $_.'Résultat probable' }).Count
    $m.SureFail = @($attack | Where-Object { Test-Failed $_.'Résultat probable' }).Count
    $m.Compiled = @($enriched | Where-Object { $_.'Résultat probable' -like 'compilation*' }).Count
    $m.Checked = $checked
    $timed = @($enriched | Where-Object { $_.'Date et heure' } | Sort-Object 'Date et heure')
    $m.First = if ($timed.Count) { $timed[0].'Date et heure' } else { '' }
    $m.Last  = if ($timed.Count) { $timed[-1].'Date et heure' } else { '' }

    $m.CompileText = ''
    if ($m.Hunt -and $m.IisPresent -and $attack.Count) {
        if (-not $taOldest) { $m.CompileText = 'aucun fichier compilé ASP.NET sur le serveur : vérification impossible' }
        elseif ($m.Compiled) { $m.CompileText = "$($m.Compiled) requête(s) suivie(s) d'une compilation ASP.NET dans les minutes suivantes : à analyser" }
        elseif ($checked) { $m.CompileText = "aucune compilation ASP.NET aux heures des attaques (fichiers compilés conservés depuis le $($taOldest.ToString('dd/MM/yyyy')))" }
        else { $m.CompileText = "fichiers compilés recréés le $($taOldest.ToString('dd/MM/yyyy')) : vérification impossible pour les attaques antérieures" }
    }

    $ipRows = New-Object System.Collections.ArrayList
    foreach ($g in @($enriched | Where-Object { $_.'IP source' } | Group-Object 'IP source' | Sort-Object Count -Descending)) {
        $gt = @($g.Group | Where-Object { $_.'Date et heure' } | Sort-Object 'Date et heure')
        $row = [pscustomobject]@{
            Serveur = $m.Srv; 'IP source' = $g.Name; Type = $(if (Test-PrivateIp $g.Name) { 'interne (proxy, répartiteur ?)' } else { 'publique' })
            Requetes = $g.Count
            'Première' = $(if ($gt.Count) { $gt[0].'Date et heure' } else { '' }); 'Dernière' = $(if ($gt.Count) { $gt[-1].'Date et heure' } else { '' })
            'Commandes système' = @($g.Group | Where-Object { $_.Type -eq 'Commande système' }).Count
            'Sondes' = @($g.Group | Where-Object { $_.Type -eq 'Sonde (exécution de code)' }).Count
            'Succès possible' = @($g.Group | Where-Object { $_.Type -ne 'Reconnaissance' -and (Test-Success $_.'Résultat probable') }).Count
            Statuts = (@($g.Group | Group-Object Statut | ForEach-Object { "$(if ($_.Name) { $_.Name } else { '?' }) x$($_.Count)" }) -join ', ')
        }
        [void]$ipRows.Add($row); [void]$allIps.Add($row)
    }
    $m.Ips = $ipRows
    $m.PublicIps = @($ipRows | Where-Object { $_.Type -eq 'publique' } | ForEach-Object { $_.'IP source' })
    $m.PrivateIps = @($ipRows | Where-Object { $_.Type -ne 'publique' } | ForEach-Object { $_.'IP source' })

    # ----- Journaux IIS : jours manquants, dernière écriture avant chaque trou, période non restaurée
    $logs = @($d.LogFiles)
    $logRows = New-Object System.Collections.ArrayList
    foreach ($l in $logs) {
        $row = [pscustomobject]@{ Serveur = $m.Srv; Site = $(if ($l.NomSite) { "$($l.NomSite) ($($l.Site))" } else { $l.Site }); Fichier = $l.Fichier; Jour = $l.Jour; 'Taille (Ko)' = $l.TailleKo; 'Modifié le' = $l.Modifie }
        [void]$logRows.Add($row); [void]$allLogs.Add($row)
    }
    $m.Logs = $logRows
    $present = @{}
    foreach ($l in $logs) { if ($l.Jour) { $present[[string]$l.Jour] = $true } }
    $m.Gaps = @()
    $m.GapInWindow = $false
    $restoredDays = @{}
    $m.RestoreInfo = ''
    $quietDays = @{}
    $m.QuietDays = 0; $m.QuietText = ''; $m.QuietBasis = ''
    if ($m.Hunt -and $m.IisPresent -and $logs.Count) {
        # Jours habituellement sans activité : jour de la semaine présent dans 25 % des cas au plus
        # sur les 8 semaines avant la période ; à défaut d'historique, samedi et dimanche.
        $hist = @{}
        foreach ($h in @($d.LogHistoryDays)) { $hist[[string]$h] = $true }
        $histDates = @($hist.Keys | ForEach-Object { ConvertFrom-Iso $_ } | Sort-Object)
        $habitEmpty = @{}
        if ($histDates.Count -ge 10) {
            $tot = @{}; $pres = @{}
            for ($x = $histDates[0]; $x -lt $Since.Date; $x = $x.AddDays(1)) {
                $w = [int]$x.DayOfWeek
                $tot[$w] = 1 + [int]$tot[$w]
                if ($hist.ContainsKey($x.ToString('yyyy-MM-dd'))) { $pres[$w] = 1 + [int]$pres[$w] }
            }
            foreach ($w in 0..6) { if ([int]$tot[$w] -ge 2 -and ([int]$pres[$w] / [int]$tot[$w]) -le 0.25) { $habitEmpty[$w] = $true } }
            $weeks = [math]::Max(1, [math]::Floor(($Since.Date - $histDates[0]).TotalDays / 7))
            $m.QuietBasis = "d'après les $weeks semaine(s) de journaux précédant la période"
        }
        else {
            $habitEmpty[0] = $true; $habitEmpty[6] = $true
            $m.QuietBasis = 'week-ends par défaut (historique des journaux insuffisant)'
        }
        # Serveur utilisé aux heures de bureau (week-ends vides) : jours fériés sans journal = normaux aussi
        $holidays = @{}
        if ($habitEmpty.ContainsKey(0) -and $habitEmpty.ContainsKey(6)) {
            foreach ($y in @(@($Since.Year, $today.Year) | Select-Object -Unique)) { foreach ($hd in (Get-FrHolidays $y)) { $holidays[$hd.ToString('yyyy-MM-dd')] = $true } }
        }

        # Jour en cours exclu : son journal n'existe qu'après la première requête
        $missing = @()
        for ($day = $Since.Date; $day -lt $today; $day = $day.AddDays(1)) { if (-not $present.ContainsKey($day.ToString('yyyy-MM-dd'))) { $missing += $day } }
        foreach ($r in @(Get-Ranges $missing)) {
            $isRestored = [bool]($restoreAt -and $r.Start -ge $restoreAt.Date -and $r.Start -le $restoreAt.Date.AddDays(1))
            if ($isRestored) {
                for ($x = $r.Start; $x -le $r.End; $x = $x.AddDays(1)) { $restoredDays[$x.ToString('yyyy-MM-dd')] = $true }
                $m.RestoreInfo = "Serveur restauré depuis une sauvegarde du $($restoreAt.ToString('dd/MM/yyyy HH:mm')) : la période du $($restoreAt.ToString('dd/MM/yyyy HH:mm')) au $($r.End.AddDays(1).ToString('dd/MM/yyyy')) concerne le serveur d'origine et n'est pas couverte par cet audit."
                $m.Gaps += [pscustomobject]@{ Start = $r.Start; End = $r.End; Text = (Format-Range $r); LastWrite = $null; Restored = $true }
                continue
            }
            $unusual = @()
            for ($x = $r.Start; $x -le $r.End; $x = $x.AddDays(1)) {
                $k = $x.ToString('yyyy-MM-dd')
                if ($habitEmpty.ContainsKey([int]$x.DayOfWeek) -or $holidays.ContainsKey($k)) { $quietDays[$k] = $true } else { $unusual += $x }
            }
            foreach ($u in @(Get-Ranges $unusual)) {
                $lastBefore = @($logs | Where-Object { $_.Jour -and (ConvertFrom-Iso ([string]$_.Jour)) -lt $u.Start } | ForEach-Object { ConvertFrom-Iso ([string]$_.Modifie) } | Sort-Object)
                $lw = if ($lastBefore.Count) { $lastBefore[-1] } else { $null }
                $m.Gaps += [pscustomobject]@{ Start = $u.Start; End = $u.End; Text = (Format-Range $u); LastWrite = $lw; Restored = $false }
            }
        }
        $winStart = if ($m.First) { (ConvertFrom-Iso $m.First).Date } else { $Since.Date }
        $winEnd = if ($m.PatchDate) { $m.PatchDate } else { $today.AddDays(1) }
        foreach ($g in @($m.Gaps | Where-Object { -not $_.Restored })) { if ($g.End -ge $winStart -and $g.Start -lt $winEnd) { $m.GapInWindow = $true } }
        $m.QuietDays = $quietDays.Count
        $m.QuietText = (@(Get-Ranges @($quietDays.Keys | ForEach-Object { ConvertFrom-Iso $_ })) | ForEach-Object { Format-Range $_ }) -join ', '
    }
    if ($restoreAt -and -not $m.RestoreInfo) { $m.RestoreInfo = "Serveur restauré depuis une sauvegarde du $($restoreAt.ToString('dd/MM/yyyy HH:mm')) : ce qui s'est passé ensuite sur le serveur d'origine n'est pas couvert par cet audit." }
    $m.GapText = (@($m.Gaps | Where-Object { -not $_.Restored } | ForEach-Object { $_.Text }) -join ', ')
    $m.RestoredText = (@($m.Gaps | Where-Object { $_.Restored } | ForEach-Object { $_.Text }) -join ', ')

    # ----- Traces système
    $traces = @($d.Traces)
    $traceRows = New-Object System.Collections.ArrayList
    foreach ($t in ($traces | Sort-Object @{ Expression = { switch ($_.Niveau) { 'Suspect' { 0 } 'À valider' { 1 } default { 2 } } } }, Categorie)) {
        $row = [pscustomobject]@{ Serveur = $m.Srv; Niveau = $t.Niveau; Categorie = $t.Categorie; Element = $t.Element; Date = $t.Date; Detail = $t.Detail }
        [void]$traceRows.Add($row); [void]$allTraces.Add($row)
    }
    $m.Traces = $traceRows
    $m.Suspects = @($traceRows | Where-Object { $_.Niveau -eq 'Suspect' }).Count
    $m.ToValidate = @($traceRows | Where-Object { $_.Niveau -eq 'À valider' }).Count
    $m.InfoCount = @($traceRows | Where-Object { $_.Niveau -eq 'Info' }).Count

    # ----- Remédiation déjà faite
    $refDate = if ($m.First) { ConvertFrom-Iso $m.First } elseif ($m.PatchDate) { $m.PatchDate } else { $Since }
    $rots = @($d.Rotations | Where-Object { $_.Date -and (ConvertFrom-Iso ([string]$_.Date)) -ge $refDate.Date } | Sort-Object Date)
    $mkd = @($d.MachineKeyDates | ForEach-Object { ConvertFrom-Iso ([string]$_) } | Sort-Object)
    $m.KeysRotated = ''; $m.KeysRotatedShort = ''
    if ($rots.Count -and $rots[-1].MachineKeys -gt 0) { $m.KeysRotatedShort = "le $(Format-Fr ([string]$rots[-1].Date))"; $m.KeysRotated = "$($m.KeysRotatedShort) ($($rots[-1].MachineKeys) clé(s), Rotate-IisSecrets)" }
    elseif ($mkd.Count -and $mkd[0] -ge $refDate.Date) { $m.KeysRotatedShort = "probablement le $($mkd[0].ToString('dd/MM/yyyy HH:mm'))"; $m.KeysRotated = "$($m.KeysRotatedShort) (date des web.config)" }
    $m.RotationAccounts = (@($rots | Where-Object { $_.Comptes } | ForEach-Object { $_.Comptes }) -join ' ; ')
    $m.Protected = $m.PatchOk -and [bool]$m.KeysRotated

    # ----- Évaluation de la compromission
    $attemptsBefore = $beforeRows.Count
    $compLevel = 'green'; $comp = 'Aucune trace d''attaque'
    if (-not $m.Hunt) { $compLevel = 'gray'; $comp = 'Non recherchée (mode rapide)' }
    elseif ($m.Suspects -gt 0) { $compLevel = 'red'; $comp = "Traces suspectes sur le système ($($m.Suspects))" }
    elseif ($m.SuccessBefore -gt 0) { $compLevel = 'red'; $comp = "Exploitation possiblement réussie : $($m.SuccessBefore) requête(s) d'attaque compatible(s) avec un succès avant le correctif" }
    elseif ($m.Exposed -and $m.GapInWindow) { $compLevel = 'orange'; $comp = "Non exclue : journaux IIS absents ($($m.GapText)) pendant la période où le serveur était vulnérable" }
    elseif ($m.UnknownBefore -gt 0) { $compLevel = 'orange'; $comp = "Non exclue : $($m.UnknownBefore) requête(s) d'attaque au résultat incertain" }
    elseif ($attemptsBefore -gt 0) { $compLevel = 'green'; $comp = "$attemptsBefore tentative(s) avant le correctif, toutes en échec" }
    elseif ($m.After -gt 0) { $compLevel = 'green'; $comp = "$($m.After) tentative(s) après le correctif, sans effet" }
    if ($compLevel -eq 'green' -and $m.ToValidate -gt 0) { $compLevel = 'yellow'; $comp += " - $($m.ToValidate) élément(s) à valider" }
    $m.Comp = $comp; $m.CompLevel = $compLevel

    # ----- Verdict 1 : vulnérabilité (le serveur peut-il être exploité aujourd'hui ?)
    $since10 = if ($m.PatchDate) { " depuis le $($m.PatchDate.ToString('dd/MM/yyyy'))" } else { '' }
    if (-not $m.IisPresent) {
        $m.VulnStatus = 'NON CONCERNÉ'; $m.VulnLevel = 'green'; $m.VulnDetail = 'IIS absent : NemesIIS ne peut pas être exploité sur ce serveur'
    }
    elseif ($m.Nem -eq 'REDÉMARRAGE REQUIS') {
        $m.VulnStatus = 'REDÉMARRAGE REQUIS'; $m.VulnLevel = $(if ($m.Exposed) { 'red' } else { 'orange' }); $m.VulnDetail = 'Correctif installé mais pas encore actif : le serveur reste vulnérable jusqu''au redémarrage'
    }
    elseif ($m.Nem -eq 'VULNÉRABLE' -and $m.Exposed) {
        $m.VulnStatus = 'VULNÉRABLE'; $m.VulnLevel = 'red'; $m.VulnDetail = "Correctif NemesIIS absent (System.Web $($m.Sw), version corrigée $($m.Target)) et ASP.NET actif"
    }
    elseif ($m.Nem -eq 'VULNÉRABLE') {
        $m.VulnStatus = 'VULNÉRABLE, NON EXPOSÉ'; $m.VulnLevel = 'orange'; $m.VulnDetail = 'Correctif NemesIIS absent, mais aucun site n''utilise ASP.NET aujourd''hui'
    }
    elseif ($winMissing) {
        $m.VulnStatus = 'MAJ WINDOWS MANQUANTE'; $m.VulnLevel = 'orange'; $m.VulnDetail = "NemesIIS corrigé$since10, mais la MAJ Windows du 10/12/2026 (IIS2Bleed) manque : web.config lisibles à distance"
    }
    elseif ($win -eq 'OK') {
        $m.VulnStatus = 'CORRIGÉ'; $m.VulnLevel = 'green'; $m.VulnDetail = "NemesIIS corrigé$since10 et MAJ Windows du 10/12/2026 présente$(if (-not $m.Exposed) { ' (ASP.NET inactif)' })"
    }
    else {
        $m.VulnStatus = 'CORRIGÉ'; $m.VulnLevel = 'yellow'; $m.VulnDetail = "NemesIIS corrigé$since10 ; MAJ Windows du 10/12/2026 à confirmer ($win)"
    }

    # ----- Verdict 2 : attaque (le serveur a-t-il été visé, et avec quel résultat ?)
    $lastAttack = $null
    $timedAttack = @($attack | Where-Object { $_.'Date et heure' } | Sort-Object 'Date et heure')
    if ($timedAttack.Count) { $lastAttack = ConvertFrom-Iso $timedAttack[-1].'Date et heure' }
    $m.AttackNow = [bool]($lastAttack -and $lastAttack -ge (Get-Date).AddHours(-24))
    $when = if ($m.AttackNow) { 'ATTAQUÉ EN CE MOMENT' } else { 'A ÉTÉ ATTAQUÉ' }
    $range = if ($timedAttack.Count) { "$($attack.Count) tentative(s) du $(Format-Fr $timedAttack[0].'Date et heure') au $(Format-Fr $timedAttack[-1].'Date et heure'), depuis $($m.Ips.Count) IP" } else { "$($attack.Count) tentative(s)" }
    if (-not $m.Hunt) {
        $m.AttackStatus = 'NON RECHERCHÉ'; $m.AttackLevel = 'gray'; $m.AttackDetail = 'Mode rapide : journaux et traces non analysés'
    }
    elseif ($m.Suspects -gt 0) {
        $m.AttackStatus = 'TRACES SUSPECTES'; $m.AttackLevel = 'red'; $m.AttackDetail = "$($m.Suspects) trace(s) suspecte(s) sur le système : isoler et analyser"
    }
    elseif ($m.SuccessBefore -gt 0) {
        $m.AttackStatus = "$when, COMPROMISSION POSSIBLE"; $m.AttackLevel = 'red'; $m.AttackDetail = "$range ; $($m.SuccessBefore) requête(s) compatible(s) avec un succès avant le correctif"
    }
    elseif ($attack.Count -gt 0) {
        if ($m.Exposed -and $m.GapInWindow) { $m.AttackStatus = "$when, COMPROMISSION NON EXCLUE"; $m.AttackLevel = 'orange'; $m.AttackDetail = "$range ; journaux IIS absents du $($m.GapText)" }
        elseif ($m.UnknownBefore -gt 0) { $m.AttackStatus = "$when, RÉSULTAT INCERTAIN"; $m.AttackLevel = 'orange'; $m.AttackDetail = "$range ; $($m.UnknownBefore) requête(s) au résultat incertain" }
        else { $m.AttackStatus = "$when, SANS SUCCÈS"; $m.AttackLevel = 'blue'; $m.AttackDetail = "$range ; toutes les tentatives ont échoué" }
        if ($m.AttackNow -and $m.VulnLevel -eq 'red') { $m.AttackLevel = 'red'; $m.AttackDetail += ' ; serveur encore vulnérable' }
    }
    elseif ($m.IisPresent -and $m.Exposed -and $m.GapInWindow) {
        $m.AttackStatus = 'NON VÉRIFIABLE'; $m.AttackLevel = 'orange'; $m.AttackDetail = "Aucune tentative visible, mais journaux IIS absents du $($m.GapText)"
    }
    elseif ($m.IisPresent) {
        $m.AttackStatus = 'AUCUNE ATTAQUE'; $m.AttackLevel = 'green'; $m.AttackDetail = 'Aucune tentative dans les journaux IIS disponibles'
    }
    else {
        $m.AttackStatus = 'AUCUNE TRACE SUSPECTE'; $m.AttackLevel = 'green'; $m.AttackDetail = 'Aucune trace suspecte sur le système'
    }
    if ($m.Hunt -and $m.ToValidate -gt 0 -and ($m.AttackLevel -eq 'green' -or $m.AttackLevel -eq 'blue')) {
        $m.AttackLevel = 'yellow'; $m.AttackDetail += " ; $($m.ToValidate) élément(s) à valider"
    }
    if ($m.RestoreInfo -and $m.IisPresent) { $m.AttackDetail += ' ; serveur d''origine non couvert (restauration)' }

    # Niveau global (tri, couleur du serveur) = le plus grave des deux
    $rank = @{ red = 5; orange = 4; yellow = 3; blue = 2; green = 1; gray = 0 }
    $m.Level = if ($rank[$m.VulnLevel] -ge $rank[$m.AttackLevel]) { $m.VulnLevel } else { $m.AttackLevel }
    $m.Verdict = "$($m.VulnStatus) / $($m.AttackStatus)"

    # ----- Actions
    if ($m.Nem -eq 'VULNÉRABLE' -or $m.Nem -eq 'REDÉMARRAGE REQUIS') {
        $kbHint = if ($netKbExpected.ContainsKey($m.Build)) { $netKbExpected[$m.Build] } else { 'aucun correctif publié pour cet OS : isoler du réseau ou migrer' }
        if ($m.Nem -eq 'REDÉMARRAGE REQUIS') { $todo.Add('Redémarrer le serveur puis relancer l''audit.') } else { $todo.Add("Installer $kbHint puis redémarrer.") }
        if ($m.Exposed) { $todo.Add('En attendant : couper l''accès Internet aux sites IIS.') }
    }
    if (-not $net35Ok) { $todo.Add("Mettre à jour .NET 3.5 (System.Web $sw20 < $t20).") }
    if ($winMissing) { $todo.Add("Installer la MAJ Windows du 10/12/2026 ($(@($winKb[$m.Build]) -join ' ou ')).") }
    if ($win -eq 'PROBABLE') { $todo.Add('Vérifier que la MAJ Windows la plus récente remplace bien celle du 10/12/2026.') }
    if ($d.IisPresent -and $d.MachineKeyExplicite -gt 0 -and $win -ne 'OK') { $todo.Add("machineKey explicite dans $($d.MachineKeyExplicite) web.config : lisible via IIS2Bleed tant que la MAJ Windows manque.") }
    if ($m.Suspects -gt 0) { $todo.Add("Isoler le serveur et analyser les $($m.Suspects) trace(s) suspecte(s).") }
    if ($m.SuccessBefore -gt 0) { $todo.Add('Analyser en priorité les requêtes « succès possible » ou « compilation observée » : traiter le serveur comme compromis.') }
    foreach ($g in @($m.Gaps | Where-Object { -not $_.Restored })) {
        if (-not $m.Exposed) { continue }
        $lwTxt = if ($g.LastWrite) { $g.LastWrite.ToString('dd/MM/yyyy HH:mm') } else { '?' }
        $todo.Add("Journaux IIS absents du $($g.Text) (dernière écriture avant : $lwTxt). Si le serveur a été restauré, relancer l'audit avec -RestoreDate ; sinon récupérer les journaux de cette période (proxy, firewall).")
    }
    if ($m.RestoreInfo -and $m.IisPresent) { $todo.Add("Serveur d'origine (après la sauvegarde du $($restoreAt.ToString('dd/MM/yyyy HH:mm'))) : instruire la compromission sur son image, dans l'EDR ou l'antivirus et dans les journaux proxy/firewall.") }
    if ($m.Exposed -and ($compLevel -eq 'red' -or $compLevel -eq 'orange')) {
        $from = if ($m.First) { Format-Fr $m.First } else { $Since.ToString('dd/MM/yyyy') }
        $to = if ($m.PatchDate) { $m.PatchDate.ToString('dd/MM/yyyy') } else { 'l''installation du correctif' }
        if ($m.KeysRotated) { $todo.Add("Considérer le serveur comme exposé du $from au $to : machineKey déjà renouvelées ($($m.KeysRotatedShort)) ; reste à changer les comptes de service et secrets utilisés par le serveur, et à lire les journaux proxy et firewall de cette période.") }
        else { $todo.Add("Considérer le serveur comme exposé du $from au $to : changer les machineKey et les comptes de service, lire les journaux proxy et firewall de cette période.") }
    }
    if ($m.Compiled -gt 0 -or ($m.Cmd -gt 0 -and ($compLevel -eq 'red' -or $compLevel -eq 'orange'))) { $todo.Add('Dans l''EDR ou l''antivirus : chercher vbc.exe, csc.exe, cmd.exe ou powershell.exe lancés par w3wp.exe aux heures des requêtes concernées.') }
    if ($m.PublicIps.Count) { $todo.Add("Bloquer sur le firewall et rechercher en entrée ET en sortie : $(@($m.PublicIps | Select-Object -First 10) -join ', ')$(if ($m.PublicIps.Count -gt 10) { ' ... (voir 03-IP-sources.csv)' }).") }
    if ($m.PrivateIps.Count -and -not $m.PublicIps.Count) { $todo.Add("Requêtes vues depuis une IP interne ($($m.PrivateIps -join ', ')) : l'adresse réelle est dans les journaux du proxy ou du répartiteur.") }
    if ($m.ToValidate -gt 0) { $todo.Add("Passer en revue $($m.ToValidate) élément(s) « À valider » (traces système).") }
    if ($m.Hunt -and $m.IisPresent -and $logs.Count -and -not $d.LogHasBytes) { $todo.Add('Activer la journalisation de la taille des réponses dans IIS (champs sc-bytes et cs-bytes) pour faciliter les prochaines analyses.') }
    $m.Todo = $todo

    # ----- Chronologie jour par jour
    $daysData = @()
    for ($day = $Since.Date; $day -le $today; $day = $day.AddDays(1)) {
        $key = $day.ToString('yyyy-MM-dd')
        $dh = @($enriched | Where-Object { $_.Jour -eq $key })
        $daysData += [pscustomobject]@{
            Date = $day; Count = $dh.Count; HasLog = [bool]$present[$key]; Restored = [bool]$restoredDays[$key]; Quiet = [bool]$quietDays[$key]; IsToday = ($day -eq $today)
            Cmd = @($dh | Where-Object { $_.Type -eq 'Commande système' }).Count
            Sonde = @($dh | Where-Object { $_.Type -eq 'Sonde (exécution de code)' -or $_.Type -eq 'Charge NemesIIS' }).Count
            Success = @($dh | Where-Object { $_.Type -ne 'Reconnaissance' -and (Test-Success $_.'Résultat probable') }).Count
            IsPatch = ($m.PatchDate -and $day -eq $m.PatchDate)
            IsRestore = ($restoreAt -and $day -eq $restoreAt.Date)
        }
    }
    $m.Days = $daysData
    $m.Http2 = [bool]$d.Http2; $m.MachineKeyExplicite = $d.MachineKeyExplicite; $m.LegacyPath = $d.LegacyPath

    # ----- Résumé rédigé (à reprendre dans une note)
    $p = @()
    if (-not $m.IisPresent) {
        $p += "IIS n'est pas installé sur $($m.Srv) : le serveur n'est pas concerné par NemesIIS."
        if ($m.Hunt) {
            if ($m.Suspects) { $p += "$($m.Suspects) trace(s) suspecte(s) ont toutefois été relevées sur le système." } else { $p += 'Aucune trace suspecte n''a été relevée sur le système.' }
            if ($m.ToValidate) { $p += "$($m.ToValidate) élément(s) créés ou modifiés pendant la période restent à valider." }
        }
    }
    else {
        if ($m.PatchOk) {
            $p += "Le correctif NemesIIS est installé$(if ($m.PatchDate) { ' depuis le ' + $m.PatchDate.ToString('dd/MM/yyyy') }) (System.Web $($m.Sw)) et la mise à jour Windows du 10/12/2026 est $(if ($m.Win -eq 'OK') { 'présente' } else { 'à confirmer' })."
        }
        else { $p += "Le serveur n'est pas à jour : NemesIIS $($m.Nem), mise à jour Windows du 10/12/2026 $($m.Win)." }
        if ($m.KeysRotatedShort) { $p += "Les clés ASP.NET ont été renouvelées $($m.KeysRotatedShort)." }
        if ($m.Hunt) {
            if ($attack.Count -eq 0) { $p += 'Aucune tentative d''exploitation n''apparaît dans les journaux IIS disponibles.' }
            else {
                $p += "$($attack.Count) tentative(s) d'exploitation ont été relevées du $(Format-Fr $m.First) au $(Format-Fr $m.Last), depuis $($m.Ips.Count) adresse(s) IP."
                if ($m.SuccessBefore) { $p += "$($m.SuccessBefore) requête(s) sont compatibles avec une exploitation réussie et doivent être analysées." }
                elseif ($m.UnknownBefore) { $p += "Aucune n'a abouti de façon visible ; $($m.UnknownBefore) restent à vérifier." }
                else { $p += "Toutes ont échoué (requêtes redirigées, cible absente du serveur$(if ($checked) { ', aucune compilation ASP.NET constatée' }))." }
            }
            if ($m.Suspects) { $p += "$($m.Suspects) trace(s) suspecte(s) ont été relevées sur le système." } else { $p += 'Aucune trace suspecte n''a été relevée sur le système.' }
            if ($m.ToValidate) { $p += "$($m.ToValidate) élément(s) restent à valider." }
            if ($m.GapText -and $m.Exposed) { $p += "Les journaux IIS sont absents du $($m.GapText) : cette période ne peut pas être vérifiée." }
        }
        if ($m.RestoreInfo) { $p += $m.RestoreInfo }
    }
    $m.Resume = ($p -join ' ')
    $models.Add([pscustomobject]$m)
}

foreach ($t in $targets) {
    if (@($raw | Where-Object { $_.PSComputerName -eq $t }).Count -eq 0) {
        $msg = if ($failures.ContainsKey($t)) { $failures[$t] } else { 'pas de réponse' }
        $models.Add([pscustomobject]@{ Srv = $t; Reachable = $false; Verdict = 'INJOIGNABLE'; Level = 'gray'; Error = $msg; Resume = "$t n'a pas pu être analysé (WinRM : $msg)." })
    }
}
$levelOrder = @{ red = 0; orange = 1; yellow = 2; gray = 3; blue = 4; green = 5 }
$sorted = @($models | Sort-Object @{ Expression = { $levelOrder[$_.Level] } }, @{ Expression = { $_.Srv } })

#endregion
#region ===================================================================== AFFICHAGE CONSOLE

$colorOf = @{ red = 'Red'; orange = 'Yellow'; yellow = 'Yellow'; blue = 'Cyan'; green = 'Green'; gray = 'DarkGray' }
Out-Line ''
Out-Line ('=' * 100) 'Cyan'
Out-Line ("  AUDIT NEMESIIS (CVE-2026-142748) - {0} - période analysée depuis le {1}{2}" -f (Get-Date -Format 'dd/MM/yyyy HH:mm'), $Since.ToString('dd/MM/yyyy'), $(if ($hunt) { '' } else { ' - mode rapide' })) 'Cyan'
Out-Line ('=' * 100) 'Cyan'

foreach ($m in $sorted) {
    Out-Line ''
    Out-Line ("--- {0}  {1}" -f $m.Srv, ('-' * [math]::Max(3, 94 - $m.Srv.Length))) 'White'
    if (-not $m.Reachable) {
        Out-Line ("    VERDICT        INJOIGNABLE : {0}" -f $m.Error) 'Yellow'
        Out-Line '    À FAIRE        activer WinRM sur le serveur (Enable-PSRemoting -Force) ou y lancer le script en local'
        continue
    }
    Out-Line ("    {0} (build {1}.{2}){3}" -f $m.Produit, $m.Build, $m.UBR, $(if ($m.IsDC) { ' - contrôleur de domaine' })) 'DarkGray'
    Out-Line ("    VULNÉRABILITÉ  {0}" -f $m.VulnStatus) $colorOf[$m.VulnLevel]
    Out-Line ("                   {0}" -f $m.VulnDetail) 'Gray'
    Out-Line ("    ATTAQUE        {0}" -f $m.AttackStatus) $colorOf[$m.AttackLevel]
    Out-Line ("                   {0}" -f $m.AttackDetail) 'Gray'
    Out-Line ''
    Out-Line ("    CORRECTIFS     {0}" -f $(if ($m.PatchOk) { 'OK' } else { 'À FAIRE' })) $(if ($m.PatchOk) { 'Green' } elseif ($m.Exposed) { 'Red' } else { 'Yellow' })
    if ($m.Sw) { Out-Line ("                   NemesIIS : {0} (System.Web {1}, version corrigée {2}){3}" -f $m.Nem, $m.Sw, $m.Target, $(if ($m.Reboot) { ' - redémarrage en attente' })) }
    Out-Line ("                   MAJ Windows du 10/12 (IIS2Bleed, CVE-2026-105519) : {0}" -f $m.Win)
    if ($m.KbTxt) { Out-Line ("                   {0}" -f $m.KbTxt) 'DarkGray' }
    if ($m.IisPresent) {
        if ($m.KeysRotated) { Out-Line ("    CLÉS ASP.NET   renouvelées {0}" -f $m.KeysRotated) 'Green' }
        elseif ($m.Exposed) { Out-Line '    CLÉS ASP.NET   non renouvelées depuis le début de la période' 'Yellow' }
    }
    if ($m.Protected -and ($m.AttackLevel -eq 'red' -or $m.AttackLevel -eq 'orange')) { Out-Line '    => Serveur protégé aujourd''hui (correctif + clés renouvelées). La compromission passée reste à instruire.' 'Cyan' }
    if ($m.IisPresent) {
        Out-Line ("    EXPOSITION     {0} - IIS {1}, ASP.NET 4 : {2}, {3} site(s), {4} pool(s) managé(s)" -f $(if ($m.Exposed) { 'OUI' } else { 'NON' }), $m.IisEtat, $(if ($m.AspNet4) { 'oui' } else { 'non' }), $m.Sites, ($m.PoolsV4 + $m.PoolsV2))
    }
    else { Out-Line '    EXPOSITION     NON (IIS absent)' 'Green' }

    if ($m.Hunt -and $m.IisPresent) {
        if ($m.HitsTotal -eq 0) { Out-Line '    ATTAQUES       aucune requête NemesIIS dans les journaux IIS disponibles' 'Green' }
        else {
            Out-Line ("    ATTAQUES       {0} requête(s) du {1} au {2}" -f $m.HitsTotal, (Format-Fr $m.First), (Format-Fr $m.Last)) $(if ($m.SuccessBefore) { 'Red' } else { 'Yellow' })
            if ($m.PatchDate) { Out-Line ("                   avant le correctif du {0} : {1} | le jour même : {2} | après : {3}" -f $m.PatchDate.ToString('dd/MM/yyyy'), $m.Before, $m.SameDay, $m.After) }
            Out-Line ("                   {0} commande(s) système, {1} sonde(s) d'exécution de code" -f $m.Cmd, $m.Sondes)
            if ($m.SuccessBefore) { Out-Line ("                   {0} requête(s) compatible(s) avec un succès" -f $m.SuccessBefore) 'Red' }
            elseif ($m.UnknownBefore) { Out-Line ("                   {0} requête(s) au résultat incertain, {1} en échec" -f $m.UnknownBefore, $m.SureFail) 'Yellow' }
            else { Out-Line ("                   résultat : toutes en échec ({0} redirigée(s), rejetée(s) ou visant un dossier absent)" -f $m.SureFail) 'Green' }
            if ($m.CompileText) { Out-Line ("                   compilation : {0}" -f $m.CompileText) $(if ($m.Compiled) { 'Red' } else { 'Gray' }) }
            if ($m.HttpErrHits) { Out-Line ("                   dont {0} rejetée(s) par HTTP.sys avant IIS" -f $m.HttpErrHits) 'DarkGray' }
            $ipTxt = @($m.Ips | Select-Object -First 5 | ForEach-Object { "$($_.'IP source') ($($_.Requetes))" }) -join ', '
            Out-Line ("                   IP : {0}{1}" -f $ipTxt, $(if ($m.Ips.Count -gt 5) { " ... +$($m.Ips.Count - 5)" }))
        }
        foreach ($g in $m.Gaps) {
            $lwTxt = if ($g.LastWrite) { $g.LastWrite.ToString('dd/MM/yyyy HH:mm') } else { '?' }
            if ($g.Restored) { Out-Line ("    JOURNAUX IIS   absents du {0} : période non restaurée (serveur d'origine)" -f $g.Text) 'DarkGray' }
            else { Out-Line ("    JOURNAUX IIS   absents du {0} (dernière écriture avant le trou : {1})" -f $g.Text, $lwTxt) 'Yellow' }
        }
    }
    if ($m.QuietDays) { Out-Line ("    SANS ACTIVITÉ  {0} : pas de journal, normal pour ce serveur ({1}), non compté comme manquant" -f $m.QuietText, $m.QuietBasis) 'DarkGray' }
    if ($m.RestoreInfo -and $m.IisPresent) { Out-Line ("    RESTAURATION   {0}" -f $m.RestoreInfo) 'Cyan' }
    if ($m.Hunt) {
        Out-Line ("    TRACES         {0} suspecte(s), {1} à valider, {2} pour information" -f $m.Suspects, $m.ToValidate, $m.InfoCount) $(if ($m.Suspects) { 'Red' } elseif ($m.ToValidate) { 'Yellow' } else { 'Green' })
        foreach ($t in @($m.Traces | Where-Object { $_.Niveau -ne 'Info' } | Select-Object -First 8)) {
            $el = [string]$t.Element; if ($el.Length -gt 70) { $el = '...' + $el.Substring($el.Length - 67) }
            Out-Line ("                   [{0}] {1} : {2}" -f $t.Niveau, $t.Categorie, $el) $(if ($t.Niveau -eq 'Suspect') { 'Red' } else { 'Gray' })
        }
    }
    if ($m.Todo.Count) {
        Out-Line '    À FAIRE' 'White'
        $i = 0
        foreach ($t in $m.Todo) { $i++; Out-Line ("      {0}. {1}" -f $i, $t) }
    }
    Out-Line '    RÉSUMÉ' 'White'
    Out-Line ("      {0}" -f $m.Resume)
}

Out-Line ''
Out-Line ('=' * 100) 'Cyan'
Out-Line ("  BILAN : {0} serveur(s) en {1} s" -f $models.Count, $duration) 'Cyan'
Out-Line '    Vulnérabilité' 'White'
foreach ($g in @($sorted | Group-Object { if ($_.Reachable) { $_.VulnStatus } else { 'INJOIGNABLE' } })) {
    $lv = if ($g.Group[0].Reachable) { $g.Group[0].VulnLevel } else { 'gray' }
    Out-Line ("    {0,3}  {1}   ({2})" -f $g.Count, $g.Name, (@($g.Group | ForEach-Object { $_.Srv } | Select-Object -First 10) -join ', ')) $colorOf[$lv]
}
Out-Line '    Attaque' 'White'
foreach ($g in @($sorted | Where-Object { $_.Reachable } | Group-Object { $_.AttackStatus })) {
    Out-Line ("    {0,3}  {1}   ({2})" -f $g.Count, $g.Name, (@($g.Group | ForEach-Object { $_.Srv } | Select-Object -First 10) -join ', ')) $colorOf[$g.Group[0].AttackLevel]
}
Out-Line ('=' * 100) 'Cyan'

#endregion
#region ===================================================================== RAPPORT HTML

function Get-Badge([string]$Text, [string]$Level) { return "<span class=""badge b-$Level"">$(HE $Text)</span>" }
function Get-TraceLevel([string]$n) { switch ($n) { 'Suspect' { 'red' } 'À valider' { 'yellow' } default { 'gray' } } }

$css = @'
:root{--red:#c62828;--orange:#e65100;--yellow:#f2b705;--blue:#1565c0;--green:#2e7d32;--gray:#607d8b;--bg:#f4f6f9;--card:#fff;--text:#1f2933;--muted:#66788a;--border:#dfe4ea}
*{box-sizing:border-box}
body{margin:0;font-family:"Segoe UI",Roboto,Arial,sans-serif;background:var(--bg);color:var(--text);font-size:14px;line-height:1.45}
header{background:#1f2933;color:#fff;padding:22px 36px}
header h1{margin:0 0 4px;font-size:22px;font-weight:600}
header p{margin:0;color:#c3ccd6}
main{max-width:1320px;margin:0 auto;padding:22px 36px}
h2{font-size:19px;margin:0}
h3{font-size:15px;margin:22px 0 8px}
.cards{display:flex;gap:12px;flex-wrap:wrap;margin:4px 0 18px}
.card{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:12px 16px;min-width:170px;flex:1;border-left:6px solid var(--gray)}
.card .n{font-size:26px;font-weight:700;line-height:1.1}
.card .l{color:var(--muted);font-size:13px}
.c-red{border-left-color:var(--red)}.c-orange{border-left-color:var(--orange)}.c-yellow{border-left-color:var(--yellow)}.c-blue{border-left-color:var(--blue)}.c-green{border-left-color:var(--green)}.c-gray{border-left-color:var(--gray)}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--border);margin:6px 0 14px}
th{background:#eef1f5;text-align:left;font-weight:600;padding:7px 9px;border-bottom:1px solid var(--border);white-space:nowrap;font-size:13px}
td{padding:6px 9px;border-bottom:1px solid var(--border);vertical-align:top;font-size:13px}
tr:last-child td{border-bottom:none}
td.num{text-align:right;white-space:nowrap}
.badge{display:inline-block;padding:2px 9px;border-radius:10px;font-size:12px;font-weight:600;color:#fff;white-space:nowrap}
.b-red{background:var(--red)}.b-orange{background:var(--orange)}.b-yellow{background:var(--yellow);color:#1f2933}.b-blue{background:var(--blue)}.b-green{background:var(--green)}.b-gray{background:var(--gray)}
section.server{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:20px 24px;margin:22px 0}
.sub{color:var(--muted);margin:2px 0 14px}
.verdict{padding:13px 18px;border-radius:8px;color:#fff;font-size:17px;font-weight:600;margin-bottom:16px}
.verdict small{display:block;font-weight:400;font-size:13.5px;margin-top:3px}
.verdicts{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-bottom:16px}
.verdicts .verdict{margin:0}
.verdict .axis{display:block;font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.07em;opacity:.85;margin-bottom:2px}
.cardrow{display:flex;align-items:center;gap:12px;flex-wrap:wrap;margin:4px 0 12px}
.cardrow .title{width:110px;font-size:12px;font-weight:600;text-transform:uppercase;letter-spacing:.05em;color:var(--muted)}
.cardrow .card{min-width:150px}
@media (max-width:820px){.verdicts{grid-template-columns:1fr}}
.v-red{background:var(--red)}.v-orange{background:var(--orange)}.v-yellow{background:var(--yellow);color:#1f2933}.v-blue{background:var(--blue)}.v-green{background:var(--green)}.v-gray{background:var(--gray)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px}
.fact{border:1px solid var(--border);border-radius:8px;padding:11px 14px;border-top:4px solid var(--gray)}
.fact h4{margin:0 0 4px;font-size:11.5px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted)}
.fact .big{font-size:16px;font-weight:700;margin-bottom:3px}
.fact ul{margin:4px 0 0;padding-left:17px;color:#3e4c59;font-size:13px}
.t-red{border-top-color:var(--red)}.t-orange{border-top-color:var(--orange)}.t-yellow{border-top-color:var(--yellow)}.t-blue{border-top-color:var(--blue)}.t-green{border-top-color:var(--green)}.t-gray{border-top-color:var(--gray)}
ol.todo{margin:6px 0;padding-left:22px}
ol.todo li{margin:5px 0}
.chart{display:flex;align-items:flex-end;gap:8px;height:190px;padding:12px 12px 6px;border:1px solid var(--border);border-radius:8px;background:#fafbfc;overflow-x:auto}
.day{display:flex;flex-direction:column;align-items:center;justify-content:flex-end;min-width:48px;height:100%}
.bar{width:30px;border-radius:3px 3px 0 0;background:#b0bec5}
.bar.cmd{background:var(--red)}.bar.sonde{background:var(--orange)}.bar.recon{background:#ffb74d}.bar.zero{height:3px;background:#cfd8dc}
.bar.missing{height:130px;background:repeating-linear-gradient(45deg,#eceff1,#eceff1 5px,#cfd8dc 5px,#cfd8dc 10px)}
.bar.ok{box-shadow:inset 0 -4px 0 rgba(0,0,0,.15)}
.bar.quiet{height:18px;background:repeating-linear-gradient(90deg,#f1f3f5,#f1f3f5 3px,#dde2e7 3px,#dde2e7 6px)}
.bar.norestore{height:130px;background:repeating-linear-gradient(45deg,#e3f2fd,#e3f2fd 5px,#90caf9 5px,#90caf9 10px)}
.day.restore .lbl{color:#1565c0;font-weight:700}
.resume{border:1px solid var(--border);border-left:4px solid #1565c0;border-radius:8px;padding:10px 14px;margin:14px 0;background:#f7fafd}
.resume h4{margin:0 0 6px;font-size:11.5px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);display:flex;justify-content:space-between;align-items:center}
.resume p{margin:0}
.resume button{font:inherit;font-size:12px;text-transform:none;letter-spacing:0;border:1px solid var(--border);background:#fff;border-radius:5px;padding:2px 10px;cursor:pointer;color:#1565c0}
.restore-note{background:#e3f2fd;border:1px solid #90caf9;border-radius:8px;padding:10px 14px;margin:10px 0;font-size:13px}
.day .cnt{font-size:11.5px;font-weight:700;margin-bottom:2px}
.day .lbl{font-size:11.5px;color:var(--muted);margin-top:4px;text-align:center;line-height:1.2}
.day.patch .lbl{color:var(--green);font-weight:700}
.day.patch .bar{outline:2px solid var(--green);outline-offset:2px}
.legend{font-size:12px;color:var(--muted);margin:6px 0 0}
.legend i{display:inline-block;width:11px;height:11px;border-radius:2px;margin:0 4px 0 12px;vertical-align:-1px}
details{margin:8px 0;border:1px solid var(--border);border-radius:8px;padding:4px 12px;background:#fcfcfd}
summary{cursor:pointer;font-weight:600;padding:6px 0}
code{font-family:Consolas,"Courier New",monospace;font-size:12px;word-break:break-all;color:#37474f}
.muted{color:var(--muted)}
.note{background:#fff8e1;border:1px solid #ffe082;border-radius:8px;padding:10px 14px;margin:10px 0;font-size:13px}
footer{max-width:1320px;margin:0 auto;padding:4px 36px 40px;color:var(--muted);font-size:12.5px}
footer li{margin:3px 0}
a{color:#1565c0;text-decoration:none}
@media print{body{background:#fff}section.server{break-inside:avoid-page}.resume button{display:none}header{background:#fff;color:#000;border-bottom:2px solid #000}header p{color:#333}}
'@

$html = New-Object System.Text.StringBuilder
[void]$html.AppendLine('<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">')
[void]$html.AppendLine("<title>Audit NemesIIS - $(Get-Date -Format 'dd/MM/yyyy HH:mm')</title><style>$css</style></head><body>")
[void]$html.AppendLine("<header><h1>Audit NemesIIS (CVE-2026-142748)</h1><p>Généré le $(Get-Date -Format 'dd/MM/yyyy à HH:mm') par $(HE $env:USERNAME) sur $(HE $env:COMPUTERNAME) - période analysée depuis le $($Since.ToString('dd/MM/yyyy')) - $($models.Count) serveur(s) - $(if ($hunt) { 'analyse complète' } else { 'mode rapide (correctifs seulement)' }) - durée $duration s$(if ($restoreAt) { ' - sauvegarde restaurée du ' + $restoreAt.ToString('dd/MM/yyyy HH:mm') })</p></header><main>")

# Cartes de synthèse : une ligne par verdict
$ok = @($models | Where-Object { $_.Reachable })
$rows = @(
    @{ T = 'Vulnérabilité'; C = @(
        @{ L = 'red'; T = 'Vulnérables'; N = @($ok | Where-Object { $_.VulnLevel -eq 'red' }).Count },
        @{ L = 'orange'; T = 'MAJ manquante ou non exposés'; N = @($ok | Where-Object { $_.VulnLevel -eq 'orange' }).Count },
        @{ L = 'green'; T = 'Corrigés ou non concernés'; N = @($ok | Where-Object { $_.VulnLevel -eq 'green' -or $_.VulnLevel -eq 'yellow' }).Count },
        @{ L = 'gray'; T = 'Injoignables'; N = @($models | Where-Object { -not $_.Reachable }).Count }) },
    @{ T = 'Attaque'; C = @(
        @{ L = 'red'; T = 'Compromission possible'; N = @($ok | Where-Object { $_.AttackLevel -eq 'red' }).Count },
        @{ L = 'orange'; T = 'Compromission non exclue'; N = @($ok | Where-Object { $_.AttackLevel -eq 'orange' }).Count },
        @{ L = 'blue'; T = 'Attaqués sans succès'; N = @($ok | Where-Object { $_.AttackStatus -like '*SANS SUCCÈS' }).Count },
        @{ L = 'green'; T = 'Aucune attaque'; N = @($ok | Where-Object { $_.AttackStatus -eq 'AUCUNE ATTAQUE' -or $_.AttackStatus -eq 'AUCUNE TRACE SUSPECTE' }).Count },
        @{ L = 'yellow'; T = 'Éléments à valider'; N = @($ok | Where-Object { $_.ToValidate -gt 0 }).Count }) }
)
foreach ($r in $rows) {
    [void]$html.AppendLine("<div class=""cardrow""><div class=""title"">$($r.T)</div>")
    foreach ($c in $r.C) { [void]$html.AppendLine("<div class=""card c-$($c.L)""><div class=""n"">$($c.N)</div><div class=""l"">$(HE $c.T)</div></div>") }
    [void]$html.AppendLine('</div>')
}

# Tableau de synthèse
[void]$html.AppendLine('<table><tr><th>Serveur</th><th>Vulnérabilité</th><th>Attaque</th><th>Exposé</th><th>Requêtes d''attaque</th><th>Succès possible</th><th>Journaux manquants</th><th>Traces</th></tr>')
foreach ($m in $sorted) {
    $anchor = 'srv-' + ($m.Srv -replace '[^A-Za-z0-9_-]', '_')
    if (-not $m.Reachable) {
        [void]$html.AppendLine("<tr><td><a href=""#$anchor"">$(HE $m.Srv)</a></td><td>$(Get-Badge 'INJOIGNABLE' 'gray')</td><td colspan=""6"" class=""muted"">$(HE $m.Error)</td></tr>")
        continue
    }
    $tr = if ($m.Hunt) { "$($m.Suspects) suspecte(s), $($m.ToValidate) à valider" } else { '-' }
    $gapCell = HE $m.GapText
    if ($m.RestoredText) {
        $sep = if ($m.GapText) { ' ; ' } else { '' }
        $gapCell += '<span class="muted">' + $sep + (HE $m.RestoredText) + ' non restauré</span>'
    }
    [void]$html.AppendLine("<tr><td><a href=""#$anchor""><b>$(HE $m.Srv)</b></a></td><td>$(Get-Badge $m.VulnStatus $m.VulnLevel)</td><td>$(Get-Badge $m.AttackStatus $m.AttackLevel)</td><td>$(if ($m.Exposed) { 'oui' } else { 'non' })</td><td class=""num"">$(if ($m.Hunt) { $m.HitsTotal } else { '-' })</td><td class=""num"">$(if ($m.Hunt) { if ($m.SuccessBefore) { Get-Badge $m.SuccessBefore 'red' } else { '0' } } else { '-' })</td><td>$gapCell</td><td>$(HE $tr)</td></tr>")
}
[void]$html.AppendLine('</table>')

foreach ($m in $sorted) {
    $anchor = 'srv-' + ($m.Srv -replace '[^A-Za-z0-9_-]', '_')
    [void]$html.AppendLine("<section class=""server"" id=""$anchor"">")
    if (-not $m.Reachable) {
        [void]$html.AppendLine("<h2>$(HE $m.Srv)</h2><p class=""sub"">Serveur injoignable</p><div class=""verdict v-gray"">INJOIGNABLE<small>$(HE $m.Error)</small></div><p>Activer WinRM sur le serveur (<code>Enable-PSRemoting -Force</code>) ou y lancer le script en local.</p></section>")
        continue
    }
    [void]$html.AppendLine("<h2>$(HE $m.Srv)</h2><p class=""sub"">$(HE $m.Produit) - build $($m.Build).$($m.UBR)$(if ($m.IsDC) { ' - contrôleur de domaine' })</p>")
    $protTxt = ''
    if ($m.Protected -and ($m.AttackLevel -eq 'red' -or $m.AttackLevel -eq 'orange')) { $protTxt = '<small><b>Aujourd''hui : serveur protégé</b> (correctif installé et clés ASP.NET renouvelées). La compromission passée reste à instruire.</small>' }
    [void]$html.AppendLine('<div class="verdicts">')
    [void]$html.AppendLine("<div class=""verdict v-$($m.VulnLevel)""><span class=""axis"">Vulnérabilité</span>$(HE $m.VulnStatus)<small>$(HE $m.VulnDetail)</small></div>")
    [void]$html.AppendLine("<div class=""verdict v-$($m.AttackLevel)""><span class=""axis"">Attaque</span>$(HE $m.AttackStatus)<small>$(HE $m.AttackDetail)</small>$protTxt</div>")
    [void]$html.AppendLine('</div>')
    [void]$html.AppendLine("<div class=""resume""><h4>Résumé<button type=""button"" onclick=""copyResume(this)"">Copier</button></h4><p>$(HE $m.Resume)</p></div>")
    if ($m.RestoreInfo -and $m.IisPresent) { [void]$html.AppendLine("<div class=""restore-note""><b>Restauration.</b> $(HE $m.RestoreInfo)</div>") }

    # Fiches
    [void]$html.AppendLine('<div class="grid">')
    $pl = if ($m.PatchOk) { 'green' } elseif ($m.Exposed) { 'red' } else { 'orange' }
    $items = @("NemesIIS : <b>$(HE $m.Nem)</b>", "System.Web $(HE $m.Sw) (corrigé : $(HE $m.Target))", "MAJ Windows du 10/12 : <b>$(HE $m.Win)</b>")
    if ($m.KbTxt) { $items += (HE $m.KbTxt) }
    if ($m.Reboot) { $items += '<b>Redémarrage en attente</b>' }
    if ($m.IisPresent) {
        if ($m.KeysRotated) { $items += "Clés ASP.NET renouvelées <b>$(HE $m.KeysRotated)</b>" }
        elseif ($m.Exposed) { $items += '<b>Clés ASP.NET non renouvelées</b> depuis le début de la période' }
        if ($m.RotationAccounts) { $items += "Comptes : $(HE $m.RotationAccounts)" }
    }
    [void]$html.AppendLine("<div class=""fact t-$pl""><h4>Correctifs</h4><div class=""big"">$(if ($m.PatchOk) { 'À jour' } else { 'À FAIRE' })</div><ul><li>$($items -join '</li><li>')</li></ul></div>")

    $el = if ($m.Exposed) { 'orange' } else { 'green' }
    $items = @()
    if ($m.IisPresent) { $items = @("IIS : $(HE $m.IisEtat)", "ASP.NET 4 : $(if ($m.AspNet4) { 'installé' } else { 'absent' })", "$($m.Sites) site(s), $($m.PoolsV4) pool(s) .NET 4, $($m.PoolsV2) pool(s) .NET 2") }
    else { $items = @('IIS absent : non concerné par NemesIIS') }
    if ($m.MachineKeyExplicite) { $items += "machineKey explicite dans $($m.MachineKeyExplicite) web.config" }
    [void]$html.AppendLine("<div class=""fact t-$el""><h4>Exposition</h4><div class=""big"">$(if ($m.Exposed) { 'ASP.NET exposé' } else { 'Non exposé' })</div><ul><li>$($items -join '</li><li>')</li></ul></div>")

    if ($m.Hunt -and $m.IisPresent) {
        if ($m.HitsTotal -eq 0) {
            [void]$html.AppendLine('<div class="fact t-green"><h4>Attaques (journaux IIS)</h4><div class="big">Aucune</div><ul><li>Aucune requête NemesIIS dans les journaux disponibles</li></ul></div>')
        }
        else {
            $al = if ($m.SuccessBefore) { 'red' } elseif ($m.UnknownBefore) { 'orange' } else { 'green' }
            $items = @("Du $(HE (Format-Fr $m.First)) au $(HE (Format-Fr $m.Last))")
            if ($m.PatchDate) { $items += "Avant le correctif : <b>$($m.Before + $m.SameDay)</b> - après : $($m.After)" }
            $items += "$($m.Cmd) commande(s) système, $($m.Sondes) sonde(s) d'exécution de code"
            if ($m.SuccessBefore) { $items += "<b style=""color:var(--red)"">$($m.SuccessBefore) requête(s) compatible(s) avec un succès</b>" }
            elseif ($m.UnknownBefore) { $items += "<b style=""color:var(--orange)"">$($m.UnknownBefore) requête(s) au résultat incertain</b>, $($m.SureFail) en échec" }
            else { $items += "<b style=""color:var(--green)"">Toutes en échec</b> ($($m.SureFail) redirigée(s), rejetée(s) ou visant un dossier absent)" }
            if ($m.CompileText) { $items += "Compilation ASP.NET : $(HE $m.CompileText)" }
            if ($m.HttpErrHits) { $items += "$($m.HttpErrHits) rejetée(s) par HTTP.sys avant IIS" }
            $items += "$($m.Ips.Count) adresse(s) IP source(s)"
            [void]$html.AppendLine("<div class=""fact t-$al""><h4>Attaques (journaux IIS)</h4><div class=""big"">$($m.HitsTotal) requête(s), $(if ($m.SuccessBefore) { 'succès possible' } elseif ($m.UnknownBefore) { 'résultat incertain' } else { 'aucun succès' })</div><ul><li>$($items -join '</li><li>')</li></ul></div>")
        }
        if ($m.Gaps.Count) {
            $items = @()
            foreach ($g in $m.Gaps) {
                if ($g.Restored) { $items += "Absents du <b>$(HE $g.Text)</b> : période non restaurée (serveur d'origine)" }
                else { $items += "Absents du <b>$(HE $g.Text)</b> - dernière écriture avant : $(if ($g.LastWrite) { $g.LastWrite.ToString('dd/MM/yyyy HH:mm') } else { '?' })" }
            }
            $open = @($m.Gaps | Where-Object { -not $_.Restored }).Count
            if ($open) { $items += 'Jours où le serveur a habituellement du trafic : journaux supprimés, serveur arrêté, ou sauvegarde restaurée (relancer avec -RestoreDate)' }
            if ($m.QuietDays) { $items += "Non comptés : $(HE $m.QuietText), jours habituellement sans activité ($(HE $m.QuietBasis))" }
            $gl = if ($m.GapInWindow -and $m.Exposed) { 'orange' } elseif ($open) { 'yellow' } else { 'green' }
            $gt = if ($open) { 'Incomplets' } else { 'Complets depuis la restauration' }
            [void]$html.AppendLine("<div class=""fact t-$gl""><h4>Journaux IIS</h4><div class=""big"">$gt</div><ul><li>$($items -join '</li><li>')</li></ul></div>")
        }
        elseif ($m.QuietDays) { [void]$html.AppendLine("<div class=""fact t-green""><h4>Journaux IIS</h4><div class=""big"">Complets</div><ul><li>Un journal pour chaque jour d'activité</li><li>Sans journal : $(HE $m.QuietText), jours habituellement sans activité ($(HE $m.QuietBasis))</li></ul></div>") }
        else { [void]$html.AppendLine('<div class="fact t-green"><h4>Journaux IIS</h4><div class="big">Complets</div><ul><li>Un journal pour chaque jour de la période</li></ul></div>') }
    }
    if ($m.Hunt) {
        $tl = if ($m.Suspects) { 'red' } elseif ($m.ToValidate) { 'yellow' } else { 'green' }
        [void]$html.AppendLine("<div class=""fact t-$tl""><h4>Traces système</h4><div class=""big"">$($m.Suspects) suspecte(s) - $($m.ToValidate) à valider</div><ul><li>$($m.InfoCount) élément(s) pour information (éditeurs signés, logiciels connus)</li></ul></div>")
    }
    [void]$html.AppendLine('</div>')

    # Chronologie
    if ($m.Hunt -and $m.IisPresent) {
        $max = [math]::Max(1, (@($m.Days | ForEach-Object { $_.Count }) | Measure-Object -Maximum).Maximum)
        [void]$html.AppendLine('<h3>Chronologie des requêtes d''attaque</h3><div class="chart">')
        foreach ($dd in $m.Days) {
            $lbl = $dd.Date.ToString('dd/MM'); $cls = 'day'; $extra = ''
            if ($dd.IsPatch) { $cls += ' patch'; $extra = '<br>correctif' }
            if ($dd.IsRestore) { $cls += ' restore'; $extra += '<br>sauvegarde' }
            if (-not $dd.HasLog -and $dd.Restored) {
                [void]$html.AppendLine("<div class=""$cls"" title=""$lbl : période non restaurée (serveur d'origine)""><div class=""cnt"">-</div><div class=""bar norestore""></div><div class=""lbl"">$lbl$extra<br><span style=""font-weight:400"">non restauré</span></div></div>")
                continue
            }
            if (-not $dd.HasLog -and ($dd.Quiet -or $dd.IsToday)) {
                $why = if ($dd.IsToday) { 'aujourd''hui' } else { 'sans activité' }
                [void]$html.AppendLine("<div class=""$cls"" title=""$lbl : pas de journal, jour habituellement sans activité (non compté comme manquant)""><div class=""cnt"">-</div><div class=""bar quiet""></div><div class=""lbl"">$lbl$extra<br><span style=""font-weight:400"">$why</span></div></div>")
                continue
            }
            if (-not $dd.HasLog) {
                [void]$html.AppendLine("<div class=""$cls"" title=""$lbl : aucun journal IIS""><div class=""cnt"">-</div><div class=""bar missing""></div><div class=""lbl"">$lbl$extra<br><span style=""font-weight:400"">pas de journal</span></div></div>")
                continue
            }
            if ($dd.Count -eq 0) {
                [void]$html.AppendLine("<div class=""$cls"" title=""$lbl : aucune requête""><div class=""cnt"">0</div><div class=""bar zero""></div><div class=""lbl"">$lbl$extra</div></div>")
                continue
            }
            $hgt = [math]::Max(6, [math]::Round($dd.Count / $max * 130))
            $bc = if ($dd.Cmd) { 'cmd' } elseif ($dd.Sonde) { 'sonde' } else { 'recon' }
            $tt = "$lbl : $($dd.Count) requête(s), $($dd.Cmd) commande(s) système, $($dd.Success) succès possible(s)"
            [void]$html.AppendLine("<div class=""$cls"" title=""$(HE $tt)""><div class=""cnt"">$($dd.Count)</div><div class=""bar $bc"" style=""height:$($hgt)px""></div><div class=""lbl"">$lbl$extra</div></div>")
        }
        $legend = '</div><p class="legend"><i style="background:var(--red)"></i>avec commandes système<i style="background:var(--orange)"></i>sondes et charges NemesIIS<i style="background:#ffb74d"></i>reconnaissance<i style="background:repeating-linear-gradient(45deg,#eceff1,#eceff1 3px,#cfd8dc 3px,#cfd8dc 6px)"></i>aucun journal ce jour-là'
        if ($restoreAt) { $legend += '<i style="background:repeating-linear-gradient(45deg,#e3f2fd,#e3f2fd 3px,#90caf9 3px,#90caf9 6px)"></i>période non restaurée' }
        $legend += '<i style="background:repeating-linear-gradient(90deg,#f1f3f5,#f1f3f5 3px,#dde2e7 3px,#dde2e7 6px)"></i>sans activité habituelle (non compté)<i style="outline:2px solid var(--green)"></i>jour du correctif</p>'
        [void]$html.AppendLine($legend)
    }

    # Actions
    if ($m.Todo.Count) {
        [void]$html.AppendLine('<h3>À faire</h3><ol class="todo">')
        foreach ($t in $m.Todo) { [void]$html.AppendLine("<li>$(HE $t)</li>") }
        [void]$html.AppendLine('</ol>')
    }

    # IP sources
    if ($m.Ips.Count) {
        [void]$html.AppendLine('<h3>Adresses IP sources</h3><table><tr><th>IP</th><th>Type</th><th>Requêtes</th><th>Première</th><th>Dernière</th><th>Commandes</th><th>Sondes</th><th>Statuts HTTP</th><th>Succès possible</th></tr>')
        foreach ($r in $m.Ips) {
            [void]$html.AppendLine("<tr><td><code>$(HE $r.'IP source')</code></td><td>$(HE $r.Type)</td><td class=""num"">$($r.Requetes)</td><td>$(HE (Format-Fr $r.'Première'))</td><td>$(HE (Format-Fr $r.'Dernière'))</td><td class=""num"">$($r.'Commandes système')</td><td class=""num"">$($r.Sondes)</td><td>$(HE $r.Statuts)</td><td>$(if ($r.'Succès possible') { Get-Badge $r.'Succès possible' 'red' } else { Get-Badge 'non' 'green' })</td></tr>")
        }
        [void]$html.AppendLine('</table>')
    }

    # Requêtes
    if ($m.Hits.Count) {
        $shown = @($m.Hits | Sort-Object 'Date et heure' | Select-Object -First 400)
        [void]$html.AppendLine("<details><summary>Requêtes d'attaque ($($m.HitsTotal)$(if ($m.HitsTotal -gt $shown.Count) { ", $($shown.Count) affichées : détail complet dans 02-Requetes-NemesIIS.csv" }))</summary>")
        [void]$html.AppendLine('<table><tr><th>Date et heure</th><th>IP</th><th>Statut</th><th>Résultat probable</th><th>Type</th><th>Correctif</th><th>Cible présente</th><th>Compilation</th><th>Site</th><th>Requête</th></tr>')
        foreach ($r in $shown) {
            $rl = if ($r.Type -eq 'Reconnaissance') { 'gray' } elseif (Test-Success $r.'Résultat probable') { 'red' } elseif (Test-Uncertain $r.'Résultat probable') { 'orange' } else { 'green' }
            $tl = switch ($r.Type) { 'Commande système' { 'red' } 'Sonde (exécution de code)' { 'orange' } 'Charge NemesIIS' { 'yellow' } default { 'gray' } }
            [void]$html.AppendLine("<tr><td style=""white-space:nowrap"">$(HE (Format-Fr $r.'Date et heure' 'dd/MM/yyyy HH:mm:ss'))</td><td><code>$(HE $r.'IP source')</code></td><td class=""num"">$(HE $r.Statut)</td><td>$(Get-Badge $r.'Résultat probable' $rl)</td><td>$(Get-Badge $r.Type $tl)</td><td>$(HE $r.'Par rapport au correctif')</td><td>$(HE $r.'Cible présente')</td><td>$(HE $r.'Compilation ASP.NET')</td><td>$(HE $r.Site)</td><td><code>$(HE $r.Requete)</code></td></tr>")
        }
        [void]$html.AppendLine('</table></details>')
    }

    # Traces
    if ($m.Hunt) {
        $main = @($m.Traces | Where-Object { $_.Niveau -ne 'Info' })
        $info = @($m.Traces | Where-Object { $_.Niveau -eq 'Info' })
        if ($main.Count) {
            [void]$html.AppendLine("<details open><summary>Traces système à examiner ($($main.Count))</summary><table><tr><th>Niveau</th><th>Catégorie</th><th>Élément</th><th>Date</th><th>Détail</th></tr>")
            foreach ($r in $main) { [void]$html.AppendLine("<tr><td>$(Get-Badge $r.Niveau (Get-TraceLevel $r.Niveau))</td><td>$(HE $r.Categorie)</td><td><code>$(HE $r.Element)</code></td><td style=""white-space:nowrap"">$(HE (Format-Fr $r.Date))</td><td>$(HE $r.Detail)</td></tr>") }
            [void]$html.AppendLine('</table></details>')
        }
        if ($info.Count) {
            [void]$html.AppendLine("<details><summary>Éléments pour information ($($info.Count))</summary><table><tr><th>Catégorie</th><th>Élément</th><th>Date</th><th>Détail</th></tr>")
            foreach ($r in $info) { [void]$html.AppendLine("<tr><td>$(HE $r.Categorie)</td><td><code>$(HE $r.Element)</code></td><td style=""white-space:nowrap"">$(HE (Format-Fr $r.Date))</td><td>$(HE $r.Detail)</td></tr>") }
            [void]$html.AppendLine('</table></details>')
        }
    }

    # Journaux
    if ($m.Logs.Count) {
        [void]$html.AppendLine("<details><summary>Fichiers de journaux IIS ($($m.Logs.Count))</summary><table><tr><th>Site</th><th>Fichier</th><th>Jour</th><th>Taille (Ko)</th><th>Dernière écriture</th></tr>")
        foreach ($r in @($m.Logs | Sort-Object Site, Jour)) { [void]$html.AppendLine("<tr><td>$(HE $r.Site)</td><td><code>$(HE $r.Fichier)</code></td><td>$(HE (Format-Fr $r.Jour 'dd/MM/yyyy'))</td><td class=""num"">$($r.'Taille (Ko)')</td><td>$(HE (Format-Fr $r.'Modifié le'))</td></tr>") }
        [void]$html.AppendLine('</table></details>')
    }
    [void]$html.AppendLine('</section>')
}

[void]$html.AppendLine('</main><footer><h3>Comment lire ce rapport</h3><ul>')
[void]$html.AppendLine('<li><b>Correctifs</b> : contrôle de la version réelle de System.Web.dll, plus fiable que la seule présence du KB (le KB apparaît avant le redémarrage).</li>')
[void]$html.AppendLine('<li><b>Jours sans activité</b> : IIS ne crée le journal d''un jour qu''à la première requête. Un jour habituellement vide (week-end, jour férié sur un serveur utilisé aux heures de bureau) n''est pas compté comme manquant. L''habitude est mesurée sur les 8 semaines de journaux avant la période ; sans historique, seuls les week-ends sont concernés. Le jour en cours n''est jamais compté.</li>')
[void]$html.AppendLine('<li><b>Deux verdicts</b> : « Vulnérabilité » dit si le serveur peut être exploité aujourd''hui (correctifs, ASP.NET actif). « Attaque » dit s''il a été visé et avec quel résultat, d''après les journaux IIS et les traces système. « Attaqué en ce moment » = dernière tentative il y a moins de 24 h. Un serveur peut être corrigé et avoir été attaqué avant le correctif.</li>')
[void]$html.AppendLine('<li><b>Résultat probable</b> : une requête redirigée (3xx) ou rejetée par HTTP.sys n''atteint pas le moteur ASP.NET. Une requête 4xx qui vise un dossier WinSxS absent du serveur ne peut pas avoir fonctionné (« échec certain »). Une réponse 2xx ou 5xx est compatible avec une exploitation réussie (l''exploit public renvoie souvent 500). Ces conclusions ne valent que pour les requêtes présentes dans les journaux.</li>')
[void]$html.AppendLine('<li><b>Compilation ASP.NET</b> : une exploitation réussie oblige ASP.NET à compiler la page piégée, ce qui crée des fichiers dans « Temporary ASP.NET Files ». Aucun fichier créé dans les minutes qui suivent une requête = « échec probable ». Un fichier créé = « compilation observée » : à analyser, car une compilation légitime au même moment reste possible. Le contrôle n''est fait que si le dossier contient des fichiers antérieurs à la requête ; ASP.NET ou un attaquant peut toutefois supprimer des fichiers compilés, d''où « probable » et non « certain ».</li>')
[void]$html.AppendLine('<li><b>Restauration</b> : avec -RestoreDate, les jours sans journal juste après la date de la sauvegarde sont marqués « non restauré ». Ils concernent le serveur d''origine, que cet audit ne voit pas.</li>')
[void]$html.AppendLine('<li><b>Contrôleurs de domaine</b> : les comptes du domaine ne sont pas listés comme comptes locaux ; le script relève les comptes et ordinateurs créés pendant la période, les groupes privilégiés modifiés, les délégations et les GPO modifiées.</li>')
[void]$html.AppendLine('<li><b>Types</b> : reconnaissance (repérage), charge NemesIIS (tentative d''exploitation), sonde (preuve d''exécution de code ASP.NET), commande système (exécution de commandes Windows).</li>')
[void]$html.AppendLine('<li><b>Journaux manquants</b> : la dernière écriture avant un trou date une éventuelle sauvegarde restaurée. Ce qui s''est passé pendant le trou n''est plus visible sur ce serveur.</li>')
[void]$html.AppendLine('<li><b>Traces</b> : « Suspect » = correspond à la campagne ou à une technique d''attaque connue ; « À valider » = inhabituel, à confirmer ; « Info » = éditeur signé ou logiciel connu.</li>')
[void]$html.AppendLine('<li>Les heures des journaux IIS (UTC) sont converties en heure locale. Un indice n''est pas une preuve, et l''absence d''indice ne prouve pas l''absence de compromission.</li>')
[void]$html.AppendLine('</ul></footer><script>window.addEventListener("beforeprint",function(){document.querySelectorAll("details").forEach(function(d){d.open=true})});')
[void]$html.AppendLine('function copyResume(b){var t=b.parentNode.parentNode.querySelector("p").innerText;function ok(){b.textContent="Copié";setTimeout(function(){b.textContent="Copier"},1500)}if(navigator.clipboard&&window.isSecureContext){navigator.clipboard.writeText(t).then(ok)}else{var a=document.createElement("textarea");a.value=t;document.body.appendChild(a);a.select();try{document.execCommand("copy");ok()}catch(e){}document.body.removeChild(a)}}')
[void]$html.AppendLine('</script></body></html>')

#endregion
#region ===================================================================== EXPORTS

$outDir = Join-Path $OutputPath "NemesIIS-audit-$stamp"
New-Item -ItemType Directory -Path $outDir -Force | Out-Null
$csvArgs = @{ NoTypeInformation = $true; Encoding = $enc; Delimiter = ';' }
$utf8Bom = New-Object System.Text.UTF8Encoding($true)

$summary = foreach ($m in $sorted) {
    if (-not $m.Reachable) { [pscustomobject]@{ Serveur = $m.Srv; 'Vulnérabilité' = 'INJOIGNABLE'; 'Détail vulnérabilité' = $m.Error; 'Résumé' = $m.Resume }; continue }
    [pscustomobject]@{
        Serveur = $m.Srv; OS = "$($m.Produit) ($($m.Build).$($m.UBR))"; 'Contrôleur de domaine' = $(if ($m.IsDC) { 'oui' } else { 'non' }); 'Vulnérabilité' = $m.VulnStatus; 'Détail vulnérabilité' = $m.VulnDetail; Attaque = $m.AttackStatus; 'Détail attaque' = $m.AttackDetail; 'Résumé' = $m.Resume
        Correctifs = $(if ($m.PatchOk) { 'OK' } else { 'À FAIRE' }); NemesIIS = $m.Nem; 'System.Web' = $m.Sw; 'Version corrigée' = $m.Target
        'MAJ Windows 10/12' = $m.Win; 'KB trouvés' = $m.KbTxt; 'Correctif .NET installé le' = $(if ($m.PatchDate) { $m.PatchDate.ToString('dd/MM/yyyy') } else { '' })
        'Redémarrage en attente' = $(if ($m.Reboot) { 'oui' } else { 'non' }); 'ASP.NET exposé' = $(if ($m.Exposed) { 'oui' } else { 'non' })
        'Requêtes d''attaque' = $(if ($m.Hunt) { $m.HitsTotal } else { '' }); 'Première' = Format-Fr $m.First; 'Dernière' = Format-Fr $m.Last
        'Avant correctif' = $(if ($m.Hunt) { $m.Before + $m.SameDay } else { '' }); 'Après correctif' = $(if ($m.Hunt) { $m.After } else { '' })
        'Commandes système' = $(if ($m.Hunt) { $m.Cmd } else { '' }); 'Succès possible' = $(if ($m.Hunt) { $m.SuccessBefore } else { '' })
        'Résultat incertain' = $(if ($m.Hunt) { $m.UnknownBefore } else { '' }); 'Compilation ASP.NET' = $m.CompileText
        'Journaux manquants' = $m.GapText; 'Jours sans activité' = $m.QuietText; 'Période non restaurée' = $m.RestoredText; 'Clés ASP.NET renouvelées' = $m.KeysRotated; 'Traces suspectes' = $(if ($m.Hunt) { $m.Suspects } else { '' }); 'Traces à valider' = $(if ($m.Hunt) { $m.ToValidate } else { '' })
        'À faire' = ($m.Todo -join ' | ')
    }
}
$summaryCols = @('Serveur', 'OS', 'Contrôleur de domaine', 'Vulnérabilité', 'Détail vulnérabilité', 'Attaque', 'Détail attaque', 'Résumé', 'Correctifs', 'NemesIIS', 'System.Web', 'Version corrigée', 'MAJ Windows 10/12', 'KB trouvés',
    'Correctif .NET installé le', 'Redémarrage en attente', 'ASP.NET exposé', 'Requêtes d''attaque', 'Première', 'Dernière', 'Avant correctif',
    'Après correctif', 'Commandes système', 'Succès possible', 'Résultat incertain', 'Compilation ASP.NET', 'Journaux manquants', 'Jours sans activité', 'Période non restaurée', 'Clés ASP.NET renouvelées', 'Traces suspectes', 'Traces à valider', 'À faire')
$summary | Select-Object $summaryCols | Export-Csv -LiteralPath (Join-Path $outDir '01-Synthese.csv') @csvArgs
if ($allHits.Count)   { $allHits | Select-Object Serveur, 'Date et heure', 'IP source', 'X-Forwarded-For', Statut, 'Résultat probable', Type, 'Par rapport au correctif', 'Cible WinSxS', 'Cible présente', 'Compilation ASP.NET', Site, Fichier, Requete | Sort-Object Serveur, 'Date et heure' | Export-Csv -LiteralPath (Join-Path $outDir '02-Requetes-NemesIIS.csv') @csvArgs }
if ($allIps.Count)    { $allIps | Export-Csv -LiteralPath (Join-Path $outDir '03-IP-sources.csv') @csvArgs }
if ($allTraces.Count) { $allTraces | Export-Csv -LiteralPath (Join-Path $outDir '04-Traces-systeme.csv') @csvArgs }
if ($allLogs.Count)   { $allLogs | Sort-Object Serveur, Site, Jour | Export-Csv -LiteralPath (Join-Path $outDir '05-Journaux-IIS.csv') @csvArgs }
$htmlPath = Join-Path $outDir '00-Rapport.html'
[IO.File]::WriteAllText($htmlPath, $html.ToString(), $utf8Bom)

Out-Line ''
Out-Line "  Rapport HTML : $htmlPath" 'Cyan'
Out-Line "  Exports CSV  : $outDir" 'Cyan'
[IO.File]::WriteAllText((Join-Path $outDir '00-Rapport.txt'), $script:ReportText.ToString(), $utf8Bom)

if ($fromMenu) {
    Write-Host ''
    if ((Read-Host '  Ouvrir le rapport HTML ? (O/n)') -notmatch '^(n|non|no)$') { Invoke-Item -LiteralPath $htmlPath }
    Read-Host '  Appuyez sur Entrée pour fermer' | Out-Null
}

#endregion