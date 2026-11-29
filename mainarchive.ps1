<#
.SYNOPSIS
    Ferramenta de Analise Profunda, Offline e Limpeza de Sistema - Silva.Flx7 (v3.2)
#>

try {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
} catch {}

# Configuracoes de Interface (Fundo Preto, Texto Verde)
$Host.UI.RawUI.BackgroundColor = "Black"
$Host.UI.RawUI.ForegroundColor = "Green"
$Host.UI.RawUI.WindowTitle = "Silva.Flx7 - Deep Security & System Cleaner"
Clear-Host

$Global:IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$Global:AmeacasDetectadas = [System.Collections.Generic.List[PSObject]]::new()
$Global:CacheAssinaturas = @{}

function Show-Banner {
    Clear-Host
    $statusPriv = if ($Global:IsAdmin) { "[MODO: ADMINISTRADOR]" } else { "[MODO: USUARIO PADRAO - RISCO DE ACESSO NEGADO]" }
    $corPriv = if ($Global:IsAdmin) { "Green" } else { "Yellow" }

    Write-Host "==================================================================================" -ForegroundColor DarkGreen
    Write-Host "   _____ _ _                ______ _      ______ " -ForegroundColor Green
    Write-Host "  / ____(_) |              |  ____| |    |____  |" -ForegroundColor Green
    Write-Host " | (___  _| |_   ____ _    | |__  | |_  __   / / " -ForegroundColor Green
    Write-Host "  \___ \| | \ \ / / _' |   |  __| | \ \/ /  / /  " -ForegroundColor Green
    Write-Host "  ____) | | |\ V / (_| | _ | |    | |>  <  / /   " -ForegroundColor Green
    Write-Host " |_____/|_|_| \_/ \__,_|(_)|_|    |_/_/\_\/_/    " -ForegroundColor Green
    Write-Host "                                                 [ Watermark: Silva.Flx7 ]" -ForegroundColor DarkGreen
    Write-Host "==================================================================================" -ForegroundColor DarkGreen
    Write-Host "  SISTEMA DE VARREDURA HEURISTICA, OFFLINE, REGISTRO E LIMPEZA" -ForegroundColor White
    Write-Host "  $statusPriv" -ForegroundColor $corPriv
    Write-Host "==================================================================================" -ForegroundColor DarkGreen
    Write-Host ""
}

function Test-HasAttribute {
    param (
        [System.IO.FileAttributes]$Attributes,
        [System.IO.FileAttributes]$Flag
    )
    return (([int]$Attributes -band [int]$Flag) -ne 0)
}

function Clear-FileAttributesSafe {
    param ([string]$Caminho)
    if ([string]::IsNullOrWhiteSpace($Caminho)) { return }
    if (-not (Test-Path -LiteralPath $Caminho)) { return }
    try {
        $item = Get-Item -LiteralPath $Caminho -Force -ErrorAction Stop
        $mascaraLimpeza = [System.IO.FileAttributes]::ReadOnly -bor [System.IO.FileAttributes]::Hidden -bor [System.IO.FileAttributes]::System
        $novosAtributos = [System.IO.FileAttributes](([int]$item.Attributes) -band (-bnot [int]$mascaraLimpeza))
        [System.IO.File]::SetAttributes($Caminho, $novosAtributos)
    } catch {
        # Prossegue para tentativa de remocao mesmo sem alterar atributos
    }
}

function Escape-PsWildcard {
    param ([string]$Texto)
    if ([string]::IsNullOrEmpty($Texto)) { return $Texto }
    return ($Texto -replace '(\[|\])', '`$1')
}

function Get-NextThreatId {
    if ($Global:AmeacasDetectadas.Count -eq 0) { return 1 }
    $maxId = ($Global:AmeacasDetectadas | Measure-Object -Property ID -Maximum).Maximum
    return ([int]$maxId + 1)
}

function Add-Threat {
    param (
        [string]$Categoria,
        [string]$AlvoChave,
        [string]$CaminhoArquivo,
        [string]$Detalhes,
        [string]$TipoObjeto
    )

    $chaveUnica = "$TipoObjeto|$AlvoChave|$CaminhoArquivo"
    if (-not ($Global:AmeacasDetectadas | Where-Object { $_.ChaveUnica -eq $chaveUnica })) {
        $Global:AmeacasDetectadas.Add([PSCustomObject]@{
            ID             = Get-NextThreatId
            ChaveUnica     = $chaveUnica
            Categoria      = $Categoria
            AlvoChave      = $AlvoChave
            CaminhoArquivo = $CaminhoArquivo
            Detalhes       = $Detalhes
            TipoObjeto     = $TipoObjeto
        })
    }
}

function Update-Progress {
    param (
        [int]$Percentual,
        [string]$StatusTexto,
        [switch]$FinalizarLinha
    )
    $pctClamp = [math]::Min([math]::Max($Percentual, 0), 100)
    $larguraBarra = 40
    $preenchido = [math]::Round(($pctClamp / 100) * $larguraBarra)
    $vazio = $larguraBarra - $preenchido
    $barra = ("#" * $preenchido) + ("-" * $vazio)

    $linhaBase = "  [$barra] $pctClamp% - $StatusTexto"
    $larguraConsole = 0
    try { $larguraConsole = $Host.UI.RawUI.BufferSize.Width } catch {}

    if ($larguraConsole -gt 20) {
        if ($linhaBase.Length -lt ($larguraConsole - 1)) {
            $linhaBase = $linhaBase.PadRight($larguraConsole - 1, ' ')
        } else {
            $linhaBase = $linhaBase.Substring(0, $larguraConsole - 1)
        }
    }

    Write-Host "`r$linhaBase" -NoNewline -ForegroundColor Green
    if ($FinalizarLinha) { Write-Host "" }
}

function Test-AssinaturaValida {
    param ([string]$Caminho)

    if ([string]::IsNullOrWhiteSpace($Caminho)) {
        return $false
    }
    if ($Global:CacheAssinaturas.ContainsKey($Caminho)) {
        return [bool]$Global:CacheAssinaturas[$Caminho]
    }
    if (-not (Test-Path -LiteralPath $Caminho -PathType Leaf)) {
        $Global:CacheAssinaturas[$Caminho] = $false
        return $false
    }
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $Caminho -ErrorAction SilentlyContinue
        $valida = ($null -ne $sig -and $sig.Status -eq "Valid")
        $Global:CacheAssinaturas[$Caminho] = $valida
        return $valida
    } catch {
        $Global:CacheAssinaturas[$Caminho] = $false
        return $false
    }
}

function Invoke-InspectRunKeys {
    param (
        [string[]]$ChavesPs,
        [string]$PadraoSuspeito
    )

    foreach ($chave in $ChavesPs) {
        if (-not (Test-Path -LiteralPath $chave)) { continue }
        $props = Get-ItemProperty -LiteralPath $chave -ErrorAction SilentlyContinue
        if (-not $props) { continue }
        foreach ($prop in $props.PSObject.Properties) {
            if ($prop.Name -match "^PS") { continue }
            $val = [string]$prop.Value
            if ($val -imatch $PadraoSuspeito) {
                Add-Threat -Categoria "Virus de Script / Residente / Trojan" `
                           -AlvoChave "$chave|$($prop.Name)" `
                           -CaminhoArquivo "" `
                           -Detalhes "Inicializacao com padrao suspeito: $val" `
                           -TipoObjeto "Registro"
            }
        }
    }
}

function Invoke-InspectIfeoKeys {
    param ([string]$IfeoPsPath)

    if (-not (Test-Path -LiteralPath $IfeoPsPath)) { return }
    $subChavesIfeo = Get-ChildItem -LiteralPath $IfeoPsPath -ErrorAction SilentlyContinue
    foreach ($sub in $subChavesIfeo) {
        $dbgProp = Get-ItemProperty -LiteralPath $sub.PSPath -Name "Debugger" -ErrorAction SilentlyContinue
        if ($dbgProp -and -not [string]::IsNullOrWhiteSpace($dbgProp.Debugger)) {
            Add-Threat -Categoria "Rootkit / Sequestro de Execucao (IFEO)" `
                       -AlvoChave "$($sub.PSPath)|Debugger" `
                       -CaminhoArquivo "" `
                       -Detalhes "Debugger acoplado ao binario $($sub.PSChildName): $($dbgProp.Debugger)" `
                       -TipoObjeto "IFEO"
        }
    }
}

# ==============================================================================
# MODULO 1: LIMPEZA DE ARQUIVOS INUTEIS
# ==============================================================================
function Invoke-JunkClean {
    Show-Banner
    Write-Host "  [INICIANDO LIMPEZA DE ARQUIVOS TEMPORARIOS E INUTEIS]" -ForegroundColor Yellow
    Write-Host "  Marca d'agua: Silva.Flx7`n" -ForegroundColor DarkGreen

    $alvos = @(
        @{ Nome = "Pasta Temp do Windows"; Caminho = "$env:SystemRoot\Temp" },
        @{ Nome = "Pasta %TEMP% do Usuario"; Caminho = $env:TEMP },
        @{ Nome = "Cache de Pre-carregamento (Prefetch)"; Caminho = "$env:SystemRoot\Prefetch" },
        @{ Nome = "Cache de Miniaturas do Explorer"; Caminho = "$env:LOCALAPPDATA\Microsoft\Windows\Explorer" }
    )

    $totalEtapas = $alvos.Count + 1
    $etapaAtual = 0
    $espacoLiberado = 0

    foreach ($alvo in $alvos) {
        $etapaAtual++
        $pct = [int][math]::Floor(($etapaAtual / $totalEtapas) * 100)
        Update-Progress -Percentual $pct -StatusTexto "Limpando: $($alvo.Nome)"

        if (Test-Path -LiteralPath $alvo.Caminho) {
            $itens = if ($alvo.Nome -like "*Miniaturas*") {
                Get-ChildItem -LiteralPath $alvo.Caminho -Filter "thumbcache_*.db" -Force -ErrorAction SilentlyContinue
            } else {
                Get-ChildItem -LiteralPath $alvo.Caminho -Force -Recurse -ErrorAction SilentlyContinue |
                    Where-Object { -not (Test-HasAttribute -Attributes $_.Attributes -Flag ([System.IO.FileAttributes]::ReparsePoint)) } |
                    Sort-Object { $_.FullName.Length } -Descending
            }

            foreach ($item in $itens) {
                if (-not (Test-Path -LiteralPath $item.FullName)) { continue }
                try {
                    if (-not $item.PSIsContainer) {
                        $tamanhoItem = $item.Length
                        Clear-FileAttributesSafe -Caminho $item.FullName
                        Remove-Item -LiteralPath $item.FullName -Force -ErrorAction Stop
                        $espacoLiberado += $tamanhoItem
                    } elseif ($alvo.Nome -notlike "*Miniaturas*") {
                        $restantes = Get-ChildItem -LiteralPath $item.FullName -Force -Recurse -ErrorAction SilentlyContinue
                        if (-not $restantes -or @($restantes).Count -eq 0) {
                            Clear-FileAttributesSafe -Caminho $item.FullName
                            Remove-Item -LiteralPath $item.FullName -Force -ErrorAction Stop
                        }
                    }
                } catch {
                    # Ignora arquivos ou pastas bloqueados em uso pelo sistema
                }
            }
        }
        Start-Sleep -Milliseconds 250
    }

    $etapaAtual++
    Update-Progress -Percentual 100 -StatusTexto "Esvaziando Lixeira do Sistema..." -FinalizarLinha
    $shell = $null
    $lixeira = $null
    try {
        $shell = New-Object -ComObject Shell.Application
        $lixeira = $shell.Namespace(10)
        $bytesLixeira = 0
        if ($lixeira) {
            foreach ($obj in $lixeira.Items()) {
                try { $bytesLixeira += [int64]$obj.Size } catch {}
            }
        }
        Clear-RecycleBin -Force -ErrorAction Stop
        $espacoLiberado += $bytesLixeira
    } catch {
        # Lixeira vazia ou indisponivel na sessao atual
    } finally {
        if ($null -ne $lixeira) { [void][System.Runtime.Interopservices.Marshal]::ReleaseComObject($lixeira) }
        if ($null -ne $shell) { [void][System.Runtime.Interopservices.Marshal]::ReleaseComObject($shell) }
    }
    Start-Sleep -Milliseconds 350

    $mbLiberados = [math]::Round($espacoLiberado / 1MB, 2)
    Write-Host "`n  [CONCLUIDO] Limpeza finalizada com sucesso! Espaco recuperado: $mbLiberados MB." -ForegroundColor Green
    Write-Host "  Assinado: Silva.Flx7`n" -ForegroundColor DarkGreen
}

# ==============================================================================
# MODULO 2: ANALISE PROFUNDA DE VIRUS E MALWARES (SISTEMA ATIVO)
# ==============================================================================
function Invoke-VirusScan {
    Show-Banner
    Write-Host "  [VARREDURA PROFUNDA DE AMEACAS EM ANDAMENTO - SILVA.FLX7]" -ForegroundColor Yellow
    Write-Host "  Analisando heuristica combinada, assinaturas, registro e memoria...`n" -ForegroundColor DarkGreen

    $Global:AmeacasDetectadas = [System.Collections.Generic.List[PSObject]]::new()
    $Global:CacheAssinaturas = @{}

    # 1. Arquivo HOSTS
    Update-Progress -Percentual 10 -StatusTexto "Verificando arquivo HOSTS e redirecionamentos..."
    $hostsPath = "$env:SystemRoot\System32\drivers\etc\hosts"
    if (Test-Path -LiteralPath $hostsPath) {
        $linhasHosts = Get-Content -LiteralPath $hostsPath -ErrorAction SilentlyContinue |
            Where-Object { $_ -notmatch "^\s*#" -and $_ -match "\S" }
        foreach ($linha in $linhasHosts) {
            if ($linha -notmatch "^\s*(127\.0\.0\.1|0\.0\.0\.0|::1)\s+(localhost|localhost\.localdomain)\s*$") {
                Add-Threat -Categoria "Sequestrador de Navegador / Redirecionamento" `
                           -AlvoChave $hostsPath `
                           -CaminhoArquivo $hostsPath `
                           -Detalhes "Entrada fora do padrao no HOSTS: $linha" `
                           -TipoObjeto "Hosts"
            }
        }
    }
    Start-Sleep -Milliseconds 250

    # 2. Chaves de Registro Run / RunOnce e IFEO (Debugger)
    Update-Progress -Percentual 25 -StatusTexto "Inspecionando Chaves de Registro e IFEO..."
    $chavesRun = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
    )

    $padraoComandoSuspeito = "(-enc\b|-encodedcommand\b|frombase64string|invoke-expression|\biex\b|downloadstring|wscript|cscript|mshta|regsvr32\s+/i:|%TEMP%|%APPDATA%|\\AppData\\Local\\Temp\\|\\Temp\\)"

    Invoke-InspectRunKeys -ChavesPs $chavesRun -PadraoSuspeito $padraoComandoSuspeito
    Invoke-InspectIfeoKeys -IfeoPsPath "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
    Start-Sleep -Milliseconds 250

    # 3. Processos Ativos
    Update-Progress -Percentual 45 -StatusTexto "Analisando Processos Ativos e Assinaturas..."
    $processos = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue
    foreach ($proc in $processos) {
        $exePath = [string]$proc.ExecutablePath
        $cmdLine = [string]$proc.CommandLine

        if (-not [string]::IsNullOrWhiteSpace($cmdLine) -and ($cmdLine -imatch "(xmrig|stratum\+tcp://|minerd|-encodedcommand|-w\s+hidden|bypass\s+-file|downloadstring)")) {
            Add-Threat -Categoria "Cryptojacker / Backdoor / Virus de Script" `
                       -AlvoChave "PID:$($proc.ProcessId)" `
                       -CaminhoArquivo $exePath `
                       -Detalhes "Processo $($proc.Name) com linha de comando suspeita: $cmdLine" `
                       -TipoObjeto "Processo"
            continue
        }

        if ($exePath -and ($exePath -imatch "\\AppData\\Local\\Temp\\|\\Users\\Public\\|\\ProgramData\\")) {
            $assinaturaValida = Test-AssinaturaValida -Caminho $exePath
            $temAtributoOculto = $false
            if (Test-Path -LiteralPath $exePath -PathType Leaf) {
                $attr = (Get-Item -LiteralPath $exePath -Force -ErrorAction SilentlyContinue).Attributes
                $temAtributoOculto = Test-HasAttribute -Attributes $attr -Flag ([System.IO.FileAttributes]::Hidden)
            }

            if (-not $assinaturaValida -and $temAtributoOculto) {
                Add-Threat -Categoria "Trojan / Spyware / Keylogger / Botnet" `
                           -AlvoChave "PID:$($proc.ProcessId)" `
                           -CaminhoArquivo $exePath `
                           -Detalhes "Executavel oculto e sem assinatura valida em diretorio usuario/publico." `
                           -TipoObjeto "Processo"
            }
        }
    }
    Start-Sleep -Milliseconds 250

    # 4. Arquivos Ocultos/Sistema em pastas de usuario/publico
    Update-Progress -Percentual 65 -StatusTexto "Varrendo Arquivos Ocultos e Scripts Suspeitos..."
    $diretoriosAlvo = @(
        "$env:APPDATA",
        "$env:LOCALAPPDATA",
        "$env:ProgramData",
        "C:\Users\Public"
    )
    $extensoesCriticas = @(".exe", ".scr", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".bat", ".cmd", ".ps1", ".hta", ".pif")

    foreach ($dir in $diretoriosAlvo) {
        if (-not (Test-Path -LiteralPath $dir)) { continue }

        $arquivos = Get-ChildItem -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue |
            Where-Object {
                -not $_.PSIsContainer -and
                -not (Test-HasAttribute -Attributes $_.Attributes -Flag ([System.IO.FileAttributes]::ReparsePoint)) -and
                ($extensoesCriticas -contains $_.Extension.ToLowerInvariant()) -and
                (
                    (Test-HasAttribute -Attributes $_.Attributes -Flag ([System.IO.FileAttributes]::Hidden)) -or
                    (Test-HasAttribute -Attributes $_.Attributes -Flag ([System.IO.FileAttributes]::System))
                ) -and
                $_.FullName -inotmatch "\\Microsoft\\|\\WindowsApps\\|\\Google\\Chrome\\Application\\|\\Mozilla Firefox\\|\\Cache\\|\\Code Cache\\|\\GPUCache\\"
            }

        foreach ($arq in $arquivos) {
            if (-not (Test-AssinaturaValida -Caminho $arq.FullName)) {
                Add-Threat -Categoria "Worm / Ransomware / Arquivo Oculto Suspeito" `
                           -AlvoChave $arq.FullName `
                           -CaminhoArquivo $arq.FullName `
                           -Detalhes "Arquivo com atributo Oculto/Sistema sem assinatura digital valida." `
                           -TipoObjeto "Arquivo"
            }
        }
    }
    Start-Sleep -Milliseconds 250

    # 5. Tarefas Agendadas nao-Microsoft
    Update-Progress -Percentual 85 -StatusTexto "Auditando Tarefas Agendadas de Persistencia..."
    $tarefas = Get-ScheduledTask -ErrorAction SilentlyContinue |
        Where-Object { $_.State -ne "Disabled" -and $_.TaskPath -notmatch "^\\Microsoft\\" }

    foreach ($tarefa in $tarefas) {
        foreach ($acao in $tarefa.Actions) {
            $execCompleta = "$($acao.Execute) $($acao.Arguments)".Trim()
            if ($execCompleta -imatch $padraoComandoSuspeito) {
                $tPath = [string]$tarefa.TaskPath
                if (-not $tPath.StartsWith('\')) { $tPath = '\' + $tPath }
                if (-not $tPath.EndsWith('\')) { $tPath += '\' }
                Add-Threat -Categoria "Botnet / Adware / Tarefa Persistente" `
                           -AlvoChave "$tPath$($tarefa.TaskName)" `
                           -CaminhoArquivo "" `
                           -Detalhes "Acao agendada suspeita: $execCompleta" `
                           -TipoObjeto "Tarefa"
            }
        }
    }

    # 6. Autorun em unidades locais/removiveis e Macros na inicializacao do Office
    Update-Progress -Percentual 95 -StatusTexto "Verificando Autorun e Macros de Inicializacao..."
    try {
        $unidadesLocais = [System.IO.DriveInfo]::GetDrives() | Where-Object {
            $_.IsReady -and ($_.DriveType -eq [System.IO.DriveType]::Fixed -or $_.DriveType -eq [System.IO.DriveType]::Removable)
        }
        foreach ($drv in $unidadesLocais) {
            $raiz = $drv.RootDirectory.FullName
            if (-not [string]::IsNullOrWhiteSpace($raiz)) {
                $autorun = Join-Path $raiz "autorun.inf"
                if (Test-Path -LiteralPath $autorun) {
                    Add-Threat -Categoria "Virus de Boot / Worm (Autorun)" `
                               -AlvoChave $autorun `
                               -CaminhoArquivo $autorun `
                               -Detalhes "Arquivo autorun.inf encontrado na raiz da unidade $($drv.Name)." `
                               -TipoObjeto "Arquivo"
                }
            }
        }
    } catch {}

    $officeStartup = "$env:APPDATA\Microsoft\Word\STARTUP"
    if (Test-Path -LiteralPath $officeStartup) {
        $macros = Get-ChildItem -LiteralPath $officeStartup -Recurse -Force -ErrorAction SilentlyContinue |
            Where-Object { -not $_.PSIsContainer -and (@(".dotm", ".docm", ".xlsm") -contains $_.Extension.ToLowerInvariant()) }
        foreach ($macro in $macros) {
            Add-Threat -Categoria "Virus de Macro (Office)" `
                       -AlvoChave $macro.FullName `
                       -CaminhoArquivo $macro.FullName `
                       -Detalhes "Arquivo com macro habilitada na pasta STARTUP do Word." `
                       -TipoObjeto "Arquivo"
        }
    }

    Update-Progress -Percentual 100 -StatusTexto "Varredura Profunda Concluida!" -FinalizarLinha
    Start-Sleep -Milliseconds 400
}

# ==============================================================================
# MODULO 2B: ANALISE OFFLINE (DISCO / UNIDADE / COLMEIAS DE REGISTRO)
# ==============================================================================
function Invoke-OfflineScan {
    Show-Banner
    Write-Host "  [VARREDURA OFFLINE DE DISCO E REGISTRO - SILVA.FLX7]" -ForegroundColor Yellow
    Write-Host "  Informe o caminho raiz da unidade ou pasta do sistema offline (ex.: D:\ ou E:\)." -ForegroundColor DarkGreen
    Write-Host ""

    $raizAlvo = (Read-Host "  Caminho raiz offline [Silva.Flx7]").Trim()
    if ([string]::IsNullOrWhiteSpace($raizAlvo)) {
        Write-Host "`n  [!] Caminho vazio. Operacao offline cancelada." -ForegroundColor Red
        Start-Sleep -Seconds 1
        return
    }

    if ($raizAlvo -match "^[A-Za-z]:$") {
        $raizAlvo = "$raizAlvo\"
    }

    if (-not (Test-Path -LiteralPath $raizAlvo)) {
        Write-Host "`n  [!] O caminho '$raizAlvo' nao foi encontrado." -ForegroundColor Red
        Start-Sleep -Seconds 1
        return
    }

    if (-not $Global:IsAdmin) {
        Write-Host "`n  [!] Modo Administrador e recomendado para carregar colmeias de Registro offline." -ForegroundColor Yellow
        Start-Sleep -Seconds 1
    }

    $Global:AmeacasDetectadas = [System.Collections.Generic.List[PSObject]]::new()
    $Global:CacheAssinaturas = @{}
    $padraoComandoSuspeito = "(-enc\b|-encodedcommand\b|frombase64string|invoke-expression|\biex\b|downloadstring|wscript|cscript|mshta|regsvr32\s+/i:|%TEMP%|%APPDATA%|\\AppData\\Local\\Temp\\|\\Temp\\)"

    $colmeiasMontadas = @()
    $tagOffline = "SilvaFlx7_Offline_" + ([guid]::NewGuid().ToString("N").Substring(0, 8))

    try {
        # 1. Autorun na raiz offline
        Update-Progress -Percentual 15 -StatusTexto "Verificando Autorun na raiz offline..."
        $autorunOffline = Join-Path $raizAlvo "autorun.inf"
        if (Test-Path -LiteralPath $autorunOffline) {
            Add-Threat -Categoria "Virus de Boot / Worm (Autorun Offline)" `
                       -AlvoChave $autorunOffline `
                       -CaminhoArquivo $autorunOffline `
                       -Detalhes "Arquivo autorun.inf detectado na raiz offline '$raizAlvo'." `
                       -TipoObjeto "Arquivo"
        }
        Start-Sleep -Milliseconds 200

        # 2. Arquivo HOSTS offline
        Update-Progress -Percentual 30 -StatusTexto "Verificando arquivo HOSTS offline..."
        $hostsOffline = Join-Path $raizAlvo "Windows\System32\drivers\etc\hosts"
        if (Test-Path -LiteralPath $hostsOffline) {
            $linhasHosts = Get-Content -LiteralPath $hostsOffline -ErrorAction SilentlyContinue |
                Where-Object { $_ -notmatch "^\s*#" -and $_ -match "\S" }
            foreach ($linha in $linhasHosts) {
                if ($linha -notmatch "^\s*(127\.0\.0\.1|0\.0\.0\.0|::1)\s+(localhost|localhost\.localdomain)\s*$") {
                    Add-Threat -Categoria "Sequestrador de Navegador / HOSTS Offline" `
                               -AlvoChave $hostsOffline `
                               -CaminhoArquivo $hostsOffline `
                               -Detalhes "Entrada fora do padrao no HOSTS offline: $linha" `
                               -TipoObjeto "Hosts"
                }
            }
        }
        Start-Sleep -Milliseconds 200

        # 3. Colmeias de Registro offline (SOFTWARE e NTUSER.DAT)
        Update-Progress -Percentual 50 -StatusTexto "Montando e auditando Colmeias de Registro offline..."
        $hiveSoftwarePath = Join-Path $raizAlvo "Windows\System32\config\SOFTWARE"
        if ($Global:IsAdmin -and (Test-Path -LiteralPath $hiveSoftwarePath -PathType Leaf)) {
            $nomeHiveSw = "HKLM\${tagOffline}_SW"
            $psHiveSw = "HKLM:\${tagOffline}_SW"
            $resSw = & reg.exe load $nomeHiveSw $hiveSoftwarePath 2>$null
            if ($LASTEXITCODE -eq 0) {
                $colmeiasMontadas += @{ NomeReg = $nomeHiveSw; PsPath = $psHiveSw }
                Invoke-InspectRunKeys -ChavesPs @(
                    "$psHiveSw\Microsoft\Windows\CurrentVersion\Run",
                    "$psHiveSw\Microsoft\Windows\CurrentVersion\RunOnce",
                    "$psHiveSw\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
                ) -PadraoSuspeito $padraoComandoSuspeito
                Invoke-InspectIfeoKeys -IfeoPsPath "$psHiveSw\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
            }
        }

        $usersDirOffline = Join-Path $raizAlvo "Users"
        if ($Global:IsAdmin -and (Test-Path -LiteralPath $usersDirOffline)) {
            $perfis = Get-ChildItem -LiteralPath $usersDirOffline -Directory -Force -ErrorAction SilentlyContinue
            $idxPerfil = 0
            foreach ($perfil in $perfis) {
                $idxPerfil++
                $ntuserPath = Join-Path $perfil.FullName "NTUSER.DAT"
                if (Test-Path -LiteralPath $ntuserPath -PathType Leaf) {
                    $nomeHiveUsr = "HKLM\${tagOffline}_U$idxPerfil"
                    $psHiveUsr = "HKLM:\${tagOffline}_U$idxPerfil"
                    & reg.exe load $nomeHiveUsr $ntuserPath 2>$null | Out-Null
                    if ($LASTEXITCODE -eq 0) {
                        $colmeiasMontadas += @{ NomeReg = $nomeHiveUsr; PsPath = $psHiveUsr }
                        Invoke-InspectRunKeys -ChavesPs @(
                            "$psHiveUsr\Software\Microsoft\Windows\CurrentVersion\Run",
                            "$psHiveUsr\Software\Microsoft\Windows\CurrentVersion\RunOnce"
                        ) -PadraoSuspeito $padraoComandoSuspeito
                    }
                }

                # Macros na pasta STARTUP do perfil offline
                $startupWord = Join-Path $perfil.FullName "AppData\Roaming\Microsoft\Word\STARTUP"
                if (Test-Path -LiteralPath $startupWord) {
                    $macrosOff = Get-ChildItem -LiteralPath $startupWord -Recurse -Force -ErrorAction SilentlyContinue |
                        Where-Object { -not $_.PSIsContainer -and (@(".dotm", ".docm", ".xlsm") -contains $_.Extension.ToLowerInvariant()) }
                    foreach ($m in $macrosOff) {
                        Add-Threat -Categoria "Virus de Macro Offline (Office)" `
                                   -AlvoChave $m.FullName `
                                   -CaminhoArquivo $m.FullName `
                                   -Detalhes "Macro ativa na inicializacao do Word no perfil offline '$($perfil.Name)'." `
                                   -TipoObjeto "Arquivo"
                    }
                }
            }
        }
        Start-Sleep -Milliseconds 250

        # 4. Arquivos ocultos/sistema sem assinatura valida na arvore offline
        Update-Progress -Percentual 80 -StatusTexto "Varrendo Arquivos Ocultos e Scripts na unidade offline..."
        $extensoesCriticas = @(".exe", ".scr", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".bat", ".cmd", ".ps1", ".hta", ".pif")
        $pastasOfflineAlvo = @(
            (Join-Path $raizAlvo "Users"),
            (Join-Path $raizAlvo "ProgramData")
        )

        foreach ($pOff in $pastasOfflineAlvo) {
            if (-not (Test-Path -LiteralPath $pOff)) { continue }
            $arqsOff = Get-ChildItem -LiteralPath $pOff -Recurse -Force -ErrorAction SilentlyContinue |
                Where-Object {
                    -not $_.PSIsContainer -and
                    -not (Test-HasAttribute -Attributes $_.Attributes -Flag ([System.IO.FileAttributes]::ReparsePoint)) -and
                    ($extensoesCriticas -contains $_.Extension.ToLowerInvariant()) -and
                    (
                        (Test-HasAttribute -Attributes $_.Attributes -Flag ([System.IO.FileAttributes]::Hidden)) -or
                        (Test-HasAttribute -Attributes $_.Attributes -Flag ([System.IO.FileAttributes]::System))
                    ) -and
                    $_.FullName -inotmatch "\\Microsoft\\|\\WindowsApps\\|\\Google\\Chrome\\Application\\|\\Mozilla Firefox\\|\\Cache\\|\\Code Cache\\|\\GPUCache\\"
                }

            foreach ($a in $arqsOff) {
                if (-not (Test-AssinaturaValida -Caminho $a.FullName)) {
                    Add-Threat -Categoria "Worm / Ransomware / Arquivo Oculto Offline" `
                               -AlvoChave $a.FullName `
                               -CaminhoArquivo $a.FullName `
                               -Detalhes "Arquivo oculto/sistema sem assinatura valida no disco offline." `
                               -TipoObjeto "Arquivo"
                }
            }
        }

        Update-Progress -Percentual 100 -StatusTexto "Varredura Offline Concluida!" -FinalizarLinha
        Start-Sleep -Milliseconds 400
    } finally {
        # Desmonta colmeias carregadas para evitar bloqueio de arquivos no disco offline
        foreach ($hive in $colmeiasMontadas) {
            try {
                [GC]::Collect()
                [GC]::WaitForPendingFinalizers()
                & reg.exe unload $hive.NomeReg 2>$null | Out-Null
            } catch {}
        }
    }
}


# ==============================================================================
# MODULO 2C: MICROSOFT DEFENDER OFFLINE (PRE-BOOT)
# ==============================================================================
function Invoke-DefenderOfflineScan {
    Show-Banner
    Write-Host "  [MICROSOFT DEFENDER OFFLINE - SILVA.FLX7]" -ForegroundColor Yellow
    Write-Host "  Esta verificacao reinicia o computador e analisa o Windows antes da inicializacao." -ForegroundColor DarkGreen
    Write-Host ""

    if (-not $Global:IsAdmin) {
        Write-Host "  [BLOQUEADO] Abra o PowerShell como Administrador e execute novamente." -ForegroundColor Red
        return
    }

    # O Defender Offline exige que o Microsoft Defender seja o antivirus principal/ativo.
    try {
        $statusDefender = Get-MpComputerStatus -ErrorAction Stop
    } catch {
        Write-Host "  [ERRO] Nao foi possivel consultar o Microsoft Defender: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "  Verifique o Windows Security e o antivirus instalado. Nenhuma configuracao foi alterada." -ForegroundColor Yellow
        return
    }

    $modo = [string]$statusDefender.AMRunningMode
    $ativo = [bool]$statusDefender.AntivirusEnabled
    if (-not $ativo -or $modo -ne "Normal") {
        Write-Host "  [NAO EXECUTADO] O Microsoft Defender nao esta ativo no modo principal." -ForegroundColor Yellow
        Write-Host "  AntivirusEnabled : $ativo" -ForegroundColor White
        Write-Host "  AMRunningMode    : $modo" -ForegroundColor White
        Write-Host ""
        Write-Host "  Antivirus registrados no Windows:" -ForegroundColor Cyan
        try {
            $avs = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct -ErrorAction Stop)
            if ($avs.Count -eq 0) {
                Write-Host "    Nenhum produto foi listado pelo Security Center." -ForegroundColor DarkGray
            } else {
                foreach ($av in $avs) { Write-Host "    - $($av.displayName)" -ForegroundColor White }
            }
        } catch {
            Write-Host "    Nao foi possivel consultar a lista de antivirus." -ForegroundColor DarkGray
        }
        Write-Host ""
        Write-Host "  Como ha um antivirus de terceiros instalado, ele pode ter assumido a protecao principal." -ForegroundColor Yellow
        Write-Host "  Use a opcao de verificacao/resgate offline oferecida pelo fabricante desse antivirus." -ForegroundColor Yellow
        Write-Host "  Nao vou forcar a ativacao do Defender nem alterar servicos ou politicas do Windows." -ForegroundColor Yellow
        return
    }

    $wdo = Get-Command -Name Start-MpWDOScan -ErrorAction SilentlyContinue
    if (-not $wdo) {
        Write-Host "  [ERRO] Start-MpWDOScan nao esta disponivel nesta instalacao do Windows." -ForegroundColor Red
        return
    }

    Write-Host "  Verificando o Ambiente de Recuperacao do Windows (WinRE)..." -ForegroundColor Cyan
    $reInfo = (& reagentc.exe /info 2>&1 | Out-String)
    if ($LASTEXITCODE -ne 0) {
        Write-Host "  [ERRO] Nao foi possivel consultar o WinRE:" -ForegroundColor Red
        Write-Host $reInfo -ForegroundColor DarkGray
        return
    }
    Write-Host $reInfo -ForegroundColor DarkGray
    if ($reInfo -notmatch '(?im)Windows RE status\s*:\s*Enabled|Status do Windows RE\s*:\s*Habilitado') {
        Write-Host "  [ERRO] O WinRE nao foi confirmado como habilitado. Ative-o antes de tentar a verificacao." -ForegroundColor Red
        return
    }

    Write-Host ""
    Write-Host "  ATENCAO: o computador sera reiniciado para executar a verificacao." -ForegroundColor Yellow
    Write-Host "  Salve todos os arquivos e feche os programas antes de continuar." -ForegroundColor Yellow
    $confirmacao = Read-Host "  Digite REINICIAR para iniciar o Microsoft Defender Offline"
    if ($confirmacao -cne "REINICIAR") {
        Write-Host "  [CANCELADO] Nenhuma alteracao foi aplicada." -ForegroundColor Yellow
        return
    }

    try {
        Write-Host "  Solicitando a verificacao offline ao Microsoft Defender..." -ForegroundColor Cyan
        Start-MpWDOScan -ErrorAction Stop
        Write-Host "  [SOLICITADO] O Windows deve reiniciar para executar a verificacao." -ForegroundColor Green
    } catch {
        Write-Host "  [ERRO] O Microsoft Defender Offline nao iniciou: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "  O script nao tentou reativar servicos nem modificar politicas de seguranca." -ForegroundColor Yellow
        Write-Host "  Confira o estado do antivirus principal e tente novamente apos resolver o conflito." -ForegroundColor Yellow
    }
}

# ==============================================================================
# MODULO 3: TELA DE RESULTADOS E EXCLUSAO INTERATIVA
# ==============================================================================
function Show-ResultsAndClean {
    Show-Banner
    Write-Host "  [RELATORIO DE AMEACAS DETECTADAS - SILVA.FLX7]" -ForegroundColor Yellow
    Write-Host "==================================================================================" -ForegroundColor DarkGreen

    if ($Global:AmeacasDetectadas.Count -eq 0) {
        Write-Host "`n  [OK] Nenhuma ameaca suspeita foi detectada pelos criterios atuais." -ForegroundColor Green
        Write-Host "  Assinado: Silva.Flx7`n" -ForegroundColor DarkGreen
        return
    }

    Write-Host "  Total de itens suspeitos encontrados: $($Global:AmeacasDetectadas.Count)`n" -ForegroundColor Red
    Write-Host "  ATENCAO: heuristicas podem gerar falsos positivos; revise cada item antes de neutralizar." -ForegroundColor Yellow

    foreach ($item in $Global:AmeacasDetectadas) {
        $alvoExibido = if ($item.CaminhoArquivo) { $item.CaminhoArquivo } else { $item.AlvoChave }
        Write-Host "  [$($item.ID)] CATEGORIA : $($item.Categoria)" -ForegroundColor Red
        Write-Host "      ALVO      : $alvoExibido" -ForegroundColor White
        Write-Host "      DETALHES  : $($item.Detalhes)" -ForegroundColor DarkGray
        Write-Host "  --------------------------------------------------------------------------------" -ForegroundColor DarkGreen
    }

    Write-Host ""
    $resposta = Read-Host "  Deseja excluir/neutralizar todos os itens detectados? (S/N)"

    if (-not [string]::IsNullOrWhiteSpace($resposta) -and ($resposta.Trim() -match "^[Ss]$")) {
        Write-Host "`n  [INICIANDO NEUTRALIZACAO...]" -ForegroundColor Yellow
        $total = $Global:AmeacasDetectadas.Count
        $atual = 0

        foreach ($ameaca in $Global:AmeacasDetectadas) {
            $atual++
            $isLast = ($atual -eq $total)
            $pct = if ($isLast) { 100 } else { [int][math]::Floor(($atual / $total) * 100) }
            Update-Progress -Percentual $pct -StatusTexto "Neutralizando item [$atual de $total]..." -FinalizarLinha:$isLast

            try {
                switch ($ameaca.TipoObjeto) {
                    "Processo" {
                        if ($ameaca.AlvoChave -match "^PID:(\d+)$") {
                            $targetPid = [int]$Matches[1]
                            if ($targetPid -ne $PID -and $targetPid -gt 4) {
                                Stop-Process -Id $targetPid -Force -ErrorAction Stop
                            }
                        }
                        if ($ameaca.CaminhoArquivo -and (Test-Path -LiteralPath $ameaca.CaminhoArquivo)) {
                            Clear-FileAttributesSafe -Caminho $ameaca.CaminhoArquivo
                            Remove-Item -LiteralPath $ameaca.CaminhoArquivo -Force -ErrorAction Stop
                        }
                    }
                    "Arquivo" {
                        if (Test-Path -LiteralPath $ameaca.CaminhoArquivo) {
                            Clear-FileAttributesSafe -Caminho $ameaca.CaminhoArquivo
                            Remove-Item -LiteralPath $ameaca.CaminhoArquivo -Force -ErrorAction Stop
                        }
                    }
                    "Registro" {
                        $partes = $ameaca.AlvoChave -split "\|", 2
                        if ($partes.Count -eq 2 -and (Test-Path -LiteralPath $partes[0])) {
                            $chaveEscapada = Escape-PsWildcard -Texto $partes[0]
                            $nomeEscapado = Escape-PsWildcard -Texto $partes[1]
                            Remove-ItemProperty -Path $chaveEscapada -Name $nomeEscapado -Force -ErrorAction Stop
                        }
                    }
                    "IFEO" {
                        $partes = $ameaca.AlvoChave -split "\|", 2
                        if ($partes.Count -eq 2 -and (Test-Path -LiteralPath $partes[0])) {
                            $chaveEscapada = Escape-PsWildcard -Texto $partes[0]
                            $nomeEscapado = Escape-PsWildcard -Texto $partes[1]
                            Remove-ItemProperty -Path $chaveEscapada -Name $nomeEscapado -Force -ErrorAction Stop
                        }
                    }
                    "Tarefa" {
                        $idxBarra = $ameaca.AlvoChave.LastIndexOf('\')
                        if ($idxBarra -ge 0) {
                            $taskPath = $ameaca.AlvoChave.Substring(0, $idxBarra + 1)
                            if (-not $taskPath.StartsWith('\')) { $taskPath = '\' + $taskPath }
                            if (-not $taskPath.EndsWith('\')) { $taskPath += '\' }
                            $taskName = $ameaca.AlvoChave.Substring($idxBarra + 1)
                            Unregister-ScheduledTask -TaskPath $taskPath -TaskName $taskName -Confirm:$false -ErrorAction Stop
                        } else {
                            Unregister-ScheduledTask -TaskName $ameaca.AlvoChave -Confirm:$false -ErrorAction Stop
                        }
                    }
                    "Hosts" {
                        Clear-FileAttributesSafe -Caminho $ameaca.CaminhoArquivo
                        $conteudoPadrao = "# Restaurado por Silva.Flx7`r`n127.0.0.1 localhost`r`n::1 localhost"
                        Set-Content -LiteralPath $ameaca.CaminhoArquivo -Value $conteudoPadrao -Force -ErrorAction Stop
                    }
                }
            } catch {
                $avisoExtra = if ($ameaca.TipoObjeto -eq "Hosts") { " (Verifique protecao de HOSTS no antivirus/Windows)" } else { "" }
                Write-Host "`n  [AVISO] Falha ao neutralizar: $($ameaca.AlvoChave) - $($_.Exception.Message)$avisoExtra" -ForegroundColor DarkYellow
            }
            Start-Sleep -Milliseconds 200
        }

        Write-Host "`n  [SUCESSO] Neutralizacao concluida. Recomenda-se reiniciar o sistema." -ForegroundColor Green
        Write-Host "  Marca d'agua: Silva.Flx7`n" -ForegroundColor DarkGreen
    } else {
        Write-Host "`n  [CANCELADO] Nenhuma alteracao foi aplicada." -ForegroundColor Yellow
    }
}

# ==============================================================================
# MENU PRINCIPAL INTERATIVO
# ==============================================================================
while ($true) {
    Show-Banner
    Write-Host "  SELECIONE UMA OPCAO ABAIXO:" -ForegroundColor Green
    Write-Host ""
    Write-Host "    [1] Limpeza de Virus (Analise Profunda + Remocao de Ameacas)" -ForegroundColor Green
    Write-Host "    [2] Remocao de Arquivos Inuteis (Temp, %TEMP%, Prefetch e Lixeira)" -ForegroundColor Green
    Write-Host "    [3] Executar AMBAS (Analise Completa de Virus + Limpeza de Sistema)" -ForegroundColor Green
    Write-Host "    [4] Analise Offline (Disco / Unidade / Colmeias de Registro)" -ForegroundColor Green
    Write-Host "    [5] Microsoft Defender Offline (Reinicia o PC)" -ForegroundColor Cyan
    Write-Host "    [0] Sair" -ForegroundColor DarkGreen
    Write-Host ""
    Write-Host "==================================================================================" -ForegroundColor DarkGreen
    $opcao = (Read-Host "  Digite o numero da opcao desejada [Silva.Flx7]").Trim()

    switch ($opcao) {
        "1" {
            Invoke-VirusScan
            Show-ResultsAndClean
            Read-Host "  Pressione ENTER para voltar ao menu..."
        }
        "2" {
            Invoke-JunkClean
            Read-Host "  Pressione ENTER para voltar ao menu..."
        }
        "3" {
            Invoke-VirusScan
            Show-ResultsAndClean
            Write-Host "  Iniciando etapa de limpeza de arquivos temporarios em 3 segundos..." -ForegroundColor Green
            Start-Sleep -Seconds 3
            Invoke-JunkClean
            Read-Host "  Pressione ENTER para voltar ao menu..."
        }
        "4" {
            Invoke-OfflineScan
            Show-ResultsAndClean
            Read-Host "  Pressione ENTER para voltar ao menu..."
        }
        "5" {
            Invoke-DefenderOfflineScan
            Read-Host "  Pressione ENTER para voltar ao menu..."
        }
        "0" {
            Clear-Host
            Write-Host "  Encerrando ferramenta... Desenvolvido por Silva.Flx7" -ForegroundColor Green
            Start-Sleep -Seconds 1
            return
        }
        default {
            Write-Host "`n  [!] Opcao invalida. Escolha 1, 2, 3, 4, 5 ou 0." -ForegroundColor Red
            Start-Sleep -Seconds 1
        }
    }
}