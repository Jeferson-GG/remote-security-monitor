# Monitor Remoto com Interface Grafica (PowerShell) - v2.0
# Detecta E BLOQUEIA: RDP, AnyDesk, RustDesk, TeamViewer, VNC, SSH e outros
# Requer: Execucao como Administrador
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

# =====================================
# VERIFICAR ADMINISTRADOR
# =====================================

$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $isAdmin) {
    [System.Windows.Forms.MessageBox]::Show(
        "ATENCAO: Execute como ADMINISTRADOR!`nSem privilegios, bloqueios e monitoramento de eventos NAO funcionarao.",
        "Permissao Insuficiente",
        [System.Windows.Forms.MessageBoxButtons]::OK,
        [System.Windows.Forms.MessageBoxIcon]::Error
    )
}

# =====================================
# CONFIG GLOBAL
# =====================================

$LOG_FILE       = "$env:USERPROFILE\remote_monitor.log"
$GLOBAL:RUNNING = $false

# IPs locais/confiaveis que NUNCA serao bloqueados
$GLOBAL:WHITELIST_IPS = @("127.0.0.1","::1","0.0.0.0","::")

# Processos permitidos (nao serao marcados como ameaca)
# Adicione aqui o nome do processo (sem .exe, sem maiusculas/minusculas)
$GLOBAL:WHITELIST_PROCS = @(
    "anydesk"    # AnyDesk permitido - remova esta linha para voltar a alertar
    # "teamviewer" # descomente para permitir TeamViewer
)

# Rastreia IPs ja bloqueados para nao duplicar regras
$GLOBAL:BLOCKED_IPS = [System.Collections.Generic.HashSet[string]]::new()

# Rastreia processos ja reportados neste ciclo
$GLOBAL:REPORTED_PROCS = [System.Collections.Generic.HashSet[string]]::new()

# Rastreia conexoes ja reportadas neste ciclo
$GLOBAL:REPORTED_CONNS = [System.Collections.Generic.HashSet[string]]::new()

# Ultimo evento de seguranca processado
$GLOBAL:LastEventTime = (Get-Date).AddSeconds(-10)

# Contador de ameacas
$GLOBAL:ThreatCount = 0

# =====================================
# DETECCAO DE SOFTWARE REMOTO INSTALADO
# =====================================

function Get-InstalledRemoteSoftware {
    $installed = @{}
    $patterns = @(
        "anydesk","teamviewer","rustdesk","vnc","tightvnc","ultravnc","realvnc",
        "radmin","ammyy","supremo","splashtop","logmein","joinme",
        "chrome remote desktop","dwservice","nomachine","parsec",
        "sunlogin","todesk","aeroadmin","connectwise","screenconnect",
        "zoho assist","gotomypc","pcvisit","remote utilities","iperius"
    )

    $uninstallPaths = @(
        "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*"
    )

    foreach ($path in $uninstallPaths) {
        if (Test-Path $path) {
            Get-ItemProperty $path -ErrorAction SilentlyContinue | ForEach-Object {
                $dn = $_.DisplayName
                if ($dn) {
                    foreach ($p in $patterns) {
                        if ($dn -like "*$p*") {
                            $installed[$p] = @{ Name=$dn; Source="Registry"; Path=$_.InstallLocation }
                        }
                    }
                }
            }
        }
    }

    Get-Process -ErrorAction SilentlyContinue | ForEach-Object {
        $pn = $_.ProcessName.ToLower()
        foreach ($p in $patterns) {
            if ($pn -like "*$p*" -and -not $installed.ContainsKey($p)) {
                $installed[$p] = @{ Name=$_.ProcessName; Source="Running Process"; Path=$_.Path }
            }
        }
    }

    foreach ($dir in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:LOCALAPPDATA, $env:APPDATA)) {
        if (Test-Path $dir) {
            Get-ChildItem $dir -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                $dn = $_.Name.ToLower()
                foreach ($p in $patterns) {
                    if ($dn -like "*$p*" -and -not $installed.ContainsKey($p)) {
                        $installed[$p] = @{ Name=$_.Name; Source="Directory"; Path=$_.FullName }
                    }
                }
            }
        }
    }
    return $installed
}

$detectedSoftware = Get-InstalledRemoteSoftware

$REMOTE_SOFTWARE = if ($detectedSoftware.Count -gt 0) {
    @($detectedSoftware.Keys)
} else {
    @("anydesk","teamviewer","rustdesk","tvnserver","vncserver","winvnc",
      "mstsc","psexec","ngrok","rdpclip","screenconnect","supremo","parsec")
}

# Portas criticas de acesso remoto (hashtable porta -> descricao)
$PORTS = @{
    3389 = "RDP"
    22   = "SSH"
    5900 = "VNC"
    5901 = "VNC-alt"
    5938 = "TeamViewer"
    6568 = "AnyDesk"
    7070 = "AnyDesk-alt"
    4899 = "Radmin"
    5931 = "Ammyy"
    443  = "HTTPS/Remoto"
    80   = "HTTP/Remoto"
    8080 = "HTTP-alt"
}

# =====================================
# INTERFACE GRAFICA
# =====================================

$form = New-Object System.Windows.Forms.Form
$form.Text = "Remote Security Monitor v2.0"
$form.Size = New-Object System.Drawing.Size(1150, 740)
$form.StartPosition = "CenterScreen"
$form.BackColor = [System.Drawing.ColorTranslator]::FromHtml("#0f172a")
$form.ForeColor = [System.Drawing.Color]::White
$form.FormBorderStyle = "FixedSingle"
$form.MaximizeBox = $false

$lblTitle = New-Object System.Windows.Forms.Label
$lblTitle.Text = "REMOTE SECURITY MONITOR v2.0"
$lblTitle.Font = New-Object System.Drawing.Font("Consolas", 16, [System.Drawing.FontStyle]::Bold)
$lblTitle.AutoSize = $true
$lblTitle.Location = New-Object System.Drawing.Point(20, 15)
$lblTitle.ForeColor = [System.Drawing.ColorTranslator]::FromHtml("#38bdf8")
$form.Controls.Add($lblTitle)

$lblStatus = New-Object System.Windows.Forms.Label
$lblStatus.Text = "STATUS: PARADO"
$lblStatus.Font = New-Object System.Drawing.Font("Consolas", 11)
$lblStatus.AutoSize = $true
$lblStatus.Location = New-Object System.Drawing.Point(20, 55)
$lblStatus.ForeColor = [System.Drawing.ColorTranslator]::FromHtml("#f59e0b")
$form.Controls.Add($lblStatus)

$lblAdmin = New-Object System.Windows.Forms.Label
$lblAdmin.Text = if ($isAdmin) { "[ADMIN]" } else { "[SEM ADMIN]" }
$lblAdmin.Font = New-Object System.Drawing.Font("Consolas", 10, [System.Drawing.FontStyle]::Bold)
$lblAdmin.AutoSize = $true
$lblAdmin.Location = New-Object System.Drawing.Point(950, 55)
$lblAdmin.ForeColor = if ($isAdmin) {
    [System.Drawing.ColorTranslator]::FromHtml("#22c55e")
} else {
    [System.Drawing.ColorTranslator]::FromHtml("#ef4444")
}
$form.Controls.Add($lblAdmin)

$lblThreats = New-Object System.Windows.Forms.Label
$lblThreats.Text = "AMEACAS: 0"
$lblThreats.Font = New-Object System.Drawing.Font("Consolas", 10, [System.Drawing.FontStyle]::Bold)
$lblThreats.AutoSize = $true
$lblThreats.Location = New-Object System.Drawing.Point(700, 55)
$lblThreats.ForeColor = [System.Drawing.ColorTranslator]::FromHtml("#ef4444")
$form.Controls.Add($lblThreats)

$listBox = New-Object System.Windows.Forms.ListBox
$listBox.Location = New-Object System.Drawing.Point(20, 90)
$listBox.Size = New-Object System.Drawing.Size(1100, 490)
$listBox.BackColor = [System.Drawing.ColorTranslator]::FromHtml("#020617")
$listBox.ForeColor = [System.Drawing.ColorTranslator]::FromHtml("#22c55e")
$listBox.Font = New-Object System.Drawing.Font("Consolas", 9)
$listBox.HorizontalScrollbar = $true
$form.Controls.Add($listBox)

# =====================================
# BOTOES - LINHA 1 (controle)
# =====================================

$btnStart = New-Object System.Windows.Forms.Button
$btnStart.Text = "INICIAR"
$btnStart.Location = New-Object System.Drawing.Point(20, 600)
$btnStart.Size = New-Object System.Drawing.Size(130, 40)
$btnStart.BackColor = [System.Drawing.ColorTranslator]::FromHtml("#16a34a")
$btnStart.ForeColor = [System.Drawing.Color]::White
$btnStart.FlatStyle = "Flat"
$form.Controls.Add($btnStart)

$btnStop = New-Object System.Windows.Forms.Button
$btnStop.Text = "PARAR"
$btnStop.Location = New-Object System.Drawing.Point(160, 600)
$btnStop.Size = New-Object System.Drawing.Size(130, 40)
$btnStop.BackColor = [System.Drawing.ColorTranslator]::FromHtml("#dc2626")
$btnStop.ForeColor = [System.Drawing.Color]::White
$btnStop.FlatStyle = "Flat"
$form.Controls.Add($btnStop)

$btnRefresh = New-Object System.Windows.Forms.Button
$btnRefresh.Text = "ATUALIZAR STATUS"
$btnRefresh.Location = New-Object System.Drawing.Point(300, 600)
$btnRefresh.Size = New-Object System.Drawing.Size(150, 40)
$btnRefresh.BackColor = [System.Drawing.ColorTranslator]::FromHtml("#f59e0b")
$btnRefresh.ForeColor = [System.Drawing.Color]::White
$btnRefresh.FlatStyle = "Flat"
$form.Controls.Add($btnRefresh)

$btnExport = New-Object System.Windows.Forms.Button
$btnExport.Text = "EXPORTAR LOG"
$btnExport.Location = New-Object System.Drawing.Point(460, 600)
$btnExport.Size = New-Object System.Drawing.Size(130, 40)
$btnExport.BackColor = [System.Drawing.ColorTranslator]::FromHtml("#2563eb")
$btnExport.ForeColor = [System.Drawing.Color]::White
$btnExport.FlatStyle = "Flat"
$form.Controls.Add($btnExport)

$btnClear = New-Object System.Windows.Forms.Button
$btnClear.Text = "LIMPAR"
$btnClear.Location = New-Object System.Drawing.Point(600, 600)
$btnClear.Size = New-Object System.Drawing.Size(130, 40)
$btnClear.BackColor = [System.Drawing.ColorTranslator]::FromHtml("#9333ea")
$btnClear.ForeColor = [System.Drawing.Color]::White
$btnClear.FlatStyle = "Flat"
$form.Controls.Add($btnClear)

# =====================================
# BOTOES - LINHA 2 (acoes de seguranca)
# =====================================

$btnKillAll = New-Object System.Windows.Forms.Button
$btnKillAll.Text = "MATAR PROCESSOS"
$btnKillAll.Location = New-Object System.Drawing.Point(20, 650)
$btnKillAll.Size = New-Object System.Drawing.Size(170, 40)
$btnKillAll.BackColor = [System.Drawing.ColorTranslator]::FromHtml("#b45309")
$btnKillAll.ForeColor = [System.Drawing.Color]::White
$btnKillAll.FlatStyle = "Flat"
$form.Controls.Add($btnKillAll)

$btnDisableRDP = New-Object System.Windows.Forms.Button
$btnDisableRDP.Text = "DESATIVAR RDP"
$btnDisableRDP.Location = New-Object System.Drawing.Point(200, 650)
$btnDisableRDP.Size = New-Object System.Drawing.Size(170, 40)
$btnDisableRDP.BackColor = [System.Drawing.ColorTranslator]::FromHtml("#7c3aed")
$btnDisableRDP.ForeColor = [System.Drawing.Color]::White
$btnDisableRDP.FlatStyle = "Flat"
$form.Controls.Add($btnDisableRDP)

$btnSessions = New-Object System.Windows.Forms.Button
$btnSessions.Text = "VER SESSOES"
$btnSessions.Location = New-Object System.Drawing.Point(380, 650)
$btnSessions.Size = New-Object System.Drawing.Size(170, 40)
$btnSessions.BackColor = [System.Drawing.ColorTranslator]::FromHtml("#0369a1")
$btnSessions.ForeColor = [System.Drawing.Color]::White
$btnSessions.FlatStyle = "Flat"
$form.Controls.Add($btnSessions)

$btnBlockAll = New-Object System.Windows.Forms.Button
$btnBlockAll.Text = "BLOQUEAR TUDO"
$btnBlockAll.Location = New-Object System.Drawing.Point(560, 650)
$btnBlockAll.Size = New-Object System.Drawing.Size(170, 40)
$btnBlockAll.BackColor = [System.Drawing.ColorTranslator]::FromHtml("#991b1b")
$btnBlockAll.ForeColor = [System.Drawing.Color]::White
$btnBlockAll.FlatStyle = "Flat"
$form.Controls.Add($btnBlockAll)

$btnUnblockAll = New-Object System.Windows.Forms.Button
$btnUnblockAll.Text = "REMOVER BLOQUEIOS"
$btnUnblockAll.Location = New-Object System.Drawing.Point(740, 650)
$btnUnblockAll.Size = New-Object System.Drawing.Size(180, 40)
$btnUnblockAll.BackColor = [System.Drawing.ColorTranslator]::FromHtml("#065f46")
$btnUnblockAll.ForeColor = [System.Drawing.Color]::White
$btnUnblockAll.FlatStyle = "Flat"
$form.Controls.Add($btnUnblockAll)

# =====================================
# FUNCOES UTILITARIAS
# =====================================

function Add-Log {
    param(
        [string]$Message,
        [string]$Level = "INFO"
    )
    $date = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $prefix = switch ($Level) {
        "THREAT" { "[!!!]" }
        "WARN"   { "[AVS]" }
        "ACTION" { "[ACT]" }
        "OK"     { "[ OK]" }
        default  { "[INF]" }
    }
    $line = "[$date] $prefix $Message"
    $listBox.Items.Insert(0, $line)
    Add-Content -Path $LOG_FILE -Value $line -ErrorAction SilentlyContinue

    if ($Level -eq "THREAT") {
        $GLOBAL:ThreatCount++
        $lblThreats.Text = "AMEACAS: $($GLOBAL:ThreatCount)"
    }
}

function Test-IsWhitelisted {
    param([string]$IP)
    if ($GLOBAL:WHITELIST_IPS -contains $IP) { return $true }
    if ($IP -match "^127\." -or $IP -match "^169\.254\." -or $IP -eq "::1") { return $true }
    return $false
}

function Block-IP {
    param([string]$IP, [string]$Reason)
    if (Test-IsWhitelisted $IP) { return }
    if ($GLOBAL:BLOCKED_IPS.Contains($IP)) { return }
    $GLOBAL:BLOCKED_IPS.Add($IP) | Out-Null
    $ruleName = "RemoteMonitor_Block_$IP"
    try {
        netsh advfirewall firewall delete rule name="$ruleName" | Out-Null
        netsh advfirewall firewall add rule name="$ruleName" dir=in action=block remoteip="$IP" | Out-Null
        netsh advfirewall firewall add rule name="${ruleName}_out" dir=out action=block remoteip="$IP" | Out-Null
        Add-Log "IP BLOQUEADO NO FIREWALL: $IP | Motivo: $Reason" -Level "ACTION"
    } catch {
        Add-Log "ERRO ao bloquear IP $IP`: $($_.Exception.Message)" -Level "WARN"
    }
}

function Unblock-AllMonitorRules {
    try {
        netsh advfirewall firewall delete rule name="RemoteMonitor_Block_*" | Out-Null
        $GLOBAL:BLOCKED_IPS.Clear()
        Add-Log "Todas as regras de bloqueio de IP do monitor foram removidas." -Level "OK"
    } catch {
        Add-Log "Erro ao remover bloqueios de IP: $($_.Exception.Message)" -Level "WARN"
    }
}

function Kill-RemoteProcesses {
    $killed = 0
    foreach ($proc in $REMOTE_SOFTWARE) {
        $procs = Get-Process -Name "*$proc*" -ErrorAction SilentlyContinue
        foreach ($p in $procs) {
            try {
                Stop-Process -Id $p.Id -Force -ErrorAction Stop
                Add-Log "PROCESSO ENCERRADO: $($p.ProcessName) (PID $($p.Id))" -Level "ACTION"
                $killed++
            } catch {
                Add-Log "Falha ao encerrar $($p.ProcessName): $($_.Exception.Message)" -Level "WARN"
            }
        }
    }
    if ($killed -eq 0) { Add-Log "Nenhum processo remoto ativo encontrado." -Level "INFO" }
    return $killed
}

function Disable-RDP {
    try {
        Set-ItemProperty -Path "HKLM:\System\CurrentControlSet\Control\Terminal Server" `
            -Name "fDenyTSConnections" -Value 1 -ErrorAction Stop
        netsh advfirewall firewall set rule group="remote desktop" new enable=No | Out-Null
        Add-Log "RDP DESATIVADO via registro e firewall." -Level "ACTION"
        return $true
    } catch {
        Add-Log "Erro ao desativar RDP: $($_.Exception.Message)" -Level "WARN"
        return $false
    }
}

function Enable-RDP {
    try {
        Set-ItemProperty -Path "HKLM:\System\CurrentControlSet\Control\Terminal Server" `
            -Name "fDenyTSConnections" -Value 0 -ErrorAction Stop
        netsh advfirewall firewall set rule group="remote desktop" new enable=Yes | Out-Null
        Add-Log "RDP REATIVADO." -Level "OK"
    } catch {
        Add-Log "Erro ao reativar RDP: $($_.Exception.Message)" -Level "WARN"
    }
}

function Get-RDPStatus {
    try {
        $val = Get-ItemProperty -Path "HKLM:\System\CurrentControlSet\Control\Terminal Server" `
            -Name "fDenyTSConnections" -ErrorAction Stop
        return ($val.fDenyTSConnections -eq 0)
    } catch { return $null }
}

function Get-ActiveSessions {
    $sessions = @()
    try {
        $raw = qwinsta 2>&1
        foreach ($line in $raw) {
            if ($line -match "^\s*(\S+)\s+(\S+)\s+(\d+)\s+(\S+)") {
                $sessions += [PSCustomObject]@{
                    SessionName = $matches[1]
                    UserName    = $matches[2]
                    ID          = $matches[3]
                    State       = $matches[4]
                }
            }
        }
    } catch {}
    return $sessions
}

function Disconnect-AllRemoteSessions {
    $sessions = Get-ActiveSessions
    $count = 0
    foreach ($s in $sessions) {
        if ($s.State -eq "Active" -and $s.SessionName -notmatch "^console$") {
            try {
                logoff $s.ID /server:localhost 2>&1 | Out-Null
                Add-Log "SESSAO DESCONECTADA: $($s.UserName) (ID $($s.ID))" -Level "ACTION"
                $count++
            } catch {
                Add-Log "Erro ao desconectar sessao $($s.ID): $($_.Exception.Message)" -Level "WARN"
            }
        }
    }
    if ($count -eq 0) { Add-Log "Nenhuma sessao remota ativa encontrada." -Level "INFO" }
}

# =====================================
# FUNCAO DE STATUS COMPLETO
# =====================================

function Show-FullStatus {
    Add-Log "========== STATUS DO SISTEMA ==========" -Level "INFO"

    $rdpOn = Get-RDPStatus
    if ($rdpOn -eq $true)  { Add-Log "RDP: HABILITADO (risco de acesso remoto)" -Level "WARN" }
    elseif ($rdpOn -eq $false) { Add-Log "RDP: DESABILITADO" -Level "OK" }
    else { Add-Log "RDP: status desconhecido (sem permissao de admin)" -Level "WARN" }

    Add-Log "--- Processos de acesso remoto ---" -Level "INFO"
    $found = 0
    foreach ($proc in $REMOTE_SOFTWARE) {
        $running = Get-Process -Name "*$proc*" -ErrorAction SilentlyContinue
        if ($running) {
            foreach ($p in $running) {
                $isWhitelisted = $false
                foreach ($wp in $GLOBAL:WHITELIST_PROCS) {
                    if ($p.ProcessName -like "*$wp*") { $isWhitelisted = $true; break }
                }
                if ($isWhitelisted) {
                    Add-Log "PROCESSO PERMITIDO (whitelist): $($p.ProcessName) | PID: $($p.Id)" -Level "OK"
                } else {
                    Add-Log "PROCESSO ATIVO: $($p.ProcessName) | PID: $($p.Id) | Path: $($p.Path)" -Level "WARN"
                }
                $found++
            }
        }
    }
    if ($found -eq 0) { Add-Log "Nenhum processo de acesso remoto detectado." -Level "OK" }

    Add-Log "--- Status das portas ---" -Level "INFO"
    foreach ($port in ($PORTS.Keys | Sort-Object)) {
        $label = $PORTS[$port]
        try {
            $conns = Get-NetTCPConnection -LocalPort $port -ErrorAction SilentlyContinue
            $active = $conns | Where-Object { $_.State -eq "Established" -and -not (Test-IsWhitelisted $_.RemoteAddress) }
            if ($active) {
                Add-Log "[Porta $port / $label] ATIVA - $($active.Count) conexao(oes) externas" -Level "WARN"
            } elseif ($conns) {
                Add-Log "[Porta $port / $label] ABERTA (sem conexoes externas)" -Level "INFO"
            } else {
                Add-Log "[Porta $port / $label] FECHADA" -Level "INFO"
            }
        } catch {
            Add-Log "[Porta $port / $label] ERRO ao verificar" -Level "WARN"
        }
    }

    Add-Log "--- Sessoes ativas ---" -Level "INFO"
    $sessions = Get-ActiveSessions
    if ($sessions.Count -gt 0) {
        foreach ($s in $sessions) {
            $lvl = if ($s.State -eq "Active" -and $s.SessionName -notmatch "^console$") { "WARN" } else { "INFO" }
            Add-Log "Sessao: $($s.SessionName) | Usuario: $($s.UserName) | ID: $($s.ID) | Estado: $($s.State)" -Level $lvl
        }
    } else {
        Add-Log "Nenhuma sessao encontrada (execute como admin para ver todas)." -Level "INFO"
    }

    if ($GLOBAL:BLOCKED_IPS.Count -gt 0) {
        Add-Log "--- IPs bloqueados pelo monitor ($($GLOBAL:BLOCKED_IPS.Count)) ---" -Level "INFO"
        foreach ($ip in $GLOBAL:BLOCKED_IPS) { Add-Log "  Bloqueado: $ip" -Level "ACTION" }
    }

    Add-Log "========================================" -Level "INFO"
}

# =====================================
# TIMER DE MONITORAMENTO CONTINUO
# =====================================

$monitorTimer = New-Object System.Windows.Forms.Timer
$monitorTimer.Interval = 5000

$monitorTimer.Add_Tick({

    # --- 1. Verificar processos de acesso remoto ---
    foreach ($proc in $REMOTE_SOFTWARE) {
        $running = Get-Process -Name "*$proc*" -ErrorAction SilentlyContinue
        if ($running) {
            foreach ($p in $running) {
                # Verificar se o processo esta na whitelist
                $isWhitelisted = $false
                foreach ($wp in $GLOBAL:WHITELIST_PROCS) {
                    if ($p.ProcessName -like "*$wp*") { $isWhitelisted = $true; break }
                }
                if ($isWhitelisted) { continue }

                $key = "$($p.ProcessName)_$($p.Id)"
                if (-not $GLOBAL:REPORTED_PROCS.Contains($key)) {
                    $GLOBAL:REPORTED_PROCS.Add($key) | Out-Null
                    Add-Log "SOFTWARE REMOTO ATIVO: $($p.ProcessName) | PID: $($p.Id) | Path: $($p.Path)" -Level "THREAT"
                }
            }
        }
    }
    # Limpar do cache processos que ja nao existem
    $toRemove = @()
    foreach ($key in $GLOBAL:REPORTED_PROCS) {
        $procId = ($key -split "_")[-1]
        if (-not (Get-Process -Id $procId -ErrorAction SilentlyContinue)) {
            $toRemove += $key
        }
    }
    foreach ($k in $toRemove) { $GLOBAL:REPORTED_PROCS.Remove($k) | Out-Null }

    # --- 2. Verificar conexoes nas portas criticas ---
    $GLOBAL:REPORTED_CONNS.Clear()
    foreach ($port in $PORTS.Keys) {
        try {
            $conns = Get-NetTCPConnection -LocalPort $port -State Established -ErrorAction SilentlyContinue
            foreach ($conn in $conns) {
                $remoteIP = $conn.RemoteAddress
                if (Test-IsWhitelisted $remoteIP) { continue }
                $label = $PORTS[$port]
                $connKey = "$port|$remoteIP|$($conn.RemotePort)"
                if (-not $GLOBAL:REPORTED_CONNS.Contains($connKey)) {
                    $GLOBAL:REPORTED_CONNS.Add($connKey) | Out-Null
                    Add-Log "CONEXAO ATIVA: Porta $port ($label) <- IP: $remoteIP`:$($conn.RemotePort)" -Level "THREAT"
                    # Bloquear automaticamente IPs em portas de alto risco
                    if ($port -in @(3389, 22, 5900, 5901, 5938, 6568, 7070, 4899)) {
                        Block-IP -IP $remoteIP -Reason "Conexao na porta $port ($label)"
                    }
                }
            }
        } catch {
            # Fallback netstat para portas criticas
            if ($port -in @(3389, 22, 5900, 5938, 6568)) {
                $ns = netstat -ano 2>&1 | Select-String ":$port\s"
                foreach ($nsLine in $ns) {
                    if ($nsLine -match "ESTABLISHED") {
                        if ($nsLine -match "(\d+\.\d+\.\d+\.\d+):(\d+)\s+(\d+\.\d+\.\d+\.\d+):(\d+)") {
                            $remoteIP = $matches[3]
                            if (-not (Test-IsWhitelisted $remoteIP)) {
                                Add-Log "CONEXAO (netstat): Porta $port <- IP: $remoteIP" -Level "THREAT"
                                Block-IP -IP $remoteIP -Reason "Conexao porta $port (netstat)"
                            }
                        }
                    }
                }
            }
        }
    }

    # --- 3. Verificar eventos de seguranca (login remoto) ---
    if ($isAdmin) {
        try {
            $events = Get-WinEvent -FilterHashtable @{
                LogName   = "Security"
                Id        = @(4624, 4625)
                StartTime = $GLOBAL:LastEventTime
            } -MaxEvents 20 -ErrorAction Stop

            foreach ($ev in ($events | Sort-Object TimeCreated)) {
                if ($ev.TimeCreated -le $GLOBAL:LastEventTime) { continue }
                $GLOBAL:LastEventTime = $ev.TimeCreated

                $xml = [xml]$ev.ToXml()
                $data = @{}
                $xml.Event.EventData.Data | ForEach-Object { $data[$_.Name] = $_.'#text' }

                $logonType = $data["LogonType"]
                $user      = $data["TargetUserName"]
                $srcIP     = $data["IpAddress"]
                $evId      = $ev.Id

                if ($logonType -in @("10","3") -and $srcIP -and -not (Test-IsWhitelisted $srcIP)) {
                    if ($evId -eq 4624) {
                        Add-Log "LOGIN REMOTO BEM-SUCEDIDO | Usuario: $user | IP: $srcIP | Tipo: $logonType" -Level "THREAT"
                        Block-IP -IP $srcIP -Reason "Login remoto detectado (evento 4624)"
                    } elseif ($evId -eq 4625) {
                        Add-Log "TENTATIVA DE LOGIN FALHOU | Usuario: $user | IP: $srcIP | Tipo: $logonType" -Level "WARN"
                        Block-IP -IP $srcIP -Reason "Tentativa de login falhou (evento 4625)"
                    }
                }
            }
        } catch {
            # Sem eventos novos ou sem permissao - silencioso
        }
    }
})

# =====================================
# EVENTOS DOS BOTOES
# =====================================

$btnStart.Add_Click({
    if (-not $GLOBAL:RUNNING) {
        $GLOBAL:RUNNING = $true
        $GLOBAL:ThreatCount = 0
        $lblThreats.Text = "AMEACAS: 0"
        $lblStatus.Text = "STATUS: MONITORANDO"
        $lblStatus.ForeColor = [System.Drawing.ColorTranslator]::FromHtml("#22c55e")
        Add-Log "MONITOR INICIADO | Admin: $isAdmin" -Level "OK"
        Add-Log "Softwares monitorados: $($REMOTE_SOFTWARE.Count) | Portas: $($PORTS.Count)" -Level "INFO"
        Show-FullStatus
        $monitorTimer.Start()
    }
})

$btnStop.Add_Click({
    $GLOBAL:RUNNING = $false
    $monitorTimer.Stop()
    $lblStatus.Text = "STATUS: PARADO"
    $lblStatus.ForeColor = [System.Drawing.ColorTranslator]::FromHtml("#f59e0b")
    Add-Log "MONITOR PARADO." -Level "INFO"
})

$btnRefresh.Add_Click({
    Add-Log "Atualizando status..." -Level "INFO"
    Show-FullStatus
})

$btnClear.Add_Click({
    $listBox.Items.Clear()
    $GLOBAL:ThreatCount = 0
    $lblThreats.Text = "AMEACAS: 0"
})

$btnExport.Add_Click({
    $desktop = [Environment]::GetFolderPath("Desktop")
    $dest = "$desktop\remote_monitor_export_$(Get-Date -Format 'yyyyMMdd_HHmmss').txt"
    try {
        Copy-Item $LOG_FILE $dest -Force
        [System.Windows.Forms.MessageBox]::Show(
            "Log exportado para:`n$dest",
            "Exportacao concluida",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Information
        )
    } catch {
        [System.Windows.Forms.MessageBox]::Show("Erro ao exportar: $($_.Exception.Message)", "Erro")
    }
})

$btnKillAll.Add_Click({
    $confirm = [System.Windows.Forms.MessageBox]::Show(
        "Encerrar TODOS os processos de acesso remoto detectados?`nIsso pode interromper conexoes legitimas.",
        "Confirmar",
        [System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Warning
    )
    if ($confirm -eq [System.Windows.Forms.DialogResult]::Yes) {
        $n = Kill-RemoteProcesses
        Add-Log "Operacao concluida: $n processo(s) encerrado(s)." -Level "ACTION"
    }
})

$btnDisableRDP.Add_Click({
    $rdpOn = Get-RDPStatus
    if ($rdpOn -eq $true) {
        $confirm = [System.Windows.Forms.MessageBox]::Show(
            "Desativar o RDP agora?`nVoce perdera acesso remoto via RDP.",
            "Confirmar",
            [System.Windows.Forms.MessageBoxButtons]::YesNo,
            [System.Windows.Forms.MessageBoxIcon]::Warning
        )
        if ($confirm -eq [System.Windows.Forms.DialogResult]::Yes) {
            Disable-RDP
            $btnDisableRDP.Text = "HABILITAR RDP"
            $btnDisableRDP.BackColor = [System.Drawing.ColorTranslator]::FromHtml("#065f46")
        }
    } else {
        $confirm = [System.Windows.Forms.MessageBox]::Show(
            "Reabilitar o RDP?",
            "Confirmar",
            [System.Windows.Forms.MessageBoxButtons]::YesNo,
            [System.Windows.Forms.MessageBoxIcon]::Question
        )
        if ($confirm -eq [System.Windows.Forms.DialogResult]::Yes) {
            Enable-RDP
            $btnDisableRDP.Text = "DESATIVAR RDP"
            $btnDisableRDP.BackColor = [System.Drawing.ColorTranslator]::FromHtml("#7c3aed")
        }
    }
})

$btnSessions.Add_Click({
    Add-Log "--- Sessoes ativas ---" -Level "INFO"
    $sessions = Get-ActiveSessions
    if ($sessions.Count -gt 0) {
        foreach ($s in $sessions) {
            $lvl = if ($s.State -eq "Active" -and $s.SessionName -notmatch "^console$") { "WARN" } else { "INFO" }
            Add-Log "Sessao: $($s.SessionName) | Usuario: $($s.UserName) | ID: $($s.ID) | Estado: $($s.State)" -Level $lvl
        }
        $confirm = [System.Windows.Forms.MessageBox]::Show(
            "Desconectar TODAS as sessoes remotas agora?",
            "Desconectar sessoes",
            [System.Windows.Forms.MessageBoxButtons]::YesNo,
            [System.Windows.Forms.MessageBoxIcon]::Warning
        )
        if ($confirm -eq [System.Windows.Forms.DialogResult]::Yes) {
            Disconnect-AllRemoteSessions
        }
    } else {
        Add-Log "Nenhuma sessao encontrada." -Level "INFO"
    }
})

$btnBlockAll.Add_Click({
    $confirm = [System.Windows.Forms.MessageBox]::Show(
        "BLOQUEIO TOTAL:`n- Encerrar todos os processos remotos`n- Desativar RDP`n- Desconectar todas as sessoes`n- Bloquear portas no firewall`n`nConfirmar?",
        "BLOQUEIO TOTAL",
        [System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Stop
    )
    if ($confirm -eq [System.Windows.Forms.DialogResult]::Yes) {
        Add-Log "=== BLOQUEIO TOTAL INICIADO ===" -Level "ACTION"
        Kill-RemoteProcesses
        Disable-RDP
        Disconnect-AllRemoteSessions
        foreach ($port in @(3389, 22, 5900, 5901, 5938, 6568, 7070, 4899, 5931)) {
            try {
                $ruleName = "RemoteMonitor_BlockPort_$port"
                netsh advfirewall firewall delete rule name="$ruleName" | Out-Null
                netsh advfirewall firewall add rule name="$ruleName" dir=in action=block protocol=TCP localport=$port | Out-Null
                Add-Log "Porta $port bloqueada no firewall." -Level "ACTION"
            } catch {
                Add-Log "Erro ao bloquear porta $port`: $($_.Exception.Message)" -Level "WARN"
            }
        }
        $btnDisableRDP.Text = "HABILITAR RDP"
        $btnDisableRDP.BackColor = [System.Drawing.ColorTranslator]::FromHtml("#065f46")
        Add-Log "=== BLOQUEIO TOTAL CONCLUIDO ===" -Level "ACTION"
        [System.Windows.Forms.MessageBox]::Show(
            "Bloqueio total aplicado com sucesso.",
            "Concluido",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Information
        )
    }
})

$btnUnblockAll.Add_Click({
    $confirm = [System.Windows.Forms.MessageBox]::Show(
        "Remover TODAS as regras de bloqueio criadas pelo monitor?",
        "Remover bloqueios",
        [System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Question
    )
    if ($confirm -eq [System.Windows.Forms.DialogResult]::Yes) {
        Unblock-AllMonitorRules
        foreach ($port in @(3389, 22, 5900, 5901, 5938, 6568, 7070, 4899, 5931)) {
            netsh advfirewall firewall delete rule name="RemoteMonitor_BlockPort_$port" | Out-Null
        }
        Add-Log "Todos os bloqueios do monitor removidos." -Level "OK"
    }
})

# Ajustar texto do botao RDP conforme estado atual
$rdpInitial = Get-RDPStatus
if ($rdpInitial -eq $false) {
    $btnDisableRDP.Text = "HABILITAR RDP"
    $btnDisableRDP.BackColor = [System.Drawing.ColorTranslator]::FromHtml("#065f46")
}

# =====================================
# INICIAR FORM
# =====================================

Add-Log "Remote Security Monitor v2.0 carregado." -Level "OK"
Add-Log "Clique em INICIAR para comecar o monitoramento." -Level "INFO"

[void]$form.ShowDialog()

$monitorTimer.Stop()
$monitorTimer.Dispose()
