# Remote Security Monitor

Monitor de acesso remoto não autorizado com interface gráfica.

## Funcionalidades

- **Detecção de Software Remoto**: AnyDesk, TeamViewer, RustDesk, VNC, RDP, SSH
- **Monitoramento de Portas**: 3389 (RDP), 22 (SSH), 5900-5901 (VNC), 5938 (TeamViewer), 6568 (AnyDesk), 80/443/8080/8443 (Web)
- **Eventos de Segurança**: Login RDP (Logon Type 10)
- **Logs Automáticos**: Salvo em `%USERPROFILE%\remote_monitor.log`
- **Interface Gráfica**: Windows Forms com tempo real
- **Status em Tempo Real**: Lista status de todos os softwares e portas monitorados

## Correções Aplicadas

1. **Nomes de Processos**: Corrigidos para lowercase com wildcard (*anydesk*, *teamviewer*, etc)
2. **Detecção de Portas**: Melhorado com Get-NetTCPConnection + fallback para netstat
3. **Eventos de Segurança**: Extração de usuário e IP dos logs
4. **Verificação de Admin**: Alerta se não executar como administrador
5. **Tratamento de Erros**: Mensagens detalhadas para debug
6. **Status Inicial**: Lista todos os softwares e portas com status ao iniciar
7. **Botão Atualizar**: Permite verificar status manualmente a qualquer momento

## Como Executar

### Opção 1: Script PowerShell

Abra PowerShell como **ADMINISTRADOR**:

```powershell
Set-ExecutionPolicy Bypass -Scope Process
.\monitor_gui.ps1
```

### Opção 2: Executável

```powershell
.\RemoteMonitor.exe
```

## Requisitos

- Windows PowerShell 5.1+
- Executar como Administrador (para eventos de segurança)
- Permissões para ler logs do Windows

## Uso

1. Clique em **INICIAR** para começar o monitoramento
2. Ao iniciar, o sistema lista o status de todos os softwares e portas
3. Os eventos aparecem em tempo real na lista
4. Clique em **ATUALIZAR STATUS** para verificar o estado atual manualmente
5. Clique em **PARAR** para interromper
6. **EXPORTAR LOG** salva na área de trabalho
7. **LIMPAR** remove os itens da lista (não do arquivo)

## Status Exibido

### Softwares Remotos
- **RODANDO (PID: XXXX)**: Software detectado em execução
- **PARADO**: Software não encontrado em execução

### Portas de Rede
- **ATIVA (X conexoes)**: Porta com conexões estabelecidas
- **ABERTA (sem conexoes)**: Porta escutando mas sem conexões ativas
- **FECHADA**: Porta não está em uso
- **ERRO AO VERIFICAR**: Falha ao verificar porta

## Solução de Problemas

### "SEM PERMISSAO PARA LER EVENTOS"
- Execute como Administrador
- Verifique permissões nos logs de segurança do Windows

### Não detecta conexões
- Verifique se o software remoto está rodando
- Confirme se as portas estão sendo usadas
- Execute como Administrador

### Erro ao recompilar .EXE
- Feche o RemoteMonitor.exe antes de recompilar
- Use Task Manager para encerrar o processo se necessário

## Recompilar .EXE

Se modificar o script, feche o executável e recompile com:

```powershell
Install-Module ps2exe -Scope CurrentUser
Invoke-PS2EXE .\monitor_gui.ps1 .\RemoteMonitor.exe
```
