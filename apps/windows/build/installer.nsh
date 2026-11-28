; AirlinesVPN NSIS custom hooks — installs, cleanly upgrades & uninstalls the native
; Windows Tunnel Service once during Setup (1 UAC prompt at install -> 0 UAC prompts forever!).

!macro _StopAirlinesService
  nsExec::ExecToLog '"$SYSDIR\sc.exe" stop AirlinesVPNService'
  Sleep 2500
  nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /F /IM AirlinesVPNService.exe'
  Sleep 500
!macroend

!macro customInit
  ; Stop any running service BEFORE NSIS extracts/overwrites Program Files binaries (prevents upgrade file-lock!)
  !insertmacro _StopAirlinesService
!macroend

!macro customInstall
  DetailPrint "Настройка фоновой службы AirlinesVPN Tunnel Service..."
  !insertmacro _StopAirlinesService
  nsExec::ExecToLog '"$SYSDIR\sc.exe" delete AirlinesVPNService'
  Sleep 1000
  nsExec::ExecToLog '"$SYSDIR\sc.exe" create AirlinesVPNService binPath= "\"$INSTDIR\resources\bin\AirlinesVPNService.exe\"" start= auto DisplayName= "AirlinesVPN Tunnel Service"'
  nsExec::ExecToLog '"$SYSDIR\sc.exe" description AirlinesVPNService "Безопасная фоновая служба TUN-туннеля, DNS-защиты и Kill Switch для AirlinesVPN"'
  nsExec::ExecToLog '"$SYSDIR\sc.exe" failure AirlinesVPNService reset= 60 actions= restart/2000/restart/5000/none/0'
  nsExec::ExecToLog '"$SYSDIR\sc.exe" start AirlinesVPNService'
!macroend

!macro customUnInstall
  DetailPrint "Остановка и удаление службы AirlinesVPN Tunnel Service..."
  !insertmacro _StopAirlinesService
  nsExec::ExecToLog '"$SYSDIR\sc.exe" delete AirlinesVPNService'
!macroend
