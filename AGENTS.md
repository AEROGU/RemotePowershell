# Instrucciones para agentes de IA

Este proyecto es **rps**: PowerShell remoto por LAN. El usuario ejecuta `rps-agent.exe` en la PC
a diagnosticar y te da su **IP** y **código de acceso**. Tú ejecutas comandos con `bin/rps.exe`.

## Paso 1, siempre: `-ping`

Antes de cualquier diagnóstico, y cada vez que el usuario te dé una IP/código nuevos:

```bash
RPS_HOST=<ip> RPS_CODE=<código> ./bin/rps.exe -ping
```

La salida indica qué PowerShell hay (5.1 o 7), si es **WinPE** (Hiren's BootCD PE), el sistema
en ejecución, los Windows instalados en disco y si hay permisos de administrador, seguido de
avisos (`*`). **Sigue esos avisos**; adapta todos los comandos a ese entorno. (`-ping -json`
da lo mismo en JSON).

## Ejecutar comandos

```bash
RPS_HOST=<ip> RPS_CODE=<código> ./bin/rps.exe 'Get-Volume'
RPS_HOST=<ip> RPS_CODE=<código> ./bin/rps.exe <<'EOF'
# script de varias líneas
Get-CimInstance Win32_OperatingSystem | Select Caption, LastBootUpTime
EOF
```

- Usa comillas simples o heredoc con `'EOF'` en Bash para que `$` no se expanda localmente.
- Cada llamada es un proceso nuevo: no se conservan variables ni directorio (inicial: raíz del sistema).
- Código de salida = el del script; `124` = tiempo agotado (300 s por defecto, `-timeout N`).
- Los errores aparecen como `ERROR: mensaje` + `línea N:`.
- Prefiere salidas compactas (`Select-Object`, `Format-Table -AutoSize`, `-First N`).

## Reglas

- **Diagnostica primero, cambia después:** antes de modificar algo en la PC remota (borrar,
  reparar, reiniciar, cambiar registro/servicios, `chkdsk /f`, `sfc`, `dism /RestoreHealth`),
  explica qué harás y pide confirmación al usuario.
- **En WinPE** el registro, servicios, drivers y eventos en vivo son los de WinPE. Analiza el
  Windows instalado sin conexión (eventos `.evtx` con `Get-WinEvent -Path`, colmenas con
  `reg load`/`reg unload`, `dism /Image:`). Desmonta siempre lo que montes.
- No muestres el código de acceso en reportes.
- Al terminar, recuerda al usuario cerrar el agente y borrar `rps-agent.exe`
  (en WinPE basta con reiniciar).
