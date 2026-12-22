# rps — PowerShell remoto por LAN (portátil, sin SSH ni WinRM)

Dos ejecutables sin instalación:

| Archivo | Dónde va | Qué hace |
|---|---|---|
| `bin/rps-agent.exe` (o `rps-agent-32bit.exe`) | PC a diagnosticar | Escucha en el puerto TCP 47011, ejecuta scripts de PowerShell y transfiere archivos |
| `bin/rps.exe` | Tu PC | Envía scripts, muestra la salida y sube o descarga archivos |

> Los `.exe` no están en el repositorio: descárgalos de
> [Releases](https://github.com/AEROGU/RemotePowershell/releases) o compílalos (ver
> [Compilar](#compilar)); quedan en `bin/`.

## Uso responsable

Úsalo solo en equipos que administras o en los que tienes autorización. El agente muestra
en pantalla cada comando y transferencia, para que quien esté frente a la PC vea lo que se ejecuta.

## Uso rápido

**1. En la PC a diagnosticar** copia `rps-agent.exe` (USB o carpeta compartida) y ejecútalo
**como administrador** (clic derecho → Ejecutar como administrador). Muestra algo así:

```
 Equipo : RECEPCION-01   Usuario: RECEPCION-01\admin
 Permisos: ADMINISTRADOR
 IPs    : 192.168.1.57
 CÓDIGO DE ACCESO:  K7QM2-XA9PD-R4TNW-8HJ3C
```

Si Windows Firewall pregunta, permite el acceso en **redes privadas**.

**2. En tu PC:**

```powershell
.\bin\rps.exe -host 192.168.1.57 -code K7QM2-XA9PD-R4TNW-8HJ3C -ping
.\bin\rps.exe -host 192.168.1.57 -code K7QM2-XA9PD-R4TNW-8HJ3C "Get-Volume"
```

`-ping` muestra además el **entorno** de la PC remota: PowerShell 5.1 o 7, si es WinPE
(Hiren's), el sistema en ejecución, los Windows instalados en otros discos y avisos prácticos
(qué cmdlets no existen, cómo revisar el Windows instalado desde WinPE, falta de permisos).
Con `-ping -json` sale en JSON. Ejemplo desde Hiren's:

```
OK  equipo=MINWINPC  usuario=SYSTEM  admin=true
    shell   : PowerShell 7 (Core) 7.4.1  Y:\Programs\PowerShell Core_x64\pwsh.exe
    entorno : WinPE (Hiren's / disco de rescate) — Windows 10 Pro (build 19041.1), AMD64, sistema en X:\Windows
    Windows en disco: D:\Windows  (Windows 10, ntoskrnl 10.0.19041.4291)

  * PowerShell 7: no existen Get-WmiObject ni Get-EventLog; usa Get-CimInstance y Get-WinEvent.
  * WinPE: el registro, los servicios, los drivers y el visor de eventos en vivo son los de WinPE, NO los del equipo.
  ...
```

Los agentes de IA (Claude Code, etc.) que trabajen en esta carpeta leen `AGENTS.md` /
`CLAUDE.md`, que les indica empezar con `-ping` y seguir sus avisos.

O define variables una vez y omite `-host`/`-code`:

```powershell
$env:RPS_HOST = "192.168.1.57"; $env:RPS_CODE = "K7QM2-XA9PD-R4TNW-8HJ3C"
.\bin\rps.exe "Get-EventLog System -EntryType Error -Newest 20"
.\bin\rps.exe -f .\diagnostico.ps1      # ejecutar un archivo .ps1 local en la PC remota
Get-Content script.ps1 | .\bin\rps.exe   # o por stdin
.\bin\rps.exe                            # modo interactivo
```

**3. Al terminar:** cierra la ventana del agente y borra `rps-agent.exe`. No deja servicios,
claves de registro ni reglas instaladas (salvo la regla de firewall si la aceptaste; ver abajo).

Para que Claude diagnostique: dile la IP y el código; ejecutará `rps.exe` por ti.

## Transferir archivos

```powershell
.\bin\rps.exe -put .\instalador.exe C:\Temp\instalador.exe   # subir un archivo
.\bin\rps.exe -put .\drivers C:\Temp\drivers                # subir una carpeta completa
.\bin\rps.exe -get C:\Windows\Minidump .\dumps              # descargar una carpeta
.\bin\rps.exe -get C:\Windows\WindowsUpdate.log            # descargar a la carpeta actual
```

- La ruta remota debe ser **absoluta**. Las carpetas de destino se crean si no existen.
- El destino es la ruta final. Si termina en `\` o `/`, o si copias un archivo a una carpeta que ya
  existe, se guarda dentro con su nombre original. Una carpeta copiada sobre otra se combina con ella.
- No se reemplaza ningún archivo existente salvo con `-force`. Al copiar una carpeta sin `-force`,
  la copia se detiene en el primer archivo que ya exista (los anteriores quedan copiados).
- Cada archivo se escribe en un temporal y se renombra al completarse: un corte no deja archivos a
  medias ni daña el anterior.
- Al copiar una carpeta, lo que no se puede leer (en uso, sin permiso, sector dañado) y los enlaces
  se omiten y se listan; en ese caso el código de salida es `1`.
- Se conserva la fecha de modificación, pero no los permisos ni los atributos.
- No hay límite de tamaño ni de tiempo total; se corta tras 2 minutos sin avanzar (`-timeout` no aplica).
- Hace falta un agente actualizado: `-ping` avisa si el remoto es antiguo. El de 32 bits es
  bastante más lento (cifra sin aceleración por hardware).

## Opciones del agente

| Opción | Por defecto | Descripción |
|---|---|---|
| `-allow 192.168.1.10` | solo redes privadas | IPs/CIDR permitidos (recomendado: solo tu IP) |
| `-idle 1h` | `3h` | se cierra solo tras ese tiempo sin comandos |
| `-timeout 600` | `300` | segundos máximos por comando |
| `-maxfails 5` | `10` | se cierra tras N códigos incorrectos |
| `-port 47011` | `47011` | puerto TCP |
| `-code XXXX...` | aleatorio | código fijo (mín. 12 caracteres) |
| `-bind IP` | todas | escuchar solo en una IP |
| `-quiet` | no | no mostrar los comandos recibidos en la ventana |
| `-ps ruta` | automático | `powershell.exe`/`pwsh.exe` a usar (archivo o carpeta) |

Cliente: `-timeout N` por comando, `-port`, `-f archivo.ps1`, `-ping`, `-put`, `-get`, `-force`.

## Seguridad

- **Cifrado:** TLS 1.3 con certificado efímero (nuevo en cada arranque).
- **Autenticación mutua:** cliente y agente demuestran conocer el código con un HMAC ligado a la
  sesión TLS, así que un equipo intermedio en la LAN no puede leer, suplantar ni reenviar nada.
  El código tiene 100 bits aleatorios y cambia en cada ejecución.
- Solo acepta IPs de redes privadas; tras 10 códigos incorrectos el agente se cierra.
- Cada comando y cada transferencia se muestran con su hora en la ventana del agente.
- Quien tenga el código ejecuta comandos y lee o escribe archivos con los permisos del agente (administrador):
  no lo compartas y cierra el agente al terminar.

## Firewall (si no conecta)

En **Windows normal** (consola como administrador en la PC remota):

```powershell
# Recomendado: abrir solo el puerto del agente y solo para tu IP
netsh advfirewall firewall add rule name="rps-agent" dir=in action=allow protocol=TCP localport=47011 remoteip=<TU_IP>
# Al terminar
netsh advfirewall firewall delete rule name="rps-agent"

# Alternativa: apagar el firewall temporalmente (y volver a encenderlo al terminar)
netsh advfirewall set allprofiles state off
netsh advfirewall set allprofiles state on
```

En **WinPE / Hiren's**: `wpeutil DisableFirewall` (dura hasta reiniciar).

## Hiren's BootCD PE / WinPE

Hiren's no trae `powershell.exe`, pero sí PowerShell 7 portátil en
`Y:\Programs\PowerShell Core_x64\pwsh.exe`; el agente lo encuentra solo. Orden de búsqueda:

1. `-ps` si se indica
2. `powershell.exe` (PATH o `System32`)
3. `pwsh.exe` en PATH
4. `pwsh.exe` junto al agente o en una subcarpeta (p. ej. copia PowerShell 7 portátil en la USB, en `pwsh\`)
5. `Program Files\PowerShell\*\`
6. En todas las unidades: `\Programs\PowerShell*\` (Hiren's), `\Program Files\PowerShell\*\`,
   `\PowerShell*\`, `\Tools\PowerShell*\`, `\PortableApps\PowerShell*\`

La ventana del agente muestra en `Shell :` cuál usa. En WinPE el firewall suele estar activo:
si no conecta, ejecuta `wpeutil DisableFirewall` en esa PC (solo dura hasta reiniciar).
Desde WinPE los discos de Windows suelen tener otra letra (p. ej. `D:` en vez de `C:`) y el
registro/servicios que ves son los de WinPE, no los del Windows instalado.

## Notas

- Cada ejecución es un proceso nuevo de `powershell.exe`: las variables no se conservan entre
  comandos (envía un script completo cuando necesites estado). El directorio inicial es `C:\`.
- Los errores se muestran como `ERROR: mensaje` con la línea del script; el código de salida
  de `rps.exe` es el del script (`124` = tiempo agotado).
- **Firewall:** si al primer arranque aceptas el aviso de Windows, se crea una regla para
  `rps-agent.exe`. Para quitarla al terminar (como admin):
  `Get-NetFirewallApplicationFilter -Program *rps-agent* | Get-NetFirewallRule | Remove-NetFirewallRule`
- **Antivirus:** algunos antivirus marcan herramientas de ejecución remota; puede requerir
  una exclusión temporal.
- Los ejecutables no requieren dependencias. Compilados con Go actual funcionan en
  Windows 10/11 y Server 2016+ (`rps-agent-32bit.exe` para equipos de 32 bits).
  Para Windows 7/8 habría que compilar el agente con Go 1.20.

## Compilar

```powershell
$env:CGO_ENABLED='0'; $env:GOOS='windows'; $env:GOARCH='amd64'
go build -trimpath -ldflags "-s -w" -o bin/rps-agent.exe ./cmd/rps-agent
go build -trimpath -ldflags "-s -w" -o bin/rps.exe ./cmd/rps
$env:GOARCH='386'; go build -trimpath -ldflags "-s -w" -o bin/rps-agent-32bit.exe ./cmd/rps-agent
go test ./...
```

## Licencia

[MIT](LICENSE)
