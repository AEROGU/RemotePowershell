package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/AEROGU/RemotePowershell/internal/proto"
)

// envProbe se ejecuta una vez al arrancar con el mismo PowerShell que usarán
// los comandos. Es compatible con Windows PowerShell 5.1 y PowerShell 7, y no
// carga colmenas de registro ni modifica nada en los discos.
const envProbe = `$ErrorActionPreference = 'SilentlyContinue'
function Get-WinName($v) {
  if ($v.Major -eq 10 -and $v.Build -ge 22000) { 'Windows 11' }
  elseif ($v.Major -eq 10) { 'Windows 10' }
  elseif ($v.Major -eq 6 -and $v.Minor -eq 3) { 'Windows 8.1' }
  elseif ($v.Major -eq 6 -and $v.Minor -eq 2) { 'Windows 8' }
  elseif ($v.Major -eq 6 -and $v.Minor -eq 1) { 'Windows 7' }
  else { "Windows NT $($v.Major).$($v.Minor)" }
}
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$os = "$($cv.ProductName)"
if ([int]$cv.CurrentBuild -ge 22000) { $os = $os -replace 'Windows 10', 'Windows 11' }
if ($cv.DisplayVersion) { $os += " $($cv.DisplayVersion)" } elseif ($cv.ReleaseId) { $os += " $($cv.ReleaseId)" }
if ($cv.CurrentBuild) { $os += " (build $($cv.CurrentBuild)"; if ($cv.UBR) { $os += ".$($cv.UBR)" }; $os += ")" }
$installs = @()
foreach ($d in [System.IO.DriveInfo]::GetDrives()) {
  if (-not $d.IsReady) { continue }
  $w = Join-Path $d.RootDirectory.FullName 'Windows'
  if ($w -ieq $env:SystemRoot) { continue }
  if (-not (Test-Path -LiteralPath (Join-Path $w 'System32\config\SYSTEM'))) { continue }
  $ver = ''; $name = 'Windows'
  $k = Get-Item -LiteralPath (Join-Path $w 'System32\ntoskrnl.exe')
  if ($k) {
    $vi = $k.VersionInfo
    $v = New-Object Version $vi.FileMajorPart, $vi.FileMinorPart, $vi.FileBuildPart, $vi.FilePrivatePart
    $ver = $v.ToString(); $name = Get-WinName $v
  }
  $installs += New-Object PSObject -Property @{ path = $w; name = $name; version = $ver }
}
$o = New-Object PSObject -Property @{
  psVersion = $PSVersionTable.PSVersion.ToString()
  psEdition = "$($PSVersionTable.PSEdition)"
  os        = $os.Trim()
  arch      = "$env:PROCESSOR_ARCHITECTURE"
  installs  = @($installs)
}
[Console]::Out.Write((ConvertTo-Json -InputObject $o -Compress -Depth 4))
`

func detectEnv(ps string) *proto.Env {
	env := &proto.Env{
		ShellPath:  ps,
		WinPE:      isWinPE(),
		SystemRoot: os.Getenv("SystemRoot"),
		Installs:   []proto.Install{},
	}
	if err := probe(ps, env); err != nil {
		env.ProbeError = err.Error()
	}
	if env.PSEdition == "" {
		env.PSEdition = "Desktop" // PowerShell 5.0 o anterior no define PSEdition
		if strings.EqualFold(filepath.Base(ps), "pwsh.exe") {
			env.PSEdition = "Core"
		}
	}
	return env
}

func probe(ps string, env *proto.Env) error {
	dir, err := os.MkdirTemp("", "rps-env-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "env.ps1")
	if err := os.WriteFile(path, []byte(envProbe), 0o600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, ps, "-NoLogo", "-NoProfile", "-NonInteractive",
		"-ExecutionPolicy", "Bypass", "-File", path)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("no se pudo detectar el entorno: %v %s", err, strings.TrimSpace(errb.String()))
	}
	b := bytes.TrimSpace(out.Bytes())
	if i := bytes.IndexByte(b, '{'); i > 0 {
		b = b[i:]
	}
	var r proto.Env
	if err := json.Unmarshal(b, &r); err != nil {
		return fmt.Errorf("respuesta de detección inválida: %v", err)
	}
	env.PSVersion, env.PSEdition, env.OS, env.Arch = r.PSVersion, r.PSEdition, r.OS, r.Arch
	if r.Installs != nil {
		env.Installs = r.Installs
	}
	return nil
}

// Describe devuelve líneas legibles del entorno (para la ventana del agente).
func describeEnv(e *proto.Env) []string {
	shell := "Windows PowerShell"
	if e.PSEdition == "Core" {
		shell = "PowerShell 7 (Core)"
	}
	lines := []string{fmt.Sprintf("%s %s  %s", shell, e.PSVersion, e.ShellPath)}
	where := "Windows normal"
	if e.WinPE {
		where = "WinPE (Hiren's / disco de rescate)"
	}
	lines = append(lines, fmt.Sprintf("Entorno: %s — %s, %s, sistema en %s", where, e.OS, e.Arch, e.SystemRoot))
	for _, in := range e.Installs {
		lines = append(lines, fmt.Sprintf("Windows en disco: %s (%s, %s)", in.Path, in.Name, in.Version))
	}
	if e.ProbeError != "" {
		lines = append(lines, "Aviso: "+e.ProbeError)
	}
	return lines
}
