package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// findPowerShell localiza un ejecutable de PowerShell. Orden:
//  1. la ruta indicada con -ps (archivo o carpeta)
//  2. Windows PowerShell (powershell.exe) en PATH o en System32
//  3. pwsh.exe en PATH
//  4. pwsh.exe junto al agente (p. ej. una carpeta "pwsh" copiada en la USB)
//  5. pwsh.exe en Program Files
//  6. pwsh.exe en cualquier unidad: \Programs\PowerShell*\ (Hiren's BootCD PE),
//     \Program Files\PowerShell\*\, \PowerShell*\, \Tools\PowerShell*\, \PortableApps\PowerShell*\
func findPowerShell(explicit string) (string, error) {
	if explicit != "" {
		p := strings.Trim(explicit, `"`)
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			p = filepath.Join(p, "pwsh.exe")
		}
		if isFile(p) {
			return p, nil
		}
		return "", fmt.Errorf("no existe %s", p)
	}

	if p, err := exec.LookPath("powershell.exe"); err == nil {
		return p, nil
	}
	if root := os.Getenv("SystemRoot"); root != "" {
		p := filepath.Join(root, `System32\WindowsPowerShell\v1.0\powershell.exe`)
		if isFile(p) {
			return p, nil
		}
	}
	if p, err := exec.LookPath("pwsh.exe"); err == nil {
		return p, nil
	}

	var patterns []string
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		patterns = append(patterns,
			filepath.Join(dir, "pwsh.exe"),
			filepath.Join(dir, "*", "pwsh.exe"),
			filepath.Join(dir, "*", "*", "pwsh.exe"))
	}
	for _, env := range []string{"ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"} {
		if v := os.Getenv(env); v != "" {
			patterns = append(patterns, filepath.Join(v, "PowerShell", "*", "pwsh.exe"))
		}
	}
	for d := 'C'; d <= 'Z'; d++ {
		root := string(d) + `:\`
		if _, err := os.Stat(root); err != nil {
			continue
		}
		patterns = append(patterns,
			root+`Programs\PowerShell*\pwsh.exe`, // Hiren's BootCD PE (Y:\Programs\PowerShell Core_x64)
			root+`Program Files\PowerShell\*\pwsh.exe`,
			root+`PowerShell*\pwsh.exe`,
			root+`Tools\PowerShell*\pwsh.exe`,
			root+`PortableApps\PowerShell*\pwsh.exe`,
			root+`PortableApps\PowerShell*\*\pwsh.exe`,
		)
	}

	for _, pat := range patterns {
		matches, _ := filepath.Glob(pat)
		// Preferir la versión más nueva / x64 (orden alfabético descendente).
		for i := len(matches) - 1; i >= 0; i-- {
			if isFile(matches[i]) {
				return matches[i], nil
			}
		}
	}
	return "", fmt.Errorf("no se encontró powershell.exe ni pwsh.exe; indica la ruta con -ps \"ruta\\pwsh.exe\"")
}

func isFile(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

// isWinPE: en WinPE (Hiren's, discos de rescate) la unidad del sistema suele ser X:
// y existe la clave MiniNT; basta con comprobar wpeutil.exe.
func isWinPE() bool {
	root := os.Getenv("SystemRoot")
	return root != "" && isFile(filepath.Join(root, `System32\wpeutil.exe`))
}
