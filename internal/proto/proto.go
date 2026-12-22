// Package proto define el protocolo compartido entre rps (cliente) y rps-agent.
//
// Transporte: TCP + TLS 1.3 con un certificado efímero autofirmado.
// Autenticación mutua: ambos lados demuestran conocer el código de acceso
// calculando HMAC-SHA256(código, etiqueta || EKM), donde EKM es material de
// clave exportado de la sesión TLS (RFC 8446 §7.5). Como el EKM es distinto en
// cada sesión TLS, un intermediario (MITM) no puede reenviar las pruebas, y no
// hace falta verificar el certificado.
package proto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"strings"
)

const (
	Version     = 2
	DefaultPort = 47011
	ekmLabel    = "EXPORTER-rps-auth"
	MaxRequest  = 4 << 20 // 4 MiB por petición

	// VersionFiles es la primera versión que admite OpPut y OpGet. Un agente
	// anterior ignora Op y responde como a un ping.
	VersionFiles = 2
)

// Operaciones de Request.Op; vacío = ejecutar Cmd (o ping).
const (
	OpPut = "put" // tras el Hello, el cliente envía con xfer.Send y el agente responde xfer.Result
	OpGet = "get" // tras el Hello, el agente envía con xfer.Send
)

// Request es lo primero que envía el cliente (una línea JSON).
type Request struct {
	Version    int    `json:"v"`
	Proof      string `json:"proof"`
	Cmd        string `json:"cmd"`     // script de PowerShell; vacío = solo ping
	TimeoutSec int    `json:"timeout"` // 0 = valor por defecto del agente
	Op         string `json:"op,omitempty"`
	Path       string `json:"path,omitempty"`  // ruta absoluta en el equipo remoto (OpPut, OpGet)
	Force      bool   `json:"force,omitempty"` // OpPut: reemplazar archivos existentes
}

// Hello es la primera respuesta del agente.
type Hello struct {
	Proof   string `json:"proof,omitempty"`
	Error   string `json:"error,omitempty"`
	Host    string `json:"host,omitempty"`
	User    string `json:"user,omitempty"`
	Admin   bool   `json:"admin"`
	Version int    `json:"v"`
	Env     *Env   `json:"env,omitempty"`
}

// Env describe dónde corre el agente; se detecta una vez al arrancar.
type Env struct {
	ShellPath  string    `json:"shellPath"`
	PSVersion  string    `json:"psVersion"`  // p. ej. 5.1.19041.3803 o 7.4.1
	PSEdition  string    `json:"psEdition"`  // Desktop (Windows PowerShell) o Core (PowerShell 7)
	WinPE      bool      `json:"winpe"`      // Hiren's BootCD PE u otro WinPE
	OS         string    `json:"os"`         // sistema en ejecución
	Arch       string    `json:"arch"`       // AMD64, x86, ARM64
	SystemRoot string    `json:"systemRoot"` // p. ej. C:\Windows o X:\Windows
	Installs   []Install `json:"installs"`   // otros Windows encontrados en los discos
	ProbeError string    `json:"probeError,omitempty"`
}

// Install es una instalación de Windows en disco distinta de la que está en ejecución.
type Install struct {
	Path    string `json:"path"`    // D:\Windows
	Name    string `json:"name"`    // Windows 10 / Windows 11 (deducido del build)
	Version string `json:"version"` // versión de ntoskrnl.exe
}

// Frame transporta la salida del comando; el último lleva Exit != nil.
type Frame struct {
	Data []byte `json:"d,omitempty"`
	Exit *int   `json:"exit,omitempty"`
	Err  string `json:"err,omitempty"`
}

// NormalizeCode quita guiones/espacios y pasa a mayúsculas.
func NormalizeCode(code string) string {
	r := strings.NewReplacer("-", "", " ", "", "_", "")
	return strings.ToUpper(r.Replace(strings.TrimSpace(code)))
}

// NewCode genera un código aleatorio de 20 caracteres (100 bits), en grupos de 5.
func NewCode() string {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789" // 32 símbolos, sin 0/O/1/I
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	var sb strings.Builder
	for i, v := range b {
		if i > 0 && i%5 == 0 {
			sb.WriteByte('-')
		}
		sb.WriteByte(alphabet[int(v)%32])
	}
	return sb.String()
}

// Proof calcula la prueba de conocimiento del código ligada a esta sesión TLS.
func Proof(cs tls.ConnectionState, code, role string) (string, error) {
	ekm, err := cs.ExportKeyingMaterial(ekmLabel, nil, 32)
	if err != nil {
		return "", err
	}
	m := hmac.New(sha256.New, []byte(NormalizeCode(code)))
	m.Write([]byte(role))
	m.Write([]byte{0})
	m.Write(ekm)
	return hex.EncodeToString(m.Sum(nil)), nil
}

// CheckProof compara en tiempo constante.
func CheckProof(cs tls.ConnectionState, code, role, got string) bool {
	want, err := Proof(cs, code, role)
	if err != nil {
		return false
	}
	return hmac.Equal([]byte(want), []byte(got))
}
