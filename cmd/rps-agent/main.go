// rps-agent: se ejecuta en la PC a diagnosticar. Escucha en la LAN y ejecuta
// los scripts de PowerShell que envía un cliente rps autenticado.
package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"math/big"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AEROGU/RemotePowershell/internal/proto"
	"github.com/AEROGU/RemotePowershell/internal/xfer"
)

var (
	flagPort     = flag.Int("port", proto.DefaultPort, "puerto TCP en el que escuchar")
	flagBind     = flag.String("bind", "", "IP local en la que escuchar (por defecto todas)")
	flagCode     = flag.String("code", "", "código de acceso fijo (por defecto se genera uno aleatorio)")
	flagAllow    = flag.String("allow", "", "IPs o redes CIDR permitidas, separadas por coma (por defecto: solo redes privadas/LAN)")
	flagIdle     = flag.Duration("idle", 3*time.Hour, "cerrar el agente tras este tiempo sin comandos (0 = nunca)")
	flagTimeout  = flag.Int("timeout", 300, "tiempo máximo por comando en segundos (por defecto)")
	flagMaxFails = flag.Int("maxfails", 10, "cerrar el agente tras este número de intentos fallidos de autenticación")
	flagQuiet    = flag.Bool("quiet", false, "no mostrar en consola los comandos recibidos")
	flagPS       = flag.String("ps", "", "ruta de powershell.exe o pwsh.exe (por defecto se busca automáticamente)")
)

var (
	fails    atomic.Int32
	lastUsed atomic.Int64
	isAdmin  bool
	hostname string
	username string
	psExe    string
	agentEnv *proto.Env
)

func main() {
	flag.Parse()
	log.SetFlags(log.Ltime)

	code := *flagCode
	if code == "" {
		code = proto.NewCode()
	}
	if len(proto.NormalizeCode(code)) < 12 {
		log.Fatal("el código debe tener al menos 12 caracteres")
	}

	allowed, err := parseAllow(*flagAllow)
	if err != nil {
		log.Fatalf("-allow inválido: %v", err)
	}

	psExe, err = findPowerShell(*flagPS)
	if err != nil {
		log.Fatal(err)
	}

	hostname, _ = os.Hostname()
	if u, err := user.Current(); err == nil {
		username = u.Username
	}
	isAdmin = checkAdmin()

	cert, err := selfSignedCert()
	if err != nil {
		log.Fatalf("certificado: %v", err)
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	}

	ln, err := net.Listen("tcp", net.JoinHostPort(*flagBind, fmt.Sprint(*flagPort)))
	if err != nil {
		log.Fatalf("no se pudo escuchar en el puerto %d: %v", *flagPort, err)
	}

	agentEnv = detectEnv(psExe)
	printBanner(code, allowed)
	lastUsed.Store(time.Now().UnixNano())
	if *flagIdle > 0 {
		go idleWatch(*flagIdle)
	}

	for {
		c, err := ln.Accept()
		if err != nil {
			log.Printf("accept: %v", err)
			continue
		}
		go handle(c, tlsCfg, code, allowed)
	}
}

func printBanner(code string, allowed []*net.IPNet) {
	fmt.Println("==============================================================")
	fmt.Println(" rps-agent — PowerShell remoto por LAN")
	fmt.Println("==============================================================")
	fmt.Printf(" Equipo : %s   Usuario: %s\n", hostname, username)
	if isAdmin {
		fmt.Println(" Permisos: ADMINISTRADOR")
	} else {
		fmt.Println(" Permisos: usuario normal (ejecuta como administrador para diagnóstico completo)")
	}
	for i, l := range describeEnv(agentEnv) {
		if i == 0 {
			fmt.Println(" Shell  :", l)
		} else {
			fmt.Println("         " + l)
		}
	}
	fmt.Printf(" Puerto : %d\n", *flagPort)
	fmt.Println(" IPs    :", strings.Join(localIPs(), ", "))
	fmt.Println()
	fmt.Printf(" CÓDIGO DE ACCESO:  %s\n", code)
	fmt.Println()
	if *flagAllow != "" {
		fmt.Println(" Solo se aceptan conexiones de:", *flagAllow)
	} else {
		fmt.Println(" Se aceptan conexiones solo desde redes privadas (LAN).")
	}
	if *flagIdle > 0 {
		fmt.Printf(" Se cerrará solo tras %v sin actividad.\n", *flagIdle)
	}
	if isWinPE() {
		fmt.Println(" WinPE detectado: si no conecta, ejecuta  wpeutil DisableFirewall")
	}
	fmt.Println(" Cierra esta ventana (o Ctrl+C) para detener el acceso.")
	fmt.Println("==============================================================")
	_ = allowed
}

func idleWatch(idle time.Duration) {
	for range time.Tick(30 * time.Second) {
		if time.Since(time.Unix(0, lastUsed.Load())) > idle {
			log.Printf("sin actividad durante %v: cerrando agente", idle)
			os.Exit(0)
		}
	}
}

func handle(raw net.Conn, cfg *tls.Config, code string, allowed []*net.IPNet) {
	defer raw.Close()
	remote := raw.RemoteAddr().String()
	ip := net.ParseIP(hostOnly(remote))
	if ip == nil || !ipAllowed(ip, allowed) {
		log.Printf("RECHAZADO %s (IP no permitida)", remote)
		return
	}

	raw.SetDeadline(time.Now().Add(20 * time.Second))
	conn := tls.Server(raw, cfg)
	if err := conn.Handshake(); err != nil {
		return
	}
	cs := conn.ConnectionState()

	xc := &xfer.Conn{Conn: conn}
	limit := &io.LimitedReader{R: xc, N: proto.MaxRequest}
	br := bufio.NewReader(limit)
	line, err := br.ReadBytes('\n')
	if err != nil {
		return
	}
	var req proto.Request
	enc := json.NewEncoder(conn)
	if err := json.Unmarshal(line, &req); err != nil {
		return
	}

	if !proto.CheckProof(cs, code, "client", req.Proof) {
		n := fails.Add(1)
		log.Printf("AUTENTICACIÓN FALLIDA desde %s (%d/%d)", remote, n, *flagMaxFails)
		time.Sleep(2 * time.Second)
		enc.Encode(proto.Hello{Error: "código de acceso incorrecto", Version: proto.Version})
		if int(n) >= *flagMaxFails {
			log.Printf("demasiados intentos fallidos: cerrando agente por seguridad")
			os.Exit(2)
		}
		return
	}

	if req.Op != "" && req.Op != proto.OpPut && req.Op != proto.OpGet {
		enc.Encode(proto.Hello{Error: "operación no admitida por este agente: " + req.Op, Version: proto.Version})
		return
	}

	sp, _ := proto.Proof(cs, code, "server")
	if err := enc.Encode(proto.Hello{
		Proof: sp, Host: hostname, User: username, Admin: isAdmin, Version: proto.Version, Env: agentEnv,
	}); err != nil {
		return
	}
	lastUsed.Store(time.Now().UnixNano())

	if req.Op != "" {
		raw.SetDeadline(time.Time{})
		limit.N = math.MaxInt64 // ya autenticado: el límite era solo para la petición
		transfer(xc, br, enc, req, hostOnly(remote))
		return
	}

	if strings.TrimSpace(req.Cmd) == "" { // ping
		return
	}

	timeout := req.TimeoutSec
	if timeout <= 0 {
		timeout = *flagTimeout
	}
	raw.SetDeadline(time.Time{}) // sin límite de E/S; el comando tiene su propio timeout

	if !*flagQuiet {
		log.Printf("%s > %s", hostOnly(remote), preview(req.Cmd))
	}
	start := time.Now()
	exit, runErr := runPS(enc, req.Cmd, time.Duration(timeout)*time.Second)
	lastUsed.Store(time.Now().UnixNano())
	fr := proto.Frame{Exit: &exit}
	if runErr != nil {
		fr.Err = runErr.Error()
	}
	enc.Encode(fr)
	if !*flagQuiet {
		log.Printf("   terminado (código %d, %v)", exit, time.Since(start).Round(time.Millisecond))
	}
}

// frameWriter envía cada bloque de salida como un Frame JSON.
// Quita las secuencias de escape ANSI (colores) que PowerShell 7.0/7.1 mete en
// los errores aunque la salida no sea una consola.
type frameWriter struct {
	mu     sync.Mutex
	enc    *json.Encoder
	failed bool
	cancel context.CancelFunc
	esc    int // 0 normal, 1 tras ESC, 2 dentro de "ESC ["
}

func (w *frameWriter) stripANSI(p []byte) []byte {
	out := make([]byte, 0, len(p))
	for _, c := range p {
		switch w.esc {
		case 0:
			if c == 0x1b {
				w.esc = 1
			} else {
				out = append(out, c)
			}
		case 1:
			if c == '[' {
				w.esc = 2
			} else {
				w.esc = 0
			}
		case 2:
			if c >= 0x40 && c <= 0x7e {
				w.esc = 0
			}
		}
	}
	return out
}

func (w *frameWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.failed {
		return 0, io.ErrClosedPipe
	}
	buf := w.stripANSI(p)
	if len(buf) == 0 {
		return len(p), nil
	}
	if err := w.enc.Encode(proto.Frame{Data: buf}); err != nil {
		w.failed = true
		w.cancel() // el cliente se desconectó: matar el proceso
		return 0, err
	}
	return len(p), nil
}

// psWrapper ejecuta el script del usuario (script.ps1) con salida ancha en UTF-8,
// combinando errores y salida, y devuelve un código de salida útil.
const psWrapper = `$ProgressPreference = 'SilentlyContinue'
$ConfirmPreference = 'None'
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}
$OutputEncoding = [System.Text.Encoding]::UTF8
if ($PSStyle) { $PSStyle.OutputRendering = 'PlainText' }
$global:LASTEXITCODE = 0
function __FmtErr($e) {
  $msg = "ERROR: " + $e.Exception.Message
  $ii = $e.InvocationInfo
  if ($ii -and $ii.ScriptName -like '*script.ps1' -and $ii.ScriptLineNumber -gt 0) {
    $msg += [Environment]::NewLine + "  línea $($ii.ScriptLineNumber): $($ii.Line.Trim())"
  }
  $msg
}
# Sin try/catch a propósito: dentro de un try, PowerShell convierte los errores
# que solo detienen una instrucción (comando inexistente, parámetro inválido) en
# errores que abortan todo el script. Un "throw" sin atrapar lo imprime el propio
# PowerShell y termina con código 1.
& '%s' 2>&1 | ForEach-Object {
  if ($_ -is [System.Management.Automation.ErrorRecord]) { __FmtErr $_ } else { $_ }
} | Out-String -Stream -Width 300
exit $LASTEXITCODE
`

func runPS(enc *json.Encoder, script string, timeout time.Duration) (int, error) {
	dir, err := os.MkdirTemp("", "rps-")
	if err != nil {
		return -1, err
	}
	defer os.RemoveAll(dir)
	scriptPath := filepath.Join(dir, "script.ps1")
	wrapperPath := filepath.Join(dir, "run.ps1")
	bom := "\xEF\xBB\xBF" // UTF-8 BOM: Windows PowerShell 5.1 lee bien acentos y ñ
	if err := os.WriteFile(scriptPath, []byte(bom+script), 0o600); err != nil {
		return -1, err
	}
	wrapper := fmt.Sprintf(psWrapper, strings.ReplaceAll(scriptPath, "'", "''"))
	if err := os.WriteFile(wrapperPath, []byte(bom+wrapper), 0o600); err != nil {
		return -1, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, psExe,
		"-NoLogo", "-NoProfile", "-NonInteractive",
		"-ExecutionPolicy", "Bypass", "-File", wrapperPath)
	cmd.Dir = os.Getenv("SystemDrive") + `\`
	cmd.Env = append(os.Environ(), "TERM=dumb", "NO_COLOR=1")
	w := &frameWriter{enc: enc, cancel: cancel}
	cmd.Stdout = w
	cmd.Stderr = w
	cmd.WaitDelay = 5 * time.Second

	err = cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return 124, fmt.Errorf("tiempo agotado (%v); proceso terminado", timeout)
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode(), nil
		}
		return -1, err
	}
	return 0, nil
}

func preview(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 160 {
		s = s[:160] + "…"
	}
	return s
}

func hostOnly(addr string) string {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return h
}

func parseAllow(s string) ([]*net.IPNet, error) {
	if strings.TrimSpace(s) == "" {
		s = "127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,fc00::/7,fe80::/10"
	}
	var out []*net.IPNet
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !strings.Contains(p, "/") {
			if ip := net.ParseIP(p); ip != nil && ip.To4() != nil {
				p += "/32"
			} else {
				p += "/128"
			}
		}
		_, n, err := net.ParseCIDR(p)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}

func ipAllowed(ip net.IP, nets []*net.IPNet) bool {
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func localIPs() []string {
	var out []string
	ifaces, _ := net.Interfaces()
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil {
				out = append(out, ipn.IP.String())
			}
		}
	}
	if len(out) == 0 {
		out = []string{"(ninguna)"}
	}
	return out
}

// checkAdmin: solo un administrador puede abrir el disco físico.
func checkAdmin() bool {
	f, err := os.Open(`\\.\PHYSICALDRIVE0`)
	if err != nil {
		return false
	}
	f.Close()
	return true
}

func selfSignedCert() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "rps-agent"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
