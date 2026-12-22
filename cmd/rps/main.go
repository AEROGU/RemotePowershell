// rps: cliente que envía scripts de PowerShell a un rps-agent en la LAN.
//
//	rps -host 192.168.1.50 -code XXXXX-XXXXX-XXXXX-XXXXX "Get-Service | ? Status -eq Stopped"
//	echo 'Get-Disk' | rps                       (lee el script de stdin)
//	rps -f diagnostico.ps1                      (lee el script de un archivo)
//	rps -ping                                   (solo verifica la conexión)
//	rps -put .\drivers C:\Temp\drivers          (sube un archivo o carpeta)
//	rps -get C:\Windows\Minidump .\dumps        (descarga un archivo o carpeta)
//	rps                                         (modo interactivo si stdin es una consola)
//
// RPS_HOST, RPS_CODE y RPS_PORT pueden usarse en lugar de -host/-code/-port.
package main

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/AEROGU/RemotePowershell/internal/proto"
	"github.com/AEROGU/RemotePowershell/internal/xfer"
)

var (
	flagHost    = flag.String("host", os.Getenv("RPS_HOST"), "IP o nombre del equipo con rps-agent (o RPS_HOST)")
	flagCode    = flag.String("code", os.Getenv("RPS_CODE"), "código de acceso que muestra el agente (o RPS_CODE)")
	flagPort    = flag.Int("port", envInt("RPS_PORT", proto.DefaultPort), "puerto del agente (o RPS_PORT)")
	flagTimeout = flag.Int("timeout", 0, "tiempo máximo del comando en segundos (0 = el del agente, 300 s)")
	flagFile    = flag.String("f", "", "archivo .ps1 a ejecutar en el equipo remoto")
	flagPing    = flag.Bool("ping", false, "verificar conexión y mostrar el entorno remoto (ejecútalo primero)")
	flagJSON    = flag.Bool("json", false, "con -ping: mostrar el entorno en JSON")
	flagPut     = flag.Bool("put", false, "subir un archivo o carpeta: rps -put <local> <remoto>")
	flagGet     = flag.Bool("get", false, "descargar un archivo o carpeta: rps -get <remoto> [local]")
	flagForce   = flag.Bool("force", false, "con -put/-get: reemplazar los archivos que ya existan")
)

func main() {
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Uso: rps [opciones] [comando de PowerShell...]\n     rps [opciones] -put <local> <remoto>\n     rps [opciones] -get <remoto> [local]\n\n")
		fmt.Fprintf(os.Stderr, "Empieza siempre con  rps -ping : muestra el PowerShell remoto (5.1/7), si es WinPE,\nlos Windows instalados en disco y avisos para adaptar los comandos.\n\nOpciones:\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	args := flag.Args()
	if *flagPut || *flagGet {
		args = trailingFlags(args)
	}

	if *flagHost == "" || *flagCode == "" {
		fmt.Fprintln(os.Stderr, "error: faltan -host y/o -code (o las variables RPS_HOST / RPS_CODE)")
		flag.Usage()
		os.Exit(2)
	}

	if *flagPing {
		h, err := run("", io.Discard)
		if err != nil {
			fail(err)
		}
		if *flagJSON {
			b, _ := json.MarshalIndent(map[string]any{
				"host": h.host, "user": h.user, "admin": h.admin, "env": h.env,
			}, "", "  ")
			fmt.Println(string(b))
			return
		}
		printEnv(h)
		return
	}

	if *flagPut || *flagGet {
		if err := transfer(args); err != nil {
			fail(err)
		}
		return
	}

	var script string
	switch {
	case *flagFile != "":
		b, err := os.ReadFile(*flagFile)
		if err != nil {
			fail(err)
		}
		script = strings.TrimPrefix(string(b), "\uFEFF")
	case flag.NArg() > 0:
		script = strings.Join(flag.Args(), " ")
	case !isTerminal(os.Stdin):
		b, err := io.ReadAll(os.Stdin)
		if err != nil {
			fail(err)
		}
		script = string(b)
	default:
		interactive()
		return
	}

	if strings.TrimSpace(script) == "" {
		fail(errors.New("script vacío"))
	}
	h, err := run(script, os.Stdout)
	if err != nil {
		fail(err)
	}
	if h.errMsg != "" {
		fmt.Fprintln(os.Stderr, "rps:", h.errMsg)
	}
	os.Exit(h.exit)
}

type result struct {
	host, user string
	admin      bool
	env        *proto.Env
	version    int
	exit       int
	errMsg     string
}

// session es una conexión autenticada en ambos sentidos.
type session struct {
	conn  *xfer.Conn
	br    *bufio.Reader
	hello proto.Hello
}

// open conecta, envía la petición y comprueba que el agente conoce el código.
func open(req proto.Request) (_ *session, err error) {
	addr := net.JoinHostPort(*flagHost, strconv.Itoa(*flagPort))
	d := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", addr, &tls.Config{
		// El certificado es efímero; la identidad se verifica con la prueba
		// HMAC ligada a la sesión (ver internal/proto).
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
	})
	if err != nil {
		return nil, fmt.Errorf("no se pudo conectar a %s: %w", addr, err)
	}
	defer func() {
		if err != nil {
			conn.Close()
		}
	}()
	cs := conn.ConnectionState()

	req.Version = proto.Version
	if req.Proof, err = proto.Proof(cs, *flagCode, "client"); err != nil {
		return nil, err
	}
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return nil, err
	}

	s := &session{conn: &xfer.Conn{Conn: conn}}
	s.br = bufio.NewReader(s.conn)
	if err := s.readJSON(&s.hello); err != nil {
		return nil, fmt.Errorf("respuesta inválida del agente: %w", err)
	}
	if s.hello.Error != "" {
		return nil, errors.New(s.hello.Error)
	}
	if !proto.CheckProof(cs, *flagCode, "server", s.hello.Proof) {
		return nil, errors.New("el agente no demostró conocer el código: posible suplantación, conexión abortada")
	}
	return s, nil
}

// readJSON lee una línea JSON sin consumir lo que venga después.
func (s *session) readJSON(v any) error {
	line, err := s.br.ReadBytes('\n')
	if err != nil {
		return err
	}
	return json.Unmarshal(line, v)
}

func run(script string, out io.Writer) (result, error) {
	var res result
	s, err := open(proto.Request{Cmd: script, TimeoutSec: *flagTimeout})
	if err != nil {
		return res, err
	}
	defer s.conn.Close()
	h := s.hello
	res.host, res.user, res.admin, res.env, res.version = h.Host, h.User, h.Admin, h.Env, h.Version
	if script == "" {
		return res, nil
	}

	dec := json.NewDecoder(s.br)
	for {
		var fr proto.Frame
		if err := dec.Decode(&fr); err != nil {
			return res, fmt.Errorf("conexión interrumpida: %w", err)
		}
		if len(fr.Data) > 0 {
			out.Write(fr.Data)
		}
		if fr.Exit != nil {
			res.exit = *fr.Exit
			res.errMsg = fr.Err
			return res, nil
		}
	}
}

// printEnv muestra el entorno remoto y avisos para quien vaya a diagnosticar.
func printEnv(h result) {
	fmt.Printf("OK  equipo=%s  usuario=%s  admin=%v\n", h.host, h.user, h.admin)
	e := h.env
	if e == nil {
		fmt.Println("    (agente antiguo: no informa el entorno)")
		return
	}
	shell := "Windows PowerShell"
	if e.PSEdition == "Core" {
		shell = "PowerShell 7 (Core)"
	}
	fmt.Printf("    shell   : %s %s  %s\n", shell, e.PSVersion, e.ShellPath)
	where := "Windows"
	if e.WinPE {
		where = "WinPE (Hiren's / disco de rescate)"
	}
	fmt.Printf("    entorno : %s — %s, %s, sistema en %s\n", where, e.OS, e.Arch, e.SystemRoot)
	for _, in := range e.Installs {
		fmt.Printf("    Windows en disco: %s  (%s, ntoskrnl %s)\n", in.Path, in.Name, in.Version)
	}
	if e.ProbeError != "" {
		fmt.Println("    aviso   :", e.ProbeError)
	}

	var notes []string
	if h.version < proto.VersionFiles {
		notes = append(notes, "Agente antiguo: no admite transferir archivos (-put/-get); actualiza rps-agent.exe en ese equipo.")
	}
	if !h.admin {
		notes = append(notes, "Sin permisos de administrador: varios comandos de diagnóstico fallarán; reabre el agente como administrador.")
	}
	if e.PSEdition == "Core" {
		notes = append(notes, "PowerShell 7: no existen Get-WmiObject ni Get-EventLog; usa Get-CimInstance y Get-WinEvent.")
	} else if strings.HasPrefix(e.PSVersion, "2.") || strings.HasPrefix(e.PSVersion, "3.") || strings.HasPrefix(e.PSVersion, "4.") {
		notes = append(notes, "PowerShell antiguo ("+e.PSVersion+"): faltan cmdlets modernos (Get-CimInstance limitado, sin Get-NetAdapter en Win7); usa Get-WmiObject.")
	}
	if e.WinPE {
		notes = append(notes, "WinPE: el registro, los servicios, los drivers y el visor de eventos en vivo son los de WinPE, NO los del equipo.")
		if len(e.Installs) > 0 {
			w := e.Installs[0].Path
			drive := filepath.VolumeName(w)
			notes = append(notes,
				"Diagnostica el Windows instalado sin conexión, p. ej. con "+w+":",
				"  eventos : Get-WinEvent -Path '"+w+"\\System32\\winevt\\Logs\\System.evtx' -MaxEvents 50",
				"  registro: reg load HKLM\\OFFSOFT '"+w+"\\System32\\config\\SOFTWARE'  (y luego reg unload HKLM\\OFFSOFT)",
				"  imagen  : dism /Image:"+drive+"\\ /Get-Drivers   ·   sfc /scannow /offbootdir="+drive+"\\ /offwindir="+w,
				"  disco   : chkdsk "+drive+" (solo lectura sin /f)")
		} else {
			notes = append(notes, "No se encontró ningún Windows instalado en los discos visibles (¿falta el driver de almacenamiento/RAID o el disco está cifrado con BitLocker?).")
		}
		notes = append(notes, "Si no conecta desde otra PC: wpeutil DisableFirewall en este equipo.")
	} else if len(e.Installs) > 0 {
		notes = append(notes, "Hay otros Windows en disco además del que está en ejecución (arranque dual o disco conectado).")
	}
	notes = append(notes, "Cada comando corre en un proceso nuevo: las variables y el directorio no se conservan; el directorio inicial es "+filepath.VolumeName(e.SystemRoot)+"\\.")
	fmt.Println()
	for _, n := range notes {
		if strings.HasPrefix(n, "  ") {
			fmt.Println("        " + n)
		} else {
			fmt.Println("  * " + n)
		}
	}
}

func interactive() {
	h, err := run("", io.Discard)
	if err != nil {
		fail(err)
	}
	printEnv(h)
	fmt.Println()
	fmt.Println("Escribe 'exit' para salir.")
	fmt.Println("Nota: cada línea se ejecuta en un proceso nuevo (las variables no se conservan).")
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for {
		fmt.Printf("PS %s> ", h.host)
		if !sc.Scan() {
			return
		}
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if line == "exit" || line == "quit" {
			return
		}
		r, err := run(line, os.Stdout)
		if err != nil {
			fmt.Fprintln(os.Stderr, "rps:", err)
			continue
		}
		if r.errMsg != "" {
			fmt.Fprintln(os.Stderr, "rps:", r.errMsg)
		}
	}
}

func isTerminal(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

func envInt(name string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil {
		return v
	}
	return def
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "rps:", err)
	os.Exit(1)
}
