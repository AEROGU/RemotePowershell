package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"time"

	"github.com/AEROGU/RemotePowershell/internal/proto"
	"github.com/AEROGU/RemotePowershell/internal/xfer"
)

const transferIdle = 2 * time.Minute

// trailingFlags permite opciones después de las rutas (rps -put a b -force);
// el paquete flag deja de leerlas en el primer argumento que no es opción.
func trailingFlags(args []string) []string {
	var paths []string
	for len(args) > 0 {
		paths = append(paths, args[0])
		flag.CommandLine.Parse(args[1:])
		args = flag.Args()
	}
	return paths
}

func transfer(args []string) error {
	if *flagPut == *flagGet {
		return errors.New("usa -put o -get, no ambos")
	}
	var st xfer.Stats
	var err error
	start := time.Now()
	if *flagPut {
		if len(args) != 2 {
			return errors.New("uso: rps -put <archivo o carpeta local> <ruta remota>")
		}
		st, err = put(args[0], args[1])
	} else {
		if len(args) != 1 && len(args) != 2 {
			return errors.New("uso: rps -get <archivo o carpeta remota> [ruta local]")
		}
		local := "./" // con barra final: dentro de la carpeta actual, con su nombre
		if len(args) == 2 {
			local = args[1]
		}
		st, err = get(args[0], local)
	}
	clearProgress()
	if err != nil {
		if st.Files > 0 {
			err = fmt.Errorf("%w (antes del error se copiaron %d archivos)", err, st.Files)
		}
		return err
	}

	fmt.Printf("OK  %d archivo(s), %s en %v -> %s\n", st.Files, size(st.Bytes), time.Since(start).Round(time.Millisecond), st.Dest)
	if n := len(st.Skipped); n > 0 {
		for i, s := range st.Skipped {
			if i == 20 {
				fmt.Fprintf(os.Stderr, "  ... y %d más\n", n-i)
				break
			}
			fmt.Fprintln(os.Stderr, "  omitido:", s)
		}
		return fmt.Errorf("copia incompleta: %d elemento(s) omitido(s)", n)
	}
	return nil
}

func openTransfer(req proto.Request) (*session, error) {
	req.Force = *flagForce
	s, err := open(req)
	if err != nil {
		return nil, err
	}
	if s.hello.Version < proto.VersionFiles {
		s.conn.Close()
		return nil, errors.New("el agente remoto es antiguo y no admite transferir archivos: actualiza rps-agent.exe en ese equipo")
	}
	// Con Ctrl+C, cerrar la conexión para que quien recibe borre su temporal.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	go func() {
		<-sig
		signal.Stop(sig) // un segundo Ctrl+C termina sin esperar
		s.conn.Close()
	}()
	return s, nil
}

func get(remote, local string) (xfer.Stats, error) {
	s, err := openTransfer(proto.Request{Op: proto.OpGet, Path: remote})
	if err != nil {
		return xfer.Stats{}, err
	}
	defer s.conn.Close()
	s.conn.ReadIdle = transferIdle
	return xfer.Receive(s.br, local, *flagForce, showProgress)
}

func put(local, remote string) (xfer.Stats, error) {
	if _, err := os.Stat(local); err != nil {
		return xfer.Stats{}, err
	}
	s, err := openTransfer(proto.Request{Op: proto.OpPut, Path: remote})
	if err != nil {
		return xfer.Stats{}, err
	}
	defer s.conn.Close()
	s.conn.WriteIdle = transferIdle

	// El agente puede responder antes de tiempo (disco lleno, archivo existente):
	// leer a la vez que se envía y cerrar para interrumpir el envío.
	type reply struct {
		res xfer.Result
		err error
	}
	replies := make(chan reply, 1)
	go func() {
		var r reply
		r.err = s.readJSON(&r.res)
		replies <- r
		s.conn.Close()
	}()

	_, sendErr := xfer.Send(s.conn, local, showProgress)
	wait := transferIdle
	if sendErr != nil {
		wait = 5 * time.Second
	}
	s.conn.SetReadDeadline(time.Now().Add(wait))
	r := <-replies
	switch {
	case r.err == nil && r.res.Error != "":
		return r.res.Stats, errors.New(r.res.Error)
	case sendErr != nil:
		return r.res.Stats, sendErr
	case r.err != nil:
		return r.res.Stats, fmt.Errorf("el agente no confirmó la transferencia: %w", r.err)
	}
	return r.res.Stats, nil
}

var (
	progressTTY  = isTerminal(os.Stderr)
	progressLast = time.Now()
	progressUsed bool
)

// showProgress solo escribe en una consola, para no ensuciar la salida capturada.
func showProgress(n int64) {
	if !progressTTY || time.Since(progressLast) < 500*time.Millisecond {
		return
	}
	progressLast, progressUsed = time.Now(), true
	fmt.Fprintf(os.Stderr, "\r  %-20s", size(n))
}

func clearProgress() {
	if progressUsed {
		fmt.Fprintf(os.Stderr, "\r%-24s\r", "")
	}
}

func size(n int64) string {
	switch {
	case n < 1<<10:
		return fmt.Sprintf("%d B", n)
	case n < 1<<20:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	case n < 1<<30:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	}
	return fmt.Sprintf("%.2f GB", float64(n)/(1<<30))
}
