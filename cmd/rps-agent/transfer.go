package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"path/filepath"
	"time"

	"github.com/AEROGU/RemotePowershell/internal/proto"
	"github.com/AEROGU/RemotePowershell/internal/xfer"
)

// transferIdle corta una transferencia que deja de avanzar. Es amplio porque
// un disco dañado puede tardar mucho en devolver un sector.
const transferIdle = 2 * time.Minute

// transfer atiende OpPut y OpGet de un cliente ya autenticado.
func transfer(conn *xfer.Conn, r io.Reader, enc *json.Encoder, req proto.Request, from string) {
	conn.ReadIdle, conn.WriteIdle = transferIdle, transferIdle
	conn.OnActivity = func() { lastUsed.Store(time.Now().UnixNano()) }

	verb := "ENVIAR ARCHIVOS desde"
	if req.Op == proto.OpPut {
		verb = "RECIBIR ARCHIVOS en"
		if req.Force {
			verb = "RECIBIR ARCHIVOS (reemplazando) en"
		}
	}
	if !*flagQuiet {
		log.Printf("%s > %s %s", from, verb, preview(req.Path))
	}

	start := time.Now()
	var st xfer.Stats
	var err error
	if !filepath.IsAbs(req.Path) {
		err = fmt.Errorf("la ruta remota debe ser absoluta (p. ej. C:\\Temp\\archivo): %q", req.Path)
	}
	if req.Op == proto.OpGet {
		if err != nil {
			xfer.SendError(conn, err)
		} else {
			st, err = xfer.Send(conn, req.Path, nil)
		}
	} else {
		if err == nil {
			st, err = xfer.Receive(r, req.Path, req.Force, nil)
		}
		res := xfer.Result{Stats: st}
		if err != nil {
			res.Error = err.Error()
		}
		if werr := enc.Encode(res); werr != nil {
			err = errors.Join(err, werr)
		} else if err != nil {
			// Cerrar con datos sin leer enviaría un RST y el cliente podría
			// perder el mensaje de error: leer hasta que cierre él.
			conn.ReadIdle = 0
			conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			io.Copy(io.Discard, r)
		}
	}

	if !*flagQuiet {
		el := time.Since(start).Round(time.Millisecond)
		if err != nil {
			log.Printf("   transferencia fallida: %v (%v)", err, el)
		} else {
			log.Printf("   transferidos %d archivo(s), %d bytes, %d omitido(s) (%v)", st.Files, st.Bytes, len(st.Skipped), el)
		}
	}
}
