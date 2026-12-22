// Package xfer copia archivos y carpetas por una conexión ya autenticada.
//
// Send y Receive son simétricos: al subir, el cliente envía y el agente recibe;
// al descargar, al revés. El flujo es una serie de bloques binarios
// [tipo: 1 byte][longitud: uint32][contenido]:
//
//	R raíz (JSON)   F archivo o subcarpeta (JSON)   D datos   E fin de archivo
//	A archivo abortado (texto)   S elemento omitido (texto)
//	X error fatal del emisor (texto)   Z fin de la transferencia
package xfer

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	chunkSize = 256 << 10
	maxBlock  = 1 << 20
)

// Stats resume una transferencia.
type Stats struct {
	Files   int      `json:"files"`
	Bytes   int64    `json:"bytes"`
	Dest    string   `json:"dest,omitempty"`    // ruta final en el receptor
	Skipped []string `json:"skipped,omitempty"` // lo que el emisor no pudo leer
}

// Result es la respuesta final del agente a una subida (una línea JSON).
type Result struct {
	Stats
	Error string `json:"error,omitempty"`
}

type root struct {
	Name string `json:"name"`
	Dir  bool   `json:"dir"`
}

type entry struct {
	Path  string `json:"path"` // relativa a la raíz, con "/"; vacía si la raíz es un archivo
	Dir   bool   `json:"dir,omitempty"`
	MTime int64  `json:"mtime,omitempty"` // ns desde 1970
}

// Conn aplica un límite de inactividad a cada lectura y escritura, en vez de
// un límite total que cortaría las transferencias grandes. 0 = sin límite.
type Conn struct {
	net.Conn
	ReadIdle, WriteIdle time.Duration
	OnActivity          func()
}

func (c *Conn) Read(p []byte) (int, error) {
	if c.ReadIdle > 0 {
		c.Conn.SetReadDeadline(time.Now().Add(c.ReadIdle))
	}
	n, err := c.Conn.Read(p)
	c.active(n)
	return n, err
}

func (c *Conn) Write(p []byte) (int, error) {
	if c.WriteIdle > 0 {
		c.Conn.SetWriteDeadline(time.Now().Add(c.WriteIdle))
	}
	n, err := c.Conn.Write(p)
	c.active(n)
	return n, err
}

func (c *Conn) active(n int) {
	if n > 0 && c.OnActivity != nil {
		c.OnActivity()
	}
}

func writeBlock(w io.Writer, kind byte, data []byte) error {
	b := make([]byte, 5+len(data))
	b[0] = kind
	binary.BigEndian.PutUint32(b[1:], uint32(len(data)))
	copy(b[5:], data)
	_, err := w.Write(b)
	return err
}

func writeJSON(w io.Writer, kind byte, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeBlock(w, kind, b)
}

func readBlock(r io.Reader, buf []byte) (byte, []byte, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, fmt.Errorf("conexión interrumpida: %w", err)
	}
	n := binary.BigEndian.Uint32(h[1:])
	if n > maxBlock {
		return 0, nil, errors.New("bloque inválido en la transferencia")
	}
	if _, err := io.ReadFull(r, buf[:n]); err != nil {
		return 0, nil, fmt.Errorf("conexión interrumpida: %w", err)
	}
	return h[0], buf[:n], nil
}

type sender struct {
	w        io.Writer
	st       Stats
	progress func(int64)
	buf      []byte
}

// Send envía el archivo o la carpeta path. En una carpeta, lo que no se puede
// leer se omite y se anota en Stats.Skipped; los enlaces y junctions también.
func Send(w io.Writer, path string, progress func(int64)) (Stats, error) {
	s := &sender{w: w, progress: progress, buf: make([]byte, chunkSize)}
	err := s.send(path)
	return s.st, err
}

// SendError informa al receptor de que no habrá transferencia.
func SendError(w io.Writer, err error) {
	writeBlock(w, 'X', []byte(err.Error()))
}

func (s *sender) fatal(err error) error {
	SendError(s.w, err)
	return err
}

func (s *sender) skip(path string, reason error) error {
	return s.omit('S', path, reason)
}

func (s *sender) omit(kind byte, path string, reason error) error {
	var pe *fs.PathError
	if errors.As(reason, &pe) {
		reason = pe.Err // sin repetir la ruta
	}
	msg := fmt.Sprintf("%s: %v", path, reason)
	s.st.Skipped = append(s.st.Skipped, msg)
	return writeBlock(s.w, kind, []byte(msg))
}

func (s *sender) send(path string) error {
	path, err := filepath.Abs(path)
	if err != nil {
		return s.fatal(err)
	}
	name := filepath.Base(path)
	info, err := os.Stat(path)
	if err != nil {
		return s.fatal(err)
	}
	if !info.IsDir() {
		f, err := os.Open(path)
		if err != nil {
			return s.fatal(err)
		}
		defer f.Close()
		if err := writeJSON(s.w, 'R', root{Name: name}); err != nil {
			return err
		}
		if err := s.sendFile(f, path, ""); err != nil {
			return err
		}
		return writeBlock(s.w, 'Z', nil)
	}

	// WalkDir no entra en una raíz que sea enlace o junction: resolverla antes.
	if li, err := os.Lstat(path); err == nil && !li.IsDir() {
		if path, err = filepath.EvalSymlinks(path); err != nil {
			return s.fatal(err)
		}
	}
	if _, err := os.ReadDir(path); err != nil {
		return s.fatal(err)
	}
	if err := writeJSON(s.w, 'R', root{Name: name, Dir: true}); err != nil {
		return err
	}
	// Los errores que devuelve la función son de red y abortan; los de disco se omiten.
	err = filepath.WalkDir(path, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return s.skip(p, werr)
		}
		if p == path {
			return nil
		}
		rel, err := filepath.Rel(path, p)
		if err != nil {
			return s.skip(p, err)
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			return writeJSON(s.w, 'F', entry{Path: rel, Dir: true})
		}
		if d.Type()&(fs.ModeSymlink|fs.ModeDevice|fs.ModeNamedPipe|fs.ModeSocket) != 0 {
			return s.skip(p, errors.New("enlace o archivo especial"))
		}
		f, err := os.Open(p)
		if err != nil {
			return s.skip(p, err)
		}
		defer f.Close()
		return s.sendFile(f, p, rel)
	})
	if err != nil {
		return err
	}
	return writeBlock(s.w, 'Z', nil)
}

func (s *sender) sendFile(f *os.File, path, rel string) error {
	e := entry{Path: rel}
	if info, err := f.Stat(); err == nil {
		e.MTime = info.ModTime().UnixNano()
	}
	if err := writeJSON(s.w, 'F', e); err != nil {
		return err
	}
	for {
		n, rerr := f.Read(s.buf)
		if n > 0 {
			if err := writeBlock(s.w, 'D', s.buf[:n]); err != nil {
				return err
			}
			s.st.Bytes += int64(n)
			if s.progress != nil {
				s.progress(s.st.Bytes)
			}
		}
		if rerr == io.EOF {
			s.st.Files++
			return writeBlock(s.w, 'E', nil)
		}
		if rerr != nil { // p. ej. sector dañado: el receptor descarta lo recibido
			return s.omit('A', path, rerr)
		}
	}
}

// Receive guarda en target lo que envía Send. Si target termina en \ o /, o si
// se recibe un archivo y target es una carpeta existente, se guarda dentro con
// su nombre original; si no, target es la ruta final. Una carpeta existente se
// combina con la recibida. Sin force, un archivo que ya existe es un error.
//
// Cada archivo se escribe en un temporal y se renombra al completarse, de modo
// que un corte nunca deja un archivo a medias ni daña el anterior.
func Receive(r io.Reader, target string, force bool, progress func(int64)) (Stats, error) {
	var (
		st   Stats
		rt   *root
		tmp  *os.File
		dst  string
		cur  entry
		buf  = make([]byte, maxBlock)
		drop = func() {
			if tmp != nil {
				tmp.Close()
				os.Remove(tmp.Name())
				tmp = nil
			}
		}
	)
	defer drop()

	for {
		kind, data, err := readBlock(r, buf)
		if err != nil {
			return st, err
		}
		// Orden válido: R primero y una vez; D, E y A solo con un archivo abierto.
		inFile := kind == 'D' || kind == 'E' || kind == 'A'
		if kind != 'X' && ((kind == 'R') != (rt == nil) || inFile != (tmp != nil)) {
			return st, errors.New("transferencia inválida: bloque fuera de orden")
		}
		switch kind {
		case 'R':
			rt = new(root)
			if err := json.Unmarshal(data, rt); err != nil {
				return st, err
			}
			if st.Dest, err = resolveDest(target, *rt); err != nil {
				return st, err
			}
			if rt.Dir {
				if err := os.MkdirAll(st.Dest, 0o755); err != nil {
					return st, err
				}
			}
		case 'F':
			cur = entry{}
			if err := json.Unmarshal(data, &cur); err != nil {
				return st, err
			}
			dst = st.Dest
			if rt.Dir {
				// El otro extremo no debe poder escribir fuera del destino.
				rel := filepath.FromSlash(cur.Path)
				if !filepath.IsLocal(rel) {
					return st, fmt.Errorf("ruta no permitida: %q", cur.Path)
				}
				dst = filepath.Join(st.Dest, rel)
			}
			if cur.Dir {
				if err := os.MkdirAll(dst, 0o755); err != nil {
					return st, err
				}
				continue
			}
			if err := checkTarget(dst, force); err != nil {
				return st, err
			}
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				return st, err
			}
			if tmp, err = os.CreateTemp(filepath.Dir(dst), ".rps-*.part"); err != nil {
				return st, err
			}
		case 'D':
			if _, err := tmp.Write(data); err != nil {
				return st, err
			}
			st.Bytes += int64(len(data))
			if progress != nil {
				progress(st.Bytes)
			}
		case 'E':
			if err := tmp.Close(); err != nil {
				return st, err
			}
			if cur.MTime != 0 {
				t := time.Unix(0, cur.MTime)
				os.Chtimes(tmp.Name(), t, t)
			}
			if err := replace(tmp.Name(), dst); err != nil {
				return st, err
			}
			tmp = nil
			st.Files++
		case 'A':
			drop()
			st.Skipped = append(st.Skipped, string(data))
		case 'S':
			st.Skipped = append(st.Skipped, string(data))
		case 'X':
			return st, errors.New(string(data))
		case 'Z':
			return st, nil
		default:
			return st, fmt.Errorf("transferencia inválida: bloque %q desconocido", kind)
		}
	}
}

func resolveDest(target string, rt root) (string, error) {
	inside := strings.HasSuffix(target, `\`) || strings.HasSuffix(target, "/")
	if !inside && !rt.Dir {
		info, err := os.Stat(target)
		inside = err == nil && info.IsDir()
	}
	if inside {
		if !filepath.IsLocal(rt.Name) || filepath.Base(rt.Name) != rt.Name || rt.Name == "." {
			return "", fmt.Errorf("el origen no tiene un nombre utilizable (%q): indica la ruta de destino completa", rt.Name)
		}
		target = filepath.Join(target, rt.Name)
	}
	return filepath.Abs(target)
}

func checkTarget(dst string, force bool) error {
	info, err := os.Lstat(dst)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return err
	case info.IsDir():
		return fmt.Errorf("%s ya existe y es una carpeta", dst)
	case !force:
		return fmt.Errorf("%s ya existe (usa -force para reemplazarlo)", dst)
	}
	return nil
}

// replace reintenta un momento: el antivirus suele abrir los archivos recién escritos.
func replace(tmp, dst string) error {
	var err error
	for i := 0; i < 6; i++ {
		if i > 0 {
			time.Sleep(200 * time.Millisecond)
		}
		if err = os.Rename(tmp, dst); err == nil {
			return nil
		}
	}
	return fmt.Errorf("no se pudo guardar %s (¿está en uso o es de solo lectura?): %w", dst, err)
}
