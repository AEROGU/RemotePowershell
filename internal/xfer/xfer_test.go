package xfer

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

func check(t *testing.T, path, want string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != want {
		t.Errorf("%s: %d bytes, esperaba %d", path, len(b), len(want))
	}
}

func noTemps(t *testing.T, dir string) {
	t.Helper()
	filepath.WalkDir(dir, func(p string, _ os.DirEntry, _ error) error {
		if strings.HasSuffix(p, ".part") {
			t.Errorf("temporal sin borrar: %s", p)
		}
		return nil
	})
}

func copyTo(t *testing.T, src, target string, force bool) (Stats, error) {
	t.Helper()
	var b bytes.Buffer
	if _, err := Send(&b, src, nil); err != nil {
		t.Fatal(err)
	}
	return Receive(&b, target, force, nil)
}

func TestFile(t *testing.T) {
	d := t.TempDir()
	src := filepath.Join(d, "año ñ.bin")
	big := strings.Repeat("\x00\xff\r\nabc", 200_000) // varios bloques
	write(t, src, big)
	old := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	os.Chtimes(src, old, old)

	// ruta exacta, creando carpetas intermedias
	dst := filepath.Join(d, "x", "y", "otro.bin")
	st, err := copyTo(t, src, dst, false)
	if err != nil || st.Files != 1 || st.Bytes != int64(len(big)) || st.Dest != dst {
		t.Fatalf("%+v %v", st, err)
	}
	check(t, dst, big)
	if fi, _ := os.Stat(dst); !fi.ModTime().Equal(old) {
		t.Errorf("fecha %v", fi.ModTime())
	}

	// carpeta existente, y carpeta nueva con barra final
	for _, target := range []string{filepath.Join(d, "x"), filepath.Join(d, "nueva") + "/"} {
		if _, err := copyTo(t, src, target, false); err != nil {
			t.Fatal(err)
		}
		check(t, filepath.Join(target, "año ñ.bin"), big)
	}
	noTemps(t, d)
}

func TestEmptyFile(t *testing.T) {
	d := t.TempDir()
	write(t, filepath.Join(d, "a"), "")
	if _, err := copyTo(t, filepath.Join(d, "a"), filepath.Join(d, "b"), false); err != nil {
		t.Fatal(err)
	}
	check(t, filepath.Join(d, "b"), "")
}

func TestExisting(t *testing.T) {
	d := t.TempDir()
	src, dst := filepath.Join(d, "a"), filepath.Join(d, "b")
	write(t, src, "nuevo")
	write(t, dst, "viejo")
	if _, err := copyTo(t, src, dst, false); err == nil {
		t.Fatal("debía rechazar un archivo existente")
	}
	check(t, dst, "viejo")
	if _, err := copyTo(t, src, dst, true); err != nil {
		t.Fatal(err)
	}
	check(t, dst, "nuevo")
	noTemps(t, d)
}

func TestDir(t *testing.T) {
	d := t.TempDir()
	src := filepath.Join(d, "drivers")
	write(t, filepath.Join(src, "a.inf"), "a")
	write(t, filepath.Join(src, "sub", "b.sys"), "b")
	os.Mkdir(filepath.Join(src, "vacía"), 0o755)

	dst := filepath.Join(d, "dst")
	for i := 0; i < 2; i++ { // repetir no debe anidar dst\drivers
		st, err := copyTo(t, src, dst, i > 0)
		if err != nil || st.Files != 2 {
			t.Fatalf("%+v %v", st, err)
		}
	}
	check(t, filepath.Join(dst, "a.inf"), "a")
	check(t, filepath.Join(dst, "sub", "b.sys"), "b")
	if _, err := os.Stat(filepath.Join(dst, "vacía")); err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(filepath.Join(dst, "drivers")); err == nil {
		t.Error("carpeta anidada")
	}
	if _, err := copyTo(t, src, dst+"/", false); err != nil {
		t.Fatal(err)
	}
	check(t, filepath.Join(dst, "drivers", "a.inf"), "a")
}

func TestTruncated(t *testing.T) {
	d := t.TempDir()
	src, dst := filepath.Join(d, "a"), filepath.Join(d, "b")
	write(t, src, strings.Repeat("x", 600_000))
	write(t, dst, "viejo")
	var b bytes.Buffer
	if _, err := Send(&b, src, nil); err != nil {
		t.Fatal(err)
	}
	b.Truncate(400_000)
	if _, err := Receive(&b, dst, true, nil); err == nil {
		t.Fatal("debía detectar el corte")
	}
	check(t, dst, "viejo")
	noTemps(t, d)
}

func TestMissingSource(t *testing.T) {
	d := t.TempDir()
	var b bytes.Buffer
	_, serr := Send(&b, filepath.Join(d, "nada"), nil)
	_, rerr := Receive(&b, filepath.Join(d, "b"), false, nil)
	if serr == nil || rerr == nil || serr.Error() != rerr.Error() {
		t.Fatalf("%v / %v", serr, rerr)
	}
}

// Un emisor malicioso no debe poder escribir fuera del destino.
func TestTraversal(t *testing.T) {
	for _, p := range []string{"../fuera", "a/../../fuera", `..\fuera`, "/fuera", `C:\fuera`, "C:fuera", ""} {
		d := t.TempDir()
		for _, dir := range []bool{false, true} {
			var b bytes.Buffer
			writeJSON(&b, 'R', root{Name: "r", Dir: true})
			writeJSON(&b, 'F', entry{Path: p, Dir: dir})
			writeBlock(&b, 'E', nil)
			writeBlock(&b, 'Z', nil)
			if _, err := Receive(&b, filepath.Join(d, "dst"), true, nil); err == nil {
				t.Errorf("%q aceptada (dir=%v)", p, dir)
			}
		}
		if _, err := os.Stat(filepath.Join(d, "fuera")); err == nil {
			t.Errorf("%q escribió fuera", p)
		}
	}
	for _, name := range []string{"..", ".", `..\x`, "a/b", `\`} {
		var b bytes.Buffer
		writeJSON(&b, 'R', root{Name: name})
		if _, err := Receive(&b, t.TempDir()+"/", true, nil); err == nil || !strings.Contains(err.Error(), "nombre utilizable") {
			t.Errorf("nombre de raíz %q: %v", name, err)
		}
	}
}

func TestOutOfOrder(t *testing.T) {
	for _, kinds := range []string{"D", "F", "Z", "RD", "RE", "RR", "RFF", "RFZ"} {
		var b bytes.Buffer
		for i, k := range []byte(kinds) {
			switch k {
			case 'R':
				writeJSON(&b, k, root{Name: "r", Dir: true})
			case 'F':
				writeJSON(&b, k, entry{Path: string(rune('a' + i))})
			default:
				writeBlock(&b, k, nil)
			}
		}
		d := t.TempDir()
		if _, err := Receive(&b, filepath.Join(d, "x"), false, nil); err == nil || !strings.Contains(err.Error(), "fuera de orden") {
			t.Errorf("%s: %v", kinds, err)
		}
		noTemps(t, d)
	}
}
