//go:build windows

package backend

import (
	"bytes"
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

const canProtectForAccount = true

var dpapiHeader = []byte("TVDPAPI1\n")

// protectForAccount binds a local file to the signed-in Windows account.
func protectForAccount(raw []byte) ([]byte, error) {
	if len(raw) == 0 {
		return nil, errors.New("keine Daten zum Schützen")
	}
	in := windows.DataBlob{Size: uint32(len(raw)), Data: &raw[0]}
	var out windows.DataBlob
	if err := windows.CryptProtectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return append(bytes.Clone(dpapiHeader), unsafe.Slice(out.Data, out.Size)...), nil
}

// unprotectForAccount also accepts files written before the Windows binding.
func unprotectForAccount(raw []byte) ([]byte, error) {
	blob, ok := bytes.CutPrefix(raw, dpapiHeader)
	if !ok {
		return raw, nil
	}
	if len(blob) == 0 {
		return nil, errors.New("Datei ist beschädigt")
	}
	in := windows.DataBlob{Size: uint32(len(blob)), Data: &blob[0]}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, errors.New("Datei gehört zu einem anderen Windows-Konto oder ist beschädigt")
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return bytes.Clone(unsafe.Slice(out.Data, out.Size)), nil
}
