package defblind

// Defender's settings through WMI (MSFT_MpPreference, the class
// Add-MpPreference and Set-MpPreference call), straight from Go: no
// PowerShell started, so nothing on a command line looks like the very thing
// stealers do.

import (
	"fmt"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	ole32                   = windows.NewLazySystemDLL("ole32.dll")
	oleaut32                = windows.NewLazySystemDLL("oleaut32.dll")
	procCoInitializeEx      = ole32.NewProc("CoInitializeEx")
	procCoUninitialize      = ole32.NewProc("CoUninitialize")
	procCoCreateInstance    = ole32.NewProc("CoCreateInstance")
	procCoSetProxyBlanket   = ole32.NewProc("CoSetProxyBlanket")
	procSysAllocString      = oleaut32.NewProc("SysAllocString")
	procSysFreeString       = oleaut32.NewProc("SysFreeString")
	procSafeArrayCreateVec  = oleaut32.NewProc("SafeArrayCreateVector")
	procSafeArrayPutElement = oleaut32.NewProc("SafeArrayPutElement")
	procVariantClear        = oleaut32.NewProc("VariantClear")
	clsidWbemLocator        = windows.GUID{Data1: 0x4590F811, Data2: 0x1D3A, Data3: 0x11D0, Data4: [8]byte{0x89, 0x1F, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24}}
	iidIWbemLocator         = windows.GUID{Data1: 0xDC12A687, Data2: 0x737F, Data3: 0x11CF, Data4: [8]byte{0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24}}
	defenderNamespace       = `ROOT\Microsoft\Windows\Defender`
	mpPreference            = "MSFT_MpPreference"
)

const (
	vtBool        = 11
	vtBSTR        = 8
	vtI4          = 3
	vtUI1         = 17
	vtArray       = 0x2000
	clsctxInproc  = 1
	rpcAuthnWinNT = 10
	rpcAuthzNone  = 0
	rpcAuthnCall  = 3
	rpcImpImp     = 3
	coinitMulti   = 0
	rpcChangeMode = 0x80010106
)

// variant is a VARIANT (24 bytes on 64-bit Windows, 16 on 32-bit).
type variant struct {
	vt         uint16
	r1, r2, r3 uint16
	val        uintptr
	val2       uintptr
}

type comObject struct{ vtbl *[64]uintptr }

func (o *comObject) call(i int, args ...uintptr) uintptr {
	r, _, _ := syscall.SyscallN(o.vtbl[i], append([]uintptr{uintptr(unsafe.Pointer(o))}, args...)...)
	return r
}

func (o *comObject) release() {
	if o != nil {
		o.call(2)
	}
}

func bstr(s string) uintptr {
	p, _ := windows.UTF16PtrFromString(s)
	r, _, _ := procSysAllocString.Call(uintptr(unsafe.Pointer(p)))
	return r
}

func freeBSTR(b uintptr) {
	if b != 0 {
		procSysFreeString.Call(b)
	}
}

func hr(name string, r uintptr) error {
	if int32(r) < 0 {
		return fmt.Errorf("%s: 0x%08X", name, uint32(r))
	}
	return nil
}

// mpValue is a value for one of MSFT_MpPreference's parameters.
type mpValue struct {
	strings []string // a string[] parameter (the exclusion lists)
	boolean *bool    // a bool parameter (DisableRealtimeMonitoring, …)
	byteVal *uint8   // a uint8 parameter (MAPSReporting)
}

// mpCall calls MSFT_MpPreference's static method (Add, Set, Remove) with
// params, as Add-MpPreference and the others do.
func mpCall(method string, params map[string]mpValue) error {
	done := make(chan error, 1)
	go func() {
		// COM wants its own thread for this.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		done <- mpCallOnThread(method, params)
	}()
	return <-done
}

func mpCallOnThread(method string, params map[string]mpValue) error {
	r, _, _ := procCoInitializeEx.Call(0, coinitMulti)
	if uint32(r) != rpcChangeMode {
		if err := hr("CoInitializeEx", r); err != nil {
			return err
		}
		defer procCoUninitialize.Call()
	}
	var loc *comObject
	r, _, _ = procCoCreateInstance.Call(uintptr(unsafe.Pointer(&clsidWbemLocator)), 0, clsctxInproc,
		uintptr(unsafe.Pointer(&iidIWbemLocator)), uintptr(unsafe.Pointer(&loc)))
	if err := hr("CoCreateInstance(WbemLocator)", r); err != nil {
		return err
	}
	defer loc.release()
	ns := bstr(defenderNamespace)
	defer freeBSTR(ns)
	var svc *comObject
	// IWbemLocator::ConnectServer
	if err := hr("ConnectServer", loc.call(3, ns, 0, 0, 0, 0, 0, 0, uintptr(unsafe.Pointer(&svc)))); err != nil {
		return err
	}
	defer svc.release()
	r, _, _ = procCoSetProxyBlanket.Call(uintptr(unsafe.Pointer(svc)), rpcAuthnWinNT, rpcAuthzNone, 0, rpcAuthnCall, rpcImpImp, 0, 0)
	if err := hr("CoSetProxyBlanket", r); err != nil {
		return err
	}
	class := bstr(mpPreference)
	defer freeBSTR(class)
	var cls *comObject
	// IWbemServices::GetObject
	if err := hr("GetObject("+mpPreference+")", svc.call(6, class, 0, 0, uintptr(unsafe.Pointer(&cls)), 0)); err != nil {
		return err
	}
	defer cls.release()
	m, _ := windows.UTF16PtrFromString(method)
	var inSig *comObject
	// IWbemClassObject::GetMethod
	if err := hr("GetMethod("+method+")", cls.call(19, uintptr(unsafe.Pointer(m)), 0, uintptr(unsafe.Pointer(&inSig)), 0)); err != nil {
		return err
	}
	if inSig == nil {
		return fmt.Errorf("%s.%s takes no parameters", mpPreference, method)
	}
	defer inSig.release()
	var in *comObject
	// IWbemClassObject::SpawnInstance
	if err := hr("SpawnInstance", inSig.call(15, 0, uintptr(unsafe.Pointer(&in)))); err != nil {
		return err
	}
	defer in.release()
	for name, val := range params {
		var v variant
		switch {
		case val.boolean != nil:
			v.vt = vtBool
			if *val.boolean {
				v.val = 0xFFFF // VARIANT_TRUE
			}
		case val.byteVal != nil:
			v.vt, v.val = vtUI1, uintptr(*val.byteVal)
		default:
			sa, _, _ := procSafeArrayCreateVec.Call(vtBSTR, 0, uintptr(len(val.strings)))
			if sa == 0 {
				return fmt.Errorf("SafeArrayCreateVector failed")
			}
			for i, s := range val.strings {
				b := bstr(s)
				idx := int32(i)
				r, _, _ := procSafeArrayPutElement.Call(sa, uintptr(unsafe.Pointer(&idx)), b) // (copies it)
				freeBSTR(b)
				if err := hr("SafeArrayPutElement", r); err != nil {
					return err
				}
			}
			v.vt, v.val = vtArray|vtBSTR, sa
		}
		n, _ := windows.UTF16PtrFromString(name)
		// IWbemClassObject::Put
		err := hr("Put("+name+")", in.call(5, uintptr(unsafe.Pointer(n)), 0, uintptr(unsafe.Pointer(&v)), 0))
		procVariantClear.Call(uintptr(unsafe.Pointer(&v)))
		if err != nil {
			return err
		}
	}
	meth := bstr(method)
	defer freeBSTR(meth)
	var out *comObject
	// IWbemServices::ExecMethod
	if err := hr(mpPreference+"."+method, svc.call(24, class, meth, 0, 0, uintptr(unsafe.Pointer(in)), uintptr(unsafe.Pointer(&out)), 0)); err != nil {
		return err
	}
	if out != nil {
		defer out.release()
		rv, _ := windows.UTF16PtrFromString("ReturnValue")
		var v variant
		// IWbemClassObject::Get
		if out.call(4, uintptr(unsafe.Pointer(rv)), 0, uintptr(unsafe.Pointer(&v)), 0, 0) == 0 {
			code := uint32(v.val)
			procVariantClear.Call(uintptr(unsafe.Pointer(&v)))
			if (v.vt == vtI4 || v.vt == 19) && code != 0 {
				return fmt.Errorf("%s.%s returned %d", mpPreference, method, code)
			}
		}
	}
	return nil
}

// removeExclusion takes an exclusion off Defender's list (typ: Path,
// Process, Extension, IpAddress), as Remove-MpPreference does.
func removeExclusion(typ, target string) error {
	return mpCall("Remove", map[string]mpValue{"Exclusion" + typ: {strings: []string{target}}})
}

// protectionOn switches one of Defender's protections back on, by its
// registry name (see protections), as Set-MpPreference does.
func protectionOn(name string) error {
	f, t := false, uint8(2)
	switch strings.ToLower(name) {
	case "disablerealtimemonitoring":
		return mpCall("Set", map[string]mpValue{"DisableRealtimeMonitoring": {boolean: &f}})
	case "disablebehaviormonitoring":
		return mpCall("Set", map[string]mpValue{"DisableBehaviorMonitoring": {boolean: &f}})
	case "disableioavprotection":
		return mpCall("Set", map[string]mpValue{"DisableIOAVProtection": {boolean: &f}})
	case "disablescriptscanning":
		return mpCall("Set", map[string]mpValue{"DisableScriptScanning": {boolean: &f}})
	case "spynetreporting", "mapsreporting":
		return mpCall("Set", map[string]mpValue{"MAPSReporting": {byteVal: &t}})
	}
	return fmt.Errorf("ABA can't switch that back on by itself (%s)", name)
}
