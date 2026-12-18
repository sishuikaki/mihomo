//go:build darwin

package dns

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"github.com/metacubex/mihomo/component/resolver"

	"golang.org/x/exp/slices"
)

const (
	cfStringEncodingUTF8 = 0x08000100
	dnsDarwinRtldNow     = 0x2
	dnsDarwinRtldLocal   = 0x4
)

//go:cgo_import_dynamic dns_darwin_dlopen dlopen "/usr/lib/libSystem.B.dylib"
//go:cgo_import_dynamic dns_darwin_dlsym dlsym "/usr/lib/libSystem.B.dylib"

var (
	dnsDarwinDlopenTrampolineAddr uintptr
	dnsDarwinDlsymTrampolineAddr  uintptr
)

//go:linkname darwinSyscall syscall.syscall
func darwinSyscall(fn, a1, a2, a3 uintptr) (r1, r2 uintptr, err syscall.Errno)

//go:linkname darwinSyscall6 syscall.syscall6
func darwinSyscall6(fn, a1, a2, a3, a4, a5, a6 uintptr) (r1, r2 uintptr, err syscall.Errno)

func darwinDlopen(path string) (uintptr, error) {
	pathPtr, err := syscall.BytePtrFromString(path)
	if err != nil {
		return 0, err
	}
	handle, _, _ := darwinSyscall(dnsDarwinDlopenTrampolineAddr, uintptr(unsafe.Pointer(pathPtr)), dnsDarwinRtldNow|dnsDarwinRtldLocal, 0)
	runtime.KeepAlive(pathPtr)
	if handle == 0 {
		return 0, fmt.Errorf("dlopen %s failed", path)
	}
	return handle, nil
}

func darwinDlsym(handle uintptr, name string) (uintptr, error) {
	namePtr, err := syscall.BytePtrFromString(name)
	if err != nil {
		return 0, err
	}
	symbol, _, _ := darwinSyscall(dnsDarwinDlsymTrampolineAddr, handle, uintptr(unsafe.Pointer(namePtr)), 0)
	runtime.KeepAlive(namePtr)
	if symbol == 0 {
		return 0, fmt.Errorf("dlsym %s: symbol not found", name)
	}
	return symbol, nil
}

type scFrameworkAPI struct {
	cfStringTypeID     uintptr
	cfDictionaryTypeID uintptr
	cfArrayTypeID      uintptr

	cfStringCreateWithCString       uintptr
	cfStringGetLength               uintptr
	cfStringGetMaxSizeForEncoding   uintptr
	cfStringGetCString              uintptr
	cfGetTypeID                     uintptr
	cfDictionaryGetValue            uintptr
	cfArrayGetCount                 uintptr
	cfArrayGetValueAtIndex          uintptr
	cfRelease                       uintptr
	scDynamicStoreCreate            uintptr
	scDynamicStoreCopyValue         uintptr
}

var (
	scFrameworkOnce sync.Once
	scFramework     scFrameworkAPI
	scFrameworkErr  error
)

func loadSCFramework() (*scFrameworkAPI, error) {
	scFrameworkOnce.Do(func() {
		scFrameworkErr = scFramework.load()
	})
	return &scFramework, scFrameworkErr
}

func (api *scFrameworkAPI) load() error {
	cf, err := darwinDlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
	if err != nil {
		return err
	}
	sc, err := darwinDlopen("/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration")
	if err != nil {
		return err
	}

	var (
		cfStringGetTypeID     uintptr
		cfDictionaryGetTypeID uintptr
		cfArrayGetTypeID      uintptr
	)
	for _, binding := range []struct {
		lib  uintptr
		name string
		ptr  *uintptr
	}{
		{cf, "CFStringGetTypeID", &cfStringGetTypeID},
		{cf, "CFDictionaryGetTypeID", &cfDictionaryGetTypeID},
		{cf, "CFArrayGetTypeID", &cfArrayGetTypeID},
		{cf, "CFStringCreateWithCString", &api.cfStringCreateWithCString},
		{cf, "CFStringGetLength", &api.cfStringGetLength},
		{cf, "CFStringGetMaximumSizeForEncoding", &api.cfStringGetMaxSizeForEncoding},
		{cf, "CFStringGetCString", &api.cfStringGetCString},
		{cf, "CFGetTypeID", &api.cfGetTypeID},
		{cf, "CFDictionaryGetValue", &api.cfDictionaryGetValue},
		{cf, "CFArrayGetCount", &api.cfArrayGetCount},
		{cf, "CFArrayGetValueAtIndex", &api.cfArrayGetValueAtIndex},
		{cf, "CFRelease", &api.cfRelease},
		{sc, "SCDynamicStoreCreate", &api.scDynamicStoreCreate},
		{sc, "SCDynamicStoreCopyValue", &api.scDynamicStoreCopyValue},
	} {
		*binding.ptr, err = darwinDlsym(binding.lib, binding.name)
		if err != nil {
			return err
		}
	}

	api.cfStringTypeID, _, _ = darwinSyscall(cfStringGetTypeID, 0, 0, 0)
	api.cfDictionaryTypeID, _, _ = darwinSyscall(cfDictionaryGetTypeID, 0, 0, 0)
	api.cfArrayTypeID, _, _ = darwinSyscall(cfArrayGetTypeID, 0, 0, 0)
	return nil
}

func (api *scFrameworkAPI) release(ref uintptr) {
	if ref != 0 {
		_, _, _ = darwinSyscall(api.cfRelease, ref, 0, 0)
	}
}

func (api *scFrameworkAPI) createString(value string) uintptr {
	cStr := append([]byte(value), 0)
	ref, _, _ := darwinSyscall(api.cfStringCreateWithCString, 0, uintptr(unsafe.Pointer(&cStr[0])), cfStringEncodingUTF8)
	runtime.KeepAlive(cStr)
	return ref
}

func (api *scFrameworkAPI) getTypeID(ref uintptr) uintptr {
	id, _, _ := darwinSyscall(api.cfGetTypeID, ref, 0, 0)
	return id
}

func (api *scFrameworkAPI) cfStringToGo(ref uintptr) (string, bool) {
	if ref == 0 || api.getTypeID(ref) != api.cfStringTypeID {
		return "", false
	}
	length, _, _ := darwinSyscall(api.cfStringGetLength, ref, 0, 0)
	if int64(length) == 0 {
		return "", true
	}
	maxSize, _, _ := darwinSyscall(api.cfStringGetMaxSizeForEncoding, length, cfStringEncodingUTF8, 0)
	if int64(maxSize) <= 0 {
		return "", false
	}
	buf := make([]byte, int64(maxSize)+1)
	ok, _, _ := darwinSyscall6(api.cfStringGetCString, ref, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), cfStringEncodingUTF8, 0, 0)
	runtime.KeepAlive(buf)
	if uint8(ok) == 0 {
		return "", false
	}
	if nul := bytes.IndexByte(buf, 0); nul >= 0 {
		buf = buf[:nul]
	}
	return string(buf), true
}

func (api *scFrameworkAPI) copyDict(store uintptr, key string) uintptr {
	keyRef := api.createString(key)
	if keyRef == 0 {
		return 0
	}
	defer api.release(keyRef)

	val, _, _ := darwinSyscall(api.scDynamicStoreCopyValue, store, keyRef, 0)
	if val == 0 {
		return 0
	}
	if api.getTypeID(val) != api.cfDictionaryTypeID {
		api.release(val)
		return 0
	}
	return val
}

func (api *scFrameworkAPI) dictValue(dict uintptr, key string) uintptr {
	keyRef := api.createString(key)
	if keyRef == 0 {
		return 0
	}
	defer api.release(keyRef)

	val, _, _ := darwinSyscall(api.cfDictionaryGetValue, dict, keyRef, 0)
	return val
}

func (api *scFrameworkAPI) dictString(dict uintptr, key string) string {
	val := api.dictValue(dict, key)
	if s, ok := api.cfStringToGo(val); ok {
		return s
	}
	return ""
}

func (api *scFrameworkAPI) dictStringArray(dict uintptr, key string) []string {
	arr := api.dictValue(dict, key)
	if arr == 0 || api.getTypeID(arr) != api.cfArrayTypeID {
		return nil
	}
	count, _, _ := darwinSyscall(api.cfArrayGetCount, arr, 0, 0)
	n := int(int64(count))
	if n <= 0 {
		return nil
	}
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		elem, _, _ := darwinSyscall(api.cfArrayGetValueAtIndex, arr, uintptr(i), 0)
		if s, ok := api.cfStringToGo(elem); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

func filterDarwinDNSServers(raw []string, iface string) []string {
	var servers []string
	for _, item := range raw {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		addr, err := netip.ParseAddr(item)
		if err != nil {
			continue
		}
		if resolver.IsSystemDnsBlacklisted(addr.String()) || resolver.IsSystemDnsBlacklisted(addr.WithZone("").String()) {
			continue
		}
		if addr.IsLinkLocalUnicast() && addr.Zone() == "" && iface != "" {
			addr = addr.WithZone(iface)
		}
		s := addr.String()
		if !slices.Contains(servers, s) {
			servers = append(servers, s)
		}
	}
	return servers
}

func readSystemConfigurationDNS() ([]string, error) {
	api, err := loadSCFramework()
	if err != nil {
		return nil, err
	}

	label := api.createString("mihomo-dns")
	if label == 0 {
		return nil, errors.New("CFStringCreateWithCString returned nil")
	}
	defer api.release(label)

	store, _, _ := darwinSyscall6(api.scDynamicStoreCreate, 0, label, 0, 0, 0, 0)
	if store == 0 {
		return nil, errors.New("SCDynamicStoreCreate returned nil")
	}
	defer api.release(store)

	readServiceDNS := func(serviceID, iface string) []string {
		if setupDict := api.copyDict(store, "Setup:/Network/Service/"+serviceID+"/DNS"); setupDict != 0 {
			raw := api.dictStringArray(setupDict, "ServerAddresses")
			api.release(setupDict)
			if servers := filterDarwinDNSServers(raw, iface); len(servers) > 0 {
				return servers
			}
		}
		if stateDict := api.copyDict(store, "State:/Network/Service/"+serviceID+"/DNS"); stateDict != 0 {
			raw := api.dictStringArray(stateDict, "ServerAddresses")
			api.release(stateDict)
			if servers := filterDarwinDNSServers(raw, iface); len(servers) > 0 {
				return servers
			}
		}
		return nil
	}

	if globalDNS := api.copyDict(store, "State:/Network/Global/DNS"); globalDNS != 0 {
		raw := api.dictStringArray(globalDNS, "ServerAddresses")
		api.release(globalDNS)
		if servers := filterDarwinDNSServers(raw, ""); len(servers) > 0 {
			return servers, nil
		}
	}

	type primaryService struct {
		id    string
		iface string
	}
	var services []primaryService
	seenServices := make(map[string]struct{})
	for _, key := range []string{"State:/Network/Global/IPv4", "State:/Network/Global/IPv6"} {
		dict := api.copyDict(store, key)
		if dict == 0 {
			continue
		}
		svcID := api.dictString(dict, "PrimaryService")
		ifaceName := api.dictString(dict, "PrimaryInterface")
		api.release(dict)
		if svcID == "" {
			continue
		}
		if _, ok := seenServices[svcID]; ok {
			continue
		}
		seenServices[svcID] = struct{}{}
		services = append(services, primaryService{id: svcID, iface: ifaceName})
	}

	var servers []string
	for _, svc := range services {
		for _, s := range readServiceDNS(svc.id, svc.iface) {
			if !slices.Contains(servers, s) {
				servers = append(servers, s)
			}
		}
	}
	if len(servers) > 0 {
		return servers, nil
	}
	return nil, nil
}

func dnsReadConfig() ([]string, error) {
	servers, err := readSystemConfigurationDNS()
	if err == nil && len(servers) > 0 {
		return servers, nil
	}
	rcServers, rcErr := readResolvConf()
	if rcErr == nil {
		return rcServers, nil
	}
	if err != nil {
		return nil, err
	}
	return nil, rcErr
}
