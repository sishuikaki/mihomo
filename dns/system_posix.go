//go:build !windows && !darwin

package dns

func dnsReadConfig() ([]string, error) {
	return readResolvConf()
}
