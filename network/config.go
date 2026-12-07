package main

import (
	"errors"
	"net/netip"
	"strings"
)

type config struct {
	Mode     string `json:"mode"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	User     string `json:"user"`
	Password string `json:"password"`
}

func cleanHost(value string) bool {
	if value == "" || len(value) > 253 || strings.TrimSpace(value) != value {
		return false
	}
	if addr, err := netip.ParseAddr(value); err == nil {
		return addr.Zone() == ""
	}
	for _, part := range strings.Split(value, ".") {
		if part == "" || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return false
		}
		for _, c := range part {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

func validate(c config) error {
	switch c.Mode {
	case "socks5":
		if !cleanHost(c.Host) || c.Port < 1 || c.Port > 65535 || len(c.User) > 255 || len(c.Password) > 255 || strings.ContainsRune(c.User, 0) || strings.ContainsRune(c.Password, 0) || (c.User == "") != (c.Password == "") {
			return errors.New("Invalid SOCKS5 settings.")
		}
	default:
		return errors.New("Invalid network mode.")
	}
	return nil
}
