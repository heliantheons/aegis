package config

import (
	"maps"
	"testing"
	"time"
)

func TestGetAccessCtlRuleDefaultsAndOverrides(t *testing.T) {
	t.Run("login defaults", func(t *testing.T) {
		got := GetAccessCtlRule(ACScopeLogin, "staff")
		if got.Window != DefaultACWindow || got.Captcha != DefaultACCaptcha || got.Lock != DefaultACLock {
			t.Fatalf("login defaults = %+v", got)
		}
		if !maps.Equal(got.Rate, map[string]int{"1m": 10, "1h": 60}) {
			t.Fatalf("login rate defaults = %v", got.Rate)
		}
		if !maps.Equal(got.IP, map[string]int{"1m": 30, "1h": 300}) {
			t.Fatalf("login ip defaults = %v", got.IP)
		}
	})

	t.Run("challenge otp channels default captcha to zero", func(t *testing.T) {
		for _, ch := range []string{"email-code", "sms-code", "tg-code"} {
			got := GetAccessCtlRule(ACScopeChallenge, ch)
			if got.Captcha != 0 || got.Lock != DefaultACLock || got.Window != DefaultACWindow {
				t.Fatalf("challenge %s defaults = %+v", ch, got)
			}
		}
		totp := GetAccessCtlRule(ACScopeChallenge, "totp")
		if totp.Captcha != DefaultACCaptcha || totp.Lock != DefaultACLock {
			t.Fatalf("challenge totp defaults = %+v", totp)
		}
		if !maps.Equal(totp.Rate, map[string]int{"1m": 1, "1h": 10, "24h": 20}) {
			t.Fatalf("challenge rate defaults = %v", totp.Rate)
		}
		if !maps.Equal(totp.IP, map[string]int{"1m": 5, "1h": 50}) {
			t.Fatalf("challenge ip defaults = %v", totp.IP)
		}
	})

	t.Run("scope and target overrides support zero and negative disable", func(t *testing.T) {
		setHTTPTestConfig(t, "ac.login.window", "15m")
		setHTTPTestConfig(t, "ac.login.captcha", 2)
		setHTTPTestConfig(t, "ac.login.lock", 8)
		setHTTPTestConfig(t, "ac.login.rate", map[string]any{"1m": int64(5)})
		setHTTPTestConfig(t, "ac.login.staff.captcha", 0)
		setHTTPTestConfig(t, "ac.login.user.captcha", -1)
		setHTTPTestConfig(t, "ac.login.staff.ip", map[string]int{"1m": 15})

		staff := GetAccessCtlRule(ACScopeLogin, "staff")
		if staff.Window != 15*time.Minute || staff.Captcha != 0 || staff.Lock != 8 {
			t.Fatalf("staff override = %+v", staff)
		}
		if !maps.Equal(staff.Rate, map[string]int{"1m": 5}) || !maps.Equal(staff.IP, map[string]int{"1m": 15}) {
			t.Fatalf("staff rate/ip override = %+v", staff)
		}

		user := GetAccessCtlRule(ACScopeLogin, "user")
		if user.Captcha != -1 || user.Lock != 8 {
			t.Fatalf("user override = %+v", user)
		}

		other := GetAccessCtlRule(ACScopeLogin, "passkey")
		if other.Captcha != 2 || other.Lock != 8 {
			t.Fatalf("scope fallback = %+v", other)
		}
	})
}
