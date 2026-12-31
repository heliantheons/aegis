package types

import "testing"

func TestChannelAssuranceLevel(t *testing.T) {
	t.Parallel()

	cases := []struct {
		channel ChannelType
		want    AssuranceLevel
	}{
		{ChannelTypeWebAuthn, AssuranceLevel3},
		{ChannelTypeTOTP, AssuranceLevel2},
		{ChannelTypeSmsOTP, AssuranceLevel1},
		{ChannelTypeEmailOTP, AssuranceLevel1},
		{ChannelTypeTgOTP, AssuranceLevel1},
		{ChannelTypeWechatMP, AssuranceLevelNone},
		{ChannelTypeTTMP, AssuranceLevelNone},
		{ChannelTypeAlipayMP, AssuranceLevelNone},
		{ChannelTypeCaptcha, AssuranceLevelNone},
		{ChannelType("unknown"), AssuranceLevelNone},
	}

	for _, tc := range cases {
		if got := ChannelAssuranceLevel(tc.channel); got != tc.want {
			t.Errorf("ChannelAssuranceLevel(%q) = %d, want %d", tc.channel, got, tc.want)
		}
	}

	if ChannelAssuranceLevel(ChannelTypeWebAuthn) <= ChannelAssuranceLevel(ChannelTypeTOTP) ||
		ChannelAssuranceLevel(ChannelTypeTOTP) <= ChannelAssuranceLevel(ChannelTypeSmsOTP) ||
		ChannelAssuranceLevel(ChannelTypeSmsOTP) <= ChannelAssuranceLevel(ChannelTypeWechatMP) {
		t.Fatal("expected ordering webauthn > totp > sms-code > wxmp(none)")
	}
}
