package demo

import "testing"

func TestCredential_IsStableAndDistinct(t *testing.T) {
	const key = "local-demo-key-not-for-production"
	agent := Credential(key, "agent")
	if agent == "" || agent != Credential(key, "agent") {
		t.Fatal("credential not stable")
	}
	if agent == Credential(key, "patient") {
		t.Fatal("personas share a credential")
	}
	if agent == Credential("another-demo-key!!!!", "agent") {
		t.Fatal("key does not affect the credential")
	}
}
