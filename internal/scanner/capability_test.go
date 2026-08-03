package scanner

import "testing"

// TestCheckRawCapability doesn't assert a specific outcome — whether raw
// capture is available depends on the environment (root, setcap, CI
// sandboxing) — it just logs the result and confirms the probe doesn't
// panic on odd interface configurations.
func TestCheckRawCapability(t *testing.T) {
	t.Logf("CheckRawCapability() = %v", CheckRawCapability())
}
