package conformance

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestDocDelegationClaimGuard(t *testing.T) {
	script, err := os.ReadFile("../scripts/check-doc-conformance.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, claims, refusal string
	}{
		{"jwt_only", "fora_parent fora_advisory", ""},
		{"profile_1_1", "fora_ent fora_prev fora_quotas fora_period_start fora_period_end", ""},
		{"profile_1_1_typo", "fora_period_ends", "registered delegation claim 'fora_period_ends' has no matching"},
		{"mirror", "fora_max_spend_cents", ""},
		{"mirror_wrapped_options", "fora_token", ""},
		{"profile_1_1_field", "fora_presentation", "registered delegation claim 'fora_presentation' has no matching"},
		{"unknown", "fora_parnet", "registered delegation claim 'fora_parnet' has no matching"},
		{"other_message_field", "fora_offer_id", "registered delegation claim 'fora_offer_id' has no matching"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeTree(t, root, map[string]string{
				"scripts/check-doc-conformance.sh": string(script),
				"proto/fora/v1/fora.proto": "message Delegation {\n  int64 max_spend_cents = 1 [deprecated = true];\n" +
					"  bytes token = 6 [\n    deprecated = true\n  ];\n  string presentation = 12;\n}\n" +
					"message TransactionItem {\n  string offer_id = 1;\n}\n",
				"website/src/content/docs/protocol/authentication.mdx":                tc.claims,
				"website/src/content/docs/components/transaction-log/event-types.mdx": "",
				"docs/placeholder.md": "",
			})
			out, err := exec.CommandContext(t.Context(), "bash", filepath.Join(root, "scripts/check-doc-conformance.sh")).
				CombinedOutput()
			if tc.refusal == "" {
				if err != nil {
					t.Fatalf("valid claim rejected: %v\n%s", err, out)
				}
			} else if err == nil || !strings.Contains(string(out), tc.refusal) {
				t.Fatalf("expected refusal %q, got %v\n%s", tc.refusal, err, out)
			}
		})
	}
}

// writeTree writes each file of the map, by path relative to root, creating its directories.
func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for path, content := range files {
		target := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
