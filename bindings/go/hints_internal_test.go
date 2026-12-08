package kmipkit

import "testing"

// The hints of the C ABI (crates/kmipkit-ffi/src/status.rs) as C writes
// them, and as the package must show them.
func TestInGo(t *testing.T) {
	cases := []struct{ c, goText string }{
		{"build it with `unreadable_attributes = KMIP_UNREADABLE_ATTRIBUTES_KEEP` in `kmip_options`",
			"build it with `UnreadableAttributes = UnreadableAttributesKeep` in `Options`"},
		{"ask with `kmip_query` with `KMIP_QUERY_FUNCTION_QUERY_OPERATIONS`",
			"ask with `Client.Query` with `QueryFunctionQueryOperations`"},
		{"see `kmip_client_version`; ask later with `kmip_poll`",
			"see `Client.Version`; ask later with `Client.Poll`"},
		{"(`kmip_options.timeout_ms`), (`kmip_options.https_path`), `kmip_client_add_credential`",
			"(`Options.Timeout`), (`Options.HTTPSPath`), `Client.AddCredential`"},
		{"`certificate_file` and `key_file` of `kmip_options`; `max_delay_ms`",
			"`CertificateFile` and `KeyFile` of `Options`; `MaxDelay`"},
		// What has no Go counterpart, and what is not a name of the ABI,
		// stays.
		{"`kmip_buffer_free`, the server's own_word, `no_such_field`",
			"`kmip_buffer_free`, the server's own_word, `no_such_field`"},
	}
	for _, c := range cases {
		if got := inGo(c.c); got != c.goText {
			t.Errorf("inGo(%q)\n got %q\nwant %q", c.c, got, c.goText)
		}
	}
}
