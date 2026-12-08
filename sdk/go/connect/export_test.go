package connect

import "context"

// FixedEndpoint is an EndpointResolver that answers with one endpoint, whatever the host,
// so a test can drive the dial without standing up a manifest server, or hand the client
// exactly the endpoint a corpus row says. Declared in a _test.go file, so it never
// reaches the API-parity gate; the tests of package connect_test reach it from here.
type FixedEndpoint struct{ Endpoint string }

// ResolveEndpoint returns the endpoint.
func (f FixedEndpoint) ResolveEndpoint(context.Context, string) (string, error) {
	return f.Endpoint, nil
}
