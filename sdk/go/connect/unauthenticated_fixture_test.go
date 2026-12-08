package connect_test

// The refusal of an unauthenticated request that the refusal tests answer with.

import (
	"net/http"
)

// unauthenticated is the 401 envelope refusal that names what the verifier requires.
var unauthenticated = refusal{
	http.StatusUnauthorized, "application/json", unauthenticatedEnvelope, []fieldLine{acceptSignatureLine},
}
