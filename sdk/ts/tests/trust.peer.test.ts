// The trust parameter of every leg the SDK builds, against a live test-CA peer
// (harness/peernet.ts). The legs are listed once, in harness/trust-legs.ts.
//
// Each leg refuses the peer without `ca` (the certificate check fails, and no request
// arrives) and reaches it with `ca` set to the run's test CA, as one certificate and as a
// list.

import { describeTrustLegs } from "./harness/peernet.ts";
import { TRUST_LEGS } from "./harness/trust-legs.ts";

describeTrustLegs(TRUST_LEGS);
