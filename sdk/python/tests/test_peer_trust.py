"""One trust source for every leg the SDK builds, pinned against a private-CA peer.

The peer (the ``peer`` fixture) serves a leaf signed by the run's test CA, which no default
trust store holds. Every leg in ``trust_legs.LEGS`` is driven through the public API by
``trust_tests``. With no trust parameter, the leg refuses the peer: the peer
accepted the connection, so the dial reached it (through the guard, on a guarded leg), and
then no TLS handshake completed and no request arrived; a leg reports the untrusted
issuer, and the offer-directory fetch, a soft leg, returns ``None``. With ``verify=`` set
to the test CA, as a CA file and as the roots of a ``capath`` directory, the peer receives
a request for the path the leg reads. With ``verify=`` set to a context that holds an
unrelated root, a guarded leg still refuses the ``blocked`` target with the guard's own
refusal, before a connection; an unguarded leg dials the peer.
"""

from __future__ import annotations

from harness.trust_legs import trust_tests

(
    test_with_no_trust_parameter_the_leg_refuses_the_test_ca,
    test_with_the_test_ca_as_trust_parameter_the_leg_reaches_the_peer,
    test_with_a_trust_parameter_a_guarded_leg_still_refuses_a_blocked_address,
) = trust_tests()
