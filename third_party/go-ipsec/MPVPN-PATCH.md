# go-ipsec (patched copy)

Copy of github.com/n0madic/go-ipsec v0.0.0-20261003044543-96f638aa680f (MIT,
see LICENSE), used through a replace directive in ../../go.mod. Upstream's
`cmd/ipsec2socks`, `test/` (Docker harness, live test) and Makefile are left
out; the package tests are kept.

## Patch: hybrid post-quantum IKE SA (ML-KEM)

Upstream negotiates only X25519 / MODP-2048. MPVPN adds an ML-KEM key exchange
on top (FIPS 203, `crypto/mlkem` of the Go standard library):

- RFC 9242 IKE_INTERMEDIATE: N(INTERMEDIATE_EXCHANGE_SUPPORTED) in IKE_SA_INIT,
  one IKE_INTERMEDIATE exchange (message ID 1) carrying the ML-KEM KE payloads,
  IntAuth over both messages appended to the AUTH signed octets, IKE_AUTH from
  message ID 2.
- RFC 9370 multiple key exchanges: ADDKE1 = ML-KEM-768 (36) or ML-KEM-1024 (37)
  in the IKE proposals, key update after the IKE_INTERMEDIATE
  (SKEYSEED(n) = prf(SK_d(n-1), SK(n) | Ni | Nr)); IKE SA rekeys with
  CREATE_CHILD_SA + IKE_FOLLOWUP_KE in both directions (we initiate, or answer
  the server's rekey), SKEYSEED = prf(SK_d, SK(0) | Ni | Nr | SK(1)).
- Optional mode offers the classic proposals after the post-quantum ones, so a
  responder without RFC 9370 still connects; required mode offers only the
  post-quantum proposals and names the reason when the responder refuses.
- KE encodings per draft-ietf-ipsecme-ikev2-mlkem (encapsulation key in KEi,
  ciphertext in KEr, 32-byte shared secret; encapsulation key validated,
  ciphertext length checked).
- Child SAs derive from the hybrid SK_d; additional key exchanges for Child SA
  PFS are not offered (a server that requires them for Child SAs is not
  supported).
- No IKE fragmentation (RFC 7383): the IKE_INTERMEDIATE request is ~1250 bytes
  with ML-KEM-768 and ~1640 bytes with ML-KEM-1024 (IP fragmentation).

API: `Config.PostQuantum` (`KeyExchangeMLKEM768`, `KeyExchangeMLKEM1024`),
`Config.PostQuantumRequired`, `Client.KeyExchange()`.

Files: `internal/ikesa/kem.go`, `internal/session/addke.go` (new, with tests);
small hooks in `internal/ikemsg/const.go`, `internal/ikesa/keys.go`,
`internal/session/{session,ikeauth,rekey,informational}.go`, `config.go`,
`ipsec.go`.

Interop: `tests/ipsec-pq-interop.sh` (strongSwan 6.0.4, OpenSSL 3.5) in the
MPVPN repository; the classic path against strongSwan 5.9 in
`tests/ipsec-interop.sh`.
