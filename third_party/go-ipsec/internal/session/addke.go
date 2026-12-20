package session

// Hybrid post-quantum IKE SAs: RFC 9370 (multiple key exchanges) over
// RFC 9242 (IKE_INTERMEDIATE), with ML-KEM (FIPS 203,
// draft-ietf-ipsecme-ikev2-mlkem) as the additional key exchange next to the
// classic DH of IKE_SA_INIT.
//
//	IKE_SA_INIT       SA(... DH x25519, ADDKE1 mlkem768), KEi(x25519), Ni,
//	                  N(INTERMEDIATE_EXCHANGE_SUPPORTED)
//	IKE_INTERMEDIATE  SK{KEi(1) mlkem768}  →  SK{KEr(1)}       keys updated
//	IKE_AUTH          AUTH covers IntAuth (both IKE_INTERMEDIATE messages)
//
// IKE SA rekeys run CREATE_CHILD_SA followed by one IKE_FOLLOWUP_KE, in both
// directions. Child SAs keep deriving from SK_d, which already contains the
// ML-KEM secret; additional key exchanges for Child SAs (PFS) are not offered.
//
// MPVPN patch: not part of upstream go-ipsec.

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/n0madic/go-ipsec/internal/ikemsg"
	"github.com/n0madic/go-ipsec/internal/ikesa"
)

// followupTimeout bounds how long a server-initiated IKE rekey waits for its
// IKE_FOLLOWUP_KE before the half-done state is dropped.
const followupTimeout = 2 * time.Minute

// withAddKE returns the proposals for an offer with an additional key exchange:
// every proposal again with ADDKE1 = method, and – when optional – the
// classic proposals after them, so a responder without RFC 9370 support (which
// rejects a proposal with a transform type it does not know) still finds one.
// Proposals are renumbered 1..n.
func withAddKE(base []ikemsg.Proposal, method uint16, optional bool) []ikemsg.Proposal {
	if method == 0 {
		return base
	}
	out := make([]ikemsg.Proposal, 0, 2*len(base))
	for _, p := range base {
		q := p
		q.Transforms = append(slices.Clone(p.Transforms), ikemsg.Transform{Type: ikemsg.TransformADDKE1, ID: method})
		out = append(out, q)
	}
	if optional {
		out = append(out, base...)
	}
	for i := range out {
		out[i].Number = uint8(i + 1)
	}
	return out
}

// selectedAddKE validates the ADDKE transforms of a narrowed responder
// selection against what we offered and returns the chosen method (0 = none).
func selectedAddKE(p ikemsg.Proposal, offered uint16, optional bool) (uint16, error) {
	var chosen uint16
	for _, t := range p.Transforms {
		if t.Type < ikemsg.TransformADDKE1 || t.Type > ikemsg.TransformADDKE7 {
			continue
		}
		if t.Type != ikemsg.TransformADDKE1 || chosen != 0 {
			return 0, fmt.Errorf("session: responder selected additional key exchanges we did not offer (type %d id %d)", t.Type, t.ID)
		}
		if t.ID != ikemsg.KE_NONE && t.ID != offered {
			return 0, fmt.Errorf("session: responder selected additional key exchange %s, offered %s", ikesa.KEMName(t.ID), ikesa.KEMName(offered))
		}
		chosen = t.ID
	}
	if chosen == 0 && offered != 0 && !optional {
		return 0, errors.New("session: responder did not accept the post-quantum key exchange (ADDKE1 " + ikesa.KEMName(offered) + "); it needs RFC 9370 with ML-KEM, e.g. strongSwan ≥ 6.0")
	}
	return chosen, nil
}

// pickAddKE chooses the additional key exchange from a peer-initiated proposal
// (server IKE rekey): our negotiated method first, else any ML-KEM we run,
// else NONE when offered or no ADDKE at all. ok=false: the proposal requires an
// additional key exchange we cannot run (or more than one).
func pickAddKE(p ikemsg.Proposal, prefer uint16) (method uint16, ok bool) {
	for t := ikemsg.TransformADDKE1 + 1; t <= ikemsg.TransformADDKE7; t++ {
		if ts := p.ByType(t); len(ts) > 0 && !hasTransform(ts, ikemsg.KE_NONE, nil) {
			return 0, false
		}
	}
	ids := p.ByType(ikemsg.TransformADDKE1)
	if len(ids) == 0 {
		return 0, true
	}
	if prefer != 0 && hasTransform(ids, prefer, nil) {
		return prefer, true
	}
	for _, t := range ids {
		if ikesa.SupportedKEM(t.ID) {
			return t.ID, true
		}
	}
	if hasTransform(ids, ikemsg.KE_NONE, nil) {
		return 0, true
	}
	return 0, false
}

// findNotify returns the first notify of the given type.
func findNotify(payloads ikemsg.Payloads, t ikemsg.NotifyType) *ikemsg.NotifyPayload {
	for _, p := range payloads {
		if n, ok := p.(*ikemsg.NotifyPayload); ok && n.Type == t {
			return n
		}
	}
	return nil
}

// findKE returns the KE payload of the given method.
func findKE(payloads ikemsg.Payloads, method uint16) (*ikemsg.KEPayload, error) {
	for _, p := range payloads {
		if ke, ok := p.(*ikemsg.KEPayload); ok {
			if ke.Group != method {
				return nil, fmt.Errorf("session: KE payload method %d, expected %s", ke.Group, ikesa.KEMName(method))
			}
			return ke, nil
		}
	}
	if err := firstNotifyError(payloads); err != nil {
		return nil, err
	}
	return nil, errors.New("session: missing KE payload for " + ikesa.KEMName(method))
}

// --- IKE_INTERMEDIATE (initial IKE SA) ---

// runIntermediate performs the IKE_INTERMEDIATE exchange carrying the ML-KEM
// key exchange, accumulates IntAuth (RFC 9242 §3.3.2) and updates the IKE SA
// keys (RFC 9370 §2.2.2). It runs right after IKE_SA_INIT.
func (s *Session) runIntermediate(ctx context.Context) error {
	kem, err := ikesa.NewKEM(s.addKE)
	if err != nil {
		return err
	}
	msgID := s.messageID
	req := ikemsg.Payloads{&ikemsg.KEPayload{Group: s.addKE, Data: kem.Public}}
	reqRaw, reqPlain, reqSK, err := encodeSKPlain(s.ikeSA, s.initiatorSPI, s.responderSPI,
		ikemsg.ExchangeIKEIntermediate, ikemsg.FlagInitiator, msgID, req)
	if err != nil {
		return err
	}
	rspRaw, err := s.exchange(ctx, reqRaw, msgID)
	if err != nil {
		return fmt.Errorf("session: IKE_INTERMEDIATE exchange: %w", err)
	}
	m, rspPlain, rspSK, inner, err := decodeSKPlain(s.ikeSA, rspRaw)
	if err != nil {
		return fmt.Errorf("session: IKE_INTERMEDIATE response: %w", err)
	}
	if m.Exchange != ikemsg.ExchangeIKEIntermediate {
		return fmt.Errorf("session: unexpected exchange type %d in IKE_INTERMEDIATE response", m.Exchange)
	}
	ke, err := findKE(inner, s.addKE)
	if err != nil {
		return fmt.Errorf("session: IKE_INTERMEDIATE: %w", err)
	}
	shared, err := kem.Decapsulate(ke.Data)
	if err != nil {
		return err
	}
	// IntAuth uses the SK_p* of the keys that protected this exchange.
	s.intAuthI = s.ikeSA.PRF(s.ikeSA.SKpi, concatBytes(s.intAuthI, intAuthChunk(reqRaw, reqSK, reqPlain)))
	s.intAuthR = s.ikeSA.PRF(s.ikeSA.SKpr, concatBytes(s.intAuthR, intAuthChunk(rspRaw, rspSK, rspPlain)))
	next, err := s.ikeSA.DeriveAdditional(shared, s.nonceI, s.nonceR)
	if err != nil {
		return err
	}
	s.ikeSA = next
	s.messageID++
	s.intermediateDone = true
	s.log.Debug("IKE_INTERMEDIATE complete", "kem", ikesa.KEMName(s.addKE))
	return nil
}

// intAuthChunk returns IntAuth_*A | IntAuth_*P of one IKE_INTERMEDIATE
// message (RFC 9242 §3.3.2): the octets from the IKE header through the
// Encrypted payload's generic header, with the IKE header Length set to
// len(A)+len(P) and the Encrypted payload Length to 4+len(P), followed by the
// inner payloads in plaintext (no IV, padding or ICV).
func intAuthChunk(raw []byte, skDataLen int, plain []byte) []byte {
	a := append([]byte(nil), raw[:len(raw)-skDataLen]...)
	binary.BigEndian.PutUint32(a[24:28], uint32(len(a)+len(plain)))
	binary.BigEndian.PutUint16(a[len(a)-2:], uint16(4+len(plain)))
	return append(a, plain...)
}

// intAuth is the IntAuth appended to both AUTH signed octets, or nil without
// IKE_INTERMEDIATE: IntAuth_iN | IntAuth_rN | IKE_AUTH_MID.
func (s *Session) intAuth() []byte {
	if !s.intermediateDone {
		return nil
	}
	out := concatBytes(s.intAuthI, s.intAuthR)
	return binary.BigEndian.AppendUint32(out, s.ikeAuthMID)
}

func concatBytes(a, b []byte) []byte {
	out := make([]byte, 0, len(a)+len(b))
	out = append(out, a...)
	return append(out, b...)
}

// encodeSKPlain is encodeSKWith that also returns the inner plaintext and the
// SK body length, for IntAuth.
func encodeSKPlain(ike *ikesa.IKESA, spii, spir uint64, exchangeType ikemsg.ExchangeType, flags ikemsg.Flags, msgID uint32, inner ikemsg.Payloads) (raw, plain []byte, skLen int, err error) {
	firstType, plain, err := inner.Marshal()
	if err != nil {
		return nil, nil, 0, fmt.Errorf("session: encode inner payloads: %w", err)
	}
	skData, err := ike.EncryptToSK(plain)
	if err != nil {
		return nil, nil, 0, err
	}
	m := &ikemsg.Message{
		InitiatorSPI: spii, ResponderSPI: spir, Exchange: exchangeType, Flags: flags, MessageID: msgID,
		Payloads: ikemsg.Payloads{&ikemsg.EncryptedPayload{InnerFirst: firstType, Data: skData}},
	}
	if raw, err = m.Marshal(); err != nil {
		return nil, nil, 0, fmt.Errorf("session: encode SK message: %w", err)
	}
	if err := ike.FinalizeSK(raw, len(skData)); err != nil {
		return nil, nil, 0, err
	}
	return raw, plain, len(skData), nil
}

// decodeSKPlain is decodeSKWith that also returns the decrypted plaintext and
// the SK body length, for IntAuth.
func decodeSKPlain(ike *ikesa.IKESA, raw []byte) (m *ikemsg.Message, plain []byte, skLen int, inner ikemsg.Payloads, err error) {
	if m, err = ikemsg.Parse(raw); err != nil {
		return nil, nil, 0, nil, fmt.Errorf("session: decode SK message: %w", err)
	}
	var enc *ikemsg.EncryptedPayload
	for _, p := range m.Payloads {
		if e, ok := p.(*ikemsg.EncryptedPayload); ok {
			enc = e
			break
		}
	}
	if enc == nil {
		return nil, nil, 0, nil, errors.New("session: message has no SK payload")
	}
	if !bytes.HasSuffix(raw, enc.Data) {
		return nil, nil, 0, nil, errors.New("session: SK payload is not the last payload")
	}
	if plain, _, err = ike.OpenSK(raw, enc.Data); err != nil {
		return nil, nil, 0, nil, err
	}
	if inner, err = ikemsg.ParsePayloads(enc.InnerFirst, plain); err != nil {
		return nil, nil, 0, nil, err
	}
	return m, plain, len(enc.Data), inner, nil
}

// --- IKE SA rekey: initiator ---

// startFollowup sends the IKE_FOLLOWUP_KE of an IKE rekey we initiated, once
// the CREATE_CHILD_SA response selected an additional key exchange.
func (s *Session) startFollowup(ctx context.Context, inner ikemsg.Payloads, p *pendingExchange, suite ikeSuite, newSPIr uint64, nr, shared0 []byte, method uint16) error {
	link := findNotify(inner, ikemsg.NotifyAdditionalKeyExchange)
	if link == nil {
		return errors.New("session: IKE rekey response selected an additional key exchange without N(ADDITIONAL_KEY_EXCHANGE)")
	}
	kem, err := ikesa.NewKEM(method)
	if err != nil {
		return err
	}
	req := ikemsg.Payloads{
		&ikemsg.KEPayload{Group: method, Data: kem.Public},
		&ikemsg.NotifyPayload{Type: ikemsg.NotifyAdditionalKeyExchange, Data: append([]byte(nil), link.Data...)},
	}
	msgID := s.messageID
	raw, err := s.encodeSK(ikemsg.ExchangeIKEFollowupKE, ikeRoleBit(s.ikeSA.Role), msgID, req)
	if err != nil {
		return err
	}
	s.messageID++
	ctxIKE := *p.ike
	ctxIKE.suite, ctxIKE.newSPIr, ctxIKE.nr, ctxIKE.shared0, ctxIKE.kem = suite, newSPIr, nr, shared0, kem
	s.pending = &pendingExchange{
		kind: exIKEFollowup, msgID: msgID, raw: raw, attempts: 1,
		nextRetransmit: time.Now().Add(s.retransmitBase()),
		ike:            &ctxIKE,
	}
	s.log.Debug("IKE rekey: sending IKE_FOLLOWUP_KE", "kem", ikesa.KEMName(method))
	return s.sendDatagram(ctx, raw)
}

// completeFollowup finishes an IKE rekey we initiated with the response to
// our IKE_FOLLOWUP_KE.
func (s *Session) completeFollowup(ctx context.Context, msgID uint32, inner ikemsg.Payloads, viaOld bool) {
	p := s.pending
	if viaOld || p == nil || p.msgID != msgID || p.kind != exIKEFollowup {
		return
	}
	s.pending = nil
	err := func() error {
		ke, err := findKE(inner, p.ike.kem.Method)
		if err != nil {
			return err
		}
		if findNotify(inner, ikemsg.NotifyAdditionalKeyExchange) != nil {
			return errors.New("session: peer asks for a second additional key exchange (only one is supported)")
		}
		ss, err := p.ike.kem.Decapsulate(ke.Data)
		if err != nil {
			return err
		}
		newIKE, err := ikesa.DeriveRekeyIKE(p.ike.suite.id, s.ikeSA.SKd, ikesa.Initiator, p.ike.newSPIi, p.ike.newSPIr, p.ike.ni, p.ike.nr, p.ike.shared0, ss)
		if err != nil {
			return err
		}
		if err := s.sendIKEDeleteUnderCurrent(ctx); err != nil {
			s.log.Debug("IKE rekey: old-SA DELETE failed", "err", err)
		}
		s.swapIKE(newIKE, p.ike.newSPIi, p.ike.newSPIr)
		s.log.Info("IKE SA rekeyed (initiator)", "suite", p.ike.suite.name(), "kem", ikesa.KEMName(p.ike.kem.Method))
		return nil
	}()
	if err != nil {
		s.log.Warn("driver: IKE rekey follow-up failed", "err", err)
	}
}

// --- IKE SA rekey: responder ---

// followupState is a server-initiated IKE rekey waiting for its
// IKE_FOLLOWUP_KE.
type followupState struct {
	link      []byte
	method    uint16
	suite     ikeSuite
	spii      uint64 // server's new SPI
	spir      uint64 // our new SPI
	ni, nr    []byte
	shared0   []byte
	group     uint16
	expiresAt time.Time
}

// handleFollowupRequest answers a server IKE_FOLLOWUP_KE: encapsulate, derive
// the new IKE SA from SK_d, SK(0) and SK(1), answer and cut over.
func (s *Session) handleFollowupRequest(ctx context.Context, hdr *ikemsg.Message, inner ikemsg.Payloads, dec *ikeCtx, viaOld bool) error {
	st := s.followup
	link := findNotify(inner, ikemsg.NotifyAdditionalKeyExchange)
	if viaOld || st == nil || time.Now().After(st.expiresAt) || link == nil || !bytes.Equal(link.Data, st.link) {
		s.followup = nil
		s.sendExchangeNotify(ctx, dec, ikemsg.ExchangeIKEFollowupKE, hdr.MessageID, viaOld, ikemsg.NotifyStateNotFound, "STATE_NOT_FOUND")
		return errors.New("session: IKE_FOLLOWUP_KE without matching rekey state")
	}
	s.followup = nil
	ke, err := findKE(inner, st.method)
	if err != nil {
		s.sendExchangeNotify(ctx, dec, ikemsg.ExchangeIKEFollowupKE, hdr.MessageID, viaOld, ikemsg.NotifyInvalidSyntax, "INVALID_SYNTAX")
		return err
	}
	ss, ct, err := ikesa.Encapsulate(st.method, ke.Data)
	if err != nil {
		s.sendExchangeNotify(ctx, dec, ikemsg.ExchangeIKEFollowupKE, hdr.MessageID, viaOld, ikemsg.NotifyInvalidSyntax, "INVALID_SYNTAX")
		return err
	}
	newIKE, err := ikesa.DeriveRekeyIKE(st.suite.id, dec.sa.SKd, ikesa.Responder, st.spii, st.spir, st.ni, st.nr, st.shared0, ss)
	if err != nil {
		s.sendTemporaryFailure(ctx, dec, hdr.MessageID, viaOld)
		return err
	}
	resp := ikemsg.Payloads{&ikemsg.KEPayload{Group: st.method, Data: ct}}
	raw, err := encodeSKWith(dec.sa, dec.spii, dec.spir,
		ikemsg.ExchangeIKEFollowupKE, ikeRoleBit(dec.sa.Role)|ikemsg.FlagResponse, hdr.MessageID, resp)
	if err != nil {
		return err
	}
	s.recordPeerResponse(viaOld, hdr.MessageID, raw)
	s.swapIKE(newIKE, st.spii, st.spir)
	s.ikeDHGroup = st.group
	s.log.Info("IKE SA rekeyed (responder)", "suite", st.suite.name(), "group", st.group, "kem", ikesa.KEMName(st.method))
	return s.sendDatagram(ctx, raw)
}

// sendExchangeNotify answers a server request of any exchange type with one
// notify and caches it for retransmits.
func (s *Session) sendExchangeNotify(ctx context.Context, dec *ikeCtx, exchange ikemsg.ExchangeType, msgID uint32, viaOld bool, t ikemsg.NotifyType, what string) {
	resp := ikemsg.Payloads{&ikemsg.NotifyPayload{Type: t}}
	raw, err := encodeSKWith(dec.sa, dec.spii, dec.spir, exchange, ikeRoleBit(dec.sa.Role)|ikemsg.FlagResponse, msgID, resp)
	if err != nil {
		s.log.Debug("encode "+what+" failed", "err", err)
		return
	}
	s.recordPeerResponse(viaOld, msgID, raw)
	if err := s.sendDatagram(ctx, raw); err != nil {
		s.log.Debug("send "+what+" failed", "err", err)
	}
}

// AdditionalKE returns the additional key exchange method negotiated for the
// IKE SA (0: classic only). It is fixed after the handshake.
func (s *Session) AdditionalKE() uint16 { return s.addKE }

// DHGroup returns the DH group negotiated at IKE_SA_INIT.
func (s *Session) DHGroup() uint16 { return s.initDHGroup }

// answerIKERekeyWithFollowup answers a server IKE rekey that selected an
// additional key exchange: SA (with ADDKE1), Nr, KEr and
// N(ADDITIONAL_KEY_EXCHANGE); the cutover follows the IKE_FOLLOWUP_KE.
func (s *Session) answerIKERekeyWithFollowup(ctx context.Context, hdr *ikemsg.Message, dec *ikeCtx, prop ikemsg.Proposal, suite ikeSuite, dh *ikesa.DH, method uint16, spii, spir uint64, ni, nr, shared0 []byte) error {
	const viaOld = false
	link, err := randBytes(8)
	if err != nil {
		s.sendTemporaryFailure(ctx, dec, hdr.MessageID, viaOld)
		return err
	}
	var spi [8]byte
	binary.BigEndian.PutUint64(spi[:], spir)
	sel := buildProposalForSuite(prop.Number, suite, spi[:], dh.Group)
	sel.Transforms = append(sel.Transforms, ikemsg.Transform{Type: ikemsg.TransformADDKE1, ID: method})
	resp := ikemsg.Payloads{
		&ikemsg.SAPayload{Proposals: []ikemsg.Proposal{sel}},
		&ikemsg.NoncePayload{Data: nr},
		&ikemsg.KEPayload{Group: dh.Group, Data: dh.Public},
		&ikemsg.NotifyPayload{Type: ikemsg.NotifyAdditionalKeyExchange, Data: link},
	}
	raw, err := encodeSKWith(dec.sa, dec.spii, dec.spir,
		ikemsg.ExchangeCreateChildSA, ikeRoleBit(dec.sa.Role)|ikemsg.FlagResponse, hdr.MessageID, resp)
	if err != nil {
		s.sendTemporaryFailure(ctx, dec, hdr.MessageID, viaOld)
		return err
	}
	s.followup = &followupState{
		link: link, method: method, suite: suite, spii: spii, spir: spir,
		ni: ni, nr: nr, shared0: shared0, group: dh.Group,
		expiresAt: time.Now().Add(followupTimeout),
	}
	s.recordPeerResponse(viaOld, hdr.MessageID, raw)
	s.log.Debug("server IKE rekey: waiting for IKE_FOLLOWUP_KE", "kem", ikesa.KEMName(method))
	return s.sendDatagram(ctx, raw)
}
