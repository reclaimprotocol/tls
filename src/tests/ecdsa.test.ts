import { p256 } from '@noble/curves/nist.js'
import assert from 'node:assert'
import { describe, it } from 'node:test'
import { crypto } from '../crypto/index.ts'
import { concatenateUint8Arrays } from '../utils/index.ts'

// SubjectPublicKeyInfo DER prefix for an uncompressed P-256 public key
const P256_SPKI_PREFIX = Buffer.from(
	'3059301306072a8648ce3d020106082a8648ce3d030107034200',
	'hex'
)

describe('ECDSA Signature Tests', () => {
	// TLS & X.509 don't require low-S ECDSA signatures,
	// so high-S signatures from servers must still verify
	it('should verify a high-S ECDSA signature', async() => {
		const secretKey = p256.utils.randomSecretKey()
		const data = new TextEncoder().encode('tls signed data')
		const lowS = p256.Signature
			.fromBytes(p256.sign(data, secretKey, { prehash: true }), 'compact')
		const highS = new p256.Signature(lowS.r, p256.Point.CURVE().n - lowS.s)
		assert.ok(highS.hasHighS())

		const publicKey = await crypto.importKey(
			'ECDSA-SECP256R1-SHA256',
			concatenateUint8Arrays([
				P256_SPKI_PREFIX,
				p256.getPublicKey(secretKey, false)
			]),
			'public'
		)
		const verified = await crypto.verify(
			'ECDSA-SECP256R1-SHA256',
			{ data, signature: highS.toBytes('der'), publicKey }
		)
		assert.ok(verified)
	})
})
