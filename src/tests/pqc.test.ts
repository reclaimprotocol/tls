import { x25519 } from '@noble/curves/ed25519.js'
import { ml_kem768 as mlKem768 } from '@noble/post-quantum/ml-kem.js'
import assert from 'node:assert'
import { describe, it } from 'node:test'
import { crypto } from '../crypto/index.ts'
import { concatenateUint8Arrays, processServerKeyShare, SUPPORTED_NAMED_CURVES } from '../utils/index.ts'

const ALG = 'X25519MLKEM768'

describe('X25519MLKEM768 Tests', () => {
	it('should prefer X25519, then hybrid PQ, then the NIST curves', () => {
		assert.deepStrictEqual(
			SUPPORTED_NAMED_CURVES,
			['X25519', 'X25519MLKEM768', 'SECP256R1', 'SECP384R1']
		)
	})

	it('should compute the same shared secret as the server', async() => {
		const { pubKey, privKey } = await crypto.generateKeyPair(ALG)
		const clientShare = await crypto.exportKey(pubKey)
		assert.equal(clientShare.length, 1216)

		// server side, computed independently.
		// ML-KEM comes first in the shares & the shared secret
		const { cipherText, sharedSecret: mlkemSecret } = mlKem768
			.encapsulate(clientShare.slice(0, 1184))
		const serverX25519PrivKey = x25519.utils.randomSecretKey()
		const x25519Secret = x25519
			.getSharedSecret(serverX25519PrivKey, clientShare.slice(1184))
		const serverShare = concatenateUint8Arrays([
			cipherText,
			x25519.getPublicKey(serverX25519PrivKey)
		])
		assert.equal(serverShare.length, 1120)

		const clientSecret = await crypto.calculateSharedSecret(
			ALG,
			privKey,
			await crypto.importKey(ALG, serverShare, 'public')
		)
		assert.equal(
			toHex(clientSecret),
			toHex(concatenateUint8Arrays([mlkemSecret, x25519Secret]))
		)
	})

	it('should reject a server key share of the wrong length', async() => {
		const { privKey } = await crypto.generateKeyPair(ALG)
		await assert.rejects(
			async() => crypto.calculateSharedSecret(
				ALG,
				privKey,
				await crypto.importKey(ALG, new Uint8Array(1119), 'public')
			),
			/server key share length/
		)
	})

	it('should reject the hybrid group in a TLS 1.2 ServerKeyExchange', async() => {
		// named_group (3) || 0x11EC || 1 byte length || public key
		const msg = concatenateUint8Arrays([
			new Uint8Array([0x03, 0x11, 0xec, 32]),
			new Uint8Array(32)
		])
		await assert.rejects(
			() => processServerKeyShare(msg),
			/not allowed in TLS 1.2/
		)
	})
})

function toHex(arr: Uint8Array) {
	return Buffer.from(arr).toString('hex')
}
