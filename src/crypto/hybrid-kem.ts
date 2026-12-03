import { x25519 } from '@noble/curves/ed25519.js'
import { ml_kem768 as mlKem768 } from '@noble/post-quantum/ml-kem.js'
import { concatenateUint8Arrays } from '../utils/generics.ts'

/**
 * X25519MLKEM768 hybrid key exchange (TLS 1.3 only, NamedGroup 0x11EC),
 * as specified in draft-ietf-tls-ecdhe-mlkem.
 *
 * Unlike the other hybrid groups, X25519MLKEM768 puts the ML-KEM part
 * FIRST in all three values:
 * - client key share: ML-KEM-768 encapsulation key (1184) || X25519 public key (32)
 * - server key share: ML-KEM-768 ciphertext (1088) || X25519 public key (32)
 * - shared secret:    ML-KEM-768 shared secret (32) || X25519 shared secret (32)
 *
 * The 64-byte shared secret is used as-is as the (EC)DHE input
 * to the TLS 1.3 key schedule.
 */

const MLKEM768_ENCAPSULATION_KEY_LENGTH = 1184
const MLKEM768_DECAPSULATION_KEY_LENGTH = 2400
const MLKEM768_CIPHERTEXT_LENGTH = 1088
const X25519_KEY_LENGTH = 32

export const X25519MLKEM768_CLIENT_SHARE_LENGTH
	= MLKEM768_ENCAPSULATION_KEY_LENGTH + X25519_KEY_LENGTH
export const X25519MLKEM768_SERVER_SHARE_LENGTH
	= MLKEM768_CIPHERTEXT_LENGTH + X25519_KEY_LENGTH
const X25519MLKEM768_PRIVATE_KEY_LENGTH
	= MLKEM768_DECAPSULATION_KEY_LENGTH + X25519_KEY_LENGTH

export type X25519MLKEM768KeyPair = {
	/** client key share sent in the ClientHello */
	pubKey: Uint8Array
	/** ML-KEM-768 decapsulation key || X25519 private key */
	privKey: Uint8Array
}

export function generateX25519MLKEM768KeyPair(): X25519MLKEM768KeyPair {
	const mlkem = mlKem768.keygen()
	const x25519PrivKey = x25519.utils.randomSecretKey()
	const x25519PubKey = x25519.getPublicKey(x25519PrivKey)
	return {
		pubKey: concatenateUint8Arrays([mlkem.publicKey, x25519PubKey]),
		privKey: concatenateUint8Arrays([mlkem.secretKey, x25519PrivKey]),
	}
}

/**
 * Compute the client side X25519MLKEM768 shared secret
 * from the client's private key & the server's key share.
 */
export function calculateX25519MLKEM768SharedSecret(
	privKey: Uint8Array,
	serverShare: Uint8Array
) {
	assertLength(privKey, X25519MLKEM768_PRIVATE_KEY_LENGTH, 'private key')
	assertLength(serverShare, X25519MLKEM768_SERVER_SHARE_LENGTH, 'server key share')

	const mlkemSharedSecret = mlKem768.decapsulate(
		serverShare.subarray(0, MLKEM768_CIPHERTEXT_LENGTH),
		privKey.subarray(0, MLKEM768_DECAPSULATION_KEY_LENGTH),
	)
	const x25519SharedSecret = x25519.getSharedSecret(
		privKey.subarray(MLKEM768_DECAPSULATION_KEY_LENGTH),
		serverShare.subarray(MLKEM768_CIPHERTEXT_LENGTH),
	)

	return concatenateUint8Arrays([mlkemSharedSecret, x25519SharedSecret])
}

function assertLength(data: Uint8Array, expected: number, name: string) {
	if(data.length !== expected) {
		throw new Error(
			`invalid X25519MLKEM768 ${name} length: expected ${expected}, got ${data.length}`
		)
	}
}
