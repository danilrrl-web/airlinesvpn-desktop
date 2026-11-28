'use strict';

const crypto = require('crypto');

// Embedded AirlinesVPN Ed25519 public keys (RFC 8032, 32 bytes raw hex).
// 1. Subscription key — verifies official AirlinesVPN subscription responses.
// 2. Release Update key — verifies official signed AirlinesVPN Desktop release manifests..
const AIRLINES_ED25519_PUB_HEX = 'a71671d36ebfba2b16fc73627f1934d77b2d594c2ddb635a3afa5c216c7d6071';
const AIRLINES_RELEASE_ED25519_PUB_HEX = '6a66b14c4be858f94247117ca25ec6c6e35b276fc53edfa8894c53fda05cf5aa';
const RELEASE_DOMAIN_PREFIX = Buffer.from('airlinesvpn-desktop-release-v1\n', 'utf8');
const SPKI_ED25519_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

let cachedSubPubKeyObj = null;
let cachedRelPubKeyObj = null;

function buildEd25519PubKey(hex) {
  const rawPub = Buffer.from(hex, 'hex');
  return crypto.createPublicKey({
    key: Buffer.concat([SPKI_ED25519_PREFIX, rawPub]),
    format: 'der',
    type: 'spki',
  });
}

function getPublicKeyObj() {
  if (!cachedSubPubKeyObj) cachedSubPubKeyObj = buildEd25519PubKey(AIRLINES_ED25519_PUB_HEX);
  return cachedSubPubKeyObj;
}

function getReleasePublicKeyObj() {
  if (!cachedRelPubKeyObj) cachedRelPubKeyObj = buildEd25519PubKey(AIRLINES_RELEASE_ED25519_PUB_HEX);
  return cachedRelPubKeyObj;
}

function verifyWithKey(keyObj, dataBuf, headerVal) {
  const raw = String(headerVal || '').trim();
  if (!raw) return { present: false, valid: false };
  if (!raw.toLowerCase().startsWith('ed25519:')) return { present: true, valid: false };
  try {
    const sigBuf = Buffer.from(raw.slice(8).trim(), 'base64');
    if (sigBuf.length !== 64) return { present: true, valid: false };
    const ok = crypto.verify(null, dataBuf, keyObj, sigBuf);
    return { present: true, valid: Boolean(ok) };
  } catch (_) {
    return { present: true, valid: false };
  }
}

/**
 * Verifies X-Airlines-Signature header ("ed25519:<base64>") against raw subscription bytes.
 */
function verifySubscriptionSignature(rawBodyBuf, headerVal) {
  const buf = Buffer.isBuffer(rawBodyBuf) ? rawBodyBuf : Buffer.from(String(rawBodyBuf || ''), 'utf8');
  return verifyWithKey(getPublicKeyObj(), buf, headerVal);
}

/**
 * Verifies signed desktop release manifest using the SEPARATE Release Ed25519 key + domain prefix.
 */
function verifyReleaseSignature(payloadBuf, headerVal) {
  const buf = Buffer.isBuffer(payloadBuf) ? payloadBuf : Buffer.from(String(payloadBuf || ''), 'utf8');
  return verifyWithKey(getReleasePublicKeyObj(), Buffer.concat([RELEASE_DOMAIN_PREFIX, buf]), headerVal);
}

function hmacSeal(keyHex, payloadStr) {
  return crypto.createHmac('sha256', Buffer.from(String(keyHex), 'hex'))
    .update(String(payloadStr || ''), 'utf8')
    .digest('hex');
}

function verifyHmacSeal(keyHex, payloadStr, expectedHex) {
  try {
    const actual = Buffer.from(hmacSeal(keyHex, payloadStr), 'hex');
    const exp = Buffer.from(String(expectedHex || ''), 'hex');
    if (actual.length !== exp.length || actual.length === 0) return false;
    return crypto.timingSafeEqual(actual, exp);
  } catch (_) {
    return false;
  }
}

/**
 * Redacts subscription tokens, UUIDs, Hysteria passwords, and local usernames before UI/support logs.
 */
function redactLogLine(line) {
  return String(line || '')
    .replace(/(\/sub\/)[A-Za-z0-9_=-]{6,}/gi, '$1[REDACTED]')
    .replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, '[UUID]')
    .replace(/(auth|password|token|shortId)["'\s:=]+[^\s"',;}\]]+/gi, '$1=[REDACTED]')
    .replace(/([A-Za-z]:\\Users\\)[^\\/\s]+/g, '$1[USER]')
    .replace(/(\/Users\/)[^/\s]+/g, '$1[USER]');
}

module.exports = {
  AIRLINES_ED25519_PUB_HEX,
  AIRLINES_RELEASE_ED25519_PUB_HEX,
  verifySubscriptionSignature,
  verifyReleaseSignature,
  hmacSeal,
  verifyHmacSeal,
  redactLogLine,
};
