// Self-signed cert generator for the test-target HTTPS listener.
//
// We don't ship a static cert because (a) it would expire and (b) any cert
// committed to a public repo is by definition compromised. Instead we mint
// a fresh one on each `pnpm start` using `node-forge` (pure JS, no native
// build step) and cache it under `.cache/tls.{cert,key}.pem` so subsequent
// runs in the same checkout don't keep churning new certs (which would
// invalidate the user's "always trust" decision in their browser).
//
// First run prints the SHA-256 fingerprint. The user trusts it once; the
// proxy MITMs everything end-users see anyway, so the self-signed cert is
// only relevant when curl/h2load talk to the test target *without* going
// through the proxy.

import fs from "node:fs/promises";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import forge from "node-forge";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CACHE_DIR = path.join(__dirname, ".cache");
const CERT_PATH = path.join(CACHE_DIR, "tls.cert.pem");
const KEY_PATH = path.join(CACHE_DIR, "tls.key.pem");

export async function generateSelfSigned() {
  await fs.mkdir(CACHE_DIR, { recursive: true });
  try {
    const cert = await fs.readFile(CERT_PATH, "utf8");
    const key = await fs.readFile(KEY_PATH, "utf8");
    return { cert, key, fingerprint: fingerprintOf(cert) };
  } catch {
    // fall through and mint a fresh one
  }

  const keys = forge.pki.rsa.generateKeyPair(2048);
  const cert = forge.pki.createCertificate();
  cert.publicKey = keys.publicKey;
  cert.serialNumber = "01";
  cert.validity.notBefore = new Date();
  cert.validity.notAfter = new Date(Date.now() + 365 * 24 * 60 * 60 * 1000);
  const attrs = [
    { name: "commonName", value: "artemis-test-target" },
    { name: "countryName", value: "US" },
    { shortName: "ST", value: "test" },
    { name: "localityName", value: "test" },
    { name: "organizationName", value: "artemis" },
    { shortName: "OU", value: "test-target" },
  ];
  cert.setSubject(attrs);
  cert.setIssuer(attrs);
  cert.setExtensions([
    { name: "basicConstraints", cA: false },
    {
      name: "keyUsage",
      digitalSignature: true,
      keyEncipherment: true,
    },
    { name: "extKeyUsage", serverAuth: true, clientAuth: true },
    {
      name: "subjectAltName",
      altNames: [
        { type: 2, value: "localhost" },
        { type: 7, ip: "127.0.0.1" },
        { type: 7, ip: "::1" },
      ],
    },
  ]);
  cert.sign(keys.privateKey, forge.md.sha256.create());
  const certPem = forge.pki.certificateToPem(cert);
  const keyPem = forge.pki.privateKeyToPem(keys.privateKey);
  await fs.writeFile(CERT_PATH, certPem);
  await fs.writeFile(KEY_PATH, keyPem);
  const fp = fingerprintOf(certPem);
  console.log(`new self-signed cert minted; fingerprint sha256:${fp}`);
  return { cert: certPem, key: keyPem, fingerprint: fp };
}

function fingerprintOf(pem) {
  const der = pemToDer(pem);
  return crypto
    .createHash("sha256")
    .update(der)
    .digest("hex")
    .match(/.{2}/g)
    .join(":");
}

function pemToDer(pem) {
  const body = pem
    .replace(/-----BEGIN [^-]+-----/g, "")
    .replace(/-----END [^-]+-----/g, "")
    .replace(/\s+/g, "");
  return Buffer.from(body, "base64");
}
