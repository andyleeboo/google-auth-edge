import {
  clearDefaultCaches,
  getAccessToken,
  verifyFirebaseIdToken,
  verifyFirebaseSessionCookie,
} from "../dist/index.js";

function bytesToBase64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function b64url(input) {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  return bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function derLen(len) {
  if (len < 0x80) return new Uint8Array([len]);
  const out = [];
  let n = len;
  while (n > 0) {
    out.unshift(n & 0xff);
    n >>= 8;
  }
  return new Uint8Array([0x80 | out.length, ...out]);
}

function derTlv(tag, content) {
  const l = derLen(content.length);
  const out = new Uint8Array(1 + l.length + content.length);
  out[0] = tag;
  out.set(l, 1);
  out.set(content, 1 + l.length);
  return out;
}

function derConcat(...parts) {
  const total = parts.reduce((sum, p) => sum + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function wrapPem(b64, label) {
  return `-----BEGIN ${label}-----\n${b64.match(/.{1,64}/g).join("\n")}\n-----END ${label}-----`;
}

async function wrapX509(publicKey) {
  const spki = new Uint8Array(await crypto.subtle.exportKey("spki", publicKey));
  const version = derTlv(0xa0, derTlv(0x02, new Uint8Array([0x02])));
  const serial = derTlv(0x02, new Uint8Array([0x01]));
  const sigAlg = derTlv(
    0x30,
    derConcat(
      derTlv(0x06, new Uint8Array([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b])),
      derTlv(0x05, new Uint8Array([])),
    ),
  );
  const name = derTlv(
    0x30,
    derTlv(
      0x31,
      derTlv(0x30, derConcat(derTlv(0x06, new Uint8Array([0x55, 0x04, 0x03])), derTlv(0x0c, new TextEncoder().encode("smoke")))),
    ),
  );
  const validity = derTlv(
    0x30,
    derConcat(derTlv(0x17, new TextEncoder().encode("260101000000Z")), derTlv(0x17, new TextEncoder().encode("300101000000Z"))),
  );
  const tbs = derTlv(0x30, derConcat(version, serial, sigAlg, name, validity, name, spki));
  const certDer = derTlv(0x30, derConcat(tbs, sigAlg, derTlv(0x03, new Uint8Array([0x00, 0x01, 0x02]))));
  return wrapPem(bytesToBase64(certDer), "CERTIFICATE");
}

async function signJwt(header, payload, privateKey) {
  const input = `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(payload))}`;
  const sig = new Uint8Array(
    await crypto.subtle.sign({ name: "RSASSA-PKCS1-v1_5" }, privateKey, new TextEncoder().encode(input)),
  );
  return `${input}.${b64url(sig)}`;
}

clearDefaultCaches();
const pair = await crypto.subtle.generateKey(
  { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
  true,
  ["sign", "verify"],
);
const pkcs8Pem = wrapPem(bytesToBase64(new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey))), "PRIVATE KEY");
const jwk = { ...(await crypto.subtle.exportKey("jwk", pair.publicKey)), kid: "smoke-kid", alg: "RS256", use: "sig" };
const certPem = await wrapX509(pair.publicKey);
const now = Math.floor(Date.now() / 1000);

const tokenRes = await getAccessToken({
  credentials: { client_email: "svc@test.iam.gserviceaccount.com", private_key: pkcs8Pem },
  scope: "https://www.googleapis.com/auth/firebase.messaging",
  fetch: async () =>
    new Response(JSON.stringify({ access_token: "deno-ok", expires_in: 3600, token_type: "Bearer" }), {
      headers: { "content-type": "application/json" },
    }),
});
if (tokenRes.accessToken !== "deno-ok") throw new Error("Deno getAccessToken failed");

const idToken = await signJwt(
  { alg: "RS256", kid: "smoke-kid" },
  { iss: "https://securetoken.google.com/demo", aud: "demo", sub: "u-id", auth_time: now - 5, iat: now - 5, exp: now + 60 },
  pair.privateKey,
);
const idPayload = await verifyFirebaseIdToken(idToken, {
  projectId: ["other", "demo"],
  nowSeconds: now,
  fetch: async () =>
    new Response(JSON.stringify({ keys: [jwk] }), { headers: { "content-type": "application/json" } }),
});
if (idPayload.uid !== "u-id") throw new Error("Deno verifyFirebaseIdToken failed");

const sessionCookie = await signJwt(
  { alg: "RS256", kid: "smoke-kid" },
  { iss: "https://session.firebase.google.com/demo", aud: "demo", sub: "u-sc", auth_time: now - 5, iat: now - 5, exp: now + 60 },
  pair.privateKey,
);
const scPayload = await verifyFirebaseSessionCookie(sessionCookie, {
  projectId: "demo",
  nowSeconds: now,
  fetch: async () =>
    new Response(JSON.stringify({ "smoke-kid": certPem }), { headers: { "content-type": "application/json" } }),
});
if (scPayload.uid !== "u-sc") throw new Error("Deno verifyFirebaseSessionCookie failed");

console.log("deno_smoke_ok");
