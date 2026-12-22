// Signs an Apple Music developer token and prints the hosted JSON to stdout.
// No dependencies. Reads the key from the environment and never prints it.
//
//   MUSICKIT_PRIVATE_KEY  contents of the AuthKey_XXXXXXXXXX.p8 file
//   MUSICKIT_KEY_ID       10-character key ID
//   APPLE_TEAM_ID         10-character team ID
import { createPrivateKey, sign } from "node:crypto";

const { MUSICKIT_PRIVATE_KEY: pem, MUSICKIT_KEY_ID: kid, APPLE_TEAM_ID: iss } = process.env;
if (!pem) throw new Error("MUSICKIT_PRIVATE_KEY is not set");
if (!/^[A-Z0-9]{10}$/.test(kid ?? "")) throw new Error("MUSICKIT_KEY_ID must be 10 characters");
if (!/^[A-Z0-9]{10}$/.test(iss ?? "")) throw new Error("APPLE_TEAM_ID must be 10 characters");

// Apple allows at most 15777000 seconds. 150 days leaves room for several
// missed monthly renewals before anyone's token lapses.
const iat = Math.floor(Date.now() / 1000);
const exp = iat + 150 * 86400;

const part = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
const body = `${part({ alg: "ES256", kid })}.${part({ iss, iat, exp })}`;
const signature = sign("sha256", Buffer.from(body), {
  key: createPrivateKey(pem),
  dsaEncoding: "ieee-p1363",
}).toString("base64url");

process.stdout.write(JSON.stringify({ token: `${body}.${signature}`, expiresAt: exp }) + "\n");
