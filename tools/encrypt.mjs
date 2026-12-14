// Encrypt a briefing audio file for the player.
// Usage: node tools/encrypt.mjs <input.m4a> <output.enc> <password-file>
// The password file holds the password on its first line; keep it out of git (_private/).
// Format of the output: "BRF1" | salt (16) | iv (12) | AES-256-GCM ciphertext with tag.
// The key comes from PBKDF2-SHA-256 with ITER iterations; index.html must use the same numbers.
import { readFileSync, writeFileSync } from "node:fs";
import { webcrypto as crypto } from "node:crypto";

const ITER = 310000;
const [inp, out, pwFile] = process.argv.slice(2);
if (!inp || !out || !pwFile) {
  console.error("Usage: node tools/encrypt.mjs <input.m4a> <output.enc> <password-file>");
  process.exit(1);
}
const password = readFileSync(pwFile, "utf8").split("\n")[0].trim();
if (password.length < 8) { console.error("Password must be at least 8 characters."); process.exit(1); }

const salt = crypto.getRandomValues(new Uint8Array(16));
const iv = crypto.getRandomValues(new Uint8Array(12));
const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveKey"]);
const key = await crypto.subtle.deriveKey(
  { name: "PBKDF2", salt, iterations: ITER, hash: "SHA-256" },
  base, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
const plain = readFileSync(inp);
const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plain));
writeFileSync(out, Buffer.concat([Buffer.from("BRF1"), salt, iv, ct]));
console.log(`Encrypted ${plain.length} bytes -> ${out} (${ct.length + 32} bytes)`);
