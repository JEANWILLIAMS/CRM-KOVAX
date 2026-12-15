import assert from "node:assert/strict";
import { test } from "node:test";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const source = readFileSync(fileURLToPath(new URL("../src/lib/mfa.ts", import.meta.url)), "utf8");
const compiled = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext } }).outputText;
const { createRecoveryCodes, createTotpSecret, decryptSecret, encryptSecret, recoveryHash, verifyTotp } = await import(`data:text/javascript;base64,${Buffer.from(compiled).toString("base64")}`);

test("TOTP coincide con el vector RFC 6238 de SHA-1 y no reutiliza el intervalo", () => {
  const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
  assert.equal(verifyTotp(secret, "287082", null, 59_000), 1);
  assert.equal(verifyTotp(secret, "287082", 1, 59_000), null);
  assert.equal(verifyTotp(secret, "287082", null, 5_000), null);
});

test("el secreto TOTP se cifra y los códigos de recuperación son únicos", () => {
  process.env.AUTH_SECRET = "secret-for-this-unit-test-only";
  const secret = createTotpSecret();
  assert.match(secret, /^[A-Z2-7]{32}$/);
  const encrypted = encryptSecret(secret);
  assert.ok(!encrypted.includes(secret));
  assert.equal(decryptSecret(encrypted), secret);
  assert.throws(() => decryptSecret(encrypted.slice(0, -1) + "A"));
  const codes = createRecoveryCodes();
  assert.equal(new Set(codes).size, 8);
  assert.equal(new Set(codes.map((code) => recoveryHash(code))).size, 8);
  assert.equal(recoveryHash("invalid"), null);
});
