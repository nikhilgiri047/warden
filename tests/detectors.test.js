import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DETECTORS, shannon } from '../src/scanner/detectors.js';
import { scanText } from '../src/scanner/engine.js';

test('detector registry non-empty and unique ids', () => {
  assert.ok(DETECTORS.length >= 25);
  const ids = DETECTORS.map((d) => d.id);
  assert.equal(new Set(ids).size, ids.length);
});

test('detects AWS access key', () => {
  const r = scanText('const k = "AKIAIOSFODNN7EXAMPLE";', { file: 'a.js' });
  assert.ok(r.findings.some((f) => f.detectorId === 'aws-access-key'));
});

test('detects GitHub PAT', () => {
  const tok = 'ghp_' + 'a'.repeat(36);
  const r = scanText(`token = "${tok}"`, { file: 'a.js' });
  assert.ok(r.findings.some((f) => f.detectorId === 'github-pat'));
});

test('detects private key block', () => {
  const pem = '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----';
  const r = scanText(pem, { file: 'k.pem' });
  assert.ok(r.findings.some((f) => f.detectorId === 'private-key'));
});

test('detects DB connection URI with password', () => {
  const r = scanText('postgres://user:s3cr3tpass@db.example.com:5432/app', { file: 'c.js' });
  assert.ok(r.findings.some((f) => f.detectorId === 'db-connection-uri'));
});

test('detects JWT', () => {
  const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U';
  const r = scanText(`const t = "${jwt}";`, { file: 'a.js' });
  assert.ok(r.findings.some((f) => f.detectorId === 'jwt'));
});

test('placeholder values lower confidence', () => {
  const r = scanText('const k = "AKIAIOSFODNN7EXAMPLE"; // example', { file: 'example.js' });
  const f = r.findings.find((x) => x.detectorId === 'aws-access-key');
  assert.ok(f);
  assert.ok(f.confidence < 80, 'placeholder/example should reduce confidence');
  assert.equal(f.placeholder, true);
});

test('shannon entropy sane', () => {
  assert.ok(shannon('aaaa') < 1);
  assert.ok(shannon('abcd1234!@#$') > 3);
});

test('test path reduces confidence', () => {
  const tok = 'ghp_' + 'a'.repeat(36);
  const r = scanText(`token = "${tok}"`, { file: 'tests/foo.test.js' });
  const f = r.findings.find((x) => x.detectorId === 'github-pat');
  assert.ok(f);
  assert.ok(f.reasons.some((r) => r.includes('test/fixture')));
});
