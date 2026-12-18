import test from 'node:test';
import assert from 'node:assert/strict';
import { parseSpf, parseDmarc, joinTxt, assessPosture, hasRecord } from '../src/posture.js';

test('missing, duplicate and malformed SPF records are distinguishable', () => {
  assert.equal(parseSpf([]).verdict, 'missing');
  assert.equal(parseSpf(['v=spf1 -all', 'v=spf1 ~all']).verdict, 'invalid');
  assert.equal(parseSpf(['v=spf1 include:_spf.example.com -all']).qualifier, '-');
});

test('the SPF all qualifier drives the verdict', () => {
  assert.equal(parseSpf(['v=spf1 include:x -all']).verdict, 'ok');
  assert.equal(parseSpf(['v=spf1 include:x ~all']).verdict, 'warn');
  assert.equal(parseSpf(['v=spf1 include:x ?all']).verdict, 'warn');
  assert.equal(parseSpf(['v=spf1 include:x +all']).verdict, 'bad');
  assert.equal(parseSpf(['v=spf1 include:x']).verdict, 'warn');
});

test('too many DNS-lookup mechanisms is a failure, not a warning', () => {
  const spf = 'v=spf1 ' + Array.from({ length: 11 }, (_, i) => `include:i${i}.example.com`).join(' ') + ' -all';
  const result = parseSpf([spf]);
  assert.equal(result.lookups > 10, true);
  assert.equal(result.verdict, 'bad');
});

test('DMARC policy is parsed from tags, not by substring', () => {
  const none = parseDmarc(['v=DMARC1; p=none; rua=mailto:a@example.com']);
  assert.equal(none.policy, 'none');
  assert.equal(none.verdict, 'warn');

  const reject = parseDmarc(['v=DMARC1; p=reject; pct=100; rua=mailto:a@example.com']);
  assert.equal(reject.policy, 'reject');
  assert.equal(reject.verdict, 'ok');

  assert.equal(parseDmarc([]).verdict, 'missing');
  assert.equal(parseDmarc(['v=DMARC1; p=reject', 'v=DMARC1; p=none']).verdict, 'invalid');
});

test('partial DMARC coverage downgrades the verdict', () => {
  const partial = parseDmarc(['v=DMARC1; p=reject; pct=25']);
  assert.equal(partial.pct, 25);
  assert.equal(partial.verdict, 'warn');
  assert.match(partial.reasons.join(' '), /pct=25/);
});

test('TXT chunks are joined without separators', () => {
  assert.equal(joinTxt([['v=spf1 ', 'include:_spf.example.com ', '-all']])[0], 'v=spf1 include:_spf.example.com -all');
});

test('record detection is prefix-based and case-insensitive', () => {
  assert.equal(hasRecord(['v=STSv1; id=1'], 'v=STSv1'), true);
  assert.equal(hasRecord(['v=tlsrptv1; rua=mailto:x'], 'v=TLSRPTv1'), true);
  assert.equal(hasRecord(['something else'], 'v=STSv1'), false);
});

test('a well-configured domain scores an A', () => {
  const result = assessPosture({
    domain: 'example.com',
    mx: [{ exchange: 'mail.example.com', priority: 10 }],
    ns: ['ns1.example.com', 'ns2.example.com'],
    txt: ['v=spf1 include:_spf.example.com -all'],
    dmarcTxt: ['v=DMARC1; p=reject; pct=100; rua=mailto:d@example.com'],
    mtaStsTxt: ['v=STSv1; id=20260101'],
    tlsRptTxt: ['v=TLSRPTv1; rua=mailto:t@example.com'],
  });
  assert.equal(result.grade, 'A');
  assert.equal(result.score, 100);
  assert.ok(result.checks.every((c) => c.status !== 'fail'));
});

test('an unprotected domain scores an F with actionable checks', () => {
  const result = assessPosture({ domain: 'unprotected.example', mx: [], ns: ['ns1.example'], txt: [], dmarcTxt: [] });
  assert.equal(result.grade, 'F');
  assert.equal(result.checks.find((c) => c.id === 'spf').status, 'fail');
  assert.equal(result.checks.find((c) => c.id === 'dmarc').status, 'fail');
  assert.equal(result.checks.find((c) => c.id === 'mx').status, 'warn');
});
