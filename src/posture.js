const LOOKUP_MECHANISMS = /\b(include|a|mx|ptr|exists|redirect)\b/gi;

/**
 * SPF records live in TXT at the apex and must start with v=spf1.
 * Returns a verdict rather than a boolean, because "present but broken" is the
 * common and dangerous case.
 */
export function parseSpf(txtRecords = []) {
  const spf = txtRecords.filter((record) => /^v=spf1(\s|$)/i.test(record.trim()));

  if (spf.length === 0) {
    return { present: false, verdict: 'missing', record: null, reasons: ['No SPF record at the apex.'] };
  }
  if (spf.length > 1) {
    return {
      present: true,
      verdict: 'invalid',
      record: spf.join(' / '),
      reasons: [`${spf.length} SPF records found. RFC 7208 allows exactly one; receivers may ignore all of them.`],
    };
  }

  const record = spf[0].trim();
  const allMatch = /(^|\s)([+~?-]?)all(\s|$)/i.exec(record);
  const qualifier = allMatch ? (allMatch[2] || '+') : null;
  const lookups = (record.match(LOOKUP_MECHANISMS) || []).length;

  const reasons = [];
  let verdict = 'ok';

  if (!allMatch) {
    verdict = 'warn';
    reasons.push('No "all" mechanism: unlisted senders are neither allowed nor rejected explicitly.');
  } else if (qualifier === '-') {
    reasons.push('Hard fail (-all): unlisted senders are rejected.');
  } else if (qualifier === '~') {
    verdict = 'warn';
    reasons.push('Soft fail (~all): unlisted senders are marked but often still delivered.');
  } else if (qualifier === '?') {
    verdict = 'warn';
    reasons.push('Neutral (?all): no policy is asserted.');
  } else if (qualifier === '+') {
    verdict = 'bad';
    reasons.push('Pass-all (+all): every sender is authorised. This is effectively no protection.');
  }

  if (lookups > 10) {
    verdict = 'bad';
    reasons.push(`${lookups} DNS-lookup mechanisms; more than 10 causes a permerror.`);
  }

  return { present: true, verdict, record, qualifier, lookups, reasons };
}

/** DMARC tags: p, sp, pct, rua, ruf, adkim, aspf. */
export function parseDmarc(txtRecords = []) {
  const records = txtRecords.filter((record) => /^v=DMARC1\s*;/i.test(record.trim()));
  if (records.length === 0) {
    return { present: false, verdict: 'missing', tags: {}, reasons: ['No DMARC record at _dmarc.'] };
  }
  if (records.length > 1) {
    return { present: true, verdict: 'invalid', tags: {}, reasons: ['Multiple DMARC records; receivers may treat this as no policy.'] };
  }

  const record = records[0].trim();
  const tags = {};
  for (const part of record.split(';')) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    tags[part.slice(0, eq).trim().toLowerCase()] = part.slice(eq + 1).trim();
  }

  const policy = (tags.p || '').toLowerCase();
  const pct = tags.pct === undefined ? 100 : Number(tags.pct);
  const reasons = [];
  let verdict = 'ok';

  if (!['none', 'quarantine', 'reject'].includes(policy)) {
    verdict = 'invalid';
    reasons.push(`Unknown policy "p=${tags.p || ''}".`);
  } else if (policy === 'none') {
    verdict = 'warn';
    reasons.push('p=none: reports only, failures are not enforced.');
  } else {
    reasons.push(`p=${policy}: failures are enforced.`);
  }

  if (Number.isFinite(pct) && pct < 100) {
    verdict = verdict === 'ok' ? 'warn' : verdict;
    reasons.push(`pct=${pct}: policy applies to only part of the mail.`);
  }
  if (!tags.rua) reasons.push('No rua= reporting address; failures will go unseen.');

  return { present: true, verdict, tags, policy, pct, reasons };
}

export function hasRecord(txtRecords = [], prefix) {
  return txtRecords.some((record) => record.trim().toLowerCase().startsWith(prefix.toLowerCase()));
}

/** Join DNS TXT chunks, which may be split across several strings. */
export function joinTxt(chunks = []) {
  return chunks.map((chunk) => (Array.isArray(chunk) ? chunk.join('') : String(chunk)));
}

const WEIGHTS = { spf: 22, spfAll: 11, dmarc: 33, dmarcPolicy: 11, mtaSts: 7, tlsRpt: 5, mx: 11 };

function check(id, label, status, weight, detail) {
  return { id, label, status, weight, detail };
}

/**
 * Pure assessment. Give it already-resolved DNS answers; no network here, so
 * the scoring is fully testable.
 */
export function assessPosture({
  domain,
  mx = [],
  ns = [],
  txt = [],
  dmarcTxt = [],
  mtaStsTxt = [],
  tlsRptTxt = [],
} = {}) {
  const spf = parseSpf(txt);
  const dmarcRecord = parseDmarc(dmarcTxt);
  const checks = [];

  checks.push(
    check(
      'spf',
      'SPF record',
      !spf.present ? 'fail' : spf.verdict === 'bad' ? 'fail' : spf.verdict === 'warn' ? 'warn' : 'pass',
      WEIGHTS.spf,
      spf.present ? spf.record.slice(0, 90) : 'No SPF record',
    ),
  );
  checks.push(
    check(
      'spf-all',
      'SPF default policy',
      !spf.present ? 'fail' : spf.qualifier === '-' ? 'pass' : spf.qualifier === '+' || !spf.qualifier ? 'fail' : 'warn',
      WEIGHTS.spfAll,
      spf.qualifier === '-' ? '-all (reject)' : spf.qualifier ? `${spf.qualifier}all` : 'no all mechanism',
    ),
  );

  checks.push(
    check(
      'dmarc',
      'DMARC record',
      !dmarcRecord.present ? 'fail' : dmarcRecord.verdict === 'invalid' ? 'fail' : 'pass',
      WEIGHTS.dmarc,
      dmarcRecord.present ? 'v=DMARC1 present' : 'No DMARC record',
    ),
  );

  const policyStatus = !dmarcRecord.present
    ? 'fail'
    : dmarcRecord.policy === 'reject' || dmarcRecord.policy === 'quarantine'
      ? 'pass'
      : 'warn';
  checks.push(
    check(
      'dmarc-policy',
      'DMARC enforcement',
      policyStatus,
      WEIGHTS.dmarcPolicy,
      dmarcRecord.present ? `p=${dmarcRecord.policy || '?'}` : 'no policy',
    ),
  );

  const realMx = mx.filter((record) => record.exchange && record.exchange !== '.');
  checks.push(
    check(
      'mx',
      'Mail exchangers',
      realMx.length ? 'pass' : 'warn',
      WEIGHTS.mx,
      realMx.length
        ? `${realMx.length} MX record(s)`
        : mx.length
          ? 'Null MX ("."): the domain does not accept mail'
          : 'No MX: domain may not receive mail',
    ),
  );
  checks.push(check('mta-sts', 'MTA-STS', hasRecord(mtaStsTxt, 'v=STSv1') ? 'pass' : 'warn', WEIGHTS.mtaSts, hasRecord(mtaStsTxt, 'v=STSv1') ? 'present' : 'missing'));
  checks.push(check('tls-rpt', 'TLS-RPT', hasRecord(tlsRptTxt, 'v=TLSRPTv1') ? 'pass' : 'warn', WEIGHTS.tlsRpt, hasRecord(tlsRptTxt, 'v=TLSRPTv1') ? 'present' : 'missing'));
  checks.push(check('ns', 'Nameservers', ns.length ? 'pass' : 'fail', 0, ns.length ? `${ns.length} NS record(s)` : 'No NS records'));

  const scored = checks.filter((c) => c.weight > 0);
  const total = scored.reduce((sum, c) => sum + c.weight, 0);
  const earned = scored.reduce((sum, c) => sum + (c.status === 'pass' ? c.weight : c.status === 'warn' ? c.weight / 2 : 0), 0);
  const score = Math.round((earned / total) * 100);
  const grade = score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 65 ? 'C' : score >= 50 ? 'D' : 'F';

  return {
    domain,
    score,
    grade,
    checks,
    spf,
    dmarc: dmarcRecord,
    mx,
    ns,
  };
}
