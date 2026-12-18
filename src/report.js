import { joinTxt } from './posture.js';

const STATUS_LABEL = { pass: 'PASS', warn: 'WARN', fail: 'FAIL' };

export function toReport(result) {
  const lines = [];
  lines.push(`Domain      ${result.domain}`);
  lines.push(
    `MX          ${
      result.mx.length
        ? result.mx.map((m) => `${m.exchange || '.'} (${m.priority})`).join(', ')
        : 'none'
    }`,
  );
  if (result.ns.length) lines.push(`NS          ${result.ns.slice(0, 3).join(', ')}`);
  lines.push(`SPF         ${result.spf.present ? result.spf.record : 'missing'}`);
  lines.push(
    `DMARC       ${result.dmarc.present ? `p=${result.dmarc.policy || '?'} pct=${result.dmarc.tags.pct ?? 100}${result.dmarc.tags.rua ? ` rua=${result.dmarc.tags.rua}` : ''}` : 'missing'}`,
  );
  lines.push(`MTA-STS     ${result.checks.find((c) => c.id === 'mta-sts').detail}`);
  lines.push(`TLS-RPT     ${result.checks.find((c) => c.id === 'tls-rpt').detail}`);
  lines.push(`Grade       ${result.grade} (${result.score}/100)`);
  lines.push('');
  lines.push('Checks');
  for (const c of result.checks) {
    lines.push(`  ${STATUS_LABEL[c.status].padEnd(4)}  ${c.label.padEnd(22)} ${c.detail}`);
  }
  return lines.join('\n');
}

export function toJson(result) {
  return JSON.stringify(
    {
      domain: result.domain,
      score: result.score,
      grade: result.grade,
      mx: result.mx,
      ns: result.ns,
      spf: { present: result.spf.present, record: result.spf.record, verdict: result.spf.verdict, reasons: result.spf.reasons },
      dmarc: { present: result.dmarc.present, policy: result.dmarc.policy, pct: result.dmarc.pct, tags: result.dmarc.tags, reasons: result.dmarc.reasons },
      checks: result.checks,
    },
    null,
    2,
  );
}

export { joinTxt };
