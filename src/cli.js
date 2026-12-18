import { createDns } from './dns.js';
import { assessPosture, joinTxt } from './posture.js';
import { toReport, toJson } from './report.js';

const USAGE = `domain-posture — check a domain's email and DNS security posture

Usage
  domain-posture <domain> [options]

Checks the public DNS records that decide whether a domain can be spoofed:
SPF, DMARC, MTA-STS, TLS-RPT, MX and NS. Read-only: it makes standard DNS
queries and nothing else.

Options
  --json                JSON output for dashboards
  --resolver <ip>       Use a specific resolver (repeatable via comma list)
  --timeout <ms>        Per-query timeout (default 5000)
  --help, -h            This help

Exit codes
  0  grade A or B        1  grade C or lower
  2  usage or lookup error
`;

const DOMAIN = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

export function parseArgs(argv) {
  const flags = {};
  const positional = [];
  const valued = new Set(['resolver', 'timeout']);

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      flags.help = true;
      continue;
    }
    if (arg === '--json') {
      flags.json = true;
      continue;
    }
    if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      const key = eq === -1 ? arg.slice(2) : arg.slice(2, eq);
      if (!valued.has(key)) throw Object.assign(new Error(`Unknown option --${key}`), { code: 'USAGE' });
      const value = eq === -1 ? argv[(i += 1)] : arg.slice(eq + 1);
      if (value === undefined) throw Object.assign(new Error(`--${key} needs a value`), { code: 'USAGE' });
      flags[key] = value;
      continue;
    }
    positional.push(arg);
  }
  return { flags, positional };
}

export async function main(argv = process.argv.slice(2)) {
  const { flags, positional } = parseArgs(argv);
  if (flags.help) {
    process.stdout.write(USAGE);
    return 0;
  }
  if (positional.length !== 1) {
    process.stderr.write('Pass exactly one domain, e.g. `domain-posture example.com`.\n');
    return 2;
  }

  const domain = positional[0].trim().toLowerCase().replace(/\.$/, '');
  if (!DOMAIN.test(domain)) {
    process.stderr.write(`Not a valid domain: ${positional[0]}\n`);
    return 2;
  }

  const timeoutMs = flags.timeout ? Number(flags.timeout) : 5000;
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    process.stderr.write('--timeout must be a positive number of milliseconds.\n');
    return 2;
  }

  const servers = flags.resolver ? String(flags.resolver).split(',').map((s) => s.trim()).filter(Boolean) : null;
  const dns = createDns({ servers, timeoutMs });

  let answers;
  try {
    const [txt, dmarcTxt, mtaStsTxt, tlsRptTxt, mx, ns] = await Promise.all([
      dns.txt(domain),
      dns.txt(`_dmarc.${domain}`),
      dns.txt(`_mta-sts.${domain}`),
      dns.txt(`_smtp._tls.${domain}`),
      dns.mx(domain),
      dns.ns(domain),
    ]);
    answers = {
      txt: joinTxt(txt),
      dmarcTxt: joinTxt(dmarcTxt),
      mtaStsTxt: joinTxt(mtaStsTxt),
      tlsRptTxt: joinTxt(tlsRptTxt),
      mx: mx.sort((a, b) => a.priority - b.priority),
      ns,
    };
  } catch (err) {
    process.stderr.write(`DNS lookup failed: ${err.message}\n`);
    return 2;
  }

  const result = assessPosture({ domain, ...answers });
  process.stdout.write(`${flags.json ? toJson(result) : toReport(result)}\n`);

  return result.score >= 80 ? 0 : 1;
}
