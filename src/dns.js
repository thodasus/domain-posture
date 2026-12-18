import { Resolver } from 'node:dns/promises';

const EMPTY_CODES = new Set(['ENOTFOUND', 'ENODATA', 'ESERVFAIL', 'EREFUSED', 'ETIMEOUT', 'EAI_AGAIN']);

/**
 * Thin resolver wrapper. Missing records are an answer (empty array), not an
 * error; a genuine failure still propagates so the caller can report it.
 */
export function createDns({ servers = null, timeoutMs = 5000 } = {}) {
  const resolver = new Resolver({ timeout: timeoutMs, tries: 2 });
  if (servers && servers.length) resolver.setServers(servers);

  async function safe(fn, name) {
    try {
      return await fn(name);
    } catch (err) {
      if (EMPTY_CODES.has(err.code)) return [];
      throw err;
    }
  }

  return {
    txt: (name) => safe((n) => resolver.resolveTxt(n), name),
    mx: (name) => safe((n) => resolver.resolveMx(n), name),
    ns: (name) => safe((n) => resolver.resolveNs(n), name),
    resolvers: () => resolver.getServers(),
  };
}
