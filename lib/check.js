const dns = require('dns').promises;
const SELECTORS = ['google', 'selector1', 'selector2', 'k1', 'k2', 'k3', 's1', 's2', 'default', 'mail', 'dkim', 'resend', 'zoho', 'zmail', 'pm', 'mandrill', 'mte1', 'mte2', 'smtpapi', 'fm1', 'fm2', 'fm3', 'protonmail', 'sendgrid', 'mx', 'mudbase'];
const NONE = new Set(['ENOTFOUND', 'ENODATA', 'ENOENT']);
const ask = async (fn, name) => { try { return await fn(name); } catch (e) { if (NONE.has(e.code)) return []; throw e; } };
const item = (id, status, title, fix) => ({ id, status, title, fix: fix || '' });

// SPF allows at most 10 DNS lookups in total, counting the ones inside each include.
async function spfLookups(record, txt, seen = new Set()) {
  let n = 0;
  for (const raw of record.split(/\s+/).slice(1)) {
    const t = raw.replace(/^[+\-~?]/, '').toLowerCase();
    if (/^(a|mx|ptr)([:/]|$)/.test(t) || t.startsWith('exists:')) n++;
    const m = /^(?:include:|redirect=)(.+)$/.exec(t);
    if (m) {
      n++;
      if (seen.has(m[1]) || seen.size > 30) continue;
      seen.add(m[1]);
      const next = (await txt(m[1])).find(r => /^v=spf1\b/i.test(r));
      if (next) n += await spfLookups(next, txt, seen);
    }
  }
  return n;
}

async function check(domain, opts = {}) {
  domain = String(domain || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/^.*@/, '').replace(/[/?#].*$/, '').replace(/^www\./, '');
  if (!/^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$/.test(domain)) throw new Error('That does not look like a domain. Try something like example.com');
  const r = opts.resolver || dns;
  const txt = async n => (await ask(x => r.resolveTxt(x), n)).map(p => p.join(''));
  const items = [];

  const mx = await ask(x => r.resolveMx(x), domain);
  items.push(mx.length && mx.some(m => m.exchange && m.exchange !== '.') ? item('mx', 'pass', 'This domain can receive email') : item('mx', 'warn', 'No mail server found, so replies to your emails will bounce', 'Add the MX records from your email provider.'));

  const spf = (await txt(domain)).filter(x => /^v=spf1(\s|$)/i.test(x));
  if (!spf.length) items.push(item('spf', 'fail', 'No SPF record: inboxes cannot tell who may send as you', 'Add one TXT record on the domain that starts with v=spf1 and includes your email provider.'));
  else if (spf.length > 1) items.push(item('spf', 'fail', `${spf.length} SPF records: having more than one makes all of them fail`, 'Merge them into a single record with every include, then delete the others.'));
  else {
    const n = await spfLookups(spf[0], txt), all = /(?:^|\s)([+\-~?]?)all(?=\s|$)/i.exec(spf[0]);
    if (n > 10) items.push(item('spf', 'fail', `SPF needs ${n} lookups and the limit is 10, so it fails`, 'Remove the services you no longer use from the record.'));
    else if (all && (all[1] === '+' || all[1] === '')) items.push(item('spf', 'fail', 'SPF lets anyone in the world send as you', 'Change the ending to ~all or -all.'));
    else if ((!all && !/redirect=/i.test(spf[0])) || (all && all[1] === '?')) items.push(item('spf', 'warn', 'SPF does not say what to do with unknown senders', 'End the record with ~all or -all.'));
    else items.push(item('spf', 'pass', `SPF is set up (${n} of 10 lookups used)`));
  }

  const selectors = opts.selector ? [opts.selector] : SELECTORS, found = [];
  await Promise.all(selectors.map(async s => {
    const rec = (await txt(`${s}._domainkey.${domain}`)).find(x => /(^|;)\s*p=/i.test(x));
    if (rec && /(^|;)\s*p=\s*[A-Za-z0-9+/]/.test(rec)) found.push(s);
  }));
  found.sort();
  items.push(found.length ? item('dkim', 'pass', `DKIM signature found (${found.join(', ')})`) : opts.selector
    ? item('dkim', 'fail', `No DKIM key at the name "${opts.selector}"`, 'Copy the DKIM record from your email provider into your DNS.')
    : item('dkim', 'unknown', 'No DKIM key found under the common names', 'It may use a name we do not know. Find the selector in your email provider and run again with --selector NAME.'));

  const parts = domain.split('.');
  let dmarc = (await txt(`_dmarc.${domain}`)).filter(x => /^v=DMARC1\b/i.test(x)), inherited = false;
  for (let i = 1; !dmarc.length && parts.length - i >= 2; i++) {
    dmarc = (await txt(`_dmarc.${parts.slice(i).join('.')}`)).filter(x => /^v=DMARC1\b/i.test(x)); inherited = dmarc.length > 0;
  }
  if (!dmarc.length) items.push(item('dmarc', 'fail', 'No DMARC record: Gmail and Yahoo require one from bulk senders', `Add a TXT record at _dmarc.${domain} with: v=DMARC1; p=none; rua=mailto:you@${domain}`));
  else if (dmarc.length > 1) items.push(item('dmarc', 'fail', 'More than one DMARC record, so inboxes ignore them all', 'Keep one and delete the rest.'));
  else {
    const tag = k => (new RegExp(`(?:^|;)\\s*${k}\\s*=\\s*([^;\\s]+)`, 'i').exec(dmarc[0]) || [])[1];
    const p = ((inherited && tag('sp')) || tag('p') || '').toLowerCase();
    if (!['none', 'quarantine', 'reject'].includes(p)) items.push(item('dmarc', 'fail', 'DMARC record has no valid policy', 'Add p=none, p=quarantine or p=reject.'));
    else if (p === 'none') items.push(item('dmarc', 'warn', 'DMARC is only watching: fake emails in your name still get through', 'Once your own mail passes, move to p=quarantine, then p=reject.'));
    else items.push(item('dmarc', 'pass', `DMARC protects your name (${p})`));
  }
  const bad = items.filter(i => i.status === 'fail').length, warn = items.filter(i => i.status === 'warn' || i.status === 'unknown').length;
  return { domain, items, verdict: bad ? 'Needs fixing' : warn ? 'Works, with gaps' : 'Ready to send' };
}
module.exports = { check, spfLookups, SELECTORS };
