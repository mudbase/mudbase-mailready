#!/usr/bin/env node
const { check } = require('../lib/check');
const a = process.argv.slice(2), si = a.indexOf('--selector'), selector = si >= 0 ? a[si + 1] : undefined;
const domain = a.find((x, i) => !x.startsWith('-') && (si < 0 || i !== si + 1));
if (!domain || a.includes('--help')) { console.log('mailready example.com [--selector NAME] [--json]\n\nChecks SPF, DKIM, DMARC and MX. Exit code 1 means something needs fixing.'); process.exit(a.includes('--help') ? 0 : 2); }
check(domain, { selector }).then(r => {
  if (a.includes('--json')) console.log(JSON.stringify(r, null, 2));
  else {
    const mark = { pass: 'OK     ', warn: 'GAP    ', fail: 'FIX    ', unknown: 'UNSURE ' };
    console.log(`\n${r.domain}: ${r.verdict}\n`);
    for (const i of r.items) console.log(`${mark[i.status]} ${i.title}${i.fix ? '\n        ' + i.fix : ''}`);
    console.log('');
  }
  process.exit(r.items.some(i => i.status === 'fail') ? 1 : 0);
}).catch(e => { console.error(e.code ? `DNS lookup failed (${e.code}). Check your connection and try again.` : e.message); process.exit(2); });
