# mailready

Checks whether a domain is set up so its email reaches the inbox, and says what to fix in plain words.

```
npx mudbase-mailready example.com
```

## What it checks

- **MX:** can the domain receive replies?
- **SPF:** is there exactly one record, does it stay under the 10-lookup limit, and does it end safely?
- **DKIM:** is there a signing key? It tries the names common providers use. If yours is different, add `--selector NAME`.
- **DMARC:** is there a policy, and does it protect your name or only watch?

The exit code is `1` when something needs fixing. Add `--json` for output a script can read.

## Limits

It reads public DNS records. It can't see your sender reputation, your content or your bounce rate, which also decide where email lands.

## Tests

`npm test`

## Licence

MIT. Made by the team behind Mudbase Mail.
