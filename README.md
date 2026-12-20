# Request Doctor

**A pre-flight check for Primus zkTLS requests.** Paste the request you pass to the Primus SDK and a sample of the API response. Request Doctor simulates every resolve and condition, shows exactly which parts of the response leave the user's device, and flags the mistakes the SDK accepts without a warning.

Runs entirely in the browser or in a CLI. No dependencies, nothing is uploaded.

## Why

A Primus attestation is only as private and as correct as the request that produced it. Some mistakes are silent:

- A condition whose `field` is a JSONPath instead of a `keyName` is **dropped without an error**. The field you meant to hide is then revealed in clear text.
- `attConditions` given as a flat list instead of a list of lists is **ignored completely**.
- A path that matches nothing, or many things, still produces an attestation, just not the one you wanted.
- A range operator on a value that is not a number, or a number above 2^53, gives a false claim or a wrong answer.

Request Doctor mirrors the SDK's own compile step (checked against `@primuslabs/zktls-core-sdk` in the tests) and reports these before you spend an attestation.

## What you get

| | |
|---|---|
| **Simulation** | Every resolve evaluated against your sample: matches, disclosure (clear text, yes/no claim, hash), the exact `data` string the attestation will contain |
| **Redaction view** | Your sample response with revealed, claim-only and private parts marked |
| **38 rules** | Request, resolve, condition, sample and privacy checks, each with a fix |
| **Two scores** | Readiness and Privacy, with a grade and the share of values revealed |
| **Code** | Ready SDK snippet (secrets read from environment variables) and a checklist for the party that verifies the attestation |
| **Attestation audit** | Drop in a finished attestation: extra or hidden keys, missing conditions, age, attestor |

## Use it

Web: open `public/index.html` through any static server, or `npm start`.

CLI:

```
node bin/request-doctor.js check examples/leaky.request.json --response examples/leaky.response.json
node bin/request-doctor.js check request.json --fail-on warn --json
node bin/request-doctor.js snippet request.json
node bin/request-doctor.js checklist request.json
node bin/request-doctor.js templates
node bin/request-doctor.js init github-user --out my-request
```

Exit codes: `0` healthy, `1` findings at or above `--fail-on` (default `error`), `2` usage or I/O error. Use it as a CI gate for requests kept in a repository.

Library (ESM): `import { diagnose } from './public/lib/doctor.js'`.

## Supported JSONPath

`$ .name ['name'] [n] [-n] [*] .* [a,b] [s:e] ..name ..*`. Filter and script expressions are reported as unsupported rather than guessed.

## Tests

```
npm test
```

101 tests: a parser fuzz against `JSON.parse`, JSONPath property tests, the simulator reproducing the `data` string of a real Primus attestation, `compileGroup` compared with the official SDK on generated configurations, a trigger test for every rule, hostile-input fuzz, CLI exit codes, static-site and server checks.

## Layout

```
public/        the web app (static)
public/lib/    the engine, shared by the web app and the CLI
bin/           command line
test/          tests
examples/      sample requests and a real attestation
```

MIT licensed.
