// Starter requests with trimmed sample responses. The samples are illustrative, not live data.

const githubUser = {
  login: 'octocat',
  id: 583231,
  node_id: 'MDQ6VXNlcjU4MzIzMQ==',
  avatar_url: 'https://avatars.githubusercontent.com/u/583231?v=4',
  html_url: 'https://github.com/octocat',
  type: 'User',
  name: 'The Octocat',
  company: '@github',
  blog: 'https://github.blog',
  location: 'San Francisco',
  email: null,
  hireable: null,
  bio: null,
  public_repos: 8,
  public_gists: 8,
  followers: 25723,
  following: 9,
  created_at: '2011-01-25T18:44:36Z',
  updated_at: '2025-11-02T09:14:07Z',
};

export const TEMPLATES = [
  {
    id: 'github-user',
    name: 'GitHub profile',
    blurb: 'Reveal a login and follower count. This is the request behind a real attestation.',
    request: {
      request: { url: 'https://api.github.com/users/octocat', method: 'GET', header: { 'User-Agent': 'request-doctor' }, body: '' },
      responseResolves: [
        { keyName: 'login', parseType: 'json', parsePath: '$.login' },
        { keyName: 'followers', parseType: 'json', parsePath: '$.followers' },
      ],
      attMode: { algorithmType: 'proxytls' },
    },
    sample: JSON.stringify(githubUser, null, 2),
  },
  {
    id: 'github-stars',
    name: 'Repo reached 1000 stars',
    blurb: 'Prove a threshold without revealing the exact number.',
    request: {
      request: { url: 'https://api.github.com/repos/octocat/Hello-World', method: 'GET', header: { 'User-Agent': 'request-doctor' }, body: '' },
      responseResolves: [
        { keyName: 'repo', parseType: 'json', parsePath: '$.full_name' },
        { keyName: 'stars', parseType: 'json', parsePath: '$.stargazers_count' },
      ],
      attConditions: [[{ field: 'stars', op: '>=', value: '1000' }]],
      attMode: { algorithmType: 'proxytls' },
    },
    sample: JSON.stringify({ id: 1296269, name: 'Hello-World', full_name: 'octocat/Hello-World', private: false, owner: { login: 'octocat', id: 583231 }, description: 'My first repository on GitHub!', fork: false, stargazers_count: 2943, watchers_count: 2943, forks_count: 3412, open_issues_count: 412, default_branch: 'master' }, null, 2),
  },
  {
    id: 'btc-price',
    name: 'Public price feed',
    blurb: 'Nested path into a price API. Good for oracle style proofs.',
    request: {
      request: { url: 'https://api.coingecko.com/api/v3/simple/price?ids=bitcoin&vs_currencies=usd', method: 'GET', header: {}, body: '' },
      responseResolves: [{ keyName: 'btc_usd', parseType: 'json', parsePath: '$.bitcoin.usd' }],
      attMode: { algorithmType: 'proxytls' },
    },
    sample: JSON.stringify({ bitcoin: { usd: 97250 } }, null, 2),
  },
  {
    id: 'balance-claim',
    name: 'Balance above a limit',
    blurb: 'Private banking style API: prove solvency, hash the account number, reveal nothing else.',
    request: {
      request: { url: 'https://api.examplebank.com/v1/accounts/primary', method: 'GET', header: { Authorization: 'Bearer <token>' }, body: '' },
      responseResolves: [
        { keyName: 'balance', parseType: 'json', parsePath: '$.balance.available' },
        { keyName: 'iban', parseType: 'json', parsePath: '$.iban' },
        { keyName: 'currency', parseType: 'json', parsePath: '$.balance.currency' },
      ],
      attConditions: [[{ field: 'balance', op: '>=', value: '5000' }, { field: 'iban', op: 'SHA256' }]],
      attMode: { algorithmType: 'proxytls' },
    },
    sample: JSON.stringify({ holder: 'A. Example', iban: 'DE89370400440532013000', status: 'active', balance: { available: 8420.55, currency: 'EUR' }, opened: '2019-04-11' }, null, 2),
  },
  {
    id: 'leaky-demo',
    name: 'Broken request (try me)',
    blurb: 'A request with the mistakes the doctor catches: leaked token, wrong path, ignored condition.',
    request: {
      request: { url: 'http://api.examplebank.com/v1/me?api_key=sk_live_9f8a7d6c5b4a3e2d1c0b', method: 'GET', header: { Authorization: 'Bearer abc.def.ghi' }, body: '' },
      responseResolves: [
        { keyName: 'email', parseType: 'json', parsePath: '$.data.email' },
        { keyName: 'balance', parseType: 'json', parsePath: '$.account.balance' },
        { keyName: 'balance', parseType: 'json', parsePath: '$.account.items[*].amount' },
        { keyName: 'owner', parseType: 'json', parsePath: '$.account' },
      ],
      attConditions: [{ field: '$.account.balance', op: '>=', value: 1000 }],
    },
    sample: JSON.stringify({ email: 'a.example@mail.com', account: { balance: 2500.5, items: [{ amount: 10 }, { amount: 25 }], owner: 'A. Example' } }, null, 2),
  },
];

export const byId = (id) => TEMPLATES.find((t) => t.id === id);
