# Security checklist (owner)

Account and settings steps that only the owner can do. The code itself is
covered by the test suites and CI; these protect the accounts that can
change or deploy it.

## 1. Two-factor authentication on every account

Taking over any of these accounts is worse than any bug in the code. Use an
authenticator app or a security key, not SMS.

| Account | Why it matters | Where |
|---|---|---|
| Expo / EAS | Can push an over-the-air update to every installed app | https://expo.dev/settings#security |
| GitHub | Can change the code; Vercel deploys main automatically | https://github.com/settings/security |
| Vercel | Can replace the backend or read its secrets | https://vercel.com/account/settings/authentication |
| Google Cloud | Owns the Web Risk key and billing | https://myaccount.google.com/signinoptions/twosv |

## 2. Protect the `main` branch

https://github.com/Ronpar19/Verify/settings/branches -> add a rule for `main`:

- Require a pull request before merging (required approvals: 0)
- Require status checks to pass: `test`
- Do not allow bypassing the above settings
- Leave force pushes and deletions off

## 3. Cap Google Web Risk usage

In the Google Cloud project that owns `GOOGLE_API_KEY`:

- APIs & Services -> Web Risk API -> Quotas: set a daily request cap.
  Above it requests are refused, not billed (the app answers "uncertain").
- Billing -> Budgets & alerts: a budget of a few dollars with email alerts.

## 4. Daily production check

`.github/workflows/daily-smoke.yml` asks the live backend about Google's
test page every day and fails (GitHub emails you) if Web Risk stops working.

It needs one repository secret: Settings -> Secrets and variables ->
Actions -> New repository secret, name `SMOKE_APP_SECRET`, value = the
backend's `APP_SECRET` (the same value as `EXPO_PUBLIC_APP_SECRET` in
`mobile/.env`). Run it once by hand from the Actions tab to confirm.

## 5. Every few months

- Run a security review of recent changes.
- `npm audit` in the root and in `mobile/`; apply non-breaking fixes.
