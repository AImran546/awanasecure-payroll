# Making a change

```
feature/short-name  --pull request-->  staging  --pull request-->  deploy/cloud-hosting
     your work                       try it here                    finished version
```

CI runs on both pull requests. Merge only when "CI passed" is green.

## 1. Work goes to staging

```bash
git switch staging && git pull
git switch -c feature/short-name      # or fix/short-name, docs/short-name
# edit files
git add -A
git commit -m "Say what this change does"
git push -u origin feature/short-name
```

Open a pull request into `staging`. Check that the base branch says `staging`:
GitHub suggests the default branch.

## 2. Staging goes to the finished version

When staging works, open a pull request from `staging` into
`deploy/cloud-hosting`. Use "Create a merge commit", not squash, or the two
branches drift apart. Do not delete `staging` afterwards.

## What CI checks

| Job | Checks |
|---|---|
| Backend | Python lint, payroll calculation tests, vulnerable packages |
| Frontend | ESLint, TypeScript, production build, vulnerable packages |
| Homomorphic encryption | CKKS round trip, wrong key, tampering, HE engine |
| Full system | PostgreSQL and all four services, then the end-to-end and security tests |
| Docker | all five images build |
| Repository | leaked secrets in any commit, workflow file errors |
| CI passed | green only when every job above is green |

CodeQL also scans each pull request. Its findings are in the Security tab.

## Run the same checks locally

Needs Python 3.11+ and Node 24. Set up once with the README, then:

```bash
pip install -r requirements-dev.txt
ruff check --select E9,F services scripts tests bench
(cd frontend && npm run lint && npm run typecheck && npm run build)
(cd services/sealbridge && npm test)
python scripts/dev.py up --no-frontend
python -m pytest tests -q
```

Never commit `.env`. It is ignored by git, and CI fails if a secret slips in.
