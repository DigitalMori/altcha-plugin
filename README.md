# ZenShop ALTCHA plugin

Self-hosted, cookie-free proof-of-work CAPTCHA for the login and registration forms of [ZenShop](https://github.com/DigitalMori/ZenShop). Challenges are issued and verified by your own server; the widget script is served from this repository.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| ALTCHA HMAC Secret | empty | Long random string (32+ characters) that signs the challenges. Stored encrypted. **ALTCHA stays inactive until it is set.** |
| ALTCHA Difficulty | 5000 | PBKDF2 iterations, 1000 to 100000. Higher values slow down bots and real visitors alike. |
| Protect Login | on | Storefront and backoffice login. |
| Protect Registration | on | Customer registration. |

## How it works

- `GET /api/v1/plugins/altcha/challenge` issues a signed challenge that expires after 10 minutes (rate limit: 30 requests per minute).
- A solved challenge is accepted only once. If the replay store cannot answer, the solution is refused.
- The widget needs `worker-src 'self' blob:` in the Content Security Policy; the plugin declares it.

## Install

Copy this repository to `app/plugins/altcha` of a ZenShop checkout, then enable the plugin from the **Plugins** page and fill in its settings. The Python package `altcha` (see `requirements.txt`) is required: the Plugins page lists it when missing and can install it, or run `pip install -r app/plugins/altcha/requirements.txt`.

## Tests

The tests in `tests/` use ZenShop's fixtures: copy this repository to `app/plugins/altcha` of a ZenShop checkout (a copy, not a symlink: the core refuses plugin folders outside `app/plugins`), then run from the ZenShop folder:

```bash
ENVIRONMENT=development python -m pytest -p tests.conftest <path to this repository>/tests
```

## Third-party software

See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## License

GNU Affero General Public License v3.0 (see [LICENSE](LICENSE)), the same as ZenShop.
