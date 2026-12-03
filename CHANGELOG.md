# Changelog

All notable changes to this plugin are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the plugin follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-02

### Added

- Sign in with Google through the SDK sign-in contract (`ISignInPlugin`, capability `signIn`, provider key `google`),
  built on `Hostpanel.Sdk` 3.19.0 and needing host 0.12.0 or later.
- OpenID Connect authorization code flow with PKCE (S256), scopes `openid email profile`, the host's state and nonce,
  and an optional login hint.
- The code is exchanged at the token endpoint named by Google's discovery document with the client id and secret.
- The id_token is verified before an identity is answered: an RS256 signature by a key from Google's published key set
  (cached, read again for an unknown key id at most once a minute), a Google issuer, the client id as audience (and
  `azp`), expiry and issue time with a two-minute skew, and the attempt's nonce. Any other algorithm, `none` included,
  is refused.
- The email is passed on as verified only when Google sets `email_verified`.
- Optional Google Workspace domain setting: the `hd` claim must match, and the domain is passed to Google as a hint.
- Settings: client ID, client secret (a secret setting, stored encrypted by the host, never logged or thrown) and the
  Workspace domain, with English, Russian and Armenian texts.
