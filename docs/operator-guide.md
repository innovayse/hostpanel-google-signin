# Sign in with Google: operator guide

This guide sets up Sign in with Google for the client area of a Hostpanel panel. The plugin needs an OAuth client of
type **Web application** in a Google Cloud project.

## 1. Create the OAuth client in Google Cloud

1. Open the [Google Cloud console](https://console.cloud.google.com/) and pick or create the project the panel uses.
2. Go to **APIs & Services → OAuth consent screen** (shown as **Google Auth Platform** in newer consoles) and set it up:
   - App name, a support email and the panel's home page and privacy policy addresses.
   - Audience: **External** lets any Google account sign in. **Internal** is offered only to a Google Workspace
     organisation and limits sign-in to its own accounts.
   - Scopes: `openid`, `.../auth/userinfo.email` and `.../auth/userinfo.profile`. These are non-sensitive scopes, so no
     Google verification review is needed for them.
   - While the app is in **Testing**, only the test users you list can sign in. Publish it (**In production**) before
     clients use it.
3. Go to **APIs & Services → Credentials → Create credentials → OAuth client ID**.
4. Application type: **Web application**. Give it a name such as `Hostpanel client sign-in`.
5. Under **Authorized redirect URIs** add exactly:

   ```
   https://<panel host>/api/portal/auth/external/google/callback
   ```

   `<panel host>` is the public host name clients use for the panel, for example `panel.example.com`. The address must
   be https and must match character for character, without a trailing slash. Add one entry per host name if the panel
   answers on several. **Authorized JavaScript origins** are not needed.
6. Click **Create** and copy the **Client ID** (it ends with `.apps.googleusercontent.com`) and the **Client secret**.
   Google may show the secret only once; keep it until it is entered in the panel.

## 2. Configure the plugin

1. Install the signed plugin package on the admin **Plugins** page.
2. Open **Integrations → Sign in with Google** and enter:
   - **Client ID**: the client ID from step 1.
   - **Client secret**: the client secret. It is stored encrypted and never shown again or written to a log.
   - **Google Workspace domain** (optional): for example `example.com`. When set, only accounts of that Workspace
     domain can sign in. The plugin checks the domain in the verified id_token, not only in the request.
3. Save. The **Sign in with Google** button appears on the client login page once both the client ID and the secret are
   set.

## 3. What the panel does with a Google sign-in

The panel, not the plugin, decides what a Google account maps to:

- A client signs in with Google only through a Google account already linked to that client.
- A signed-in client links a Google account from the profile page.
- A client is matched by email only when Google marks the email verified.
- Whether a first sign-in may create a new client is the panel's own setting.
- The last remaining way to sign in cannot be unlinked.

The panel links by Google's stable account id (`sub`), never by email alone, so a client who changes the email of the
Google account keeps signing in.

## 4. Rotating the client secret

In the Google Cloud console, open the OAuth client and add a new secret, enter it in the panel, then disable and delete
the old one. Sign-ins in progress while the secret changes fail once and succeed on the next attempt.

## Troubleshooting

| What the client sees | Likely cause |
|---|---|
| Google shows `redirect_uri_mismatch` | The redirect address registered in step 1.5 differs from the panel's host name, scheme or path. |
| Google shows `access_denied` or "app not verified" | The app is still in Testing and the account is not a test user, or the consent screen is Internal and the account is outside the organisation. |
| The panel says the provider is not configured | The client ID or secret is missing, or Google refused them (`invalid_client`). Re-enter both. |
| The panel says sign-in failed | The id_token did not verify, a code was used twice (refresh of the callback page), or the account is outside the configured Workspace domain. |
| The panel says the provider is unavailable | Google could not be reached from the server. The server must reach `accounts.google.com`, `oauth2.googleapis.com` and `www.googleapis.com` over https. |
